//! Abanto 3-Epoch Quiescent Reclamation Engine & Async Telemetry
//!
//! Strictly `#![no_std]`, zero-heap, and **zero `static mut`**.
//! A retired slot recorded at `retired_epoch` is reclaimed **only** when every online
//! non-quiescent core has observed an epoch strictly greater than `retired_epoch + 1`
//! (`min_active_core_epoch > retired_epoch + 1`).

use abanto_abi::nucleus::{KernelTelemetryFrame, TelemetryRing};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const RETIRED_SLOTS_MAX: usize = 128;

pub const SLOT_KIND_DOMAIN: u8 = 1;
pub const SLOT_KIND_GRANT: u8 = 2;
pub const SLOT_KIND_DRIVER: u8 = 3;

#[derive(Copy, Clone)]
pub struct RetiredSlot {
    pub epoch: u64,
    pub target_id: u64,
    pub slot_type: u8,
    pub active: bool,
}

impl RetiredSlot {
    pub const EMPTY: Self = Self {
        epoch: 0,
        target_id: 0,
        slot_type: 0,
        active: false,
    };
}

struct RetiredTable {
    slots: [RetiredSlot; RETIRED_SLOTS_MAX],
}

impl RetiredTable {
    const fn new() -> Self {
        Self {
            slots: [RetiredSlot::EMPTY; RETIRED_SLOTS_MAX],
        }
    }
}

struct RetiredTableCell {
    lock: AtomicBool,
    inner: UnsafeCell<RetiredTable>,
}

// SAFETY: Access to `RetiredTable` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for RetiredTableCell {}

impl RetiredTableCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(RetiredTable::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut RetiredTable) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

static GLOBAL_EPOCH: AtomicU64 = AtomicU64::new(1);
static RETIRED_PENDING: AtomicU32 = AtomicU32::new(0);
static RECLAIMED_TOTAL: AtomicU64 = AtomicU64::new(0);
static FASTPATH_BATCHES_TOTAL: AtomicU64 = AtomicU64::new(0);
static RETIRED_TABLE: RetiredTableCell = RetiredTableCell::new();

/// Lock-free zero-copy telemetry ring shared with Ring-3 kernel observers.
pub static KERNEL_TELEMETRY_RING: TelemetryRing = TelemetryRing::new_zeroed();

#[inline]
fn read_tsc_safe() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Initializes the 3-epoch quiescent reclamation engine and lock-free telemetry ring.
pub fn init_epoch_engine() {
    GLOBAL_EPOCH.store(1, Ordering::SeqCst);
    RETIRED_PENDING.store(0, Ordering::Release);
    RECLAIMED_TOTAL.store(0, Ordering::Release);
    RETIRED_TABLE.with_lock(|t| {
        let mut i = 0usize;
        while i < RETIRED_SLOTS_MAX {
            t.slots[i] = RetiredSlot::EMPTY;
            i += 1;
        }
    });
    let total = crate::arch::smp::total_cpu_count().min(crate::arch::smp::MAX_CPUS);
    let mut c = 0usize;
    while c < total {
        if let Some(cpu) = crate::arch::smp::cpu_local(c) {
            cpu.local_epoch.store(1, Ordering::Release);
            cpu.in_quiescent.store(true, Ordering::Release);
        }
        c += 1;
    }
    crate::arch::serial::write_bytes(b"[EPOCH] 3-Epoch Quiescent Reclamation online\n");
}

/// Returns the current global epoch number.
#[inline(always)]
pub fn current_epoch() -> u64 {
    GLOBAL_EPOCH.load(Ordering::Acquire)
}

/// Wait-free entry into an epoch-protected read-side critical section on the calling core.
#[inline]
pub fn epoch_enter() -> u64 {
    let cpu = crate::arch::smp::current_cpu();
    let ep = GLOBAL_EPOCH.load(Ordering::Acquire);
    cpu.in_quiescent.store(false, Ordering::Release);
    cpu.local_epoch.store(ep, Ordering::SeqCst);
    ep
}

/// Wait-free exit from an epoch-protected read-side critical section on the calling core.
#[inline]
pub fn epoch_exit() {
    let cpu = crate::arch::smp::current_cpu();
    cpu.in_quiescent.store(true, Ordering::Release);
}

/// Quiescent checkpoint called from idle/scheduler boundaries.
/// Publishes the calling core's latest observed global epoch and marks it quiescent.
#[inline]
pub fn epoch_quiescent_checkpoint() {
    let cpu = crate::arch::smp::current_cpu();
    let ep = GLOBAL_EPOCH.load(Ordering::Acquire);
    cpu.local_epoch.store(ep, Ordering::Release);
    cpu.in_quiescent.store(true, Ordering::Release);
    if RETIRED_PENDING.load(Ordering::Relaxed) > 0 {
        let _ = advance_and_reclaim();
    }
}

/// Computes the minimum epoch currently held by any online non-quiescent core.
/// If all online cores are quiescent, returns `current_epoch`.
pub fn min_active_core_epoch() -> u64 {
    let global = GLOBAL_EPOCH.load(Ordering::SeqCst);
    let mut min_ep = global;
    let total = crate::arch::smp::total_cpu_count().min(crate::arch::smp::MAX_CPUS);
    let mut idx = 0usize;
    while idx < total {
        if let Some(cpu) = crate::arch::smp::cpu_local(idx) {
            if cpu.online.load(Ordering::Acquire) && !cpu.in_quiescent.load(Ordering::Acquire) {
                let cep = cpu.local_epoch.load(Ordering::Acquire);
                if cep < min_ep {
                    min_ep = cep;
                }
            }
        }
        idx += 1;
    }
    min_ep
}

/// Advances the global epoch and reclaims every retired slot whose epoch is strictly
/// safe across all online cores (`min_active > retired_epoch + 1`).
/// Returns `(new_epoch, reclaimed_now)`.
pub fn advance_and_reclaim() -> (u64, u64) {
    let new_epoch = GLOBAL_EPOCH.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let min_active = min_active_core_epoch();
    let mut reclaimed_now = 0u64;

    RETIRED_TABLE.with_lock(|t| {
        let mut i = 0usize;
        while i < RETIRED_SLOTS_MAX {
            let slot = &mut t.slots[i];
            if slot.active && min_active > slot.epoch.saturating_add(1) {
                *slot = RetiredSlot::EMPTY;
                reclaimed_now = reclaimed_now.saturating_add(1);
                RETIRED_PENDING.fetch_sub(1, Ordering::Relaxed);
            }
            i += 1;
        }
    });

    if reclaimed_now > 0 {
        RECLAIMED_TOTAL.fetch_add(reclaimed_now, Ordering::Relaxed);
    }
    (new_epoch, reclaimed_now)
}

#[inline]
pub fn advance_epoch() -> u64 {
    advance_and_reclaim().0
}

/// Retires a domain/grant/driver slot for deferred reclamation after a 3-epoch grace period.
pub fn retire_slot_entry(target_id: u64, slot_type: u8) -> bool {
    let ep = current_epoch();
    let stored = RETIRED_TABLE.with_lock(|t| {
        let mut i = 0usize;
        while i < RETIRED_SLOTS_MAX {
            if !t.slots[i].active {
                t.slots[i] = RetiredSlot {
                    epoch: ep,
                    target_id,
                    slot_type,
                    active: true,
                };
                RETIRED_PENDING.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            i += 1;
        }
        false
    });
    if !stored {
        let _ = advance_and_reclaim();
    }
    stored
}

#[inline]
pub fn retire_domain_slot(domain_id: u64) {
    let _ = retire_slot_entry(domain_id, SLOT_KIND_DOMAIN);
}

#[inline]
pub fn retire_grant_slot(grant_id: u64) {
    let _ = retire_slot_entry(grant_id, SLOT_KIND_GRANT);
}

#[inline]
pub fn retire_driver_slot(driver_id: u64) {
    let _ = retire_slot_entry(driver_id, SLOT_KIND_DRIVER);
}

#[inline(always)]
pub fn reclaimed_total() -> u64 {
    RECLAIMED_TOTAL.load(Ordering::Relaxed)
}

#[inline(always)]
pub fn record_fastpath_batch(batch_count: u64) {
    FASTPATH_BATCHES_TOTAL.fetch_add(batch_count.max(1), Ordering::Relaxed);
}

/// Pushes a prebuilt `KernelTelemetryFrame` into the lock-free `KERNEL_TELEMETRY_RING`.
#[inline]
pub fn push_telemetry(frame: KernelTelemetryFrame) {
    let _ = KERNEL_TELEMETRY_RING.try_push(&frame);
}

/// Captures live hardware nucleus telemetry and pushes it into `KERNEL_TELEMETRY_RING`.
pub fn emit_telemetry_sample() {
    let iommu = crate::hw::iommu::iommu_status();
    let frame = KernelTelemetryFrame {
        timestamp_tsc: read_tsc_safe(),
        global_epoch: current_epoch(),
        reclaimed_slots: reclaimed_total(),
        fastpath_batches: FASTPATH_BATCHES_TOTAL.load(Ordering::Relaxed),
        fault_isolations: crate::proc::watchdog::fault_isolations_total() as u32,
        active_domains: crate::proc::domain::active_domain_count(),
        frame_arena_free: crate::mm::frame::total_arena_free_4k(),
        online_cores: crate::arch::smp::online_cpu_count() as u16,
        nvme_queues: crate::hw::nvme::nvme_queue_count(),
        nic_queues: crate::hw::nic::nic_rss_queue_count(),
        iommu_active: u8::from(iommu.translation_active || iommu.cheri_bounds_active),
        x2apic_active: u8::from(crate::arch::apic::x2apic_active()),
        chronopulse_active: u8::from(crate::arch::apic::tsc_deadline_active()),
        _reserved: [0; 11],
    };
    push_telemetry(frame);
}
