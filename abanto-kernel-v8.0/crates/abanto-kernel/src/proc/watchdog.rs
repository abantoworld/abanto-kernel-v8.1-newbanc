//! Self-Healing Domain Watchdog (`crates/abanto-kernel/src/proc/watchdog.rs`)
//!
//! Ensures **100% OS-independent kernel survival**: if a Ring-3 OS (`abanto-os.aos`),
//! GUI compositor (`asutra-gui.aui`), driver sandbox (`.adm`), or app (`.aep`) faults,
//! the hardware nucleus isolates the faulting domain, records telemetry, and classifies
//! whether it is eligible for clean restart or permanent quarantine without impacting
//! Ring-0 or sibling domains.
//!
//! Strictly `#![no_std]`, zero-heap, zero `static mut`.

use crate::proc::domain::MAX_DOMAINS;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Number of faults tolerated before a domain is permanently quarantined.
pub const MAX_RESTARTS_BEFORE_QUARANTINE: u32 = 5;

/// Self-healing verdict returned by [`record_domain_fault`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WatchdogAction {
    /// Domain is still within its restart budget and can be cleanly rebooted.
    AllowRestart = 1,
    /// Domain exceeded its restart budget and has been permanently quarantined.
    Quarantine = 2,
}

#[derive(Copy, Clone)]
pub struct DomainHealthRecord {
    pub domain_id: u64,
    pub fault_count: u32,
    pub restart_count: u32,
    pub last_heartbeat_tsc: u64,
    pub last_fault_tsc: u64,
    pub quarantined: bool,
    pub active: bool,
}

impl DomainHealthRecord {
    pub const EMPTY: Self = Self {
        domain_id: 0,
        fault_count: 0,
        restart_count: 0,
        last_heartbeat_tsc: 0,
        last_fault_tsc: 0,
        quarantined: false,
        active: false,
    };
}

struct WatchdogTable {
    records: [DomainHealthRecord; MAX_DOMAINS],
}

impl WatchdogTable {
    const fn new() -> Self {
        Self {
            records: [DomainHealthRecord::EMPTY; MAX_DOMAINS],
        }
    }

    fn slot_mut(&mut self, domain_id: u64) -> &mut DomainHealthRecord {
        let mut i = 0usize;
        while i < MAX_DOMAINS {
            if self.records[i].active && self.records[i].domain_id == domain_id {
                return &mut self.records[i];
            }
            i += 1;
        }
        let mut free_idx = (domain_id as usize) % MAX_DOMAINS;
        let mut j = 0usize;
        while j < MAX_DOMAINS {
            if !self.records[j].active {
                free_idx = j;
                break;
            }
            j += 1;
        }
        let slot = &mut self.records[free_idx];
        *slot = DomainHealthRecord::EMPTY;
        slot.active = true;
        slot.domain_id = domain_id;
        slot
    }
}

struct WatchdogCell {
    lock: AtomicBool,
    inner: UnsafeCell<WatchdogTable>,
}

// SAFETY: Access to `WatchdogTable` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for WatchdogCell {}

impl WatchdogCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(WatchdogTable::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut WatchdogTable) -> R) -> R {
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

static WATCHDOG: WatchdogCell = WatchdogCell::new();
static WATCHDOG_ONLINE: AtomicBool = AtomicBool::new(false);
static FAULT_ISOLATIONS_TOTAL: AtomicU64 = AtomicU64::new(0);
static RESTARTS_APPROVED_TOTAL: AtomicU64 = AtomicU64::new(0);

#[inline]
fn read_tsc_safe() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Initializes the self-healing domain watchdog inside the independent hardware nucleus.
pub fn init_watchdog() {
    WATCHDOG.with_lock(|t| {
        let mut i = 0usize;
        while i < MAX_DOMAINS {
            t.records[i] = DomainHealthRecord::EMPTY;
            i += 1;
        }
    });
    FAULT_ISOLATIONS_TOTAL.store(0, Ordering::Release);
    RESTARTS_APPROVED_TOTAL.store(0, Ordering::Release);
    WATCHDOG_ONLINE.store(true, Ordering::Release);
}

/// Records a liveness heartbeat pulse from a running Ring-3 domain.
#[inline]
pub fn record_heartbeat(domain_id: u64) {
    if !WATCHDOG_ONLINE.load(Ordering::Acquire) {
        return;
    }
    let now = read_tsc_safe();
    WATCHDOG.with_lock(|t| {
        let rec = t.slot_mut(domain_id);
        rec.last_heartbeat_tsc = now;
    });
}

/// Records a Ring-3 domain fault or quarantine event and returns the self-healing action.
pub fn record_domain_fault(domain_id: u64) -> WatchdogAction {
    FAULT_ISOLATIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
    let now = read_tsc_safe();
    WATCHDOG.with_lock(|t| {
        let rec = t.slot_mut(domain_id);
        rec.fault_count = rec.fault_count.saturating_add(1);
        rec.last_fault_tsc = now;
        if rec.fault_count >= MAX_RESTARTS_BEFORE_QUARANTINE {
            rec.quarantined = true;
            WatchdogAction::Quarantine
        } else {
            rec.restart_count = rec.restart_count.saturating_add(1);
            RESTARTS_APPROVED_TOTAL.fetch_add(1, Ordering::Relaxed);
            WatchdogAction::AllowRestart
        }
    })
}

/// Returns total fault isolations handled since boot.
#[inline]
pub fn fault_isolations_total() -> u64 {
    FAULT_ISOLATIONS_TOTAL.load(Ordering::Relaxed)
}

/// Returns total domain restarts authorized by the watchdog since boot.
#[inline]
pub fn restarts_approved_total() -> u64 {
    RESTARTS_APPROVED_TOTAL.load(Ordering::Relaxed)
}

/// Returns a snapshot copy of a domain's watchdog health record, if tracked.
pub fn domain_health(domain_id: u64) -> Option<DomainHealthRecord> {
    WATCHDOG.with_lock(|t| {
        let mut i = 0usize;
        while i < MAX_DOMAINS {
            let r = &t.records[i];
            if r.active && r.domain_id == domain_id {
                return Some(*r);
            }
            i += 1;
        }
        None
    })
}
