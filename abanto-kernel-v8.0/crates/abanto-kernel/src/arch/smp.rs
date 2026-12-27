//! Tier-1 Multi-Core SMP Bring-up, Per-Core `CpuLocal` (`IA32_GS_BASE` / `SWAPGS`),
//! and Lock-Free Work-Stealing Run-Queues (`#![no_std]`, zero-heap).

use crate::arch::cpu::{
    load_ap_gdt_tss_idt_and_syscall, CpuSyscallScratch, GdtTable, TaskStateSegment,
};
use crate::boot::limine::{SmpInfo, SMP_REQUEST};
use crate::hw::acpi::AcpiDiscovery;
use crate::mm::frame::{alloc_contiguous_frames, hhdm_offset, PerCoreFrameArena};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub const MAX_CPUS: usize = 16;
pub const PER_CORE_QUEUE_CAP: usize = 32;
pub const NO_DOMAIN_IDX: u32 = u32::MAX;
pub const ADM_SANDBOX_CPU_IDX: u32 = 0xFFFF_FFFE;

/// Fixed zero-heap 32-slot lock-free MPMC ring queue using atomic `head`/`tail` cursors
/// and `[AtomicU32; 32]` domain ID slots (`0` = empty slot sentinel).
#[repr(C, align(64))]
pub struct LockFreeRunQueue {
    pub head: AtomicUsize,
    pub tail: AtomicUsize,
    pub slots: [AtomicU32; PER_CORE_QUEUE_CAP],
    pub dispatched_count: AtomicU64,
    pub stolen_count: AtomicU64,
}

impl LockFreeRunQueue {
    pub const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: [const { AtomicU32::new(0) }; PER_CORE_QUEUE_CAP],
            dispatched_count: AtomicU64::new(0),
            stolen_count: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        let t = self.tail.load(Ordering::Acquire);
        let h = self.head.load(Ordering::Acquire);
        t.wrapping_sub(h).min(PER_CORE_QUEUE_CAP)
    }

    /// Lock-free atomic push into the ring queue. Returns `false` if full or invalid (`0`).
    pub fn push(&self, domain_id: u32) -> bool {
        if domain_id == 0 {
            return false;
        }
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        let saved_rflags: u64 = unsafe {
            let rf: u64;
            core::arch::asm!("pushfq; pop {}; cli", out(reg) rf, options(nomem, preserves_flags));
            rf
        };

        let mut pushed = false;
        for _ in 0..64 {
            let t = self.tail.load(Ordering::Acquire);
            let h = self.head.load(Ordering::Acquire);
            if t.wrapping_sub(h) >= PER_CORE_QUEUE_CAP {
                break;
            }
            let idx = t & (PER_CORE_QUEUE_CAP - 1);
            if self.slots[idx].load(Ordering::Acquire) != 0 {
                core::hint::spin_loop();
                continue;
            }
            if self
                .tail
                .compare_exchange_weak(t, t.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.slots[idx].store(domain_id, Ordering::Release);
                pushed = true;
                break;
            }
            core::hint::spin_loop();
        }

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        if (saved_rflags & 0x200) != 0 {
            unsafe {
                core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
            }
        }
        pushed
    }

    #[inline]
    fn dequeue_internal(&self, is_steal: bool) -> Option<u32> {
        for _ in 0..16 {
            let h = self.head.load(Ordering::Acquire);
            let t = self.tail.load(Ordering::Acquire);
            if t.wrapping_sub(h) == 0 {
                return None;
            }
            let idx = h & (PER_CORE_QUEUE_CAP - 1);
            let val = self.slots[idx].load(Ordering::Acquire);
            if val == 0 {
                // Concurrent producer claimed `tail` and is finishing `slots[idx].store(...)`
                core::hint::spin_loop();
                continue;
            }
            if self
                .head
                .compare_exchange_weak(h, h.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let taken = self.slots[idx].swap(0, Ordering::AcqRel);
                if taken != 0 {
                    if is_steal {
                        self.stolen_count.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.dispatched_count.fetch_add(1, Ordering::Relaxed);
                    }
                    return Some(taken);
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    #[inline]
    pub fn pop(&self) -> Option<u32> {
        self.dequeue_internal(false)
    }

    #[inline]
    pub fn steal(&self) -> Option<u32> {
        self.dequeue_internal(true)
    }
}

/// Per-CPU state addressed directly through `IA32_GS_BASE` (in Ring-0) and
/// `IA32_KERNEL_GS_BASE` (swapped via `swapgs` on Ring-3 `SYSCALL` / IRQ entry).
///
/// Layout invariants verified by assembly trampolines:
/// - `+0`:  `syscall_scratch.kernel_rsp`
/// - `+8`:  `syscall_scratch.saved_user_rsp`
/// - `+16`: `self_ptr`
/// - `+24`: `cpu_id`
#[repr(C, align(64))]
pub struct CpuLocal {
    pub syscall_scratch: CpuSyscallScratch, // +0..+16
    pub self_ptr: u64,                      // +16..+24
    pub cpu_id: u32,                        // +24..+28
    pub lapic_id: u32,                      // +28..+32
    pub current_domain: AtomicU32,
    pub current_domain_idx: AtomicU32,
    pub remaining_quantum: AtomicU32,
    pub idle_ticks: AtomicU64,
    pub preempt_count: AtomicU64,
    pub timer_ticks: AtomicU64,
    pub shootdown_ack_count: AtomicU64,
    pub tlb_flush_pending: AtomicBool,
    pub online: AtomicBool,
    pub is_bsp: bool,
    pub numa_node: AtomicU8,
    pub rsp0_top: u64,
    pub df_ist_top: u64,
    pub local_epoch: AtomicU64,
    pub in_quiescent: AtomicBool,
    pub frame_arena: UnsafeCell<PerCoreFrameArena>,
    pub run_queue: LockFreeRunQueue,
    pub tss: TaskStateSegment,
    pub gdt: GdtTable,
}

unsafe impl Sync for CpuLocal {}

impl CpuLocal {
    pub const fn empty() -> Self {
        Self {
            syscall_scratch: CpuSyscallScratch {
                kernel_rsp: 0,
                saved_user_rsp: 0,
            },
            self_ptr: 0,
            cpu_id: 0,
            lapic_id: 0,
            current_domain: AtomicU32::new(0),
            current_domain_idx: AtomicU32::new(NO_DOMAIN_IDX),
            remaining_quantum: AtomicU32::new(8),
            idle_ticks: AtomicU64::new(0),
            preempt_count: AtomicU64::new(0),
            timer_ticks: AtomicU64::new(0),
            shootdown_ack_count: AtomicU64::new(0),
            tlb_flush_pending: AtomicBool::new(false),
            online: AtomicBool::new(false),
            is_bsp: false,
            numa_node: AtomicU8::new(0),
            rsp0_top: 0,
            df_ist_top: 0,
            local_epoch: AtomicU64::new(0),
            in_quiescent: AtomicBool::new(true),
            frame_arena: UnsafeCell::new(PerCoreFrameArena::empty()),
            run_queue: LockFreeRunQueue::new(),
            tss: TaskStateSegment::new(),
            gdt: GdtTable { entries: [0; 7] },
        }
    }
}

static mut CPU_LOCALS: [CpuLocal; MAX_CPUS] = [const { CpuLocal::empty() }; MAX_CPUS];
static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);
static TOTAL_CPUS: AtomicUsize = AtomicUsize::new(1);
static SMP_SCHED_READY: AtomicBool = AtomicBool::new(false);

/// Assigns ACPI SRAT NUMA node IDs to all populated `CpuLocal` slots based on hardware `lapic_id`.
pub fn assign_cpu_numa_nodes(acpi: Option<&AcpiDiscovery>) {
    let Some(info) = acpi else {
        return;
    };
    if !info.has_srat {
        return;
    }
    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    for idx in 0..total {
        let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) };
        let node = info.numa_node_for_lapic(cpu.lapic_id);
        cpu.numa_node.store(node, Ordering::Release);
    }
}

/// Initializes BSP (`CPU_LOCALS[0]`) and returns mutable references to BSP's GDT/TSS + pointer.
///
/// # Safety
/// Must be called once during early BSP boot before enabling interrupts or APs.
pub unsafe fn init_bsp_cpu_local(
    rsp0_top: u64,
    df_ist_top: u64,
) -> (&'static mut GdtTable, &'static mut TaskStateSegment, u64) {
    unsafe {
        let ptr = core::ptr::addr_of_mut!(CPU_LOCALS[0]);
        (*ptr).self_ptr = ptr as u64;
        (*ptr).cpu_id = 0;
        (*ptr).is_bsp = true;
        (*ptr).rsp0_top = rsp0_top;
        (*ptr).df_ist_top = df_ist_top;
        (*ptr).syscall_scratch.kernel_rsp = rsp0_top;
        (*ptr).online.store(true, Ordering::Release);
        (&mut (*ptr).gdt, &mut (*ptr).tss, ptr as u64)
    }
}

/// Returns the calling core's `&'static CpuLocal` directly from `gs:[16]` (`self_ptr`).
#[inline(always)]
pub fn current_cpu() -> &'static CpuLocal {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ptr: u64;
        core::arch::asm!("mov {}, gs:[16]", out(reg) ptr, options(nomem, nostack, preserves_flags));
        if ptr != 0 {
            return &*(ptr as *const CpuLocal);
        }
    }
    unsafe { &*core::ptr::addr_of!(CPU_LOCALS[0]) }
}

#[inline(always)]
pub fn current_cpu_ptr() -> u64 {
    current_cpu() as *const CpuLocal as u64
}

#[inline(always)]
pub fn current_cpu_id() -> u32 {
    current_cpu().cpu_id
}

#[inline(always)]
pub fn online_cpu_count() -> u32 {
    ONLINE_CPUS.load(Ordering::Acquire)
}

#[inline(always)]
pub fn total_cpu_count() -> usize {
    TOTAL_CPUS.load(Ordering::Acquire)
}

#[inline(always)]
pub fn cpu_local(idx: usize) -> Option<&'static CpuLocal> {
    if idx < MAX_CPUS {
        Some(unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) })
    } else {
        None
    }
}

/// Atomically marks `peer_idx`'s `tlb_flush_pending` if online and returns its hardware LAPIC ID.
#[inline]
pub fn mark_peer_tlb_flush_if_online(peer_idx: usize) -> Option<u32> {
    if peer_idx >= MAX_CPUS {
        return None;
    }
    let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[peer_idx]) };
    if cpu.online.load(Ordering::Acquire) {
        cpu.tlb_flush_pending.store(true, Ordering::Release);
        Some(cpu.lapic_id)
    } else {
        None
    }
}

pub fn enqueue_on_core(cpu_idx: usize, domain_id: u32) -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire).max(1).min(MAX_CPUS);
    let target = cpu_idx % total;
    unsafe {
        if CPU_LOCALS[target].online.load(Ordering::Acquire) {
            return CPU_LOCALS[target].run_queue.push(domain_id);
        }
        // Fallback to any online core (always at least BSP #0)
        for offset in 0..total {
            let idx = (target + offset) % total;
            if CPU_LOCALS[idx].online.load(Ordering::Acquire) && CPU_LOCALS[idx].run_queue.push(domain_id) {
                return true;
            }
        }
    }
    false
}

/// Lock-free dequeue for `my_cpu`: checks its local lock-free ring queue first,
/// then steals a runnable domain ID from the busiest peer core's queue using atomic CAS.
pub fn pop_or_steal_domain(my_cpu: usize) -> Option<u32> {
    let cpu_idx = my_cpu.min(MAX_CPUS - 1);
    if let Some(id) = unsafe { CPU_LOCALS[cpu_idx].run_queue.pop() } {
        return Some(id);
    }

    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    let mut busiest_idx: Option<usize> = None;
    let mut busiest_len: usize = 0;

    for i in 0..total {
        if i == cpu_idx {
            continue;
        }
        let peer = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if !peer.online.load(Ordering::Acquire) {
            continue;
        }
        let qlen = peer.run_queue.len();
        if qlen > busiest_len {
            busiest_len = qlen;
            busiest_idx = Some(i);
        }
    }

    if let Some(b) = busiest_idx {
        if let Some(id) = unsafe { CPU_LOCALS[b].run_queue.steal() } {
            return Some(id);
        }
    }

    // Fallback linear steal if busiest raced empty
    for i in 0..total {
        if i == cpu_idx {
            continue;
        }
        let peer = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if peer.online.load(Ordering::Acquire) {
            if let Some(id) = peer.run_queue.steal() {
                return Some(id);
            }
        }
    }
    None
}

/// Returns `true` if any online CPU's lock-free run-queue currently holds a ready domain.
#[inline]
pub fn any_queue_nonempty() -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    for i in 0..total {
        let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if cpu.online.load(Ordering::Acquire) && cpu.run_queue.len() > 0 {
            return true;
        }
    }
    false
}

/// Releases all AP cores from their bring-up barrier to begin Ring-3 SMP dispatch.
pub fn signal_scheduler_ready() {
    SMP_SCHED_READY.store(true, Ordering::Release);
}

#[inline]
pub fn is_scheduler_ready() -> bool {
    SMP_SCHED_READY.load(Ordering::Acquire)
}

/// Wakes all AP cores reported by UEFI/Limine SMP, programs per-core `CpuLocal` storage,
/// kernel stacks (`RSP0` + `DF_IST`), `IA32_GS_BASE`, `CR4.PCIDE`, and LAPIC preemption timers.
pub fn init_smp_cores() -> u32 {
    let Some(smp) = SMP_REQUEST.get_response() else {
        unsafe {
            let ptr = core::ptr::addr_of_mut!(CPU_LOCALS[0]);
            (*ptr).self_ptr = ptr as u64;
            (*ptr).cpu_id = 0;
            (*ptr).lapic_id = crate::arch::apic::current_lapic_id();
            (*ptr).online.store(true, Ordering::Release);
            (*ptr).is_bsp = true;
        }
        return 1;
    };

    let bsp_lapic = smp.bsp_lapic_id;
    let cpus = smp.cpu_ptrs();
    let count = cpus.len().min(MAX_CPUS).max(1);
    TOTAL_CPUS.store(count, Ordering::Release);

    let hhdm = hhdm_offset();
    let mut ap_expected = 0u32;

    for (idx, &cpu_ptr) in cpus.iter().take(count).enumerate() {
        if cpu_ptr.is_null() {
            continue;
        }
        let info = unsafe { &mut *cpu_ptr };
        unsafe {
            let slot = core::ptr::addr_of_mut!(CPU_LOCALS[idx]);
            (*slot).self_ptr = slot as u64;
            (*slot).cpu_id = idx as u32;
            (*slot).lapic_id = info.lapic_id;
            (*slot).is_bsp = info.lapic_id == bsp_lapic;
        }

        if info.lapic_id == bsp_lapic {
            unsafe {
                CPU_LOCALS[idx].online.store(true, Ordering::Release);
            }
            continue;
        }

        // Allocate 16 KiB kernel RSP0 stack + 8 KiB double-fault IST stack per AP core
        if let Some(stack_phys) = alloc_contiguous_frames(4) {
            let stack_top = (hhdm + stack_phys + (4 * 4096)) & !0xFu64;
            let df_top = if let Some(df_phys) = alloc_contiguous_frames(2) {
                (hhdm + df_phys + (2 * 4096)) & !0xFu64
            } else {
                stack_top
            };
            unsafe {
                CPU_LOCALS[idx].rsp0_top = stack_top;
                CPU_LOCALS[idx].df_ist_top = df_top;
                CPU_LOCALS[idx].syscall_scratch.kernel_rsp = stack_top;
            }
            info.extra_argument.store(idx as u64, Ordering::Release);
            info.goto_address
                .store(ap_core_entry as *const () as u64, Ordering::Release);
            ap_expected += 1;
        }
    }

    let target_online = 1 + ap_expected;
    for _ in 0..2_000_000 {
        if ONLINE_CPUS.load(Ordering::Acquire) >= target_online {
            break;
        }
        core::hint::spin_loop();
    }

    let online = ONLINE_CPUS.load(Ordering::Acquire);
    if online > 1 {
        crate::kprintln!(
            "[SMP] Core #1..#{} preemptive LAPIC scheduler & Ring-3 dispatch online",
            online - 1
        );
    }
    online
}

extern "C" fn ap_core_entry(smp_info: *const SmpInfo) -> ! {
    let idx = if smp_info.is_null() {
        1
    } else {
        unsafe { (*smp_info).extra_argument.load(Ordering::Acquire) as usize }
    }
    .min(MAX_CPUS - 1);

    unsafe {
        let block = &mut *core::ptr::addr_of_mut!(CPU_LOCALS[idx]);
        block.self_ptr = block as *const CpuLocal as u64;
        block.cpu_id = idx as u32;
        load_ap_gdt_tss_idt_and_syscall(
            &mut block.gdt,
            &mut block.tss,
            block.self_ptr,
            block.rsp0_top,
            block.df_ist_top,
        );
        crate::mm::paging::enable_pcid_and_pat_on_ap();
        crate::arch::cpu::enable_xsave_on_ap();
        crate::arch::apic::enable_lapic_on_core();
        block.online.store(true, Ordering::Release);
    }
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);

    while !is_scheduler_ready() {
        crate::arch::apic::process_local_tlb_shootdown();
        core::hint::spin_loop();
    }

    crate::proc::scheduler::ap_scheduler_loop(idx)
}
