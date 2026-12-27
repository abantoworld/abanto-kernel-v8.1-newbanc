//! Ring-3 Domain Isolation, Capability Table, Zero-Copy IPC & Syscall Dispatcher

use crate::arch::cpu::{
    enter_ring3_trapframe, halt_forever, irq_pending_mask, take_irq_pending,
    timer_irq_ticks, xsave_restore, xsave_save, TrapFrame, XSaveArea, IRQ_BIT_DOORBELL,
    IRQ_BIT_INPUT, IRQ_BIT_IO, IRQ_BIT_NET, IRQ_BIT_TIMER, USER_CS, USER_DS,
};
use crate::arch::serial::write_bytes;
use crate::arch::smp::{self, ADM_SANDBOX_CPU_IDX, NO_DOMAIN_IDX};
use crate::hw::{gpu, nic, nvme, xhci};
use crate::mm::frame::{alloc_frame, hhdm_offset};
use crate::mm::frame::hhdm_offset as _hhdm;
use crate::mm::paging::{AddressSpace, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE};
use crate::proc::adm_mgr;
use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::gdi::{GdiOp, GdiRequest, ADM_GDI_DATA_MAX, ADM_GDI_DATA_VA, ADM_GDI_REQ_VA};
use abanto_abi::grant::{GrantCreateRequest, GRANT_MAGIC};
use abanto_abi::handoff::{
    BootHandoffBlock, DomainCapabilityProfile, HardwareInventoryHeader, ProcessRole,
    MAX_HANDOFF_CAPS,
};
use abanto_abi::module_lifecycle::{
    AbantoUri, AdmCatalogResponse, AdmLifecycleRequest, AdmModuleListResponse, VfsOpKind,
    VfsOpRequest, ADM_LIST_CATALOG, ADM_VFS_DATA_MAX, ADM_VFS_REQ_VA, PKG_KIND_ADM, PKG_KIND_AEP,
    URI_SCHEME_ABANTO, URI_SCHEME_USB0,
};
use abanto_abi::net_socket::{
    NetSocketRequest, ADM_NET_DATA_MAX, ADM_NET_REQ_VA, NET_REQ_FLAG_ZERO_COPY_GRANT,
};
use abanto_abi::syscall::{SyscallError, SyscallNumber};
use abanto_abi::PAGE_SIZE_4K;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const ADM_SANDBOX_SENTINEL: usize = ADM_SANDBOX_CPU_IDX as usize;
const NO_RUNNING_CPU: u32 = u32::MAX;

pub const MAX_DOMAINS: usize = 64;
const IPC_RING_SLOTS: usize = 16;
const IPC_MSG_MAX: usize = 256;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum DomainState {
    Empty,
    Runnable,
    WaitingInput,
    Exited,
    Quarantined,
}

#[derive(Copy, Clone)]
struct IpcMessage {
    len: usize,
    data: [u8; IPC_MSG_MAX],
}

impl IpcMessage {
    const EMPTY: Self = Self {
        len: 0,
        data: [0u8; IPC_MSG_MAX],
    };
}

struct IpcMailbox {
    queue: [IpcMessage; IPC_RING_SLOTS],
    head: usize,
    tail: usize,
    count: usize,
}

impl IpcMailbox {
    const fn new() -> Self {
        Self {
            queue: [IpcMessage::EMPTY; IPC_RING_SLOTS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if self.count >= IPC_RING_SLOTS || bytes.len() > IPC_MSG_MAX {
            return Err(());
        }
        self.queue[self.tail].len = bytes.len();
        self.queue[self.tail].data[..bytes.len()].copy_from_slice(bytes);
        self.tail = (self.tail + 1) % IPC_RING_SLOTS;
        self.count += 1;
        Ok(())
    }

    fn pop(&mut self, dst: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let msg = &self.queue[self.head];
        let copy_len = msg.len.min(dst.len());
        dst[..copy_len].copy_from_slice(&msg.data[..copy_len]);
        self.head = (self.head + 1) % IPC_RING_SLOTS;
        self.count -= 1;
        Some(copy_len)
    }
}

#[repr(C, align(64))]
pub struct DomainControlBlock {
    pub id: u64,
    pub role: ProcessRole,
    pub cap_profile: DomainCapabilityProfile,
    pub state: DomainState,
    pub running_on_cpu: AtomicU32,
    pub space: AddressSpace,
    pub frame: TrapFrame,
    pub handoff_vaddr: u64,
    pub caps: [CapabilityToken; MAX_HANDOFF_CAPS],
    pub cap_count: usize,
    pub quantum_ticks: u32,
    pub enclave: crate::proc::hw_enclave::HardwareEnclaveContext,
    pub xsave: XSaveArea,
    pub affinity_core: Option<u32>,
}

impl DomainControlBlock {
    const EMPTY: Self = Self {
        id: 0,
        role: ProcessRole::Unknown,
        cap_profile: DomainCapabilityProfile::NONE,
        state: DomainState::Empty,
        running_on_cpu: AtomicU32::new(NO_RUNNING_CPU),
        space: AddressSpace::EMPTY,
        frame: TrapFrame::ZERO,
        handoff_vaddr: 0,
        caps: [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS],
        cap_count: 0,
        quantum_ticks: crate::proc::ai_shield::AiBehavioralShield::BASE_QUANTUM_TICKS,
        enclave: crate::proc::hw_enclave::HardwareEnclaveContext::empty(),
        xsave: XSaveArea::ZERO,
        affinity_core: None,
    };
}

#[derive(Copy, Clone)]
enum AdmExecPhase {
    Idle,
    RunningInit {
        caller_idx: usize,
        slot_idx: usize,
    },
    RunningUnloadForRemove {
        caller_idx: usize,
        slot_idx: usize,
    },
    RunningUnloadForUpdate {
        caller_idx: usize,
        slot_idx: usize,
        was_running: bool,
        new_phys: u64,
        new_len: usize,
        new_pages: usize,
        name: [u8; 32],
        name_len: u8,
        path: [u8; 96],
        path_len: u8,
    },
    RunningVfsDispatch {
        caller_idx: usize,
        slot_idx: usize,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
    RunningPowerControl {
        caller_idx: usize,
        mode: u64,
    },
    RunningNetDispatch {
        caller_idx: usize,
        slot_idx: usize,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
    RunningGdiDispatch {
        caller_idx: usize,
        slot_idx: usize,
        op_raw: u32,
        slot_hint: usize,
        has_slot_hint: bool,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
}

static mut DOMAINS: [DomainControlBlock; MAX_DOMAINS] = [const { DomainControlBlock::EMPTY }; MAX_DOMAINS];
static mut DOMAIN_COUNT: usize = 0;
static mut IPC_MAILBOX: IpcMailbox = IpcMailbox::new();
static mut ADM_EXEC_DCB: DomainControlBlock = DomainControlBlock::EMPTY;
static mut ADM_EXEC_PHASE: AdmExecPhase = AdmExecPhase::Idle;
static mut SYSCALL_LIST_SCRATCH: AdmModuleListResponse = AdmModuleListResponse::EMPTY;
static mut SYSCALL_CAT_SCRATCH: AdmCatalogResponse = AdmCatalogResponse::EMPTY;
static mut SYSCALL_VFS_DATA_SCRATCH: [u8; ADM_VFS_DATA_MAX] = [0u8; ADM_VFS_DATA_MAX];
static mut SYSCALL_NET_DATA_SCRATCH: [u8; ADM_NET_DATA_MAX] = [0u8; ADM_NET_DATA_MAX];
static mut SYSCALL_GDI_DATA_SCRATCH: [u8; ADM_GDI_DATA_MAX] = [0u8; ADM_GDI_DATA_MAX];
static NEXT_CAP_HANDLE: AtomicU64 = AtomicU64::new(100);
static KERNEL_TICKS: AtomicU64 = AtomicU64::new(1);
pub const PER_CORE_RQ_SLOTS: usize = 32;
pub const MAX_SCHED_CORES: usize = 64;

/// Cache-line-aligned lock-free per-core run queue with atomic head/tail cursors,
/// 64-bit core-pinned domain bitmask, and a fine-grained per-core lock used ONLY
/// during cross-core domain migration (zero cross-core lock contention on pinned fastpaths).
#[repr(C, align(64))]
pub struct PerCoreRunQueue {
    pub lock: AtomicBool,
    pub head: AtomicUsize,
    pub tail: AtomicUsize,
    pub pinned_mask: AtomicU64,
    pub slots: [AtomicU32; PER_CORE_RQ_SLOTS],
}

impl PerCoreRunQueue {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            pinned_mask: AtomicU64::new(0),
            slots: [const { AtomicU32::new(0) }; PER_CORE_RQ_SLOTS],
        }
    }

    #[inline(always)]
    pub fn set_pinned(&self, dom_idx: usize) {
        if dom_idx < MAX_DOMAINS {
            self.pinned_mask.fetch_or(1u64 << dom_idx, Ordering::Release);
        }
    }

    #[inline(always)]
    pub fn clear_pinned(&self, dom_idx: usize) {
        if dom_idx < MAX_DOMAINS {
            self.pinned_mask
                .fetch_and(!(1u64 << dom_idx), Ordering::Release);
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        let t = self.tail.load(Ordering::Acquire);
        let h = self.head.load(Ordering::Acquire);
        t.wrapping_sub(h) == 0
    }

    /// Lock-free atomic push of `domain_id` onto this core's ring queue.
    pub fn push(&self, domain_id: u32) -> bool {
        if domain_id == 0 {
            return false;
        }
        for _ in 0..32 {
            let t = self.tail.load(Ordering::Acquire);
            let h = self.head.load(Ordering::Acquire);
            if t.wrapping_sub(h) >= PER_CORE_RQ_SLOTS {
                return false;
            }
            let idx = t & (PER_CORE_RQ_SLOTS - 1);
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
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Lock-free atomic pop of the next ready `domain_id` from this core's ring queue.
    pub fn pop(&self) -> Option<u32> {
        for _ in 0..16 {
            let h = self.head.load(Ordering::Acquire);
            let t = self.tail.load(Ordering::Acquire);
            if t.wrapping_sub(h) == 0 {
                return None;
            }
            let idx = h & (PER_CORE_RQ_SLOTS - 1);
            let val = self.slots[idx].load(Ordering::Acquire);
            if val == 0 {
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
                    return Some(taken);
                }
            }
            core::hint::spin_loop();
        }
        None
    }
}

pub static PER_CORE_RUNQUEUES: [PerCoreRunQueue; MAX_SCHED_CORES] =
    [const { PerCoreRunQueue::new() }; MAX_SCHED_CORES];

static IPC_MAILBOX_LOCK: AtomicBool = AtomicBool::new(false);
static ADM_SANDBOX_BUSY: AtomicBool = AtomicBool::new(false);

#[inline]
fn ipc_lock_acquire() {
    while IPC_MAILBOX_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        crate::arch::apic::process_local_tlb_shootdown();
        core::hint::spin_loop();
    }
}

#[inline]
fn ipc_lock_release() {
    IPC_MAILBOX_LOCK.store(false, Ordering::Release);
}

#[inline]
fn ipc_mailbox_is_empty() -> bool {
    ipc_lock_acquire();
    let empty = unsafe { (*core::ptr::addr_of!(IPC_MAILBOX)).count == 0 };
    ipc_lock_release();
    empty
}

/// Fine-grained per-core guard that locks only `PER_CORE_RUNQUEUES[core_idx]`.
/// Eliminates global cross-core lock contention when cores schedule pinned domains.
struct CoreSchedGuard {
    core_idx: usize,
    active: bool,
}

impl CoreSchedGuard {
    #[inline]
    fn acquire_local() -> Self {
        let core_idx = (smp::current_cpu_id() as usize) % MAX_SCHED_CORES;
        Self::acquire_for_core(core_idx)
    }

    #[inline]
    fn acquire_for_core(core_idx: usize) -> Self {
        let idx = core_idx % MAX_SCHED_CORES;
        let q = &PER_CORE_RUNQUEUES[idx];
        while q
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        Self {
            core_idx: idx,
            active: true,
        }
    }

    #[inline]
    fn try_acquire_local() -> Option<Self> {
        let idx = (smp::current_cpu_id() as usize) % MAX_SCHED_CORES;
        if PER_CORE_RUNQUEUES[idx]
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(Self {
                core_idx: idx,
                active: true,
            })
        } else {
            None
        }
    }

    #[inline]
    fn release_now(&mut self) {
        if self.active {
            PER_CORE_RUNQUEUES[self.core_idx]
                .lock
                .store(false, Ordering::Release);
            self.active = false;
        }
    }

    #[inline]
    fn reacquire(&mut self) {
        if !self.active {
            let q = &PER_CORE_RUNQUEUES[self.core_idx];
            while q
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                crate::arch::apic::process_local_tlb_shootdown();
                core::hint::spin_loop();
            }
            self.active = true;
        }
    }
}

impl Drop for CoreSchedGuard {
    #[inline]
    fn drop(&mut self) {
        self.release_now();
    }
}

#[inline]
pub fn pop_local_runqueue(core_idx: usize) -> Option<u32> {
    PER_CORE_RUNQUEUES[core_idx % MAX_SCHED_CORES].pop()
}

#[inline]
pub fn enqueue_runqueue(core_idx: usize, domain_id: u32) -> bool {
    let target = core_idx % MAX_SCHED_CORES;
    let pushed = PER_CORE_RUNQUEUES[target].push(domain_id);
    if !pushed {
        return smp::enqueue_on_core(core_idx, domain_id);
    }
    true
}

#[inline]
pub fn any_per_core_queue_nonempty() -> bool {
    let online = (smp::online_cpu_count() as usize).max(1).min(MAX_SCHED_CORES);
    let mut c = 0usize;
    while c < online {
        if !PER_CORE_RUNQUEUES[c].is_empty() {
            return true;
        }
        c += 1;
    }
    smp::any_queue_nonempty()
}

fn migrate_domain_core(dom_idx: usize, dom_id: u32, old_core: Option<u32>, new_core: u32) {
    let dst = (new_core as usize) % MAX_SCHED_CORES;
    if let Some(prev) = old_core {
        let src = (prev as usize) % MAX_SCHED_CORES;
        if src != dst {
            // Canonical lock ordering prevents cross-core AB-BA deadlocks during migration.
            let (first, second) = if src < dst { (src, dst) } else { (dst, src) };
            let _g1 = CoreSchedGuard::acquire_for_core(first);
            let _g2 = CoreSchedGuard::acquire_for_core(second);
            PER_CORE_RUNQUEUES[src].clear_pinned(dom_idx);
            PER_CORE_RUNQUEUES[dst].set_pinned(dom_idx);
            let _ = PER_CORE_RUNQUEUES[dst].push(dom_id);
            return;
        }
    }
    PER_CORE_RUNQUEUES[dst].set_pinned(dom_idx);
    let _ = PER_CORE_RUNQUEUES[dst].push(dom_id);
}

fn wait_and_claim_adm_sandbox(guard: &mut CoreSchedGuard) {
    while ADM_SANDBOX_BUSY
        .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        guard.release_now();
        crate::arch::apic::process_local_tlb_shootdown();
        core::hint::spin_loop();
        guard.reacquire();
    }
}

pub fn register_domain(
    role: ProcessRole,
    space: AddressSpace,
    entry_rip: u64,
    stack_top: u64,
    handoff_vaddr: u64,
    hw_info: HardwareInventoryHeader,
    gpu_ring: Option<(u64, usize)>,
    input_ring_phys: Option<u64>,
    net_ring: Option<(u64, usize)>,
    has_nvme: bool,
) -> Result<usize, &'static str> {
    unsafe {
        let idx = DOMAIN_COUNT;
        if idx >= MAX_DOMAINS {
            return Err("Max domains exceeded");
        }
        let domain_id = (idx + 1) as u64;
        crate::proc::shield_register_domain(domain_id);

        let online_cores = hw_info.online_cpu_count.max(1);
        let pinned_core = (idx as u32) % online_cores;
        let handoff_phys = crate::mm::frame::alloc_frame_for_core(pinned_core)
            .ok_or("OOM handoff page")?;
        space
            .map_4k(
                handoff_vaddr,
                handoff_phys,
                FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE,
            )
            .map_err(|_| "Failed mapping handoff block")?;

        let mut handoff = BootHandoffBlock::new(role, domain_id);
        handoff.hardware = hw_info;

        let cap_profile = role.capability_profile();
        let mut caps = [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS];
        let mut cap_count = 0usize;

        // 1. Console capability
        let console_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
        let console_rights = CapabilityRights::CONSOLE_IO;
        caps[cap_count] = CapabilityToken {
            handle: console_handle,
            kind: CapabilityKind::ConsolePort,
            _pad: 0,
            rights: console_rights,
            base_vaddr: 0,
            byte_len: 0,
            kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, console_handle, CapabilityKind::ConsolePort, console_rights),
        };
        cap_count += 1;

        // 2. IPC Endpoint capability
        let ipc_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
        let ipc_rights = CapabilityRights(CapabilityRights::IPC_SEND.0 | CapabilityRights::IPC_RECV.0);
        caps[cap_count] = CapabilityToken {
            handle: ipc_handle,
            kind: CapabilityKind::IpcEndpoint,
            _pad: 0,
            rights: ipc_rights,
            base_vaddr: 0,
            byte_len: 0,
            kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, ipc_handle, CapabilityKind::IpcEndpoint, ipc_rights),
        };
        cap_count += 1;

        // 3. Shared AsutraInputRing capability
        if let Some(in_phys) = input_ring_phys {
            let input_vaddr = 0x0000_0030_0000_0000u64;
            space
                .map_4k(
                    input_vaddr,
                    in_phys,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .map_err(|_| "Failed mapping AsutraInputRing")?;
            let input_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let input_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::INPUT_READ.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: input_handle,
                kind: CapabilityKind::InputEventRing,
                _pad: 0,
                rights: input_rights,
                base_vaddr: input_vaddr,
                byte_len: PAGE_SIZE_4K as u64,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, input_handle, CapabilityKind::InputEventRing, input_rights),
            };
            cap_count += 1;
        }

        // 4. Profile-granted block & network hardware capabilities
        if cap_profile.has(DomainCapabilityProfile::STORAGE_IO) {
            if has_nvme {
                let nvme_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let nvme_rights = CapabilityRights(
                    CapabilityRights::NVME_BLOCK_IO.0
                        | CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::TIME_TRAVEL_SNAP.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: nvme_handle,
                    kind: CapabilityKind::NvmeNamespace,
                    _pad: 0,
                    rights: nvme_rights,
                    base_vaddr: 0,
                    byte_len: 0,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, nvme_handle, CapabilityKind::NvmeNamespace, nvme_rights),
                };
                cap_count += 1;
            }

            if let Some((net_phys, net_pages)) = net_ring {
                let net_vaddr = 0x0000_0040_0000_0000u64;
                for p in 0..net_pages {
                    space
                        .map_4k(
                            net_vaddr + (p * PAGE_SIZE_4K) as u64,
                            net_phys + (p * PAGE_SIZE_4K) as u64,
                            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                        )
                        .map_err(|_| "Failed mapping AsutraNetRing")?;
                }
                let net_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let net_rights = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::NET_IO.0
                        | CapabilityRights::MESH_ROUTE.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: net_handle,
                    kind: CapabilityKind::NetDeviceRing,
                    _pad: 0,
                    rights: net_rights,
                    base_vaddr: net_vaddr,
                    byte_len: (net_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, net_handle, CapabilityKind::NetDeviceRing, net_rights),
                };
                cap_count += 1;
            }
        }

        // 5. Profile-granted display compositor & GPU ring capabilities
        if cap_profile.has(DomainCapabilityProfile::DISPLAY_COMPOSITOR) {
            if let Some((ring_phys, ring_pages)) = gpu_ring {
                let ring_vaddr = 0x0000_0020_0000_0000u64;
                for p in 0..ring_pages {
                    space
                        .map_4k(
                            ring_vaddr + (p * PAGE_SIZE_4K) as u64,
                            ring_phys + (p * PAGE_SIZE_4K) as u64,
                            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                        )
                        .map_err(|_| "Failed mapping AsutraCommandRing")?;
                }
                let gpu_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let gpu_rights = CapabilityRights(
                    CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::GPU_RING_SUBMIT.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: gpu_handle,
                    kind: CapabilityKind::GpuCommandRing,
                    _pad: 0,
                    rights: gpu_rights,
                    base_vaddr: ring_vaddr,
                    byte_len: (ring_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, gpu_handle, CapabilityKind::GpuCommandRing, gpu_rights),
                };
                cap_count += 1;
            }
            if cap_count < MAX_HANDOFF_CAPS {
                let gdi_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let gdi_rights = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::GDI_DISPATCH.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: gdi_handle,
                    kind: CapabilityKind::GdiDevice,
                    _pad: 0,
                    rights: gdi_rights,
                    base_vaddr: 0,
                    byte_len: 0,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(
                        domain_id,
                        gdi_handle,
                        CapabilityKind::GdiDevice,
                        gdi_rights,
                    ),
                };
                cap_count += 1;
            }
        }

        // 6. Dynamic `.adm` Hot-Plug Module Manager capability
        if cap_profile.has(DomainCapabilityProfile::MODULE_BROKER) && cap_count < MAX_HANDOFF_CAPS {
            let mod_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let mod_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::MODULE_ADMIN.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: mod_handle,
                kind: CapabilityKind::ModuleManager,
                _pad: 0,
                rights: mod_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, mod_handle, CapabilityKind::ModuleManager, mod_rights),
            };
            cap_count += 1;
        }

        // 7. Hot-Swappable VFS Endpoint capability routed to the active Ring-3 FS driver
        if cap_profile.has(DomainCapabilityProfile::VFS_CLIENT) && cap_count < MAX_HANDOFF_CAPS {
            let fs_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let fs_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::FS_VFS_OP.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: fs_handle,
                kind: CapabilityKind::FsVfsEndpoint,
                _pad: 0,
                rights: fs_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, fs_handle, CapabilityKind::FsVfsEndpoint, fs_rights),
            };
            cap_count += 1;
        }

        // 8. ACPI PowerControl capability routed to the active Ring-3 power driver
        if cap_profile.has(DomainCapabilityProfile::POWER_ADMIN) && cap_count < MAX_HANDOFF_CAPS {
            let pwr_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let pwr_rights = CapabilityRights::POWER_CONTROL;
            caps[cap_count] = CapabilityToken {
                handle: pwr_handle,
                kind: CapabilityKind::PowerControl,
                _pad: 0,
                rights: pwr_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, pwr_handle, CapabilityKind::PowerControl, pwr_rights),
            };
            cap_count += 1;
        }

        // 9. Socket API capability routed to the active Ring-3 network stack driver
        if cap_profile.has(DomainCapabilityProfile::NET_SOCKET_CLIENT) && cap_count < MAX_HANDOFF_CAPS {
            let sock_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let sock_rights = CapabilityRights(
                CapabilityRights::READ.0
                    | CapabilityRights::WRITE.0
                    | CapabilityRights::NET_SOCKET.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: sock_handle,
                kind: CapabilityKind::NetSocketEndpoint,
                _pad: 0,
                rights: sock_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(
                    domain_id,
                    sock_handle,
                    CapabilityKind::NetSocketEndpoint,
                    sock_rights,
                ),
            };
            cap_count += 1;
        }

        handoff.capability_count = cap_count as u32;
        handoff.capabilities = caps;

        let handoff_dst = (hhdm_offset() + handoff_phys) as *mut BootHandoffBlock;
        core::ptr::write_volatile(handoff_dst, handoff);

        let mut frame = TrapFrame::ZERO;
        frame.rip = entry_rip;
        frame.rcx = entry_rip;
        frame.rflags = 0x202;
        frame.r11 = 0x202;
        frame.rsp = stack_top;
        frame.rdi = handoff_vaddr;
        frame.cs = USER_CS as u64;
        frame.ss = USER_DS as u64;

        let stack_bytes = (32 * 1024) as u32;
        let stack_base = (stack_top.saturating_add(8)).saturating_sub(stack_bytes as u64);
        let (ring_base, ring_bytes) = if let Some((_, gpu_pages)) = gpu_ring {
            (0x0000_0020_0000_0000u64, (gpu_pages * PAGE_SIZE_4K) as u32)
        } else if let Some((_, net_pages)) = net_ring {
            (0x0000_0040_0000_0000u64, (net_pages * PAGE_SIZE_4K) as u32)
        } else if input_ring_phys.is_some() {
            (0x0000_0030_0000_0000u64, PAGE_SIZE_4K as u32)
        } else {
            (handoff_vaddr, PAGE_SIZE_4K as u32)
        };
        let enclave = crate::proc::enclave_provision_domain(
            domain_id,
            stack_base,
            stack_bytes,
            ring_base,
            ring_bytes,
        );

        DOMAINS[idx] = DomainControlBlock {
            id: domain_id,
            role,
            cap_profile,
            state: DomainState::Runnable,
            running_on_cpu: AtomicU32::new(NO_RUNNING_CPU),
            space,
            frame,
            handoff_vaddr,
            caps,
            cap_count,
            quantum_ticks: crate::proc::ai_shield::AiBehavioralShield::BASE_QUANTUM_TICKS,
            enclave,
            xsave: XSaveArea::ZERO,
            affinity_core: None,
        };
        DOMAINS[idx].xsave.init_default();
        DOMAIN_COUNT += 1;
        let _ = enqueue_runqueue(idx, domain_id as u32);
        let _ = smp::enqueue_on_core(idx, domain_id as u32);
        Ok(idx)
    }
}

pub fn active_domain_id() -> u64 {
    smp::current_cpu().current_domain.load(Ordering::Acquire) as u64
}

pub fn active_domain_count() -> u32 {
    unsafe {
        let mut active = 0u32;
        let mut i = 0usize;
        while i < DOMAIN_COUNT {
            if !matches!(DOMAINS[i].state, DomainState::Exited | DomainState::Quarantined) {
                active = active.saturating_add(1);
            }
            i += 1;
        }
        active
    }
}

pub fn start_first_domain() -> ! {
    unsafe {
        if DOMAIN_COUNT == 0 {
            crate::kprintln!("[KERNEL] No runnable Ring-3 domains loaded; halting.");
            halt_forever();
        }

        // Release all AP cores so they can pull/steal ready domains (e.g. asutra-gui.aui) concurrently
        smp::signal_scheduler_ready();

        let bsp_cpu = smp::current_cpu();
        let first_id = smp::pop_or_steal_domain(0).unwrap_or(DOMAINS[0].id as u32);
        let claimed = claim_domain_for_dispatch(first_id, 0);
        let (dom_idx, frame, cr3_val, quantum) = match claimed {
            Some(v) => v,
            None => {
                crate::kprintln!("[AI-SHIELD] Initial domain quarantined or busy; halting.");
                halt_forever();
            }
        };

        bsp_cpu.current_domain.store(DOMAINS[dom_idx].id as u32, Ordering::Release);
        bsp_cpu.current_domain_idx.store(dom_idx as u32, Ordering::Release);
        bsp_cpu.remaining_quantum.store(quantum, Ordering::Release);

        crate::kprintln!(
            "[RING3] Entering {:?} on CPU #0 cr3={:#x} rip={:#x} rsp={:#x} handoff={:#x}",
            DOMAINS[dom_idx].role,
            DOMAINS[dom_idx].space.pml4_phys,
            frame.rip,
            frame.rsp,
            DOMAINS[dom_idx].handoff_vaddr
        );
        xsave_restore(&DOMAINS[dom_idx].xsave);
        enter_ring3_trapframe(cr3_val, smp::current_cpu_ptr(), &frame);
    }
}

fn validate_cap(dom: &DomainControlBlock, handle: u64, kind: CapabilityKind, required: CapabilityRights) -> Result<(), SyscallError> {
    for i in 0..dom.cap_count {
        let cap = &dom.caps[i];
        if cap.handle == handle {
            if cap.kind != kind {
                return Err(SyscallError::InvalidCapability);
            }
            if !crate::proc::pqc_seal::pqc_verify_capability_seal(
                dom.id,
                cap.handle,
                cap.kind,
                cap.rights,
                cap.kernel_seal,
            ) {
                crate::proc::shield_record_capability_violation(dom.id);
                return Err(SyscallError::InvalidCapability);
            }
            if !cap.rights.contains(required) {
                return Err(SyscallError::PermissionDenied);
            }
            return Ok(());
        }
    }
    Err(SyscallError::InvalidCapability)
}

fn read_user_slice<'a>(dom: &DomainControlBlock, user_vaddr: u64, len: usize, out_buf: &'a mut [u8]) -> Result<&'a [u8], SyscallError> {
    if len == 0 {
        return Ok(&out_buf[..0]);
    }
    if len > out_buf.len() || user_vaddr >= 0x0000_8000_0000_0000 {
        return Err(SyscallError::InvalidPointer);
    }
    let hhdm = hhdm_offset();
    for i in 0..len {
        let va = user_vaddr.checked_add(i as u64).ok_or(SyscallError::InvalidPointer)?;
        let phys = dom.space.translate(va).ok_or(SyscallError::InvalidPointer)?;
        out_buf[i] = unsafe { core::ptr::read_volatile((hhdm + phys) as *const u8) };
    }
    Ok(&out_buf[..len])
}

fn write_user_bytes(dom: &DomainControlBlock, user_vaddr: u64, src: &[u8]) -> Result<(), SyscallError> {
    if user_vaddr >= 0x0000_8000_0000_0000 {
        return Err(SyscallError::InvalidPointer);
    }
    let hhdm = hhdm_offset();
    for (i, &b) in src.iter().enumerate() {
        let va = user_vaddr.checked_add(i as u64).ok_or(SyscallError::InvalidPointer)?;
        let phys = dom.space.translate(va).ok_or(SyscallError::InvalidPointer)?;
        unsafe { core::ptr::write_volatile((hhdm + phys) as *mut u8, b) };
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn kernel_syscall_dispatch(frame: &mut TrapFrame) -> u64 {
    KERNEL_TICKS.fetch_add(1, Ordering::Relaxed);
    let mut lock_guard = CoreSchedGuard::acquire_local();

    let polled_inputs = if take_irq_pending(IRQ_BIT_INPUT) {
        let count = xhci::poll_all_input_sources();
        if count > 0 {
            unsafe { wake_waiting_domains() };
        }
        count
    } else {
        0
    };

    let num = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;

    unsafe {
        let cpu = smp::current_cpu();
        let cur_idx_raw = cpu.current_domain_idx.load(Ordering::Acquire);
        if cur_idx_raw == NO_DOMAIN_IDX {
            frame.rax = SyscallError::PermissionDenied as i64 as u64;
            return 0;
        }
        let cur_idx = cur_idx_raw as usize;
        let dom = if cur_idx == ADM_SANDBOX_SENTINEL {
            &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB)
        } else {
            &mut DOMAINS[cur_idx]
        };
        crate::proc::shield_record_syscall(dom.id);

        let Some(syscall) = SyscallNumber::from_u64(num) else {
            frame.rax = SyscallError::InvalidSyscall as i64 as u64;
            return 0;
        };

        match syscall {
            SyscallNumber::ConsoleWrite => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::ConsolePort, CapabilityRights::CONSOLE_IO) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; 512];
                let len = (arg2 as usize).min(kbuf.len());
                match read_user_slice(dom, arg1, len, &mut kbuf) {
                    Ok(slice) => {
                        write_bytes(slice);
                        frame.rax = slice.len() as u64;
                    }
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::GpuSubmit => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::GpuCommandRing, CapabilityRights::GPU_RING_SUBMIT) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let processed = gpu::drain_command_ring();
                frame.rax = processed as u64;
                0
            }
            SyscallNumber::NvmeReadBlocks => {
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::NvmeNamespace,
                    CapabilityRights(CapabilityRights::NVME_BLOCK_IO.0 | CapabilityRights::READ.0),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; 4096];
                let sectors = (arg3 as u16).clamp(1, 8);
                match nvme::read_primary_sectors(arg1, sectors, kbuf.as_mut_ptr(), kbuf.len()) {
                    Ok(read_bytes) => match write_user_bytes(dom, arg2, &kbuf[..read_bytes]) {
                        Ok(()) => frame.rax = read_bytes as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    },
                    Err(_) => frame.rax = SyscallError::HardwareFault as i64 as u64,
                }
                0
            }
            SyscallNumber::NvmeWriteBlocks => {
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::NvmeNamespace,
                    CapabilityRights(CapabilityRights::NVME_BLOCK_IO.0 | CapabilityRights::WRITE.0),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; 4096];
                let sectors = (arg3 as u16).clamp(1, 8);
                let byte_len = ((sectors as usize) * 512).min(4096);
                match read_user_slice(dom, arg2, byte_len, &mut kbuf) {
                    Ok(slice) => match nvme::write_primary_sectors(arg1, sectors, slice.as_ptr(), slice.len()) {
                        Ok(written) => frame.rax = written as u64,
                        Err(_) => frame.rax = SyscallError::HardwareFault as i64 as u64,
                    },
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::InputPoll => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::InputEventRing, CapabilityRights::INPUT_READ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let count = xhci::poll_all_input_sources();
                if count > 0 {
                    wake_waiting_domains();
                }
                frame.rax = count as u64;
                0
            }
            SyscallNumber::InjectKeyEvent => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::InputEventRing, CapabilityRights::WRITE) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let ring_phys = xhci::input_ring_phys();
                if ring_phys == 0 {
                    frame.rax = SyscallError::QueueEmpty as i64 as u64;
                    return 0;
                }
                let ascii_raw = (arg2 & 0xFF) as u8;
                let ascii = if matches!(ascii_raw, b'\n' | b'\r' | 0x08 | 0x7F | b'\t' | 0x1B)
                    || (0x20..=0x7E).contains(&ascii_raw)
                {
                    ascii_raw
                } else {
                    0
                };
                let modifiers = (arg3 & 0xFF) as u8;
                let pressed = ((arg3 >> 8) & 1) != 0;
                let mut ev = abanto_abi::input_ring::AsutraInputEvent::EMPTY;
                ev.kind = if pressed {
                    abanto_abi::input_ring::InputEventKind::KeyPress as u16
                } else {
                    abanto_abi::input_ring::InputEventKind::KeyRelease as u16
                };
                ev.hid_usage = (arg1 & 0xFFFF) as u16;
                ev.ascii = ascii;
                ev.modifiers = modifiers;
                let ring = &*((hhdm_offset() + ring_phys) as *const abanto_abi::input_ring::AsutraInputRing);
                frame.rax = if ring.push_event(ev).is_ok() {
                    1
                } else {
                    SyscallError::DeviceBusy as i64 as u64
                };
                0
            }
            SyscallNumber::NetKick => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::NetDeviceRing, CapabilityRights::NET_IO) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                frame.rax = nic::kick_and_poll_nic() as u64;
                0
            }
            SyscallNumber::IpcSend => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::IpcEndpoint, CapabilityRights::IPC_SEND) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; IPC_MSG_MAX];
                let len = (arg2 as usize).min(kbuf.len());
                match read_user_slice(dom, arg1, len, &mut kbuf) {
                    Ok(slice) => {
                        ipc_lock_acquire();
                        let pushed = (*core::ptr::addr_of_mut!(IPC_MAILBOX)).push(slice).is_ok();
                        ipc_lock_release();
                        if pushed {
                            wake_waiting_domains();
                            frame.rax = slice.len() as u64;
                        } else {
                            crate::proc::shield_record_ring_drop(dom.id);
                            frame.rax = SyscallError::DeviceBusy as i64 as u64;
                        }
                    }
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::IpcRecv => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::IpcEndpoint, CapabilityRights::IPC_RECV) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; IPC_MSG_MAX];
                let max_len = (arg2 as usize).min(kbuf.len());
                ipc_lock_acquire();
                let popped = (*core::ptr::addr_of_mut!(IPC_MAILBOX)).pop(&mut kbuf[..max_len]);
                ipc_lock_release();
                if let Some(n) = popped {
                    match write_user_bytes(dom, arg1, &kbuf[..n]) {
                        Ok(()) => frame.rax = n as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    }
                } else {
                    frame.rax = SyscallError::QueueEmpty as i64 as u64;
                }
                0
            }
            SyscallNumber::ModuleInstall => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let req_path = &req.path[..(req.path_len as usize).min(96)];
                if !req_path.is_empty() && AbantoUri::parse(req_path).is_err() {
                    crate::kprintln!("[APM] InvalidUriScheme on install (only abanto:// or usb0:// allowed)");
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let (buf_phys, buf_len, buf_pages) = match adm_mgr::resolve_and_copy_adm_binary(&dom.space, &req) {
                    Ok(v) => v,
                    Err(msg) => {
                        crate::kprintln!("[ADM] Install resolve failed: {}", msg);
                        frame.rax = if msg == "InvalidUriScheme" {
                            SyscallError::InvalidUriScheme as i64 as u64
                        } else {
                            SyscallError::NotFound as i64 as u64
                        };
                        return 0;
                    }
                };
                let name = &req.name[..(req.name_len as usize).min(32)];
                let path = &req.path[..(req.path_len as usize).min(96)];
                let sb_res = adm_mgr::prepare_install_from_phys(buf_phys, buf_len, name, path, None);
                adm_mgr::free_temp_adm_buffer(buf_phys, buf_pages);
                match sb_res {
                    Ok(sb) => {
                        if !sb.needs_immediate_exec {
                            frame.rax = (sb.slot_idx + 1) as u64;
                            0
                        } else {
                            wait_and_claim_adm_sandbox(&mut lock_guard);
                            DOMAINS[cur_idx].frame = *frame;
                            xsave_save(&mut DOMAINS[cur_idx].xsave);
                            setup_adm_sandbox_dcb(&sb);
                            ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                caller_idx: cur_idx,
                                slot_idx: sb.slot_idx,
                            };
                            cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                            cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                            xsave_restore(&ADM_EXEC_DCB.xsave);
                            *frame = ADM_EXEC_DCB.frame;
                            sb.space.cr3_value(true)
                        }
                    }
                    Err(msg) => {
                        crate::kprintln!("[APM] REJECTED install: {}", msg);
                        frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::ModuleUpdate => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let req_path = &req.path[..(req.path_len as usize).min(96)];
                if !req_path.is_empty() && AbantoUri::parse(req_path).is_err() {
                    crate::kprintln!("[APM] InvalidUriScheme on update (only abanto:// or usb0:// allowed)");
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let Some(old_slot) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                    frame.rax = SyscallError::NotFound as i64 as u64;
                    return 0;
                };
                let (new_phys, new_len, new_pages) = match adm_mgr::resolve_and_copy_adm_binary(&dom.space, &req) {
                    Ok(v) => v,
                    Err(msg) => {
                        crate::kprintln!("[ADM] Update resolve failed: {}", msg);
                        frame.rax = if msg == "InvalidUriScheme" {
                            SyscallError::InvalidUriScheme as i64 as u64
                        } else {
                            SyscallError::NotFound as i64 as u64
                        };
                        return 0;
                    }
                };
                let old_kind = adm_mgr::slot_pkg_kind(old_slot);
                let was_running = adm_mgr::slot_was_running(old_slot);
                // Verify replacement binary integrity BEFORE unloading active package
                let new_slice = core::slice::from_raw_parts((_hhdm() + new_phys) as *const u8, new_len);
                match adm_mgr::validate_package_binary(new_slice) {
                    Ok(new_kind) if new_kind == old_kind => {}
                    Ok(_) => {
                        adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                        crate::kprintln!("[APM] REJECTED update: cannot mix ADM8 driver & AEP8 app types");
                        frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        return 0;
                    }
                    Err(msg) => {
                        adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                        crate::kprintln!("[APM] REJECTED update binary: {}", msg);
                        frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        return 0;
                    }
                }
                wait_and_claim_adm_sandbox(&mut lock_guard);
                match adm_mgr::prepare_unload(old_slot) {
                    Ok(unload_sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        xsave_save(&mut DOMAINS[cur_idx].xsave);
                        setup_adm_sandbox_dcb(&unload_sb);
                        ADM_EXEC_PHASE = AdmExecPhase::RunningUnloadForUpdate {
                            caller_idx: cur_idx,
                            slot_idx: old_slot,
                            was_running,
                            new_phys,
                            new_len,
                            new_pages,
                            name: req.name,
                            name_len: req.name_len,
                            path: req.path,
                            path_len: req.path_len,
                        };
                        cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                        cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                        xsave_restore(&ADM_EXEC_DCB.xsave);
                        *frame = ADM_EXEC_DCB.frame;
                        unload_sb.space.cr3_value(true)
                    }
                    Err(msg) => {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                        crate::kprintln!("[APM] Update unload prep failed: {}", msg);
                        frame.rax = SyscallError::DeviceBusy as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::ModuleRemove => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                    frame.rax = SyscallError::NotFound as i64 as u64;
                    return 0;
                };
                wait_and_claim_adm_sandbox(&mut lock_guard);
                match adm_mgr::prepare_unload(slot_idx) {
                    Ok(unload_sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        xsave_save(&mut DOMAINS[cur_idx].xsave);
                        setup_adm_sandbox_dcb(&unload_sb);
                        ADM_EXEC_PHASE = AdmExecPhase::RunningUnloadForRemove {
                            caller_idx: cur_idx,
                            slot_idx,
                        };
                        cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                        cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                        xsave_restore(&ADM_EXEC_DCB.xsave);
                        *frame = ADM_EXEC_DCB.frame;
                        unload_sb.space.cr3_value(true)
                    }
                    Err(_) => {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        frame.rax = SyscallError::DeviceBusy as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::ModuleList => {
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::READ,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                if arg3 == ADM_LIST_CATALOG {
                    let needed = size_of::<AdmCatalogResponse>();
                    if (arg2 as usize) < needed {
                        frame.rax = SyscallError::InvalidPointer as i64 as u64;
                        return 0;
                    }
                    let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_CAT_SCRATCH);
                    adm_mgr::fill_catalog_response(scratch);
                    let raw = core::slice::from_raw_parts(scratch as *const _ as *const u8, needed);
                    match write_user_bytes(dom, arg1, raw) {
                        Ok(()) => frame.rax = scratch.count as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    }
                } else {
                    let needed = size_of::<AdmModuleListResponse>();
                    if (arg2 as usize) < needed {
                        frame.rax = SyscallError::InvalidPointer as i64 as u64;
                        return 0;
                    }
                    let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_LIST_SCRATCH);
                    adm_mgr::fill_active_list_response(scratch);
                    let raw = core::slice::from_raw_parts(scratch as *const _ as *const u8, needed);
                    match write_user_bytes(dom, arg1, raw) {
                        Ok(()) => frame.rax = scratch.count as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    }
                }
                0
            }
            SyscallNumber::PackageRun => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let req_path = &req.path[..(req.path_len as usize).min(96)];
                if !req_path.is_empty() && AbantoUri::parse(req_path).is_err() {
                    crate::kprintln!("[AEP] InvalidUriScheme on run (only abanto:// or usb0:// allowed)");
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                    frame.rax = SyscallError::NotFound as i64 as u64;
                    return 0;
                };
                wait_and_claim_adm_sandbox(&mut lock_guard);
                match adm_mgr::prepare_run_aep(slot_idx) {
                    Ok(run_sb) => {
                        if !setup_adm_sandbox_dcb(&run_sb) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            crate::kprintln!(
                                "[AI-SHIELD] Quarantined AEP sandbox slot #{} rejected",
                                run_sb.slot_idx + 1
                            );
                            frame.rax = SyscallError::PermissionDenied as i64 as u64;
                            return 0;
                        }
                        DOMAINS[cur_idx].frame = *frame;
                        xsave_save(&mut DOMAINS[cur_idx].xsave);
                        ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                            caller_idx: cur_idx,
                            slot_idx: run_sb.slot_idx,
                        };
                        cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                        cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                        xsave_restore(&ADM_EXEC_DCB.xsave);
                        *frame = ADM_EXEC_DCB.frame;
                        run_sb.space.cr3_value(true)
                    }
                    Err(msg) => {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        crate::kprintln!("[AEP] Launch rejected: {}", msg);
                        frame.rax = SyscallError::PermissionDenied as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::VfsDispatch => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::FsVfsEndpoint,
                    CapabilityRights(
                        CapabilityRights::READ.0
                            | CapabilityRights::WRITE.0
                            | CapabilityRights::FS_VFS_OP.0,
                    ),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<VfsOpRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const VfsOpRequest);
                let is_admin_disk_op =
                    req.op == VfsOpKind::Status as u32
                        || req.op == VfsOpKind::Format as u32
                        || req.op == VfsOpKind::VerifyDisk as u32;
                if !is_admin_disk_op
                    && req.uri_scheme != URI_SCHEME_ABANTO
                    && req.uri_scheme != URI_SCHEME_USB0
                {
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                wait_and_claim_adm_sandbox(&mut lock_guard);
                let dom_ref = &DOMAINS[cur_idx];
                let data_user_va = req.data_ptr;
                let data_cap = (req.data_cap as usize).min(ADM_VFS_DATA_MAX) as u32;
                let in_len = if data_user_va != 0 && req.data_len > 0 {
                    (req.data_len as usize).min(ADM_VFS_DATA_MAX)
                } else {
                    0
                };
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_VFS_DATA_SCRATCH);
                if in_len > 0 {
                    if let Err(e) = read_user_slice(dom_ref, data_user_va, in_len, &mut scratch[..in_len]) {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        frame.rax = e as i64 as u64;
                        return 0;
                    }
                }
                match adm_mgr::prepare_vfs_dispatch(&req, &scratch[..in_len]) {
                    Ok(sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        xsave_save(&mut DOMAINS[cur_idx].xsave);
                        setup_adm_sandbox_dcb(&sb);
                        ADM_EXEC_DCB.frame.rsi = ADM_VFS_REQ_VA;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningVfsDispatch {
                            caller_idx: cur_idx,
                            slot_idx: sb.slot_idx,
                            req_user_va: arg1,
                            data_user_va,
                            data_cap,
                        };
                        cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                        cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                        xsave_restore(&ADM_EXEC_DCB.xsave);
                        *frame = ADM_EXEC_DCB.frame;
                        sb.space.cr3_value(true)
                    }
                    Err(msg) => {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        crate::kprintln!("[VFS] Dispatch unavailable: {}", msg);
                        frame.rax = SyscallError::NotFound as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::PowerControl => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::PowerControl,
                    CapabilityRights::POWER_CONTROL,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                if arg1 < 1 || arg1 > 3 {
                    frame.rax = SyscallError::InvalidSyscall as i64 as u64;
                    return 0;
                }
                wait_and_claim_adm_sandbox(&mut lock_guard);
                match adm_mgr::prepare_power_control() {
                    Ok(sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        xsave_save(&mut DOMAINS[cur_idx].xsave);
                        setup_adm_sandbox_dcb(&sb);
                        ADM_EXEC_DCB.frame.rdi = arg1;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningPowerControl {
                            caller_idx: cur_idx,
                            mode: arg1,
                        };
                        cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                        cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                        xsave_restore(&ADM_EXEC_DCB.xsave);
                        *frame = ADM_EXEC_DCB.frame;
                        sb.space.cr3_value(true)
                    }
                    Err(msg) => {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        crate::kprintln!(
                            "[POWER] Warning: {} — load abanto://samples/acpi_power.adm first.",
                            msg
                        );
                        frame.rax = SyscallError::NotFound as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::NetSocketOpen
            | SyscallNumber::NetConnect
            | SyscallNumber::NetTlsHandshake
            | SyscallNumber::NetSend
            | SyscallNumber::NetRecv
            | SyscallNumber::NetPoll
            | SyscallNumber::NetClose => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::NetSocketEndpoint,
                    CapabilityRights(
                        CapabilityRights::READ.0
                            | CapabilityRights::WRITE.0
                            | CapabilityRights::NET_SOCKET.0,
                    ),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<NetSocketRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const NetSocketRequest);
                wait_and_claim_adm_sandbox(&mut lock_guard);
                let dom_ref = &DOMAINS[cur_idx];
                let use_zero_copy = (req.flags
                    & (NET_REQ_FLAG_ZERO_COPY_GRANT
                        | abanto_abi::net_socket::NET_REQ_FLAG_DOORBELL_RING))
                    != 0;
                let data_user_va = req.data_ptr;
                let data_cap = (req.data_cap as usize).min(ADM_NET_DATA_MAX) as u32;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_NET_DATA_SCRATCH);
                let in_len = if use_zero_copy {
                    if data_user_va != 0 && !crate::proc::grant_validate_owner(data_user_va, dom_ref.id) {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        frame.rax = SyscallError::PermissionDenied as i64 as u64;
                        return 0;
                    }
                    0
                } else {
                    let l = if data_user_va != 0 && req.data_len > 0 {
                        (req.data_len as usize).min(ADM_NET_DATA_MAX)
                    } else {
                        0
                    };
                    if l > 0 {
                        if let Err(e) = read_user_slice(dom_ref, data_user_va, l, &mut scratch[..l]) {
                            ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                            frame.rax = e as i64 as u64;
                            return 0;
                        }
                    }
                    l
                };
                let _ = nic::kick_and_poll_nic();
                match adm_mgr::prepare_net_dispatch(&req, &scratch[..in_len]) {
                    Ok(sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        xsave_save(&mut DOMAINS[cur_idx].xsave);
                        setup_adm_sandbox_dcb(&sb);
                        ADM_EXEC_DCB.frame.rsi = ADM_NET_REQ_VA;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningNetDispatch {
                            caller_idx: cur_idx,
                            slot_idx: sb.slot_idx,
                            req_user_va: arg1,
                            data_user_va,
                            data_cap,
                        };
                        cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                        cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                        xsave_restore(&ADM_EXEC_DCB.xsave);
                        *frame = ADM_EXEC_DCB.frame;
                        sb.space.cr3_value(true)
                    }
                    Err(msg) => {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        crate::kprintln!(
                            "[NET] Warning: {} - load abanto://samples/netstack.adm first.",
                            msg
                        );
                        frame.rax = SyscallError::NotFound as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::GdiDispatch => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::GdiDevice,
                    CapabilityRights(
                        CapabilityRights::READ.0
                            | CapabilityRights::WRITE.0
                            | CapabilityRights::GDI_DISPATCH.0,
                    ),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<GdiRequest>()];
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req = core::ptr::read_unaligned(req_buf.as_ptr() as *const GdiRequest);
                wait_and_claim_adm_sandbox(&mut lock_guard);
                let dom_ref = &DOMAINS[cur_idx];
                let data_user_va = arg2;
                let data_cap = (arg3 as usize).min(ADM_GDI_DATA_MAX) as u32;
                let in_len = if data_user_va != 0 && req.data_len > 0 {
                    (req.data_len as usize).min(data_cap as usize).min(ADM_GDI_DATA_MAX)
                } else {
                    0
                };
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_GDI_DATA_SCRATCH);
                if in_len > 0 {
                    if let Err(e) = read_user_slice(dom_ref, data_user_va, in_len, &mut scratch[..in_len]) {
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        frame.rax = e as i64 as u64;
                        return 0;
                    }
                }
                match crate::proc::gdi_mgr::pre_prepare_request(dom_ref.id, &mut req, &scratch[..in_len]) {
                    Ok((op, slot_hint)) => {
                        if adm_mgr::has_active_gdi_driver() {
                            match adm_mgr::prepare_gdi_dispatch(op, slot_hint, &req, &scratch[..in_len]) {
                                Ok(sb) => {
                                    DOMAINS[cur_idx].frame = *frame;
                                    xsave_save(&mut DOMAINS[cur_idx].xsave);
                                    setup_adm_sandbox_dcb(&sb);
                                    ADM_EXEC_DCB.frame.rsi = ADM_GDI_REQ_VA;
                                    ADM_EXEC_DCB.frame.rdx = ADM_GDI_DATA_VA;
                                    ADM_EXEC_PHASE = AdmExecPhase::RunningGdiDispatch {
                                        caller_idx: cur_idx,
                                        slot_idx: sb.slot_idx,
                                        op_raw: op as u32,
                                        slot_hint: slot_hint.unwrap_or(0),
                                        has_slot_hint: slot_hint.is_some(),
                                        req_user_va: arg1,
                                        data_user_va,
                                        data_cap,
                                    };
                                    cpu.current_domain.store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                                    cpu.current_domain_idx.store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                                    xsave_restore(&ADM_EXEC_DCB.xsave);
                                    *frame = ADM_EXEC_DCB.frame;
                                    return sb.space.cr3_value(true);
                                }
                                Err(_) => {}
                            }
                        }
                        let work_len = (data_cap as usize).max(in_len).min(ADM_GDI_DATA_MAX);
                        let ret = crate::proc::gdi_mgr::dispatch_gdi_fallback(
                            op,
                            slot_hint,
                            &mut req,
                            &mut scratch[..work_len],
                        );
                        let out_len = (req.bytes_transferred as usize).min(data_cap as usize).min(ADM_GDI_DATA_MAX);
                        if out_len > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(dom_ref, data_user_va, &scratch[..out_len]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(dom_ref, arg1, raw_req);
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        frame.rax = ret as u64;
                        0
                    }
                    Err(status) => {
                        req.status = status as i32;
                        let raw_req = core::slice::from_raw_parts(
                            &req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(dom_ref, arg1, raw_req);
                        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
                        frame.rax = (status as i32) as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::GrantCreate => {
                let mut req_buf = [0u8; size_of::<GrantCreateRequest>()];
                if (arg1 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg0, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req =
                    core::ptr::read_unaligned(req_buf.as_ptr() as *const GrantCreateRequest);
                if req.magic != GRANT_MAGIC {
                    frame.rax = SyscallError::InvalidBinary as i64 as u64;
                    return 0;
                }
                match crate::proc::grant_create(
                    dom.id,
                    dom.space,
                    req.owner_va,
                    req.byte_len,
                    req.peer_domain,
                    req.perms,
                    req.flags,
                ) {
                    Ok(gid) => {
                        req.out_grant_id = gid;
                        let raw_req = core::slice::from_raw_parts(
                            &req as *const GrantCreateRequest as *const u8,
                            size_of::<GrantCreateRequest>(),
                        );
                        let _ = write_user_bytes(dom, arg0, raw_req);
                        frame.rax = gid;
                    }
                    Err(e) => {
                        frame.rax = e as i64 as u64;
                    }
                }
                0
            }
            SyscallNumber::GrantMap => {
                let is_adm = cur_idx == ADM_SANDBOX_SENTINEL;
                match crate::proc::grant_map(
                    dom.id,
                    is_adm,
                    dom.space,
                    arg0,
                    arg1,
                    arg2 as u32,
                ) {
                    Ok(mapped_bytes) => frame.rax = mapped_bytes as u64,
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::GrantRevoke => {
                match crate::proc::grant_revoke(dom.id, arg0) {
                    Ok(()) => frame.rax = 0,
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::DoorbellRegister => {
                match crate::proc::doorbell_register(dom.id, arg0, arg1, arg2 as u32) {
                    Ok(db_id) => frame.rax = db_id,
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::DoorbellRing => {
                let is_adm = cur_idx == ADM_SANDBOX_SENTINEL;
                match crate::proc::doorbell_ring(dom.id, is_adm, arg0, arg1) {
                    Ok(seq) => {
                        wake_waiting_domains();
                        frame.rax = seq;
                    }
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::PinDomainCore => {
                let target_core = arg0 as u32;
                let online = smp::online_cpu_count();
                if target_core >= online {
                    frame.rax = abanto_abi::syscall::SyscallError::InvalidCapability as i64 as u64;
                } else {
                    let prev_core = dom.affinity_core;
                    let dom_id = dom.id as u32;
                    dom.affinity_core = Some(target_core);
                    if cur_idx < MAX_DOMAINS {
                        migrate_domain_core(cur_idx, dom_id, prev_core, target_core);
                    }
                    frame.rax = 0;
                }
                0
            }
            SyscallNumber::QueryClock => {
                frame.rax = KERNEL_TICKS.load(Ordering::Relaxed).wrapping_add(timer_irq_ticks());
                0
            }
            SyscallNumber::Yield => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = polled_inputs as u64;
                    return 0;
                }
                let mailbox_empty = ipc_mailbox_is_empty();
                if DOMAINS[cur_idx]
                    .cap_profile
                    .has(DomainCapabilityProfile::INTERACTIVE_UI)
                    && polled_inputs == 0
                    && mailbox_empty
                    && (irq_pending_mask()
                        & (IRQ_BIT_INPUT | IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL))
                        == 0
                {
                    DOMAINS[cur_idx].state = DomainState::WaitingInput;
                }
                frame.rax = 0;
                switch_to_next_domain(&mut lock_guard, frame, false)
            }
            SyscallNumber::ExitDomain => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    return handle_adm_sandbox_exit(frame, arg0 as i64);
                }
                crate::kprintln!("[KERNEL] Domain {} exited with code {}", DOMAINS[cur_idx].id, arg0);
                switch_to_next_domain(&mut lock_guard, frame, true)
            }
        }
    }
}

unsafe fn setup_adm_sandbox_dcb(sb: &adm_mgr::PreparedSandbox) -> bool {
    unsafe {
        let dom_id = 1000u64 + (sb.slot_idx as u64);
        let is_interactive_ui = sb.pkg_kind == PKG_KIND_AEP;
        let (verdict, quantum) =
            crate::proc::shield_evaluate_and_adapt(dom_id, is_interactive_ui);
        let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
        *dcb = DomainControlBlock::EMPTY;
        dcb.id = dom_id;
        dcb.role = ProcessRole::UserService;
        if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
            dcb.state = DomainState::Quarantined;
            dcb.quantum_ticks = 0;
            let _ = crate::proc::watchdog::record_domain_fault(dom_id);
            return false;
        }
        dcb.state = DomainState::Runnable;
        dcb.quantum_ticks = quantum;
        dcb.enclave = crate::proc::enclave_get_domain(dom_id)
            .unwrap_or(crate::proc::hw_enclave::HardwareEnclaveContext::empty());
        dcb.space = sb.space;
        dcb.handoff_vaddr = sb.context_vaddr;
        let cnt = sb.cap_count.min(dcb.caps.len());
        for i in 0..cnt {
            dcb.caps[i] = sb.caps[i];
        }
        dcb.cap_count = cnt;
        let rflags = if sb.pkg_kind == PKG_KIND_ADM { 0x3202 } else { 0x202 };
        dcb.frame = TrapFrame::ZERO;
        dcb.frame.rip = sb.entry_rip;
        dcb.frame.rcx = sb.entry_rip;
        dcb.frame.rflags = rflags;
        dcb.frame.r11 = rflags;
        dcb.frame.rsp = sb.stack_top;
        dcb.frame.rdi = sb.context_vaddr;
        dcb.frame.cs = USER_CS as u64;
        dcb.frame.ss = USER_DS as u64;
        dcb.xsave.init_default();
        true
    }
}

unsafe fn restore_caller_from_sandbox(caller_idx: usize, rax_val: u64, frame: &mut TrapFrame) -> u64 {
    unsafe {
        let cpu = smp::current_cpu();
        let idx = caller_idx.min(DOMAIN_COUNT.saturating_sub(1));
        cpu.current_domain
            .store(DOMAINS[idx].id as u32, Ordering::Release);
        cpu.current_domain_idx
            .store(idx as u32, Ordering::Release);
        DOMAINS[idx].running_on_cpu.store(cpu.cpu_id, Ordering::Release);
        DOMAINS[idx].frame.rax = rax_val;
        xsave_restore(&DOMAINS[idx].xsave);
        *frame = DOMAINS[idx].frame;
        ADM_SANDBOX_BUSY.store(false, Ordering::Release);
        DOMAINS[idx].space.cr3_value(true)
    }
}

unsafe fn handle_adm_sandbox_exit(frame: &mut TrapFrame, exit_code: i64) -> u64 {
    unsafe {
        let phase = ADM_EXEC_PHASE;
        ADM_EXEC_PHASE = AdmExecPhase::Idle;
        let cpu = smp::current_cpu();
        match phase {
            AdmExecPhase::RunningInit { caller_idx, slot_idx } => {
                let res = match adm_mgr::finish_install(slot_idx, exit_code) {
                    Ok(slot_id) => slot_id as i64 as u64,
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                restore_caller_from_sandbox(caller_idx, res, frame)
            }
            AdmExecPhase::RunningUnloadForRemove { caller_idx, slot_idx } => {
                adm_mgr::finish_unload(slot_idx, true);
                restore_caller_from_sandbox(caller_idx, 0, frame)
            }
            AdmExecPhase::RunningUnloadForUpdate {
                caller_idx,
                slot_idx,
                was_running,
                new_phys,
                new_len,
                new_pages,
                name,
                name_len,
                path,
                path_len,
            } => {
                adm_mgr::finish_unload(slot_idx, false);
                let nslice = &name[..(name_len as usize).min(32)];
                let pslice = &path[..(path_len as usize).min(96)];
                let sb_res = adm_mgr::prepare_install_from_phys(
                    new_phys,
                    new_len,
                    nslice,
                    pslice,
                    Some(slot_idx),
                );
                adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                match sb_res {
                    Ok(new_sb) => {
                        if new_sb.pkg_kind == PKG_KIND_AEP && !was_running {
                            restore_caller_from_sandbox(caller_idx, (new_sb.slot_idx + 1) as u64, frame)
                        } else if new_sb.pkg_kind == PKG_KIND_AEP && was_running {
                            match adm_mgr::prepare_run_aep(new_sb.slot_idx) {
                                Ok(run_sb) => {
                                    setup_adm_sandbox_dcb(&run_sb);
                                    ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                        caller_idx,
                                        slot_idx: run_sb.slot_idx,
                                    };
                                    cpu.current_domain
                                        .store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                                    cpu.current_domain_idx
                                        .store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                                    xsave_restore(&ADM_EXEC_DCB.xsave);
                                    *frame = ADM_EXEC_DCB.frame;
                                    run_sb.space.cr3_value(true)
                                }
                                Err(_) => restore_caller_from_sandbox(
                                    caller_idx,
                                    (new_sb.slot_idx + 1) as u64,
                                    frame,
                                ),
                            }
                        } else {
                            setup_adm_sandbox_dcb(&new_sb);
                            ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                caller_idx,
                                slot_idx: new_sb.slot_idx,
                            };
                            cpu.current_domain
                                .store(ADM_EXEC_DCB.id as u32, Ordering::Release);
                            cpu.current_domain_idx
                                .store(ADM_SANDBOX_CPU_IDX, Ordering::Release);
                            xsave_restore(&ADM_EXEC_DCB.xsave);
                            *frame = ADM_EXEC_DCB.frame;
                            new_sb.space.cr3_value(true)
                        }
                    }
                    Err(msg) => {
                        crate::kprintln!("[APM] Update install phase failed: {}", msg);
                        restore_caller_from_sandbox(
                            caller_idx,
                            SyscallError::InvalidBinary as i64 as u64,
                            frame,
                        )
                    }
                }
            }
            AdmExecPhase::RunningVfsDispatch {
                caller_idx,
                slot_idx,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = VfsOpRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_VFS_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_VFS_DATA_MAX);
                let ret_val = match adm_mgr::finish_vfs_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(avail) => {
                        out_req.data_ptr = data_user_va;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        if out_req.op == VfsOpKind::Format as u32
                            || out_req.op == VfsOpKind::VerifyDisk as u32
                        {
                            adm_mgr::set_root_volume_verified(exit_code == 0);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const VfsOpRequest as *const u8,
                            size_of::<VfsOpRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                restore_caller_from_sandbox(caller_idx, ret_val, frame)
            }
            AdmExecPhase::RunningPowerControl { caller_idx, mode: _ } => {
                restore_caller_from_sandbox(caller_idx, exit_code as u64, frame)
            }
            AdmExecPhase::RunningNetDispatch {
                caller_idx,
                slot_idx,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = NetSocketRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_NET_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_NET_DATA_MAX);
                let ret_val = match adm_mgr::finish_net_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(avail) => {
                        let _ = nic::kick_and_poll_nic();
                        let use_zero_copy =
                            (out_req.flags & NET_REQ_FLAG_ZERO_COPY_GRANT) != 0;
                        out_req.data_ptr = data_user_va;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if !use_zero_copy && avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const NetSocketRequest as *const u8,
                            size_of::<NetSocketRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                restore_caller_from_sandbox(caller_idx, ret_val, frame)
            }
            AdmExecPhase::RunningGdiDispatch {
                caller_idx,
                slot_idx,
                op_raw,
                slot_hint,
                has_slot_hint,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = GdiRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_GDI_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_GDI_DATA_MAX);
                let ret_val = match adm_mgr::finish_gdi_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(_) => {
                        if let Some(op) = GdiOp::from_u32(op_raw) {
                            let hint = if has_slot_hint { Some(slot_hint) } else { None };
                            crate::proc::gdi_mgr::post_commit_driver_result(
                                op,
                                hint,
                                &mut out_req,
                                &mut scratch[..out_limit],
                                exit_code >= 0,
                            );
                        }
                        let avail = (out_req.bytes_transferred as usize)
                            .min(out_limit)
                            .min(ADM_GDI_DATA_MAX);
                        out_req.bytes_transferred = avail as u32;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                restore_caller_from_sandbox(caller_idx, ret_val, frame)
            }
            AdmExecPhase::Idle => {
                restore_caller_from_sandbox(0, SyscallError::HardwareFault as i64 as u64, frame)
            }
        }
    }
}

unsafe fn wake_waiting_domains() {
    unsafe {
        let cpu_hint = smp::current_cpu_id() as usize;
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].state == DomainState::WaitingInput {
                DOMAINS[idx].state = DomainState::Runnable;
                if DOMAINS[idx].running_on_cpu.load(Ordering::Acquire) == NO_RUNNING_CPU {
                    let target = DOMAINS[idx]
                        .affinity_core
                        .map(|c| c as usize)
                        .unwrap_or(idx.wrapping_add(cpu_hint));
                    let _ = enqueue_runqueue(target, DOMAINS[idx].id as u32);
                }
            }
        }
    }
}

unsafe fn claim_domain_inner(
    dom_idx: usize,
    cpu_id: u32,
) -> Option<(usize, TrapFrame, u64, u32)> {
    unsafe {
        if dom_idx >= DOMAIN_COUNT {
            return None;
        }
        let dom = &mut DOMAINS[dom_idx];
        if dom.state != DomainState::Runnable {
            return None;
        }
        // Lock-free atomic CAS ensures exclusive ownership across all cores with zero global lock.
        if dom
            .running_on_cpu
            .compare_exchange(NO_RUNNING_CPU, cpu_id, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        if let Some(pinned_core) = dom.affinity_core {
            let online = smp::online_cpu_count();
            if pinned_core < online && pinned_core != cpu_id {
                let dom_id = dom.id as u32;
                dom.running_on_cpu.store(NO_RUNNING_CPU, Ordering::Release);
                let _ = enqueue_runqueue(pinned_core as usize, dom_id);
                return None;
            }
        }
        let dom_id = dom.id;
        let is_interactive_ui = dom
            .cap_profile
            .has(DomainCapabilityProfile::INTERACTIVE_UI);
        let (verdict, recommended_quantum_ticks) =
            crate::proc::shield_evaluate_and_adapt(dom_id, is_interactive_ui);
        if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
            dom.quantum_ticks = 0;
            dom.state = DomainState::Quarantined;
            let wd_action = crate::proc::watchdog::record_domain_fault(dom_id);
            crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
            let _ = crate::proc::doorbell_revoke_for_domain(dom_id);
            let _ = crate::proc::grant_revoke_all_for_domain(dom_id);
            let _ = crate::hw::iommu::iommu_revoke_domain_dma(dom_id);
            crate::proc::epoch::retire_domain_slot(dom_id);
            crate::kprintln!(
                "[AI-SHIELD] Quarantined & isolated domain {} (quantum=0, watchdog={:?})",
                dom_id,
                wd_action
            );
            return None;
        }
        dom.quantum_ticks = recommended_quantum_ticks;
        Some((
            dom_idx,
            dom.frame,
            dom.space.cr3_value(true),
            recommended_quantum_ticks,
        ))
    }
}

/// Polls deferred input/timer/MSI-X/doorbell wakeups using only the calling core's lock-free slot.
pub fn poll_wakeup_events_for_smp(_cpu_idx: usize) {
    let Some(_guard) = CoreSchedGuard::try_acquire_local() else {
        return;
    };
    if take_irq_pending(IRQ_BIT_INPUT) {
        let _ = xhci::poll_all_input_sources();
    }
    let _ = take_irq_pending(IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL);
    unsafe {
        wake_waiting_domains();
    }
}

/// Claims a runnable Ring-3 domain exclusively for execution on `cpu_id` via atomic CAS.
pub fn claim_domain_for_dispatch(
    domain_id: u32,
    cpu_id: u32,
) -> Option<(usize, TrapFrame, u64, u32)> {
    let _guard = CoreSchedGuard::acquire_for_core(cpu_id as usize);
    unsafe {
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].id as u32 == domain_id {
                return claim_domain_inner(idx, cpu_id);
            }
        }
        None
    }
}

/// Restores the `XSaveArea` (x87/SSE/AVX vector state) for an already-claimed domain index.
///
/// # Safety
/// Must only be invoked by the CPU holding exclusive ownership of `DOMAINS[dom_idx]` immediately before entering Ring-3.
pub unsafe fn restore_domain_xsave(dom_idx: usize) {
    unsafe {
        if dom_idx < DOMAIN_COUNT {
            xsave_restore(&DOMAINS[dom_idx].xsave);
        }
    }
}

/// Non-blocking LAPIC timer preemption swap using only the calling core's lock-free run queue.
pub fn try_preempt_on_tick(
    cpu_id: u32,
    cur_idx: usize,
    cur_frame: &TrapFrame,
) -> Option<(usize, u32, TrapFrame, u64, u32)> {
    let _guard = CoreSchedGuard::try_acquire_local()?;
    unsafe {
        if cur_idx >= DOMAIN_COUNT {
            return None;
        }
        let cur_dom_id = DOMAINS[cur_idx].id as u32;
        let candidate_id = pop_local_runqueue(cpu_id as usize)
            .or_else(|| smp::pop_or_steal_domain(cpu_id as usize))?;
        if candidate_id == cur_dom_id {
            let _ = enqueue_runqueue(cpu_id as usize, candidate_id);
            return None;
        }
        let mut claimed = None;
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].id as u32 == candidate_id {
                claimed = claim_domain_inner(idx, cpu_id);
                break;
            }
        }
        let (next_idx, next_frame, next_cr3, next_quantum) = claimed?;
        DOMAINS[cur_idx].frame = *cur_frame;
        xsave_save(&mut DOMAINS[cur_idx].xsave);
        DOMAINS[cur_idx].running_on_cpu.store(NO_RUNNING_CPU, Ordering::Release);
        if DOMAINS[cur_idx].state == DomainState::Runnable {
            let target_core = DOMAINS[cur_idx]
                .affinity_core
                .unwrap_or(cpu_id) as usize;
            let _ = enqueue_runqueue(target_core, cur_dom_id);
        }
        xsave_restore(&DOMAINS[next_idx].xsave);
        Some((
            next_idx,
            DOMAINS[next_idx].id as u32,
            next_frame,
            next_cr3,
            next_quantum,
        ))
    }
}

unsafe fn switch_to_next_domain(
    lock_guard: &mut CoreSchedGuard,
    frame: &mut TrapFrame,
    mark_exited: bool,
) -> u64 {
    unsafe {
        let cpu = smp::current_cpu();
        let my_cpu = cpu.cpu_id;
        let cur_idx_raw = cpu.current_domain_idx.load(Ordering::Acquire);
        let cur_idx = if (cur_idx_raw as usize) < DOMAIN_COUNT {
            cur_idx_raw as usize
        } else {
            0
        };
        let prev_dom_id = DOMAINS[cur_idx].id as u32;
        DOMAINS[cur_idx].frame = *frame;
        if !mark_exited {
            xsave_save(&mut DOMAINS[cur_idx].xsave);
        }
        DOMAINS[cur_idx].running_on_cpu.store(NO_RUNNING_CPU, Ordering::Release);
        if mark_exited {
            DOMAINS[cur_idx].state = DomainState::Exited;
            crate::proc::gdi_mgr::revoke_domain_gdi_resources(DOMAINS[cur_idx].id);
            let _ = crate::proc::doorbell_revoke_for_domain(DOMAINS[cur_idx].id);
            let _ = crate::proc::grant_revoke_all_for_domain(DOMAINS[cur_idx].id);
            let _ = crate::hw::iommu::iommu_revoke_domain_dma(DOMAINS[cur_idx].id);
            crate::proc::epoch::retire_domain_slot(DOMAINS[cur_idx].id);
        } else if DOMAINS[cur_idx].state == DomainState::Runnable {
            let target = DOMAINS[cur_idx].affinity_core.unwrap_or(my_cpu) as usize;
            let _ = enqueue_runqueue(target, prev_dom_id);
        }

        cpu.current_domain.store(0, Ordering::Release);
        cpu.current_domain_idx.store(NO_DOMAIN_IDX, Ordering::Release);

        if (irq_pending_mask()
            & (IRQ_BIT_INPUT | IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL))
            != 0
        {
            wake_waiting_domains();
        }

        loop {
            if let Some(dom_id) = pop_local_runqueue(my_cpu as usize)
                .or_else(|| smp::pop_or_steal_domain(my_cpu as usize))
            {
                for idx in 0..DOMAIN_COUNT {
                    if DOMAINS[idx].id as u32 == dom_id {
                        if let Some((next_idx, next_frame, next_cr3, next_q)) =
                            claim_domain_inner(idx, my_cpu)
                        {
                            cpu.current_domain
                                .store(DOMAINS[next_idx].id as u32, Ordering::Release);
                            cpu.current_domain_idx
                                .store(next_idx as u32, Ordering::Release);
                            cpu.remaining_quantum.store(next_q, Ordering::Release);
                            xsave_restore(&DOMAINS[next_idx].xsave);
                            *frame = next_frame;
                            return next_cr3;
                        }
                        break;
                    }
                }
                continue;
            }

            let mut has_waiting_or_busy = false;
            for offset in 1..=DOMAIN_COUNT {
                let candidate = (cur_idx + offset) % DOMAIN_COUNT;
                match DOMAINS[candidate].state {
                    DomainState::WaitingInput => {
                        has_waiting_or_busy = true;
                    }
                    DomainState::Runnable => {
                        if DOMAINS[candidate].running_on_cpu.load(Ordering::Acquire) != NO_RUNNING_CPU {
                            has_waiting_or_busy = true;
                        } else if let Some((next_idx, next_frame, next_cr3, next_q)) =
                            claim_domain_inner(candidate, my_cpu)
                        {
                            cpu.current_domain
                                .store(DOMAINS[next_idx].id as u32, Ordering::Release);
                            cpu.current_domain_idx
                                .store(next_idx as u32, Ordering::Release);
                            cpu.remaining_quantum.store(next_q, Ordering::Release);
                            xsave_restore(&DOMAINS[next_idx].xsave);
                            *frame = next_frame;
                            return next_cr3;
                        }
                    }
                    _ => {}
                }
            }

            if !has_waiting_or_busy {
                break;
            }

            // Event-driven idle sleep: release per-core queue lock before entering MWAIT/HLT.
            lock_guard.release_now();
            cpu.idle_ticks.fetch_add(1, Ordering::Relaxed);
            if irq_pending_mask() == 0 && !any_per_core_queue_nonempty() {
                if crate::arch::apic::tsc_deadline_active() {
                    crate::arch::apic::arm_chronopulse_ms(16);
                }
                crate::arch::cpu::wait_for_irq_wake();
            }
            crate::arch::apic::process_local_tlb_shootdown();
            lock_guard.reacquire();
            if take_irq_pending(IRQ_BIT_INPUT) {
                let _ = xhci::poll_all_input_sources();
            }
            let _ = take_irq_pending(IRQ_BIT_TIMER | IRQ_BIT_IO | IRQ_BIT_NET | IRQ_BIT_DOORBELL);
            wake_waiting_domains();
        }

        lock_guard.release_now();
        crate::kprintln!("[KERNEL] All Ring-3 domains exited or quarantined. System idle.");
        halt_forever();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_capability_seal_uniqueness_for_distinct_rights() {
        let dom: u64 = kani::any();
        let handle: u64 = kani::any();
        let r1 = CapabilityRights(kani::any());
        let r2 = CapabilityRights(kani::any());
        kani::assume(r1.0 != r2.0);
        let s1 = crate::proc::pqc_seal::pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, r1);
        let s2 = crate::proc::pqc_seal::pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, r2);
        assert!(s1 != s2);
    }
}
