//! Real NVMe Controller Driver (PCIe BAR0 MMIO + Admin/IO SQ+CQ + 4Kn/512B Read & Write)

use crate::hw::pcie::{enable_pci_bus_master_mmio, PciDeviceInfo};
use crate::mm::frame::{alloc_frame, alloc_frame_numa, hhdm_offset};
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering};

const NVME_REG_CAP: usize = 0x00;
const NVME_REG_VS: usize = 0x08;
const NVME_REG_CC: usize = 0x14;
const NVME_REG_CSTS: usize = 0x1C;
const NVME_REG_AQA: usize = 0x24;
const NVME_REG_ASQ: usize = 0x28;
const NVME_REG_ACQ: usize = 0x30;

const NVME_ADMIN_OP_CREATE_IO_SQ: u32 = 0x01;
const NVME_ADMIN_OP_CREATE_IO_CQ: u32 = 0x05;
const NVME_ADMIN_OP_IDENTIFY: u32 = 0x06;
const NVME_ADMIN_OP_SET_FEATURES: u32 = 0x09;
const NVME_FEAT_NUMBER_OF_QUEUES: u32 = 0x07;

/// NVMe Command DW0 PSDT (PRP or SGL for Data Transfer) bits [15:14].
pub const NVME_CMD_PSDT_PRP: u32 = 0 << 14;
pub const NVME_CMD_PSDT_SGL_MPTR: u32 = 1 << 14;
/// NVMe SGL Descriptor Types (`sgl_id >> 4`).
pub const NVME_SGL_TYPE_DATA_BLOCK: u8 = 0x00;
pub const NVME_SGL_TYPE_LAST_SEGMENT: u8 = 0x03;
/// Maximum PRP entries that fit in one 4 KiB page-aligned PRP List (`4096 / 8 = 512`).
pub const NVME_MAX_PRP_LIST_ENTRIES: usize = 512;
/// Maximum SGL descriptors that fit in one 4 KiB page (`4096 / 16 = 256`).
pub const NVME_MAX_SGL_LIST_ENTRIES: usize = 256;

/// Hardware 16-byte NVMe Scatter-Gather List (SGL) descriptor.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeSglDesc {
    pub addr: u64,
    pub length: u32,
    pub rsvd: [u8; 3],
    pub sgl_id: u8,
}

impl NvmeSglDesc {
    pub const fn data_block(phys: u64, byte_len: u32) -> Self {
        Self {
            addr: phys,
            length: byte_len,
            rsvd: [0; 3],
            sgl_id: NVME_SGL_TYPE_DATA_BLOCK << 4,
        }
    }

    pub const fn last_segment(list_phys: u64, desc_count: usize) -> Self {
        Self {
            addr: list_phys,
            length: (desc_count * 16) as u32,
            rsvd: [0; 3],
            sgl_id: NVME_SGL_TYPE_LAST_SEGMENT << 4,
        }
    }
}

const QUEUE_DEPTH: u16 = 64;
/// Maximum per-core NVMe I/O Submission/Completion Queue pairs tracked without heap allocation.
pub const MAX_NVME_QUEUES: usize = 16;

/// Cache-line-aligned per-core NVMe I/O Submission/Completion Queue pair.
/// Each core submits and reaps on its own dedicated `sq_phys` / `cq_phys` DMA pages,
/// `prp_list_phys` / `sgl_list_phys` scatter-gather pages, and MMIO doorbell offsets
/// with zero cross-core spinlock contention.
#[repr(C, align(64))]
pub struct NvmeQueuePair {
    pub qid: u16,
    pub bound_core: u16,
    pub depth: u16,
    pub msix_entry: u16,
    pub sq_phys: u64,
    pub cq_phys: u64,
    /// Dedicated 4 KiB page-aligned PRP List page for multi-page zero-copy scatter-gather DMA.
    pub prp_list_phys: u64,
    /// Dedicated 4 KiB page-aligned SGL descriptor list page (used when controller advertises SGLS).
    pub sgl_list_phys: u64,
    pub sq_tail: u16,
    pub cq_head: u16,
    pub cq_phase: u16,
    pub next_cid: u16,
    pub msix_vector: u8,
    pub numa_node: u8,
    pub ien_enabled: bool,
    pub active: bool,
    /// Per-queue guard used only if single-queue fallback shares QID 1 across cores.
    pub lock: AtomicBool,
}

impl NvmeQueuePair {
    pub const EMPTY: Self = Self {
        qid: 0,
        bound_core: 0,
        depth: QUEUE_DEPTH,
        msix_entry: 0,
        sq_phys: 0,
        cq_phys: 0,
        prp_list_phys: 0,
        sgl_list_phys: 0,
        sq_tail: 0,
        cq_head: 0,
        cq_phase: 1,
        next_cid: 1,
        msix_vector: 0,
        numa_node: 0,
        ien_enabled: false,
        active: false,
        lock: AtomicBool::new(false),
    };
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeSqEntry {
    pub cdw0: u32,
    pub nsid: u32,
    pub rsvd2: [u32; 2],
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl NvmeSqEntry {
    pub const ZERO: Self = Self {
        cdw0: 0,
        nsid: 0,
        rsvd2: [0; 2],
        mptr: 0,
        prp1: 0,
        prp2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeCqEntry {
    pub dw0: u32,
    pub dw1: u32,
    pub sq_head_id: u32,
    pub cid_status: u32,
}

pub struct NvmeController {
    pub pci_dev: PciDeviceInfo,
    pub mmio_virt: u64,
    pub doorbell_stride_bytes: usize,
    pub version: u32,
    pub cap_mqes: u16,
    pub queue_depth: u16,
    pub sector_bytes: usize,
    pub ns_size_lbas: u64,
    pub admin_sq_phys: u64,
    pub admin_cq_phys: u64,
    pub io_sq_phys: u64,
    pub io_cq_phys: u64,
    pub admin_sq_tail: u16,
    pub admin_cq_head: u16,
    pub admin_cq_phase: u16,
    pub io_sq_tail: u16,
    pub io_cq_head: u16,
    pub io_cq_phase: u16,
    pub next_cid: u16,
    pub sgl_supported: bool,
    pub ready: bool,
    pub admin_lock: AtomicBool,
}

static mut PRIMARY_NVME: Option<NvmeController> = None;
static mut NVME_QUEUE_PAIRS: [NvmeQueuePair; MAX_NVME_QUEUES] =
    [const { NvmeQueuePair::EMPTY }; MAX_NVME_QUEUES];
static NVME_QUEUE_COUNT: AtomicU8 = AtomicU8::new(0);
static NVME_MSIX_ACTIVE: AtomicBool = AtomicBool::new(false);
static NVME_SGL_ACTIVE: AtomicBool = AtomicBool::new(false);
static NVME_ZERO_COPY_IOS: AtomicU64 = AtomicU64::new(0);
static NVME_IRQ_SEQ: AtomicU64 = AtomicU64::new(0);
static NVME_IRQ_ARMED: AtomicBool = AtomicBool::new(false);
static NVME_IRQ_VECTOR: AtomicU8 = AtomicU8::new(crate::arch::apic::IRQ_VEC_NVME);

/// Negotiates real hardware multi-queue I/O pairs via NVMe Admin commands on QID 0:
/// 1. Sends `Set Features` (`opcode = 0x09`, `FID = 0x07` Number of Queues) requesting `online_cores`.
/// 2. For each granted `qid` in `1..=max_pairs`, allocates NUMA-local 4 KiB DMA SQ (`64B` entries)
///    and CQ (`16B` entries) pages for that core.
/// 3. Binds each queue pair to its own MSI-X entry/vector (or legacy vector 0 fallback).
/// 4. Issues Admin `Create I/O CQ` (`0x05`) and `Create I/O SQ` (`0x01`) with Release fences.
pub fn init_per_core_queues(online_cores: u32) -> u16 {
    let existing = NVME_QUEUE_COUNT.load(Ordering::Acquire);
    if existing > 0 {
        return existing as u16;
    }

    let target_pairs = (online_cores.max(1) as u16).min(MAX_NVME_QUEUES as u16);
    let mut created = 0u16;
    let mut msix_bound_any = false;

    unsafe {
        if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_NVME)).as_mut() {
            let table = &mut *core::ptr::addr_of_mut!(NVME_QUEUE_PAIRS);
            let mut idx = 0usize;
            while idx < MAX_NVME_QUEUES {
                table[idx] = NvmeQueuePair::EMPTY;
                idx += 1;
            }

            // NVMe spec requires Set Features (FID=0x07) BEFORE creating any I/O CQ/SQ.
            let max_pairs = match ctrl.set_features_num_queues(target_pairs) {
                Ok((alloc_sq, alloc_cq)) => target_pairs.min(alloc_sq).min(alloc_cq).max(1),
                Err(_) => 1,
            };

            let depth = ctrl.queue_depth.max(2).min(QUEUE_DEPTH);
            let msix_entries = crate::arch::apic::msix_table_size(&ctrl.pci_dev);

            let mut i = 0usize;
            while i < (max_pairs as usize) {
                let qid = (i + 1) as u16;
                let core_node = crate::arch::smp::cpu_local(i)
                    .map(|c| c.numa_node.load(Ordering::Relaxed))
                    .unwrap_or(0);

                let Some(sq_phys) = alloc_frame_numa(core_node) else {
                    break;
                };
                let Some(cq_phys) = alloc_frame_numa(core_node) else {
                    break;
                };
                // Dedicated NUMA-local 4 KiB scatter-gather pages for zero-copy multi-page DMA.
                let prp_list_phys = alloc_frame_numa(core_node).unwrap_or(0);
                let sgl_list_phys = alloc_frame_numa(core_node).unwrap_or(0);
                fence(Ordering::Release);

                // Program dedicated per-core MSI-X entry when MSI-X capability is present.
                let desired_vec = crate::arch::apic::nvme_vector_for_queue(i);
                let (mut cq_msix_entry, x86_vec, mut cq_ien, arm_vec) = if msix_entries > 0 {
                    let entry_idx = if (i as u16) < msix_entries {
                        i as u16
                    } else {
                        0
                    };
                    if let Some(route) = crate::arch::apic::route_pci_msix_entry(
                        &ctrl.pci_dev,
                        entry_idx,
                        desired_vec,
                        i as u32,
                    ) {
                        msix_bound_any = true;
                        let av = if i == 0 { Some(route.vector) } else { None };
                        (entry_idx, route.vector, true, av)
                    } else {
                        (0, NVME_IRQ_VECTOR.load(Ordering::Acquire), true, None)
                    }
                } else {
                    (0, NVME_IRQ_VECTOR.load(Ordering::Acquire), true, None)
                };

                // Admin Create I/O Completion Queue (0x05) -> CDW11 = (iv << 16) | [IEN + PC]
                if ctrl
                    .create_io_cq(qid, depth, cq_phys, cq_msix_entry, cq_ien)
                    .is_err()
                {
                    if created >= 1 {
                        break;
                    }
                    // Retry QID 1 with polling-only PC (0x01) if controller rejected IEN/IV.
                    cq_msix_entry = 0;
                    cq_ien = false;
                    if ctrl.create_io_cq(qid, depth, cq_phys, 0, false).is_err() {
                        break;
                    }
                }

                // Admin Create I/O Submission Queue (0x01) -> CDW11 = (cqid << 16) | [PC]
                if ctrl.create_io_sq(qid, depth, sq_phys, qid).is_err() {
                    break;
                }

                if cq_ien {
                    if let Some(vec) = arm_vec {
                        arm_nvme_irq(vec);
                    }
                }

                if i == 0 {
                    ctrl.io_sq_phys = sq_phys;
                    ctrl.io_cq_phys = cq_phys;
                    ctrl.io_sq_tail = 0;
                    ctrl.io_cq_head = 0;
                    ctrl.io_cq_phase = 1;
                }

                table[i] = NvmeQueuePair {
                    qid,
                    bound_core: i as u16,
                    depth,
                    msix_entry: cq_msix_entry,
                    sq_phys,
                    cq_phys,
                    prp_list_phys,
                    sgl_list_phys,
                    sq_tail: 0,
                    cq_head: 0,
                    cq_phase: 1,
                    next_cid: 1,
                    msix_vector: x86_vec,
                    numa_node: core_node,
                    ien_enabled: cq_ien,
                    active: true,
                    lock: AtomicBool::new(false),
                };
                created = created.saturating_add(1);
                i += 1;
            }

            NVME_SGL_ACTIVE.store(ctrl.sgl_supported, Ordering::Release);
            ctrl.ready = created > 0;
        }
    }

    NVME_MSIX_ACTIVE.store(msix_bound_any, Ordering::Release);
    NVME_QUEUE_COUNT.store(created as u8, Ordering::Release);
    created
}

/// Returns `true` if per-queue NVMe MSI-X entries were programmed during `init_per_core_queues`.
#[inline(always)]
pub fn nvme_msix_active() -> bool {
    NVME_MSIX_ACTIVE.load(Ordering::Acquire)
}

/// Returns `(qid, bound_core, msix_vector, numa_node)` for an active queue slot.
pub fn queue_pair_info(q_idx: usize) -> Option<(u16, u16, u8, u8)> {
    if q_idx >= MAX_NVME_QUEUES {
        return None;
    }
    unsafe {
        let qp = &(*core::ptr::addr_of!(NVME_QUEUE_PAIRS))[q_idx];
        if qp.active {
            Some((qp.qid, qp.bound_core, qp.msix_vector, qp.numa_node))
        } else {
            None
        }
    }
}

/// Returns the active NVMe queue index for `core_id`, falling back to Queue Pair 1 (`0`).
#[inline(always)]
pub fn queue_index_for_core(core_id: u32) -> usize {
    let count = NVME_QUEUE_COUNT.load(Ordering::Acquire) as usize;
    if count <= 1 {
        0
    } else {
        (core_id as usize) % count
    }
}

/// Returns the number of configured per-core NVMe queue pairs.
#[inline(always)]
pub fn nvme_queue_count() -> u16 {
    NVME_QUEUE_COUNT.load(Ordering::Acquire) as u16
}

/// Marks NVMe MSI-X/MSI interrupt routing as active so I/O waits sleep on `halt_until_irq()`.
pub fn arm_nvme_irq(vector: u8) {
    NVME_IRQ_VECTOR.store(vector, Ordering::Release);
    NVME_IRQ_ARMED.store(true, Ordering::Release);
}

#[inline(always)]
pub fn nvme_irq_seq() -> u64 {
    NVME_IRQ_SEQ.load(Ordering::Acquire)
}

/// Hardware ISR hook invoked on `IRQ_VEC_NVME` (`0x30`) to bump atomic completion flags
/// and wake any Ring-3 domains awaiting block I/O.
#[inline]
pub fn on_nvme_irq() {
    NVME_IRQ_SEQ.fetch_add(1, Ordering::AcqRel);
    crate::arch::cpu::signal_irq_wake(crate::arch::cpu::IRQ_BIT_IO);
}

impl NvmeController {
    #[inline]
    unsafe fn read32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.mmio_virt + offset as u64) as *const u32) }
    }

    #[inline]
    unsafe fn write32(&self, offset: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.mmio_virt + offset as u64) as *mut u32, val) };
    }

    #[inline]
    unsafe fn read64(&self, offset: usize) -> u64 {
        let lo = unsafe { self.read32(offset) } as u64;
        let hi = unsafe { self.read32(offset + 4) } as u64;
        lo | (hi << 32)
    }

    #[inline]
    unsafe fn write64(&self, offset: usize, val: u64) {
        unsafe {
            self.write32(offset, val as u32);
            self.write32(offset + 4, (val >> 32) as u32);
        }
    }

    #[inline]
    unsafe fn ring_sq_doorbell(&self, qid: u16, tail: u16) {
        let offset = 0x1000 + (2 * qid as usize) * self.doorbell_stride_bytes;
        fence(Ordering::SeqCst);
        unsafe { self.write32(offset, tail as u32) };
    }

    #[inline]
    unsafe fn ring_cq_doorbell(&self, qid: u16, head: u16) {
        let offset = 0x1000 + (2 * qid as usize + 1) * self.doorbell_stride_bytes;
        unsafe { self.write32(offset, head as u32) };
    }

    pub fn init_from_pci(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 {
            return Err("NVMe BAR0 is zero");
        }
        enable_pci_bus_master_mmio(dev);

        let hhdm = hhdm_offset();
        let mmio_virt = hhdm + dev.bar0;
        let admin_sq_phys = alloc_frame().ok_or("No frame for NVMe ASQ")?;
        let admin_cq_phys = alloc_frame().ok_or("No frame for NVMe ACQ")?;

        let mut ctrl = Self {
            pci_dev: *dev,
            mmio_virt,
            doorbell_stride_bytes: 4,
            version: 0,
            cap_mqes: 63,
            queue_depth: QUEUE_DEPTH,
            sector_bytes: 512,
            ns_size_lbas: 0,
            admin_sq_phys,
            admin_cq_phys,
            io_sq_phys: 0,
            io_cq_phys: 0,
            admin_sq_tail: 0,
            admin_cq_head: 0,
            admin_cq_phase: 1,
            io_sq_tail: 0,
            io_cq_head: 0,
            io_cq_phase: 1,
            next_cid: 1,
            sgl_supported: false,
            ready: false,
            admin_lock: AtomicBool::new(false),
        };

        unsafe {
            let cap = ctrl.read64(NVME_REG_CAP);
            let cap_mqes = (cap & 0xFFFF) as u16;
            ctrl.cap_mqes = cap_mqes;
            ctrl.queue_depth = ((cap_mqes as u32).saturating_add(1))
                .min(QUEUE_DEPTH as u32)
                .max(2) as u16;
            let dstrd = ((cap >> 32) & 0xF) as u32;
            ctrl.doorbell_stride_bytes = 4usize << dstrd;
            ctrl.version = ctrl.read32(NVME_REG_VS);

            let mut cc = ctrl.read32(NVME_REG_CC);
            if (cc & 1) != 0 {
                cc &= !1;
                ctrl.write32(NVME_REG_CC, cc);
                for _ in 0..1_000_000 {
                    if (ctrl.read32(NVME_REG_CSTS) & 1) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }

            let aqa = (((QUEUE_DEPTH as u32) - 1) << 16) | ((QUEUE_DEPTH as u32) - 1);
            ctrl.write32(NVME_REG_AQA, aqa);
            ctrl.write64(NVME_REG_ASQ, admin_sq_phys);
            ctrl.write64(NVME_REG_ACQ, admin_cq_phys);

            let new_cc: u32 = (4 << 20) | (6 << 16) | 1;
            ctrl.write32(NVME_REG_CC, new_cc);

            let mut ready = false;
            for _ in 0..2_000_000 {
                let csts = ctrl.read32(NVME_REG_CSTS);
                if (csts & (1 << 1)) != 0 {
                    return Err("NVMe CSTS.CFS fatal status");
                }
                if (csts & 1) != 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err("NVMe controller enable timeout");
            }
        }

        // 1. Identify Controller (CNS = 1)
        let id_frame = alloc_frame().ok_or("No frame for Identify")?;
        let mut id_cmd = NvmeSqEntry::ZERO;
        id_cmd.cdw0 = NVME_ADMIN_OP_IDENTIFY;
        id_cmd.prp1 = id_frame;
        id_cmd.cdw10 = 1;
        ctrl.submit_admin_sync(id_cmd)?;
        unsafe {
            // Identify Controller bytes 536..540: SGLS (SGL Support); bits [1:0] != 0 => SGL supported.
            let id_ptr = (hhdm + id_frame) as *const u8;
            let sgls = core::ptr::read_unaligned(id_ptr.add(536) as *const u32);
            ctrl.sgl_supported = (sgls & 0x03) != 0;
        }

        // 2. Identify Namespace 1 (CNS = 0) to detect 4Kn (4096B) vs 512B LBA sector geometry
        let ns_frame = alloc_frame().ok_or("No frame for Identify NS")?;
        let mut ns_cmd = NvmeSqEntry::ZERO;
        ns_cmd.cdw0 = NVME_ADMIN_OP_IDENTIFY;
        ns_cmd.nsid = 1;
        ns_cmd.prp1 = ns_frame;
        ns_cmd.cdw10 = 0;
        if ctrl.submit_admin_sync(ns_cmd).is_ok() {
            unsafe {
                let ns_ptr = (hhdm + ns_frame) as *const u8;
                ctrl.ns_size_lbas = core::ptr::read_unaligned(ns_ptr as *const u64);
                let flbas = core::ptr::read_volatile(ns_ptr.add(26)) & 0xF;
                let lbaf_offset = 128 + (flbas as usize) * 4;
                let lbaf = core::ptr::read_unaligned(ns_ptr.add(lbaf_offset) as *const u32);
                let lbads = (lbaf >> 16) & 0xFF;
                if (9..=12).contains(&lbads) {
                    ctrl.sector_bytes = 1usize << lbads;
                }
            }
        }

        // I/O CQ/SQ pairs are deferred to `init_per_core_queues(online_cores)` so that
        // NVMe Admin `Set Features` (FID=0x07 Number of Queues) is always issued BEFORE
        // creating any I/O queue (required by NVMe Base Spec 2.0 & QEMU `hw/nvme`).
        Ok(ctrl)
    }

    /// Sends NVMe Admin `Set Features` (`opcode = 0x09`, `FID = 0x07` Number of Queues)
    /// and returns `(allocated_sq_pairs, allocated_cq_pairs)`.
    pub fn set_features_num_queues(&mut self, requested_pairs: u16) -> Result<(u16, u16), &'static str> {
        let req = requested_pairs.max(1);
        let nqr = (req - 1) as u32;
        let mut cmd = NvmeSqEntry::ZERO;
        cmd.cdw0 = NVME_ADMIN_OP_SET_FEATURES;
        cmd.cdw10 = NVME_FEAT_NUMBER_OF_QUEUES;
        cmd.cdw11 = (nqr << 16) | nqr;
        let dw0 = self.submit_admin_sync(cmd)?;
        let alloc_sq = ((dw0 & 0xFFFF) as u16).saturating_add(1);
        let alloc_cq = (((dw0 >> 16) & 0xFFFF) as u16).saturating_add(1);
        Ok((alloc_sq, alloc_cq))
    }

    /// Sends NVMe Admin `Create I/O Completion Queue` (`opcode = 0x05`).
    pub fn create_io_cq(
        &mut self,
        qid: u16,
        depth: u16,
        cq_phys: u64,
        iv: u16,
        ien: bool,
    ) -> Result<(), &'static str> {
        let qsize_minus_1 = depth.max(2).saturating_sub(1) as u32;
        let mut cmd = NvmeSqEntry::ZERO;
        cmd.cdw0 = NVME_ADMIN_OP_CREATE_IO_CQ;
        cmd.prp1 = cq_phys;
        cmd.cdw10 = (qsize_minus_1 << 16) | (qid as u32);
        cmd.cdw11 = ((iv as u32) << 16) | if ien { 0x03 } else { 0x01 };
        self.submit_admin_sync(cmd).map(|_| ())
    }

    /// Sends NVMe Admin `Create I/O Submission Queue` (`opcode = 0x01`).
    pub fn create_io_sq(
        &mut self,
        qid: u16,
        depth: u16,
        sq_phys: u64,
        cqid: u16,
    ) -> Result<(), &'static str> {
        let qsize_minus_1 = depth.max(2).saturating_sub(1) as u32;
        let mut cmd = NvmeSqEntry::ZERO;
        cmd.cdw0 = NVME_ADMIN_OP_CREATE_IO_SQ;
        cmd.prp1 = sq_phys;
        cmd.cdw10 = (qsize_minus_1 << 16) | (qid as u32);
        cmd.cdw11 = ((cqid as u32) << 16) | 0x01;
        self.submit_admin_sync(cmd).map(|_| ())
    }

    unsafe fn wait_cqe(
        &self,
        cq_virt: *const NvmeCqEntry,
        cq_head: &mut u16,
        cq_phase: &mut u16,
        qid: u16,
        depth: u16,
    ) -> Result<u32, &'static str> {
        let qdepth = depth.max(2);
        // Fast check + bounded initial window before sleeping on hardware MSI-X / LAPIC interrupt
        for spin in 0..2_000_000u32 {
            let cqe = unsafe { core::ptr::read_volatile(cq_virt.add(*cq_head as usize)) };
            let phase = ((cqe.cid_status >> 16) & 1) as u16;
            if phase == *cq_phase {
                let status = (cqe.cid_status >> 17) & 0x7FFF;
                *cq_head = (*cq_head + 1) % qdepth;
                if *cq_head == 0 {
                    *cq_phase ^= 1;
                }
                unsafe { self.ring_cq_doorbell(qid, *cq_head) };
                if status != 0 {
                    return Err(if qid == 0 {
                        "NVMe admin command failed"
                    } else {
                        "NVMe I/O command error"
                    });
                }
                return Ok(cqe.dw0);
            }

            if spin >= 64
                && NVME_IRQ_ARMED.load(Ordering::Acquire)
                && crate::arch::apic::apic_is_initialized()
                && !crate::arch::cpu::interrupts_enabled()
            {
                unsafe { crate::arch::cpu::halt_until_irq() };
                if spin >= 4096 {
                    break;
                }
            } else {
                core::hint::spin_loop();
            }
        }
        Err(if qid == 0 {
            "NVMe admin completion timeout"
        } else {
            "NVMe I/O completion timeout"
        })
    }

    fn submit_admin_sync(&mut self, mut cmd: NvmeSqEntry) -> Result<u32, &'static str> {
        while self
            .admin_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        cmd.cdw0 = (cmd.cdw0 & 0xFFFF) | ((cid as u32) << 16);

        let hhdm = hhdm_offset();
        let sq_virt = (hhdm + self.admin_sq_phys) as *mut NvmeSqEntry;
        let cq_virt = (hhdm + self.admin_cq_phys) as *const NvmeCqEntry;

        let mut head = self.admin_cq_head;
        let mut phase = self.admin_cq_phase;
        let res = unsafe {
            core::ptr::write_volatile(sq_virt.add(self.admin_sq_tail as usize), cmd);
            fence(Ordering::Release);
            self.admin_sq_tail = (self.admin_sq_tail + 1) % QUEUE_DEPTH;
            self.ring_sq_doorbell(0, self.admin_sq_tail);
            self.wait_cqe(cq_virt, &mut head, &mut phase, 0, QUEUE_DEPTH)
        };
        self.admin_cq_head = head;
        self.admin_cq_phase = phase;
        self.admin_lock.store(false, Ordering::Release);
        res
    }

    /// Submits an NVMe I/O read/write directly on the dedicated per-core queue pair `q_idx`.
    fn submit_io_on_queue(
        &self,
        q_idx: usize,
        opcode: u32,
        nsid: u32,
        lba: u64,
        sector_count_minus_1: u16,
        prp1_phys: u64,
    ) -> Result<(), &'static str> {
        if !self.ready {
            return Err("NVMe controller not ready");
        }
        let qcount = NVME_QUEUE_COUNT.load(Ordering::Acquire) as usize;
        if qcount == 0 {
            return Err("NVMe I/O queues not initialized");
        }
        let idx = if q_idx < qcount { q_idx } else { 0 };
        unsafe {
            let qp = &mut (*core::ptr::addr_of_mut!(NVME_QUEUE_PAIRS))[idx];
            if !qp.active || qp.sq_phys == 0 || qp.cq_phys == 0 {
                return Err("NVMe queue pair inactive");
            }
            while qp
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }

            let cid = qp.next_cid;
            qp.next_cid = qp.next_cid.wrapping_add(1).max(1);

            let mut cmd = NvmeSqEntry::ZERO;
            cmd.cdw0 = (opcode & 0xFF) | ((cid as u32) << 16);
            cmd.nsid = nsid;
            cmd.prp1 = prp1_phys;
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = sector_count_minus_1 as u32;

            let hhdm = hhdm_offset();
            let sq_virt = (hhdm + qp.sq_phys) as *mut NvmeSqEntry;
            let cq_virt = (hhdm + qp.cq_phys) as *const NvmeCqEntry;
            let depth = qp.depth.max(2);
            let qid = qp.qid;

            let mut head = qp.cq_head;
            let mut phase = qp.cq_phase;
            core::ptr::write_volatile(sq_virt.add(qp.sq_tail as usize), cmd);
            fence(Ordering::Release);
            qp.sq_tail = (qp.sq_tail + 1) % depth;
            self.ring_sq_doorbell(qid, qp.sq_tail);
            let res = self.wait_cqe(cq_virt, &mut head, &mut phase, qid, depth);
            qp.cq_head = head;
            qp.cq_phase = phase;
            qp.lock.store(false, Ordering::Release);
            res.map(|_| ())
        }
    }

    /// Encodes a list of 4 KiB-aligned physical frames into NVMe `(prp1, prp2)`.
    /// Uses `prp_list_phys` (4 KiB aligned) with a `Release` fence when `frames.len() >= 3`.
    pub unsafe fn build_prp_pair_or_list(
        prp_list_phys: u64,
        frames: &[u64],
    ) -> Result<(u64, u64), &'static str> {
        if frames.is_empty() {
            return Err("Empty PRP frame list");
        }
        if frames.len() == 1 {
            return Ok((frames[0], 0));
        }
        if frames.len() == 2 {
            return Ok((frames[0], frames[1]));
        }
        if prp_list_phys == 0 {
            return Err("PRP list DMA page unavailable");
        }
        let tail_len = frames.len() - 1;
        if tail_len > NVME_MAX_PRP_LIST_ENTRIES {
            return Err("PRP list exceeds 4 KiB capacity");
        }
        let list_virt = (hhdm_offset() + prp_list_phys) as *mut u64;
        for idx in 0..tail_len {
            unsafe {
                core::ptr::write_volatile(list_virt.add(idx), frames[idx + 1]);
            }
        }
        fence(Ordering::Release);
        Ok((frames[0], prp_list_phys))
    }

    /// Encodes physical frames into a hardware NVMe SGL descriptor (`Data Block` or `Last Segment`).
    pub unsafe fn build_sgl_descriptor(
        sgl_list_phys: u64,
        frames: &[u64],
        byte_len: usize,
    ) -> Result<NvmeSglDesc, &'static str> {
        if frames.is_empty() || byte_len == 0 {
            return Err("Empty SGL frame list");
        }
        if frames.len() == 1 {
            return Ok(NvmeSglDesc::data_block(frames[0], byte_len as u32));
        }
        if sgl_list_phys == 0 {
            return Err("SGL list DMA page unavailable");
        }
        if frames.len() > NVME_MAX_SGL_LIST_ENTRIES {
            return Err("SGL list exceeds 4 KiB capacity");
        }
        let list_virt = (hhdm_offset() + sgl_list_phys) as *mut NvmeSglDesc;
        let mut remaining = byte_len;
        for (idx, &phys) in frames.iter().enumerate() {
            let seg_len = remaining.min(4096) as u32;
            unsafe {
                core::ptr::write_volatile(list_virt.add(idx), NvmeSglDesc::data_block(phys, seg_len));
            }
            remaining = remaining.saturating_sub(seg_len as usize);
        }
        fence(Ordering::Release);
        Ok(NvmeSglDesc::last_segment(sgl_list_phys, frames.len()))
    }

    /// Submits a zero-copy multi-page scatter-gather NVMe I/O transfer directly referencing
    /// physical DMA frames (no intermediate bounce/scratch buffer copies).
    pub fn submit_sg_on_queue(
        &self,
        q_idx: usize,
        opcode: u32,
        nsid: u32,
        lba: u64,
        sector_count_minus_1: u16,
        frames: &[u64],
        byte_len: usize,
        prefer_sgl: bool,
    ) -> Result<(), &'static str> {
        if !self.ready {
            return Err("NVMe controller not ready");
        }
        let qcount = NVME_QUEUE_COUNT.load(Ordering::Acquire) as usize;
        if qcount == 0 {
            return Err("NVMe I/O queues not initialized");
        }
        let idx = if q_idx < qcount { q_idx } else { 0 };
        unsafe {
            let qp = &mut (*core::ptr::addr_of_mut!(NVME_QUEUE_PAIRS))[idx];
            if !qp.active || qp.sq_phys == 0 || qp.cq_phys == 0 {
                return Err("NVMe queue pair inactive");
            }
            while qp
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }

            let cid = qp.next_cid;
            qp.next_cid = qp.next_cid.wrapping_add(1).max(1);

            let mut cmd = NvmeSqEntry::ZERO;
            let use_sgl = prefer_sgl && self.sgl_supported && qp.sgl_list_phys != 0;
            if use_sgl {
                let sgl = match Self::build_sgl_descriptor(qp.sgl_list_phys, frames, byte_len) {
                    Ok(d) => d,
                    Err(e) => {
                        qp.lock.store(false, Ordering::Release);
                        return Err(e);
                    }
                };
                cmd.cdw0 = (opcode & 0xFF) | NVME_CMD_PSDT_SGL_MPTR | ((cid as u32) << 16);
                cmd.prp1 = sgl.addr;
                cmd.prp2 = (sgl.length as u64) | ((sgl.sgl_id as u64) << 56);
            } else {
                let (prp1, prp2) = match Self::build_prp_pair_or_list(qp.prp_list_phys, frames) {
                    Ok(pair) => pair,
                    Err(e) => {
                        qp.lock.store(false, Ordering::Release);
                        return Err(e);
                    }
                };
                cmd.cdw0 = (opcode & 0xFF) | NVME_CMD_PSDT_PRP | ((cid as u32) << 16);
                cmd.prp1 = prp1;
                cmd.prp2 = prp2;
            }
            cmd.nsid = nsid;
            cmd.cdw10 = lba as u32;
            cmd.cdw11 = (lba >> 32) as u32;
            cmd.cdw12 = sector_count_minus_1 as u32;

            let hhdm = hhdm_offset();
            let sq_virt = (hhdm + qp.sq_phys) as *mut NvmeSqEntry;
            let cq_virt = (hhdm + qp.cq_phys) as *const NvmeCqEntry;
            let depth = qp.depth.max(2);
            let qid = qp.qid;

            let mut head = qp.cq_head;
            let mut phase = qp.cq_phase;
            core::ptr::write_volatile(sq_virt.add(qp.sq_tail as usize), cmd);
            fence(Ordering::Release);
            qp.sq_tail = (qp.sq_tail + 1) % depth;
            self.ring_sq_doorbell(qid, qp.sq_tail);
            let res = self.wait_cqe(cq_virt, &mut head, &mut phase, qid, depth);
            qp.cq_head = head;
            qp.cq_phase = phase;
            qp.lock.store(false, Ordering::Release);
            if res.is_ok() {
                NVME_ZERO_COPY_IOS.fetch_add(1, Ordering::Relaxed);
            }
            res.map(|_| ())
        }
    }

    pub fn read_lba_dma(&mut self, nsid: u32, lba: u64, sector_count_minus_1: u16, prp1_phys: u64) -> Result<(), &'static str> {
        let q_idx = queue_index_for_core(crate::arch::smp::current_cpu_id());
        self.submit_io_on_queue(q_idx, 0x02, nsid, lba, sector_count_minus_1, prp1_phys)
    }

    pub fn write_lba_dma(&mut self, nsid: u32, lba: u64, sector_count_minus_1: u16, prp1_phys: u64) -> Result<(), &'static str> {
        let q_idx = queue_index_for_core(crate::arch::smp::current_cpu_id());
        self.submit_io_on_queue(q_idx, 0x01, nsid, lba, sector_count_minus_1, prp1_phys)
    }
}

/// Returns `true` if the bound NVMe controller advertises hardware SGL support.
#[inline(always)]
pub fn nvme_sgl_supported() -> bool {
    NVME_SGL_ACTIVE.load(Ordering::Acquire)
}

/// Returns total zero-copy multi-page PRP/SGL NVMe I/O completions.
#[inline(always)]
pub fn nvme_zero_copy_io_count() -> u64 {
    NVME_ZERO_COPY_IOS.load(Ordering::Relaxed)
}

/// Performs a zero-copy multi-page NVMe READ directly into a Ring-3 `AbGrantForge` grant buffer
/// using hardware PRP1+PRP2/PRP-List (or SGL when supported) with zero bounce copies.
pub fn read_grant_zero_copy(
    grant_id: u64,
    owner_domain: u64,
    lba: u64,
    sector_count: u16,
) -> Result<usize, &'static str> {
    let mut frames = [0u64; abanto_abi::grant::GRANT_MAX_PAGES_4K];
    let (page_count, byte_len, is_2m) =
        crate::proc::grant_owner_frames(grant_id, owner_domain, &mut frames)
            .ok_or("Invalid or unauthorized grant")?;
    if is_2m || page_count == 0 {
        return Err("Zero-copy NVMe grant requires 4 KiB pages");
    }
    unsafe {
        let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NVME)).as_ref() else {
            return Err("No NVMe controller bound");
        };
        let req_bytes = (sector_count.max(1) as usize).saturating_mul(ctrl.sector_bytes);
        let xfer_bytes = req_bytes.min(byte_len as usize).min(page_count * 4096);
        let xfer_sectors = (xfer_bytes / ctrl.sector_bytes).max(1) as u16;
        let used_pages = ((xfer_bytes + 4095) / 4096).min(page_count);
        let q_idx = queue_index_for_core(crate::arch::smp::current_cpu_id());
        ctrl.submit_sg_on_queue(
            q_idx,
            0x02,
            1,
            lba,
            xfer_sectors.saturating_sub(1),
            &frames[..used_pages],
            xfer_bytes,
            ctrl.sgl_supported,
        )?;
        Ok(xfer_bytes)
    }
}

/// Performs a zero-copy multi-page NVMe WRITE directly from a Ring-3 `AbGrantForge` grant buffer
/// using hardware PRP1+PRP2/PRP-List (or SGL when supported) with zero bounce copies.
pub fn write_grant_zero_copy(
    grant_id: u64,
    owner_domain: u64,
    lba: u64,
    sector_count: u16,
) -> Result<usize, &'static str> {
    let mut frames = [0u64; abanto_abi::grant::GRANT_MAX_PAGES_4K];
    let (page_count, byte_len, is_2m) =
        crate::proc::grant_owner_frames(grant_id, owner_domain, &mut frames)
            .ok_or("Invalid or unauthorized grant")?;
    if is_2m || page_count == 0 {
        return Err("Zero-copy NVMe grant requires 4 KiB pages");
    }
    unsafe {
        let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NVME)).as_ref() else {
            return Err("No NVMe controller bound");
        };
        let req_bytes = (sector_count.max(1) as usize).saturating_mul(ctrl.sector_bytes);
        let xfer_bytes = req_bytes.min(byte_len as usize).min(page_count * 4096);
        let xfer_sectors = (xfer_bytes / ctrl.sector_bytes).max(1) as u16;
        let used_pages = ((xfer_bytes + 4095) / 4096).min(page_count);
        let q_idx = queue_index_for_core(crate::arch::smp::current_cpu_id());
        ctrl.submit_sg_on_queue(
            q_idx,
            0x01,
            1,
            lba,
            xfer_sectors.saturating_sub(1),
            &frames[..used_pages],
            xfer_bytes,
            ctrl.sgl_supported,
        )?;
        Ok(xfer_bytes)
    }
}

#[derive(Copy, Clone)]
pub struct CustomBlockDevice {
    pub read_lba: abanto_abi::module_lifecycle::BlockReadLbaFn,
    pub write_lba: abanto_abi::module_lifecycle::BlockWriteLbaFn,
    pub sector_count: u64,
    pub driver_pml4_phys: u64,
}

static mut CUSTOM_BLOCK_DEVICE: Option<CustomBlockDevice> = None;

pub fn register_custom_block_device(
    read_lba: abanto_abi::module_lifecycle::BlockReadLbaFn,
    write_lba: abanto_abi::module_lifecycle::BlockWriteLbaFn,
    sector_count: u64,
    driver_pml4_phys: u64,
) {
    unsafe {
        CUSTOM_BLOCK_DEVICE = Some(CustomBlockDevice {
            read_lba,
            write_lba,
            sector_count,
            driver_pml4_phys,
        });
    }
}

pub fn has_custom_block_device() -> bool {
    unsafe { CUSTOM_BLOCK_DEVICE.is_some() }
}

#[inline]
unsafe fn save_flags_cli() -> u64 {
    let rflags: u64;
    unsafe {
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rflags, options(nomem, preserves_flags));
    }
    rflags
}

#[inline]
unsafe fn restore_flags(rflags: u64) {
    if (rflags & 0x200) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

#[inline]
unsafe fn write_cr3(pml4_phys: u64) {
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        core::arch::asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
unsafe fn outw(port: u16, value: u16) {
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn io_wait() {
    unsafe {
        outb(0x80, 0);
    }
}

pub unsafe fn fallback_ata_pio_read(lba: u64, count: u16, dst: *mut u8) -> i32 {
    let cnt = count as u64;
    unsafe {
        for i in 0..cnt {
            let cur_lba = lba + i;
            let cur_buf = dst.add((i as usize) * 512);
            let mut timeout = 200_000;
            while (inb(0x1F7) & 0x80) != 0 {
                timeout -= 1;
                if timeout == 0 {
                    return -1;
                }
            }
            outb(0x1F6, 0xE0 | (((cur_lba >> 24) & 0x0F) as u8));
            io_wait();
            outb(0x1F2, 1);
            outb(0x1F3, (cur_lba & 0xFF) as u8);
            outb(0x1F4, ((cur_lba >> 8) & 0xFF) as u8);
            outb(0x1F5, ((cur_lba >> 16) & 0xFF) as u8);
            outb(0x1F7, 0x20);

            timeout = 200_000;
            loop {
                let status = inb(0x1F7);
                if (status & 0x01) != 0 {
                    return -2;
                }
                if (status & 0x80) == 0 && (status & 0x08) != 0 {
                    break;
                }
                timeout -= 1;
                if timeout == 0 {
                    return -3;
                }
            }

            let p16 = cur_buf as *mut u16;
            for j in 0..256 {
                let w = inw(0x1F0);
                core::ptr::write(p16.add(j), w);
            }
        }
    }
    0
}

pub unsafe fn fallback_ata_pio_write(lba: u64, count: u16, src: *const u8) -> i32 {
    let cnt = count as u64;
    unsafe {
        for i in 0..cnt {
            let cur_lba = lba + i;
            let cur_buf = src.add((i as usize) * 512);
            let mut timeout = 200_000;
            while (inb(0x1F7) & 0x80) != 0 {
                timeout -= 1;
                if timeout == 0 {
                    return -1;
                }
            }
            outb(0x1F6, 0xE0 | (((cur_lba >> 24) & 0x0F) as u8));
            io_wait();
            outb(0x1F2, 1);
            outb(0x1F3, (cur_lba & 0xFF) as u8);
            outb(0x1F4, ((cur_lba >> 8) & 0xFF) as u8);
            outb(0x1F5, ((cur_lba >> 16) & 0xFF) as u8);
            outb(0x1F7, 0x30);

            timeout = 200_000;
            loop {
                let status = inb(0x1F7);
                if (status & 0x01) != 0 {
                    return -2;
                }
                if (status & 0x80) == 0 && (status & 0x08) != 0 {
                    break;
                }
                timeout -= 1;
                if timeout == 0 {
                    return -3;
                }
            }

            let p16 = cur_buf as *const u16;
            for j in 0..256 {
                let w = core::ptr::read(p16.add(j));
                outw(0x1F0, w);
            }
            outb(0x1F7, 0xE7);
        }
    }
    0
}

pub fn register_primary_nvme(ctrl: NvmeController) {
    unsafe {
        PRIMARY_NVME = Some(ctrl);
    }
}

pub fn read_primary_sectors(lba: u64, sector_count: u16, dst_virt: *mut u8, max_bytes: usize) -> Result<usize, &'static str> {
    unsafe {
        if let Some(dev) = CUSTOM_BLOCK_DEVICE {
            let count = sector_count.clamp(1, 8);
            let bytes_to_copy = ((count as usize) * 512).min(max_bytes);
            let flags = save_flags_cli();
            let saved_cr3 = crate::mm::paging::read_cr3();
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(dev.driver_pml4_phys);
            }
            let rc = (dev.read_lba)(lba, count, dst_virt);
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(saved_cr3);
            }
            restore_flags(flags);
            if rc == 0 {
                return Ok(bytes_to_copy);
            } else {
                return Err("Custom block device read error");
            }
        }
        if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_NVME)).as_mut() {
            let dma_phys = alloc_frame().ok_or("OOM DMA frame")?;
            let max_sectors_in_4k = (4096 / ctrl.sector_bytes).max(1) as u16;
            let count = sector_count.clamp(1, max_sectors_in_4k);
            ctrl.read_lba_dma(1, lba, count - 1, dma_phys)?;
            let bytes_to_copy = ((count as usize) * ctrl.sector_bytes).min(max_bytes).min(4096);
            let src = (hhdm_offset() + dma_phys) as *const u8;
            core::ptr::copy_nonoverlapping(src, dst_virt, bytes_to_copy);
            return Ok(bytes_to_copy);
        }
        let count = sector_count.clamp(1, 8);
        let bytes_to_copy = ((count as usize) * 512).min(max_bytes);
        if fallback_ata_pio_read(lba, count, dst_virt) == 0 {
            return Ok(bytes_to_copy);
        }
        Err("No NVMe or storage controller bound")
    }
}

pub fn write_primary_sectors(lba: u64, sector_count: u16, src_virt: *const u8, src_bytes: usize) -> Result<usize, &'static str> {
    unsafe {
        if let Some(dev) = CUSTOM_BLOCK_DEVICE {
            let count = sector_count.clamp(1, 8);
            let bytes_to_write = ((count as usize) * 512).min(src_bytes);
            let flags = save_flags_cli();
            let saved_cr3 = crate::mm::paging::read_cr3();
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(dev.driver_pml4_phys);
            }
            let rc = (dev.write_lba)(lba, count, src_virt);
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(saved_cr3);
            }
            restore_flags(flags);
            if rc == 0 {
                return Ok(bytes_to_write);
            } else {
                return Err("Custom block device write error");
            }
        }
        if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_NVME)).as_mut() {
            let dma_phys = alloc_frame().ok_or("OOM DMA frame")?;
            let max_sectors_in_4k = (4096 / ctrl.sector_bytes).max(1) as u16;
            let count = sector_count.clamp(1, max_sectors_in_4k);
            let bytes_to_write = ((count as usize) * ctrl.sector_bytes).min(4096);
            let copy_len = src_bytes.min(bytes_to_write);
            let dma_virt = (hhdm_offset() + dma_phys) as *mut u8;
            core::ptr::write_bytes(dma_virt, 0, 4096);
            core::ptr::copy_nonoverlapping(src_virt, dma_virt, copy_len);
            ctrl.write_lba_dma(1, lba, count - 1, dma_phys)?;
            return Ok(bytes_to_write);
        }
        let count = sector_count.clamp(1, 8);
        let bytes_to_write = ((count as usize) * 512).min(src_bytes);
        if fallback_ata_pio_write(lba, count, src_virt) == 0 {
            return Ok(bytes_to_write);
        }
        Err("No NVMe or storage controller bound")
    }
}

/// Scans the primary block device's GPT partition table (LBA 1 header + entries)
/// for the first non-empty, non-EFI-System-Partition data partition, returning
/// `(first_lba, sector_count)`. Filesystem magic validation is strictly delegated
/// to the active Ring-3 storage/FS `.adm` driver sandbox.
pub fn detect_primary_data_gpt_partition() -> Option<(u64, u64)> {
    /// EFI System Partition type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, mixed-endian).
    const ESP_TYPE_GUID: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
        0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
    ];
    let mut hdr = [0u8; 512];
    if read_primary_sectors(1, 1, hdr.as_mut_ptr(), 512).is_err() {
        return None;
    }
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let entries_lba = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], hdr[79],
    ]);
    let num_entries = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    if entry_size < 128 || entry_size > 512 || num_entries == 0 {
        return None;
    }
    let max_entries = num_entries.min(128);
    let entries_per_sector = 512 / entry_size;
    let mut sector = [0u8; 512];
    let mut cached_lba = u64::MAX;

    for idx in 0..max_entries {
        let lba = entries_lba + (idx / entries_per_sector) as u64;
        if lba != cached_lba {
            if read_primary_sectors(lba, 1, sector.as_mut_ptr(), 512).is_err() {
                return None;
            }
            cached_lba = lba;
        }
        let off = (idx % entries_per_sector) * entry_size;
        let ent = &sector[off..off + entry_size];
        // Skip unused entries (zero type GUID)
        if ent[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        // Skip EFI System Partition so Ring-3 FS drivers bind to the raw data volume
        if ent[0..16] == ESP_TYPE_GUID {
            continue;
        }
        let first_lba = u64::from_le_bytes([
            ent[32], ent[33], ent[34], ent[35], ent[36], ent[37], ent[38], ent[39],
        ]);
        let last_lba = u64::from_le_bytes([
            ent[40], ent[41], ent[42], ent[43], ent[44], ent[45], ent[46], ent[47],
        ]);
        if last_lba > first_lba {
            return Some((first_lba, last_lba - first_lba + 1));
        }
    }
    None
}

