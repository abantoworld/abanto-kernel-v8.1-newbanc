//! IOMMU DMA Isolation (`crates/abanto-kernel/src/hw/iommu.rs`)
//!
//! Parses ACPI `DMAR` (Intel VT-d) and `IVRS` (AMD-Vi) tables, configures
//! domain-bound DMA translation tables when hardware IOMMU units are present,
//! and enforces strict CHERI / physical-frame DMA bounds validation in Ring-0
//! (`SoftwareCheriDma` mode) when running on QEMU TCG without a hardware IOMMU.
//!
//! Strictly `#![no_std]` and zero-heap.

use crate::hw::acpi::{AcpiDiscovery, AcpiSdtHeader};
use crate::mm::frame::{alloc_contiguous_frames_numa, alloc_frame_numa, hhdm_offset};
use crate::mm::paging::{
    is_2m_aligned, AddressSpace, FLAG_CACHE_DISABLE, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_WRITABLE,
    HUGE_PAGE_2M,
};
use abanto_abi::PAGE_SIZE_4K;
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{fence, AtomicBool, Ordering};

pub const MAX_IOMMU_UNITS: usize = 4;
pub const MAX_DMA_DOMAINS: usize = 32;
pub const MAX_DMA_REGIONS: usize = 64;
pub const MAX_VTD_BUSES: usize = 256;

const DMAR_TYPE_DRHD: u16 = 0;
const IVRS_TYPE_IVHD_10: u8 = 0x10;
const IVRS_TYPE_IVHD_11: u8 = 0x11;
const IVRS_TYPE_IVHD_40: u8 = 0x40;

// Intel VT-d register offsets
const VTD_REG_VER: u64 = 0x000;
const VTD_REG_CAP: u64 = 0x008;
const VTD_REG_ECAP: u64 = 0x010;
const VTD_REG_GCMD: u64 = 0x018;
const VTD_REG_GSTS: u64 = 0x01C;
const VTD_REG_RTADDR: u64 = 0x020;
const VTD_REG_CCMD: u64 = 0x028;

const VTD_GCMD_TE: u32 = 1 << 31;
const VTD_GCMD_SRTP: u32 = 1 << 30;
const VTD_GCMD_WBF: u32 = 1 << 27;
const VTD_GSTS_TES: u32 = 1 << 31;
const VTD_GSTS_RTPS: u32 = 1 << 30;
const VTD_CAP_RWBF: u64 = 1 << 4;
const VTD_CAP_SAGAW_48BIT: u64 = 1 << 10; // Bit 2 of SAGAW[12:8] -> 4-level 48-bit paging

const VTD_CCMD_ICC: u64 = 1 << 63;
const VTD_CCMD_CIRG_GLOBAL: u64 = 0b01 << 61;
const VTD_IOTLB_IVT: u64 = 1 << 63;
const VTD_IOTLB_IIRG_GLOBAL: u64 = 0b01 << 60;
const VTD_IOTLB_DR: u64 = 1 << 49;
const VTD_IOTLB_DW: u64 = 1 << 48;

// Intel VT-d Second-Level Page Table (SLPT) flags — strictly no CPU bit-63 NX.
pub const VTD_PTE_READ: u64 = 1 << 0;
pub const VTD_PTE_WRITE: u64 = 1 << 1;
pub const VTD_PTE_SUPERPAGE: u64 = 1 << 7;
pub const VTD_AW_48BIT: u64 = 0b010;
const VTD_ROOT_PRESENT: u64 = 1 << 0;
const VTD_CTX_PRESENT: u64 = 1 << 0;
const VTD_CTX_TT_UNTRANSLATED: u64 = 0b00 << 2;

// AMD-Vi register offsets (3-page MMIO aperture covering 0x0000..0x3000)
const AMDVI_REG_DEVTAB_BASE: u64 = 0x000;
const AMDVI_REG_CMD_BUF_BASE: u64 = 0x008;
const AMDVI_REG_EVT_LOG_BASE: u64 = 0x010;
const AMDVI_REG_CTRL: u64 = 0x018;
const AMDVI_REG_CAP_EXT: u64 = 0x030;
const AMDVI_REG_CMD_HEAD: u64 = 0x2000;
const AMDVI_REG_CMD_TAIL: u64 = 0x2008;
const AMDVI_REG_EVT_HEAD: u64 = 0x2010;
const AMDVI_REG_EVT_TAIL: u64 = 0x2018;

const AMDVI_CTRL_IOMMU_EN: u64 = 1 << 0;
const AMDVI_CTRL_EVT_LOG_EN: u64 = 1 << 2;
const AMDVI_CTRL_CMD_BUF_EN: u64 = 1 << 12;
const AMDVI_BUF_LEN_4K_256: u64 = 0x8 << 56; // 2^8 = 256 * 16B entries = 4 KiB
const AMDVI_CMD_RING_MASK: u64 = 0xFF0; // 4 KiB ring (16-byte aligned slots)

// AMD-Vi Device Table Entry (DTE) flags (256-bit / 32B entry)
pub const AMDVI_DTE_V: u64 = 1 << 0;
pub const AMDVI_DTE_TV: u64 = 1 << 1;
pub const AMDVI_DTE_MODE_4: u64 = 4 << 9;
pub const AMDVI_DTE_IR: u64 = 1 << 61;
pub const AMDVI_DTE_IW: u64 = 1 << 62;

// AMD-Vi 4-level I/O Page Table Entry (PTE) flags
const AMDVI_PTE_PR: u64 = 1 << 0;
const AMDVI_PTE_NEXT_LVL_MASK: u64 = 0x7 << 9;
const AMDVI_PTE_IR: u64 = 1 << 61;
const AMDVI_PTE_IW: u64 = 1 << 62;
const AMDVI_PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

// AMD-Vi Command Buffer opcodes (placed in dword 1 bits 31:28)
pub const AMDVI_CMD_INVALIDATE_DEVTAB_ALL: u32 = 0x01 << 28;
pub const AMDVI_CMD_INVALIDATE_IOMMU_ALL: u32 = 0x08 << 28;

const IOMMU_POLL_LIMIT: usize = 100_000;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum IommuKind {
    NoneSoftwareCheri,
    IntelVtd,
    AmdVi,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IommuUnit {
    pub active: bool,
    pub kind: IommuKind,
    pub segment: u16,
    pub flags: u8,
    pub addr_width: u8,
    pub mmio_phys: u64,
    pub root_table_phys: u64,
    pub cmd_buf_phys: u64,
    pub event_log_phys: u64,
    pub devtab_entries: u16,
    pub hw_enabled: bool,
    pub version_or_info: u32,
    pub cap_reg: u64,
    pub ecap_reg: u64,
    pub ctx_tables_phys: [u64; MAX_VTD_BUSES],
}

impl IommuUnit {
    pub const EMPTY: Self = Self {
        active: false,
        kind: IommuKind::NoneSoftwareCheri,
        segment: 0,
        flags: 0,
        addr_width: 0,
        mmio_phys: 0,
        root_table_phys: 0,
        cmd_buf_phys: 0,
        event_log_phys: 0,
        devtab_entries: 0,
        hw_enabled: false,
        version_or_info: 0,
        cap_reg: 0,
        ecap_reg: 0,
        ctx_tables_phys: [0u64; MAX_VTD_BUSES],
    };
}

#[derive(Copy, Clone, Debug)]
pub struct IommuStatus {
    pub kind: IommuKind,
    pub hw_units: usize,
    pub translation_active: bool,
    pub cheri_bounds_active: bool,
    pub dmar_phys: u64,
    pub ivrs_phys: u64,
    pub host_addr_width: u8,
    pub primary_mmio_phys: u64,
    pub bound_bdfs: u32,
}

impl IommuStatus {
    pub const INITIAL: Self = Self {
        kind: IommuKind::NoneSoftwareCheri,
        hw_units: 0,
        translation_active: false,
        cheri_bounds_active: true,
        dmar_phys: 0,
        ivrs_phys: 0,
        host_addr_width: 48,
        primary_mmio_phys: 0,
        bound_bdfs: 0,
    };
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct DmarHeader {
    sdt: AcpiSdtHeader,
    host_addr_width: u8,
    flags: u8,
    reserved: [u8; 10],
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct DmarRemappingHeader {
    entry_type: u16,
    length: u16,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct DmarDrhd {
    header: DmarRemappingHeader,
    flags: u8,
    reserved: u8,
    segment: u16,
    reg_base_phys: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IvrsHeader {
    sdt: AcpiSdtHeader,
    iv_info: u32,
    reserved: [u8; 8],
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IvrsIvhdHeader {
    entry_type: u8,
    flags: u8,
    length: u16,
    device_id: u16,
    cap_offset: u16,
    iommu_base_phys: u64,
    pci_segment: u16,
    iommu_info: u16,
    feature_reporting: u32,
}

#[derive(Copy, Clone)]
struct DmaDomainBinding {
    active: bool,
    domain_id: u64,
    sl_pml4_phys: u64,
    mapped_bytes: u64,
    numa_node: u8,
}

impl DmaDomainBinding {
    const EMPTY: Self = Self {
        active: false,
        domain_id: 0,
        sl_pml4_phys: 0,
        mapped_bytes: 0,
        numa_node: 0,
    };
}

#[derive(Copy, Clone)]
struct DmaAuthorizedRegion {
    active: bool,
    domain_id: u64,
    phys_base: u64,
    byte_len: u64,
}

impl DmaAuthorizedRegion {
    const EMPTY: Self = Self {
        active: false,
        domain_id: 0,
        phys_base: 0,
        byte_len: 0,
    };
}

struct IommuState {
    status: IommuStatus,
    units: [IommuUnit; MAX_IOMMU_UNITS],
    domains: [DmaDomainBinding; MAX_DMA_DOMAINS],
    regions: [DmaAuthorizedRegion; MAX_DMA_REGIONS],
    rejected_count: u64,
}

impl IommuState {
    const fn new() -> Self {
        Self {
            status: IommuStatus::INITIAL,
            units: [IommuUnit::EMPTY; MAX_IOMMU_UNITS],
            domains: [DmaDomainBinding::EMPTY; MAX_DMA_DOMAINS],
            regions: [DmaAuthorizedRegion::EMPTY; MAX_DMA_REGIONS],
            rejected_count: 0,
        }
    }
}

struct IommuCell {
    lock: AtomicBool,
    inner: UnsafeCell<IommuState>,
}

// SAFETY: Synchronized exclusively via AtomicBool spinlock in `with_lock`.
unsafe impl Sync for IommuCell {}

impl IommuCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(IommuState::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut IommuState) -> R) -> R {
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

static IOMMU: IommuCell = IommuCell::new();

#[inline]
fn ensure_mmio_mapped_pages(phys: u64, pages: usize) -> Option<u64> {
    if phys == 0 || (phys & 0xFFF) != 0 || pages == 0 {
        return None;
    }
    let hhdm = hhdm_offset();
    let kspace = AddressSpace::kernel_active();
    for p in 0..pages {
        let p_addr = phys.saturating_add((p * PAGE_SIZE_4K) as u64);
        let v_addr = hhdm.saturating_add(p_addr);
        if kspace.translate(v_addr).is_none()
            && kspace
                .map_4k(
                    v_addr,
                    p_addr,
                    FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
                )
                .is_err()
        {
            return None;
        }
    }
    Some(hhdm.saturating_add(phys))
}

#[inline]
fn ensure_mmio_mapped(phys: u64) -> Option<u64> {
    ensure_mmio_mapped_pages(phys, 1)
}

#[inline]
fn vtd_iotlb_reg_offset(ecap: u64) -> u64 {
    let iro = ((ecap >> 8) & 0x3FF) * 16;
    iro.saturating_add(0x08)
}

#[inline]
pub const fn encode_vtd_root_entry(ctx_table_phys: u64) -> (u64, u64) {
    ((ctx_table_phys & !0xFFF) | VTD_ROOT_PRESENT, 0)
}

#[inline]
pub const fn encode_vtd_ctx_entry(sl_pml4_phys: u64, domain_id: u16) -> (u64, u64) {
    let lo = (sl_pml4_phys & !0xFFF) | VTD_CTX_TT_UNTRANSLATED | VTD_CTX_PRESENT;
    let hi = ((domain_id as u64) << 8) | VTD_AW_48BIT;
    (lo, hi)
}

#[inline]
pub const fn encode_amdvi_dte(host_pt_phys: u64, domain_id: u16) -> [u64; 4] {
    let dw0 = AMDVI_DTE_V
        | AMDVI_DTE_TV
        | AMDVI_DTE_MODE_4
        | (host_pt_phys & AMDVI_PHYS_MASK)
        | AMDVI_DTE_IR
        | AMDVI_DTE_IW;
    [dw0, domain_id as u64, 0, 0]
}

unsafe fn vtd_invalidate_context_and_iotlb(mmio_va: u64, ecap: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        fence(Ordering::Release);
        core::ptr::write_volatile(
            (mmio_va + VTD_REG_CCMD) as *mut u64,
            VTD_CCMD_ICC | VTD_CCMD_CIRG_GLOBAL,
        );
        let mut ccmd_ok = false;
        for _ in 0..IOMMU_POLL_LIMIT {
            if (core::ptr::read_volatile((mmio_va + VTD_REG_CCMD) as *const u64) & VTD_CCMD_ICC)
                == 0
            {
                ccmd_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        let iotlb_off = vtd_iotlb_reg_offset(ecap);
        if iotlb_off < PAGE_SIZE_4K as u64 - 8 {
            core::ptr::write_volatile(
                (mmio_va + iotlb_off) as *mut u64,
                VTD_IOTLB_IVT | VTD_IOTLB_IIRG_GLOBAL | VTD_IOTLB_DR | VTD_IOTLB_DW,
            );
            let mut iotlb_ok = false;
            for _ in 0..IOMMU_POLL_LIMIT {
                if (core::ptr::read_volatile((mmio_va + iotlb_off) as *const u64) & VTD_IOTLB_IVT)
                    == 0
                {
                    iotlb_ok = true;
                    break;
                }
                core::hint::spin_loop();
            }
            return ccmd_ok && iotlb_ok;
        }
        ccmd_ok
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mmio_va, ecap);
        false
    }
}

unsafe fn vtd_enable_translation(mmio_va: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let gsts = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
        // Preserve latched RTPS/TES bits without re-strobing one-shot SRTP/WBF commands.
        let preserve = gsts & VTD_GSTS_RTPS;
        core::ptr::write_volatile((mmio_va + VTD_REG_GCMD) as *mut u32, preserve | VTD_GCMD_TE);
        for _ in 0..IOMMU_POLL_LIMIT {
            let cur = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
            if (cur & VTD_GSTS_TES) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = mmio_va;
        false
    }
}

unsafe fn amdvi_submit_cmd(
    mmio_va: u64,
    cmd_buf_phys: u64,
    dw0: u32,
    dw1: u32,
    dw2: u32,
    dw3: u32,
) -> bool {
    if cmd_buf_phys == 0 {
        return false;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let tail = core::ptr::read_volatile((mmio_va + AMDVI_REG_CMD_TAIL) as *const u64)
            & AMDVI_CMD_RING_MASK;
        let slot_va = (hhdm_offset() + cmd_buf_phys + tail) as *mut u32;
        core::ptr::write_volatile(slot_va.add(0), dw0);
        core::ptr::write_volatile(slot_va.add(1), dw1);
        core::ptr::write_volatile(slot_va.add(2), dw2);
        core::ptr::write_volatile(slot_va.add(3), dw3);
        fence(Ordering::Release);
        let next_tail = (tail + 16) & AMDVI_CMD_RING_MASK;
        core::ptr::write_volatile((mmio_va + AMDVI_REG_CMD_TAIL) as *mut u64, next_tail);
        for _ in 0..IOMMU_POLL_LIMIT {
            let head = core::ptr::read_volatile((mmio_va + AMDVI_REG_CMD_HEAD) as *const u64)
                & AMDVI_CMD_RING_MASK;
            if head == next_tail {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mmio_va, cmd_buf_phys, dw0, dw1, dw2, dw3);
        false
    }
}

unsafe fn amdvi_invalidate_all(mmio_va: u64, cmd_buf_phys: u64) -> bool {
    let ok1 = unsafe {
        amdvi_submit_cmd(
            mmio_va,
            cmd_buf_phys,
            0,
            AMDVI_CMD_INVALIDATE_DEVTAB_ALL,
            0,
            0,
        )
    };
    let ok2 = unsafe {
        amdvi_submit_cmd(
            mmio_va,
            cmd_buf_phys,
            0,
            AMDVI_CMD_INVALIDATE_IOMMU_ALL,
            0,
            0,
        )
    };
    ok1 && ok2
}

fn setup_vtd_unit(unit: &mut IommuUnit) -> bool {
    let Some(mmio_va) = ensure_mmio_mapped(unit.mmio_phys) else {
        return false;
    };
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ver = core::ptr::read_volatile((mmio_va + VTD_REG_VER) as *const u32);
        let cap = core::ptr::read_volatile((mmio_va + VTD_REG_CAP) as *const u64);
        let ecap = core::ptr::read_volatile((mmio_va + VTD_REG_ECAP) as *const u64);
        unit.version_or_info = ver;
        unit.cap_reg = cap;
        unit.ecap_reg = ecap;
        if ver == 0xFFFF_FFFF || cap == 0 {
            return false;
        }
        // Require 4-level 48-bit second-level paging (`CAP.SAGAW` bit 2)
        if (cap & VTD_CAP_SAGAW_48BIT) == 0 {
            return false;
        }
        let Some(root_phys) = alloc_frame_numa(0) else {
            return false;
        };
        let hhdm = hhdm_offset();
        core::ptr::write_bytes((hhdm + root_phys) as *mut u8, 0, PAGE_SIZE_4K);
        unit.root_table_phys = root_phys;

        // Program Root Table Address (`RTADDR_REG`) and strobe `GCMD.SRTP`
        core::ptr::write_volatile((mmio_va + VTD_REG_RTADDR) as *mut u64, root_phys & !0xFFF);
        let gsts0 = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
        if (cap & VTD_CAP_RWBF) != 0 {
            core::ptr::write_volatile((mmio_va + VTD_REG_GCMD) as *mut u32, gsts0 | VTD_GCMD_WBF);
            for _ in 0..IOMMU_POLL_LIMIT {
                if (core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32)
                    & VTD_GCMD_WBF)
                    == 0
                {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        core::ptr::write_volatile(
            (mmio_va + VTD_REG_GCMD) as *mut u32,
            (gsts0 & VTD_GSTS_TES) | VTD_GCMD_SRTP,
        );
        let mut rtps_ok = false;
        for _ in 0..IOMMU_POLL_LIMIT {
            let gsts = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
            if (gsts & VTD_GSTS_RTPS) != 0 {
                rtps_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !rtps_ok {
            return false;
        }
        let _ = vtd_invalidate_context_and_iotlb(mmio_va, ecap);
        // Hardware translation `GCMD.TE` is asserted only after BDF Context & SLPT tables are bound.
        true
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = mmio_va;
        false
    }
}

fn setup_amdvi_unit(unit: &mut IommuUnit) -> bool {
    // Map 3 pages (12 KiB) so Command/Event Head & Tail registers at +0x2000..+0x2018 are reachable.
    let Some(mmio_va) = ensure_mmio_mapped_pages(unit.mmio_phys, 3) else {
        return false;
    };
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let cap = core::ptr::read_volatile((mmio_va + AMDVI_REG_CAP_EXT) as *const u64);
        unit.cap_reg = cap;
        if cap == u64::MAX {
            return false;
        }
        // Prefer 8 KiB Device Table (256 x 32B DTEs, covering bus 0 completely); fall back to 4 KiB (128 DTEs).
        let (devtab_phys, devtab_size_code, dte_count) =
            if let Some(p) = alloc_contiguous_frames_numa(2, 0) {
                (p, 1u64, 256u16)
            } else if let Some(p) = alloc_frame_numa(0) {
                (p, 0u64, 128u16)
            } else {
                return false;
            };
        let Some(cmd_buf_phys) = alloc_frame_numa(0) else {
            return false;
        };
        let Some(evt_log_phys) = alloc_frame_numa(0) else {
            return false;
        };

        let hhdm = hhdm_offset();
        core::ptr::write_bytes(
            (hhdm + devtab_phys) as *mut u8,
            0,
            (dte_count as usize) * 32,
        );
        core::ptr::write_bytes((hhdm + cmd_buf_phys) as *mut u8, 0, PAGE_SIZE_4K);
        core::ptr::write_bytes((hhdm + evt_log_phys) as *mut u8, 0, PAGE_SIZE_4K);

        unit.root_table_phys = devtab_phys;
        unit.cmd_buf_phys = cmd_buf_phys;
        unit.event_log_phys = evt_log_phys;
        unit.devtab_entries = dte_count;

        core::ptr::write_volatile(
            (mmio_va + AMDVI_REG_DEVTAB_BASE) as *mut u64,
            (devtab_phys & AMDVI_PHYS_MASK) | devtab_size_code,
        );
        core::ptr::write_volatile(
            (mmio_va + AMDVI_REG_CMD_BUF_BASE) as *mut u64,
            (cmd_buf_phys & AMDVI_PHYS_MASK) | AMDVI_BUF_LEN_4K_256,
        );
        core::ptr::write_volatile(
            (mmio_va + AMDVI_REG_EVT_LOG_BASE) as *mut u64,
            (evt_log_phys & AMDVI_PHYS_MASK) | AMDVI_BUF_LEN_4K_256,
        );
        core::ptr::write_volatile((mmio_va + AMDVI_REG_CMD_HEAD) as *mut u64, 0);
        core::ptr::write_volatile((mmio_va + AMDVI_REG_CMD_TAIL) as *mut u64, 0);
        core::ptr::write_volatile((mmio_va + AMDVI_REG_EVT_HEAD) as *mut u64, 0);
        core::ptr::write_volatile((mmio_va + AMDVI_REG_EVT_TAIL) as *mut u64, 0);

        let ctrl = core::ptr::read_volatile((mmio_va + AMDVI_REG_CTRL) as *const u64);
        core::ptr::write_volatile(
            (mmio_va + AMDVI_REG_CTRL) as *mut u64,
            ctrl | AMDVI_CTRL_EVT_LOG_EN | AMDVI_CTRL_CMD_BUF_EN,
        );
        fence(Ordering::Release);
        let _ = amdvi_invalidate_all(mmio_va, cmd_buf_phys);
        // Hardware translation `IOMMU_EN` is asserted after DTE bindings are populated.
        true
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = mmio_va;
        false
    }
}

fn vtd_map_bdf_domain(
    unit: &mut IommuUnit,
    bus: u8,
    dev: u8,
    func: u8,
    domain_id: u16,
    sl_pml4_phys: u64,
    numa_node: u8,
) -> bool {
    if unit.kind != IommuKind::IntelVtd || unit.root_table_phys == 0 || sl_pml4_phys == 0 {
        return false;
    }
    let b = bus as usize;
    let ctx_idx = (((dev & 0x1F) as usize) << 3) | ((func & 0x07) as usize);
    let hhdm = hhdm_offset();

    let ctx_phys = if unit.ctx_tables_phys[b] != 0 {
        unit.ctx_tables_phys[b]
    } else {
        let Some(new_ctx) = alloc_frame_numa(numa_node) else {
            return false;
        };
        unsafe {
            core::ptr::write_bytes((hhdm + new_ctx) as *mut u8, 0, PAGE_SIZE_4K);
            let root_entry = ((hhdm + unit.root_table_phys) as *mut u64).add(b * 2);
            let (r_lo, r_hi) = encode_vtd_root_entry(new_ctx);
            core::ptr::write_volatile(root_entry.add(0), r_lo);
            core::ptr::write_volatile(root_entry.add(1), r_hi);
        }
        unit.ctx_tables_phys[b] = new_ctx;
        new_ctx
    };

    unsafe {
        let ctx_entry = ((hhdm + ctx_phys) as *mut u64).add(ctx_idx * 2);
        let (c_lo, c_hi) = encode_vtd_ctx_entry(sl_pml4_phys, domain_id);
        core::ptr::write_volatile(ctx_entry.add(0), c_lo);
        core::ptr::write_volatile(ctx_entry.add(1), c_hi);
        fence(Ordering::Release);
    }
    if let Some(mmio_va) = ensure_mmio_mapped(unit.mmio_phys) {
        let _ = unsafe { vtd_invalidate_context_and_iotlb(mmio_va, unit.ecap_reg) };
    }
    true
}

fn amdvi_map_dte(
    unit: &mut IommuUnit,
    bdf: u16,
    domain_id: u16,
    host_pt_phys: u64,
) -> bool {
    if unit.kind != IommuKind::AmdVi
        || unit.root_table_phys == 0
        || host_pt_phys == 0
        || (bdf as usize) >= (unit.devtab_entries as usize)
    {
        return false;
    }
    let hhdm = hhdm_offset();
    let dte = encode_amdvi_dte(host_pt_phys, domain_id);
    unsafe {
        let slot = ((hhdm + unit.root_table_phys) as *mut u64).add((bdf as usize) * 4);
        core::ptr::write_volatile(slot.add(0), dte[0]);
        core::ptr::write_volatile(slot.add(1), dte[1]);
        core::ptr::write_volatile(slot.add(2), dte[2]);
        core::ptr::write_volatile(slot.add(3), dte[3]);
        fence(Ordering::Release);
    }
    if let Some(mmio_va) = ensure_mmio_mapped_pages(unit.mmio_phys, 3) {
        let _ = unsafe { amdvi_invalidate_all(mmio_va, unit.cmd_buf_phys) };
    }
    true
}

fn parse_acpi_dmar(dmar_phys: u64, state: &mut IommuState) {
    let hhdm = hhdm_offset();
    let ptr = (hhdm + dmar_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(ptr as *const DmarHeader) };
    if &hdr.sdt.signature != b"DMAR" || (hdr.sdt.length as usize) < size_of::<DmarHeader>() {
        return;
    }
    state.status.dmar_phys = dmar_phys;
    state.status.host_addr_width = hdr.host_addr_width.saturating_add(1);

    let total_len = (hdr.sdt.length as usize).min(16_384);
    let mut off = size_of::<DmarHeader>();
    while off + size_of::<DmarRemappingHeader>() <= total_len {
        let rh = unsafe { core::ptr::read_unaligned(ptr.add(off) as *const DmarRemappingHeader) };
        let rlen = rh.length as usize;
        if rlen < size_of::<DmarRemappingHeader>() || off + rlen > total_len {
            break;
        }
        if rh.entry_type == DMAR_TYPE_DRHD && rlen >= size_of::<DmarDrhd>() {
            let drhd = unsafe { core::ptr::read_unaligned(ptr.add(off) as *const DmarDrhd) };
            let idx = state.status.hw_units;
            if idx < MAX_IOMMU_UNITS && drhd.reg_base_phys != 0 {
                let mut unit = IommuUnit::EMPTY;
                unit.active = true;
                unit.kind = IommuKind::IntelVtd;
                unit.segment = drhd.segment;
                unit.flags = drhd.flags;
                unit.addr_width = state.status.host_addr_width;
                unit.mmio_phys = drhd.reg_base_phys;
                let ready = setup_vtd_unit(&mut unit);
                if ready && state.status.primary_mmio_phys == 0 {
                    state.status.primary_mmio_phys = unit.mmio_phys;
                }
                if ready {
                    state.units[idx] = unit;
                    state.status.hw_units += 1;
                    state.status.kind = IommuKind::IntelVtd;
                }
            }
        }
        off += rlen;
    }
}

fn parse_acpi_ivrs(ivrs_phys: u64, state: &mut IommuState) {
    let hhdm = hhdm_offset();
    let ptr = (hhdm + ivrs_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(ptr as *const IvrsHeader) };
    if &hdr.sdt.signature != b"IVRS" || (hdr.sdt.length as usize) < size_of::<IvrsHeader>() {
        return;
    }
    state.status.ivrs_phys = ivrs_phys;
    let pa_size = ((hdr.iv_info >> 15) & 0x7F) as u8;
    if pa_size > 0 {
        state.status.host_addr_width = pa_size;
    }

    let total_len = (hdr.sdt.length as usize).min(16_384);
    let mut off = size_of::<IvrsHeader>();
    while off + 4 <= total_len {
        let entry_type = unsafe { core::ptr::read_volatile(ptr.add(off)) };
        let rlen = unsafe { core::ptr::read_unaligned(ptr.add(off + 2) as *const u16) } as usize;
        if rlen < 4 || off + rlen > total_len {
            break;
        }
        if (entry_type == IVRS_TYPE_IVHD_10
            || entry_type == IVRS_TYPE_IVHD_11
            || entry_type == IVRS_TYPE_IVHD_40)
            && rlen >= size_of::<IvrsIvhdHeader>()
        {
            let ivhd = unsafe { core::ptr::read_unaligned(ptr.add(off) as *const IvrsIvhdHeader) };
            let idx = state.status.hw_units;
            if idx < MAX_IOMMU_UNITS && ivhd.iommu_base_phys != 0 {
                let mut unit = IommuUnit::EMPTY;
                unit.active = true;
                unit.kind = IommuKind::AmdVi;
                unit.segment = ivhd.pci_segment;
                unit.flags = ivhd.flags;
                unit.addr_width = state.status.host_addr_width;
                unit.mmio_phys = ivhd.iommu_base_phys;
                unit.version_or_info = hdr.iv_info;
                let ready = setup_amdvi_unit(&mut unit);
                if ready && state.status.primary_mmio_phys == 0 {
                    state.status.primary_mmio_phys = unit.mmio_phys;
                }
                if ready {
                    state.units[idx] = unit;
                    state.status.hw_units += 1;
                    if state.status.kind == IommuKind::NoneSoftwareCheri {
                        state.status.kind = IommuKind::AmdVi;
                    }
                }
            }
        }
        off += rlen;
    }
}

/// Discovers and initializes hardware IOMMU (`DMAR` / `IVRS`) when exposed by firmware,
/// and arms strict software CHERI/physical-frame DMA bounds validation in all modes.
/// Gracefully falls back to `NoneSoftwareCheri` (`hw_xlate=false`) when absent.
pub fn init_iommu(acpi: Option<&AcpiDiscovery>) -> IommuStatus {
    IOMMU.with_lock(|state| {
        if let Some(info) = acpi {
            if info.dmar_phys != 0 {
                parse_acpi_dmar(info.dmar_phys, state);
            }
            if info.ivrs_phys != 0 {
                parse_acpi_ivrs(info.ivrs_phys, state);
            }
        }
        state.status.cheri_bounds_active = true;
        state.status
    })
}

pub fn iommu_status() -> IommuStatus {
    IOMMU.with_lock(|s| s.status)
}

fn find_or_alloc_domain_slpt(state: &mut IommuState, domain_id: u64) -> Option<usize> {
    for i in 0..MAX_DMA_DOMAINS {
        if state.domains[i].active && state.domains[i].domain_id == domain_id {
            return Some(i);
        }
    }
    let numa_node = crate::mm::frame::current_numa_node();
    for i in 0..MAX_DMA_DOMAINS {
        if !state.domains[i].active {
            let pml4 = alloc_frame_numa(numa_node)?;
            let hhdm = hhdm_offset();
            unsafe {
                core::ptr::write_bytes((hhdm + pml4) as *mut u8, 0, PAGE_SIZE_4K);
            }
            state.domains[i] = DmaDomainBinding {
                active: true,
                domain_id,
                sl_pml4_phys: pml4,
                mapped_bytes: 0,
                numa_node,
            };
            return Some(i);
        }
    }
    None
}

fn walk_or_alloc_table(parent_phys: u64, idx: usize, entry_flags: u64, numa_node: u8) -> Option<u64> {
    let hhdm = hhdm_offset();
    let ptr = unsafe { ((hhdm + parent_phys) as *mut u64).add(idx & 0x1FF) };
    let entry = unsafe { core::ptr::read_volatile(ptr) };
    if (entry & (VTD_PTE_READ | VTD_PTE_WRITE | AMDVI_PTE_PR)) != 0 {
        return Some(entry & AMDVI_PHYS_MASK);
    }
    let next = alloc_frame_numa(numa_node)?;
    unsafe {
        core::ptr::write_bytes((hhdm + next) as *mut u8, 0, PAGE_SIZE_4K);
        core::ptr::write_volatile(ptr, (next & AMDVI_PHYS_MASK) | entry_flags);
    }
    Some(next)
}

/// Maps `[phys, phys + byte_len)` into a 4-level Intel VT-d Second-Level Page Table
/// (`SLPML4 -> SLPDPT -> SLPD -> SLPT`, `48-bit`, `R=1 | W=1`, no CPU NX bit).
/// Unmapped physical RAM remains strictly blocked from DMA.
fn map_vtd_sl_range(sl_pml4_phys: u64, phys: u64, byte_len: u64, numa_node: u8) -> bool {
    if sl_pml4_phys == 0 || (phys & 0xFFF) != 0 {
        return false;
    }
    let rw_flags = VTD_PTE_READ | VTD_PTE_WRITE;
    let hhdm = hhdm_offset();
    let mut off = 0u64;
    while off < byte_len {
        let cur = phys.saturating_add(off);
        let rem = byte_len - off;
        let i4 = ((cur >> 39) & 0x1FF) as usize;
        let i3 = ((cur >> 30) & 0x1FF) as usize;
        let i2 = ((cur >> 21) & 0x1FF) as usize;
        let i1 = ((cur >> 12) & 0x1FF) as usize;

        let Some(pdpt) = walk_or_alloc_table(sl_pml4_phys, i4, rw_flags, numa_node) else {
            return false;
        };
        let Some(pd) = walk_or_alloc_table(pdpt, i3, rw_flags, numa_node) else {
            return false;
        };

        if rem >= HUGE_PAGE_2M && is_2m_aligned(cur) {
            unsafe {
                let pde = ((hhdm + pd) as *mut u64).add(i2);
                core::ptr::write_volatile(pde, (cur & !0x1F_FFFF) | rw_flags | VTD_PTE_SUPERPAGE);
            }
            off += HUGE_PAGE_2M;
        } else {
            let Some(pt) = walk_or_alloc_table(pd, i2, rw_flags, numa_node) else {
                return false;
            };
            unsafe {
                let pte = ((hhdm + pt) as *mut u64).add(i1);
                core::ptr::write_volatile(pte, (cur & AMDVI_PHYS_MASK) | rw_flags);
            }
            off += PAGE_SIZE_4K as u64;
        }
    }
    fence(Ordering::Release);
    true
}

/// Maps `[phys, phys + byte_len)` into a 4-level AMD-Vi host I/O Page Table (`Mode=4`, `PR|IR|IW`).
fn map_amdvi_io_range(pml4_phys: u64, phys: u64, byte_len: u64, numa_node: u8) -> bool {
    if pml4_phys == 0 || (phys & 0xFFF) != 0 {
        return false;
    }
    let hhdm = hhdm_offset();
    let leaf_flags = AMDVI_PTE_PR | AMDVI_PTE_IR | AMDVI_PTE_IW;
    let mut off = 0u64;
    while off < byte_len {
        let cur = phys.saturating_add(off);
        let i4 = ((cur >> 39) & 0x1FF) as usize;
        let i3 = ((cur >> 30) & 0x1FF) as usize;
        let i2 = ((cur >> 21) & 0x1FF) as usize;
        let i1 = ((cur >> 12) & 0x1FF) as usize;

        let Some(pdpt) = walk_or_alloc_table(pml4_phys, i4, AMDVI_PTE_PR | (3 << 9) | AMDVI_PTE_IR | AMDVI_PTE_IW, numa_node) else {
            return false;
        };
        let Some(pd) = walk_or_alloc_table(pdpt, i3, AMDVI_PTE_PR | (2 << 9) | AMDVI_PTE_IR | AMDVI_PTE_IW, numa_node) else {
            return false;
        };
        let Some(pt) = walk_or_alloc_table(pd, i2, AMDVI_PTE_PR | (1 << 9) | AMDVI_PTE_IR | AMDVI_PTE_IW, numa_node) else {
            return false;
        };
        unsafe {
            let pte = ((hhdm + pt) as *mut u64).add(i1);
            core::ptr::write_volatile(pte, (cur & AMDVI_PHYS_MASK) | (leaf_flags & !AMDVI_PTE_NEXT_LVL_MASK));
        }
        off += PAGE_SIZE_4K as u64;
    }
    fence(Ordering::Release);
    true
}

fn map_domain_sl_range(kind: IommuKind, sl_pml4_phys: u64, phys: u64, byte_len: u64, numa_node: u8) -> bool {
    match kind {
        IommuKind::AmdVi => map_amdvi_io_range(sl_pml4_phys, phys, byte_len, numa_node),
        _ => map_vtd_sl_range(sl_pml4_phys, phys, byte_len, numa_node),
    }
}

/// Binds a PCI `bus:dev.fn` to `domain_id`'s second-stage DMA page table across all active
/// hardware IOMMU units (Intel VT-d Root/Context Tables or AMD-Vi Device Table Entries).
pub fn iommu_bind_pci_bdf(domain_id: u64, bus: u8, dev: u8, func: u8) -> bool {
    if domain_id == 0 {
        return false;
    }
    IOMMU.with_lock(|state| {
        if state.status.hw_units == 0 {
            return false;
        }
        let Some(d_idx) = find_or_alloc_domain_slpt(state, domain_id) else {
            return false;
        };
        let sl_pml4 = state.domains[d_idx].sl_pml4_phys;
        let numa_node = state.domains[d_idx].numa_node;
        let dom16 = ((domain_id & 0xFFFF) as u16).max(1);
        let bdf = ((bus as u16) << 8) | (((dev & 0x1F) as u16) << 3) | ((func & 0x07) as u16);

        let mut bound_any = false;
        for u in 0..state.status.hw_units {
            let unit = &mut state.units[u];
            if !unit.active {
                continue;
            }
            let ok = match unit.kind {
                IommuKind::IntelVtd => {
                    vtd_map_bdf_domain(unit, bus, dev, func, dom16, sl_pml4, numa_node)
                }
                IommuKind::AmdVi => amdvi_map_dte(unit, bdf, dom16, sl_pml4),
                IommuKind::NoneSoftwareCheri => false,
            };
            if ok {
                bound_any = true;
            }
        }
        if bound_any {
            state.status.bound_bdfs = state.status.bound_bdfs.saturating_add(1);
        }
        bound_any
    })
}

/// Invalidates context/device/IOTLB caches and enables hardware DMA translation (`GCMD.TE` on
/// Intel VT-d or `IOMMU_EN` on AMD-Vi) when at least one device BDF has been safely bound.
/// Non-fatal: leaves `translation_active = false` if firmware/QEMU omits or rejects enablement.
pub fn iommu_enable_hw_translation() -> bool {
    IOMMU.with_lock(|state| {
        if state.status.hw_units == 0 || state.status.bound_bdfs == 0 {
            return false;
        }
        let mut any_enabled = false;
        for u in 0..state.status.hw_units {
            let unit = &mut state.units[u];
            if !unit.active {
                continue;
            }
            let enabled = match unit.kind {
                IommuKind::IntelVtd => {
                    if let Some(mmio_va) = ensure_mmio_mapped(unit.mmio_phys) {
                        let _ = unsafe { vtd_invalidate_context_and_iotlb(mmio_va, unit.ecap_reg) };
                        unsafe { vtd_enable_translation(mmio_va) }
                    } else {
                        false
                    }
                }
                IommuKind::AmdVi => {
                    if let Some(mmio_va) = ensure_mmio_mapped_pages(unit.mmio_phys, 3) {
                        let _ = unsafe { amdvi_invalidate_all(mmio_va, unit.cmd_buf_phys) };
                        #[cfg(all(target_arch = "x86_64", not(kani)))]
                        unsafe {
                            let ctrl =
                                core::ptr::read_volatile((mmio_va + AMDVI_REG_CTRL) as *const u64);
                            core::ptr::write_volatile(
                                (mmio_va + AMDVI_REG_CTRL) as *mut u64,
                                ctrl | AMDVI_CTRL_EVT_LOG_EN | AMDVI_CTRL_CMD_BUF_EN | AMDVI_CTRL_IOMMU_EN,
                            );
                            fence(Ordering::Release);
                            true
                        }
                        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
                        {
                            let _ = mmio_va;
                            false
                        }
                    } else {
                        false
                    }
                }
                IommuKind::NoneSoftwareCheri => false,
            };
            if enabled {
                unit.hw_enabled = true;
                any_enabled = true;
            }
        }
        state.status.translation_active = any_enabled;
        any_enabled
    })
}

/// Registers `[phys, phys + byte_len)` as an authorized DMA region owned by `domain_id`.
/// Populates a domain-bound second-level IOMMU page table when hardware IOMMU is present
/// and inserts the region into the strict Ring-0 CHERI/physical-frame DMA bounds table.
pub fn iommu_register_domain_dma(
    domain_id: u64,
    phys: u64,
    byte_len: u64,
) -> Result<(), &'static str> {
    if domain_id == 0 || phys == 0 || byte_len == 0 || (phys & 0xFFF) != 0 {
        return Err("Invalid IOMMU DMA registration bounds");
    }
    let Some(end) = phys.checked_add(byte_len) else {
        return Err("IOMMU DMA physical span overflow");
    };
    let aligned_len = (end - phys + (PAGE_SIZE_4K as u64 - 1)) & !(PAGE_SIZE_4K as u64 - 1);

    IOMMU.with_lock(|state| {
        let mut free_idx = None;
        for i in 0..MAX_DMA_REGIONS {
            let r = &state.regions[i];
            if r.active {
                let r_end = r.phys_base.saturating_add(r.byte_len);
                // Reject physical aliasing across distinct isolation domains
                if phys < r_end && end > r.phys_base && r.domain_id != domain_id {
                    state.rejected_count = state.rejected_count.saturating_add(1);
                    return Err("IOMMU cross-domain DMA frame aliasing rejected");
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let Some(slot) = free_idx else {
            return Err("IOMMU authorized DMA table full");
        };
        if state.status.hw_units > 0 {
            if let Some(d_idx) = find_or_alloc_domain_slpt(state, domain_id) {
                let sl_pml4 = state.domains[d_idx].sl_pml4_phys;
                let numa_node = state.domains[d_idx].numa_node;
                let kind = state.status.kind;
                if map_domain_sl_range(kind, sl_pml4, phys, aligned_len, numa_node) {
                    state.domains[d_idx].mapped_bytes =
                        state.domains[d_idx].mapped_bytes.saturating_add(aligned_len);
                    for u in 0..state.status.hw_units {
                        let unit = &state.units[u];
                        if unit.active && unit.hw_enabled {
                            match unit.kind {
                                IommuKind::IntelVtd => {
                                    if let Some(va) = ensure_mmio_mapped(unit.mmio_phys) {
                                        let _ = unsafe {
                                            vtd_invalidate_context_and_iotlb(va, unit.ecap_reg)
                                        };
                                    }
                                }
                                IommuKind::AmdVi => {
                                    if let Some(va) = ensure_mmio_mapped_pages(unit.mmio_phys, 3) {
                                        let _ = unsafe {
                                            amdvi_invalidate_all(va, unit.cmd_buf_phys)
                                        };
                                    }
                                }
                                IommuKind::NoneSoftwareCheri => {}
                            }
                        }
                    }
                }
            }
        }
        state.regions[slot] = DmaAuthorizedRegion {
            active: true,
            domain_id,
            phys_base: phys,
            byte_len: aligned_len,
        };
        Ok(())
    })
}

/// Verifies that `[phys, phys + byte_len)` falls cleanly inside an active DMA region
/// registered for `domain_id` (zero physical aliasing, zero wrap-around).
pub fn iommu_authorize_dma_range(domain_id: u64, phys: u64, byte_len: u64) -> bool {
    if domain_id == 0 || phys == 0 || byte_len == 0 {
        return false;
    }
    let Some(end) = phys.checked_add(byte_len) else {
        return false;
    };
    IOMMU.with_lock(|state| {
        for i in 0..MAX_DMA_REGIONS {
            let r = &state.regions[i];
            if r.active && r.domain_id == domain_id {
                let r_end = r.phys_base.saturating_add(r.byte_len);
                if phys >= r.phys_base && end <= r_end {
                    return true;
                }
            }
        }
        state.rejected_count = state.rejected_count.saturating_add(1);
        false
    })
}

/// Revokes and clears all authorized DMA ranges & SLPT bindings held by `domain_id`.
pub fn iommu_revoke_domain_dma(domain_id: u64) -> usize {
    if domain_id == 0 {
        return 0;
    }
    IOMMU.with_lock(|state| {
        let mut count = 0usize;
        for i in 0..MAX_DMA_REGIONS {
            if state.regions[i].active && state.regions[i].domain_id == domain_id {
                state.regions[i] = DmaAuthorizedRegion::EMPTY;
                count += 1;
            }
        }
        for i in 0..MAX_DMA_DOMAINS {
            if state.domains[i].active && state.domains[i].domain_id == domain_id {
                let pml4 = state.domains[i].sl_pml4_phys;
                state.domains[i] = DmaDomainBinding::EMPTY;
                if pml4 != 0 {
                    // Flush active hardware IOMMU caches before releasing root page table frame.
                    for u in 0..state.status.hw_units {
                        let unit = &state.units[u];
                        if unit.active {
                            match unit.kind {
                                IommuKind::IntelVtd => {
                                    if let Some(va) = ensure_mmio_mapped(unit.mmio_phys) {
                                        let _ = unsafe {
                                            vtd_invalidate_context_and_iotlb(va, unit.ecap_reg)
                                        };
                                    }
                                }
                                IommuKind::AmdVi => {
                                    if let Some(va) = ensure_mmio_mapped_pages(unit.mmio_phys, 3) {
                                        let _ = unsafe {
                                            amdvi_invalidate_all(va, unit.cmd_buf_phys)
                                        };
                                    }
                                }
                                IommuKind::NoneSoftwareCheri => {}
                            }
                        }
                    }
                    crate::mm::frame::free_frame(pml4);
                }
            }
        }
        count
    })
}

/// Strict CHERI / physical-frame DMA bounds check and static sub-allocation validator
/// for driver DMA pools (`sys_drv_alloc_static_dma`). Returns aligned `(va, pa)` offset
/// bounds within `[dma_base_phys, dma_base_phys + dma_bytes)` and `[cap_base_va, cap_base_va + cap_limit)`
/// or negative `-1` (`InvalidPointer`) / `-2` (`PermissionDenied`).
pub fn sys_drv_alloc_static_dma(
    domain_id: u64,
    dma_base_phys: u64,
    dma_bytes: u64,
    cap_base_va: u64,
    cap_limit: u64,
    cursor_offset: u64,
    byte_len: u64,
    align: u64,
) -> Result<(u64, u64, u64), i32> {
    if domain_id == 0 || dma_base_phys == 0 || cap_base_va == 0 || byte_len == 0 {
        return Err(-1);
    }
    if align == 0 || !align.is_power_of_two() || align > PAGE_SIZE_4K as u64 {
        return Err(-1);
    }
    if cap_limit == 0 || cap_limit > dma_bytes {
        return Err(-2);
    }
    let aligned_off = cursor_offset
        .checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or(-1)?;
    let next_cursor = aligned_off.checked_add(byte_len).ok_or(-1)?;
    if next_cursor > cap_limit || next_cursor > dma_bytes {
        return Err(-2);
    }
    let out_va = cap_base_va.checked_add(aligned_off).ok_or(-1)?;
    let out_pa = dma_base_phys.checked_add(aligned_off).ok_or(-1)?;
    if !iommu_authorize_dma_range(domain_id, out_pa, byte_len) {
        return Err(-2);
    }
    Ok((out_va, out_pa, next_cursor))
}
