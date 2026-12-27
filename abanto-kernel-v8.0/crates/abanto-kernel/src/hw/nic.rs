//! Real Hardware PCIe NIC Driver (Intel e1000/e1000e, Realtek RTL8169/8168, VirtIO-Net)
//!
//! Binds hardware TX/RX DMA descriptor rings directly to the zero-copy `AsutraNetRing`
//! shared with authorized Ring-3 network domains.

use crate::arch::serial::{inb, inl, outb, outl};
use crate::hw::pcie::{enable_pci_bus_master_mmio, PciDeviceInfo};
use crate::mm::frame::{
    alloc_contiguous_frames, alloc_contiguous_frames_numa, alloc_frame, alloc_frame_numa,
    hhdm_offset,
};
use abanto_abi::net_ring::{AsutraNetRing, NicDriverKind, MAX_ETH_FRAME_BYTES};
use core::mem::size_of;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

const NIC_DESC_COUNT: usize = 16;
const VIRTIO_NET_F_MQ: u32 = 1 << 22;
/// Minimum number of per-core cache-line-aligned lock-free DMA packet pools (`Q0..Q3`).
pub const NIC_POOL_QUEUES: usize = 4;
/// Maximum per-core Receive-Side Scaling (RSS) queues tracked without heap allocation.
pub const MAX_NIC_RSS_QUEUES: usize = 16;

/// Physical scatter-gather descriptor segment for zero-copy multi-descriptor NIC TX/RX chains.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NicSgSegment {
    pub phys: u64,
    pub len: u32,
    pub flags: u32,
}

impl NicSgSegment {
    pub const EMPTY: Self = Self {
        phys: 0,
        len: 0,
        flags: 0,
    };
}

/// Cache-line-aligned per-core NIC RSS queue with dedicated TX/RX DMA descriptor rings,
/// full packet frame pools (all 4 queues `Q0..Q3`), lock-free atomic producer/consumer indices
/// (`Ordering::Release` / `Ordering::Acquire`), and MSI-X interrupt binding.
/// On single-queue legacy controllers (`e1000e`), queue 0 is hardware-backed and shared safely
/// while secondary queues remain NUMA-local software rings without writing nonexistent HW regs.
#[repr(C, align(64))]
pub struct NicRssQueue {
    pub qid: u16,
    pub bound_core: u16,
    pub msix_entry: u16,
    pub msix_vector: u8,
    pub numa_node: u8,
    pub hw_backed: bool,
    pub active: bool,
    pub rx_descs_phys: u64,
    pub tx_descs_phys: u64,
    pub rx_bufs_phys: [u64; NIC_DESC_COUNT],
    pub tx_bufs_phys: [u64; NIC_DESC_COUNT],
    pub rx_head: AtomicUsize,
    pub rx_tail: AtomicUsize,
    pub tx_head: AtomicUsize,
    pub tx_tail: AtomicUsize,
    pub rx_cur: usize,
    pub tx_cur: usize,
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub sg_tx_chains: AtomicU64,
    pub sg_rx_chains: AtomicU64,
    pub lock: AtomicBool,
}

impl NicRssQueue {
    pub const EMPTY: Self = Self {
        qid: 0,
        bound_core: 0,
        msix_entry: 0,
        msix_vector: 0,
        numa_node: 0,
        hw_backed: false,
        active: false,
        rx_descs_phys: 0,
        tx_descs_phys: 0,
        rx_bufs_phys: [0u64; NIC_DESC_COUNT],
        tx_bufs_phys: [0u64; NIC_DESC_COUNT],
        rx_head: AtomicUsize::new(0),
        rx_tail: AtomicUsize::new(0),
        tx_head: AtomicUsize::new(0),
        tx_tail: AtomicUsize::new(0),
        rx_cur: 0,
        tx_cur: 0,
        rx_packets: AtomicU64::new(0),
        tx_packets: AtomicU64::new(0),
        sg_tx_chains: AtomicU64::new(0),
        sg_rx_chains: AtomicU64::new(0),
        lock: AtomicBool::new(false),
    };
}

/// Cache-line-aligned per-core NIC RSS queue array (`NIC_QUEUES[core_id]`).
pub static mut NIC_QUEUES: [NicRssQueue; MAX_NIC_RSS_QUEUES] =
    [const { NicRssQueue::EMPTY }; MAX_NIC_RSS_QUEUES];
static NIC_RSS_COUNT: AtomicU8 = AtomicU8::new(0);
static NIC_POOL_COUNT: AtomicU8 = AtomicU8::new(0);
static NIC_MSIX_ACTIVE: AtomicBool = AtomicBool::new(false);
static NIC_MQ_HW: AtomicBool = AtomicBool::new(false);

/// Detects whether the PCIe NIC supports hardware multi-queue RSS TX/RX rings.
/// Returns `(is_multiqueue_hw, max_hw_queues)`.
pub fn detect_nic_hw_queues(dev: &PciDeviceInfo, virtio_features: u32) -> (bool, u16) {
    match dev.vendor_id {
        0x10EC => match dev.device_id {
            // Realtek RTL8125 2.5GbE / RTL8126 5GbE multi-queue RSS families
            0x8125 | 0x8126 => (true, 4),
            _ => (false, 1),
        },
        0x8086 => match dev.device_id {
            // Intel igb / ixgbe multi-queue RSS families (82576, I210, I350, 82599, X540, X550)
            0x10C9 | 0x10E8 | 0x1521 | 0x1533 | 0x1539 | 0x10FB | 0x1528 | 0x1563 | 0x15FF => {
                (true, 8)
            }
            // Legacy Intel e1000 / e1000e (e.g., QEMU 0x10D3): 1 hardware queue fallback
            _ => (false, 1),
        },
        0x1AF4 => {
            if (virtio_features & VIRTIO_NET_F_MQ) != 0 {
                (true, 4)
            } else {
                (false, 1)
            }
        }
        _ => (false, 1),
    }
}

// ---------------- Intel e1000 / e1000e Descriptors & Registers ----------------
#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct E1000RxDesc {
    addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct E1000TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

// ---------------- Realtek RTL8169 Descriptors ----------------
#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct Rtl8169Desc {
    opts1: u32,
    opts2: u32,
    addr: u64,
}

// ---------------- VirtIO-Net Legacy Virtqueue ----------------
#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; NIC_DESC_COUNT],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; NIC_DESC_COUNT],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

#[derive(Copy, Clone)]
enum NicBackend {
    IntelE1000e {
        mmio_virt: u64,
        rx_descs_phys: u64,
        tx_descs_phys: u64,
        rx_bufs_phys: [u64; NIC_DESC_COUNT],
        tx_bufs_phys: [u64; NIC_DESC_COUNT],
        rx_cur: usize,
        tx_cur: usize,
    },
    RealtekRtl8169 {
        mmio_virt: u64,
        rx_descs_phys: u64,
        tx_descs_phys: u64,
        rx_bufs_phys: [u64; NIC_DESC_COUNT],
        tx_bufs_phys: [u64; NIC_DESC_COUNT],
        rx_cur: usize,
        tx_cur: usize,
    },
    VirtioNet {
        io_base: u16,
        rx_vq_phys: u64,
        tx_vq_phys: u64,
        rx_bufs_phys: [u64; NIC_DESC_COUNT],
        tx_bufs_phys: [u64; NIC_DESC_COUNT],
        rx_last_used: u16,
        tx_cur: usize,
    },
}

pub struct NicController {
    pub pci_dev: PciDeviceInfo,
    pub kind: NicDriverKind,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub multiqueue_hw: bool,
    pub hw_queue_cap: u16,
    backend: NicBackend,
}

static NIC_LOCK: AtomicBool = AtomicBool::new(false);
static NIC_IRQ_SEQ: AtomicU64 = AtomicU64::new(0);
static NIC_IRQ_ARMED: AtomicBool = AtomicBool::new(false);
static NIC_RX_READY: AtomicBool = AtomicBool::new(false);
static mut PRIMARY_NIC: Option<NicController> = None;
static mut NET_RING_PHYS: u64 = 0;
static mut NET_RING_PAGES: usize = 0;

#[inline]
unsafe fn mmio_r32(base: u64, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u32) }
}

#[inline]
unsafe fn mmio_w32(base: u64, off: usize, val: u32) {
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u32, val) };
}

#[inline]
unsafe fn mmio_r8(base: u64, off: usize) -> u8 {
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u8) }
}

#[inline]
unsafe fn mmio_w8(base: u64, off: usize, val: u8) {
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u8, val) };
}

#[inline]
unsafe fn outw(port: u16, val: u16) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (port, val);
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let val: u16;
        core::arch::asm!("in ax, dx", out("ax") val, in("dx") port, options(nomem, nostack, preserves_flags));
        val
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = port;
        0
    }
}

pub fn init_net_ring_pages() -> Option<(u64, usize)> {
    let bytes = size_of::<AsutraNetRing>();
    let pages = (bytes + 4095) / 4096;
    let phys = alloc_contiguous_frames(pages)?;
    let hhdm = hhdm_offset();
    unsafe {
        let ring = &mut *((hhdm + phys) as *mut AsutraNetRing);
        ring.init_in_place(NicDriverKind::None, [0; 6], false);
        NET_RING_PHYS = phys;
        NET_RING_PAGES = pages;
    }
    Some((phys, pages))
}

pub fn net_ring_region() -> Option<(u64, usize)> {
    unsafe {
        if NET_RING_PHYS != 0 {
            Some((NET_RING_PHYS, NET_RING_PAGES))
        } else {
            None
        }
    }
}

impl NicController {
    pub fn init_from_pci(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        enable_pci_bus_master_mmio(dev);
        match dev.vendor_id {
            0x8086 => Self::init_e1000e(dev),
            0x10EC => Self::init_rtl8169(dev),
            0x1AF4 => Self::init_virtio_net(dev),
            _ => Err("Unsupported PCIe NIC vendor"),
        }
    }

    fn alloc_desc_buffers() -> Result<([u64; NIC_DESC_COUNT], [u64; NIC_DESC_COUNT]), &'static str> {
        let mut rx_bufs = [0u64; NIC_DESC_COUNT];
        let mut tx_bufs = [0u64; NIC_DESC_COUNT];
        for i in 0..NIC_DESC_COUNT {
            rx_bufs[i] = alloc_frame().ok_or("OOM NIC RX frame")?;
            tx_bufs[i] = alloc_frame().ok_or("OOM NIC TX frame")?;
        }
        Ok((rx_bufs, tx_bufs))
    }

    fn init_e1000e(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 || dev.bar0_is_io {
            return Err("e1000e MMIO BAR0 unavailable");
        }
        let hhdm = hhdm_offset();
        let mmio = hhdm + dev.bar0;
        let rx_descs_phys = alloc_frame().ok_or("OOM e1000 RX ring")?;
        let tx_descs_phys = alloc_frame().ok_or("OOM e1000 TX ring")?;
        let (rx_bufs_phys, tx_bufs_phys) = Self::alloc_desc_buffers()?;

        let mut mac = [0u8; 6];
        unsafe {
            // Reset CTRL.RST (bit 26)
            let ctrl = mmio_r32(mmio, 0x0000);
            mmio_w32(mmio, 0x0000, ctrl | (1 << 26));
            for _ in 0..200_000 {
                if (mmio_r32(mmio, 0x0000) & (1 << 26)) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio_w32(mmio, 0x00D8, 0xFFFF_FFFF); // IMC disable interrupts
            mmio_w32(mmio, 0x0000, mmio_r32(mmio, 0x0000) | (1 << 6)); // SLU (Set Link Up)

            let ral = mmio_r32(mmio, 0x5400);
            let rah = mmio_r32(mmio, 0x5404);
            mac[0] = (ral & 0xFF) as u8;
            mac[1] = ((ral >> 8) & 0xFF) as u8;
            mac[2] = ((ral >> 16) & 0xFF) as u8;
            mac[3] = ((ral >> 24) & 0xFF) as u8;
            mac[4] = (rah & 0xFF) as u8;
            mac[5] = ((rah >> 8) & 0xFF) as u8;

            let rx_ring = (hhdm + rx_descs_phys) as *mut E1000RxDesc;
            let tx_ring = (hhdm + tx_descs_phys) as *mut E1000TxDesc;
            for i in 0..NIC_DESC_COUNT {
                core::ptr::write_volatile(
                    rx_ring.add(i),
                    E1000RxDesc {
                        addr: rx_bufs_phys[i],
                        length: 0,
                        checksum: 0,
                        status: 0,
                        errors: 0,
                        special: 0,
                    },
                );
                core::ptr::write_volatile(
                    tx_ring.add(i),
                    E1000TxDesc {
                        addr: tx_bufs_phys[i],
                        length: 0,
                        cso: 0,
                        cmd: 0,
                        status: 1, // DD
                        css: 0,
                        special: 0,
                    },
                );
            }

            // Program RX Descriptor Ring
            mmio_w32(mmio, 0x2800, rx_descs_phys as u32);
            mmio_w32(mmio, 0x2804, (rx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x2808, (NIC_DESC_COUNT * size_of::<E1000RxDesc>()) as u32);
            mmio_w32(mmio, 0x2810, 0);
            mmio_w32(mmio, 0x2818, (NIC_DESC_COUNT - 1) as u32);

            // Program TX Descriptor Ring
            mmio_w32(mmio, 0x3800, tx_descs_phys as u32);
            mmio_w32(mmio, 0x3804, (tx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x3808, (NIC_DESC_COUNT * size_of::<E1000TxDesc>()) as u32);
            mmio_w32(mmio, 0x3810, 0);
            mmio_w32(mmio, 0x3818, 0);

            // Enable RX (EN | BAM | SECRC) & TX (EN | PSP)
            mmio_w32(mmio, 0x0100, (1 << 1) | (1 << 15) | (1 << 26));
            mmio_w32(mmio, 0x0400, (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12));
        }

        let (multiqueue_hw, hw_queue_cap) = detect_nic_hw_queues(dev, 0);
        let link_up = unsafe { (mmio_r32(mmio, 0x0008) & (1 << 1)) != 0 };
        Ok(Self {
            pci_dev: *dev,
            kind: NicDriverKind::IntelE1000e,
            mac,
            link_up,
            multiqueue_hw,
            hw_queue_cap,
            backend: NicBackend::IntelE1000e {
                mmio_virt: mmio,
                rx_descs_phys,
                tx_descs_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                rx_cur: 0,
                tx_cur: 0,
            },
        })
    }

    fn init_rtl8169(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        let mmio_phys = if dev.bar2 != 0 && !dev.bar2_is_io {
            dev.bar2
        } else if dev.bar0 != 0 && !dev.bar0_is_io {
            dev.bar0
        } else {
            return Err("RTL8169 MMIO BAR unavailable");
        };
        let hhdm = hhdm_offset();
        let mmio = hhdm + mmio_phys;
        let rx_descs_phys = alloc_frame().ok_or("OOM RTL RX ring")?;
        let tx_descs_phys = alloc_frame().ok_or("OOM RTL TX ring")?;
        let (rx_bufs_phys, tx_bufs_phys) = Self::alloc_desc_buffers()?;

        let mut mac = [0u8; 6];
        unsafe {
            // Soft Reset (Cmd 0x37 bit 4 = 0x10)
            mmio_w8(mmio, 0x37, 0x10);
            for _ in 0..200_000 {
                if (mmio_r8(mmio, 0x37) & 0x10) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            for (i, byte) in mac.iter_mut().enumerate() {
                *byte = mmio_r8(mmio, i);
            }

            let rx_ring = (hhdm + rx_descs_phys) as *mut Rtl8169Desc;
            let tx_ring = (hhdm + tx_descs_phys) as *mut Rtl8169Desc;
            for i in 0..NIC_DESC_COUNT {
                let eor = if i + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                core::ptr::write_volatile(
                    rx_ring.add(i),
                    Rtl8169Desc {
                        opts1: (1u32 << 31) | eor | (MAX_ETH_FRAME_BYTES as u32),
                        opts2: 0,
                        addr: rx_bufs_phys[i],
                    },
                );
                core::ptr::write_volatile(
                    tx_ring.add(i),
                    Rtl8169Desc {
                        opts1: eor,
                        opts2: 0,
                        addr: tx_bufs_phys[i],
                    },
                );
            }

            mmio_w8(mmio, 0x50, 0xC0); // Unlock config registers
            mmio_w32(mmio, 0xE4, rx_descs_phys as u32);
            mmio_w32(mmio, 0xE8, (rx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x20, tx_descs_phys as u32);
            mmio_w32(mmio, 0x24, (tx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x44, 0x0000_E70F); // RxConfig: Accept Broadcast/Multicast/PhysMatch
            mmio_w32(mmio, 0x40, 0x0300_0700); // TxConfig
            mmio_w8(mmio, 0x37, 0x0C); // Enable TE + RE
            mmio_w8(mmio, 0x50, 0x00); // Lock config registers
        }

        let (multiqueue_hw, hw_queue_cap) = detect_nic_hw_queues(dev, 0);
        let link_up = unsafe { (mmio_r8(mmio, 0x6C) & (1 << 1)) != 0 };
        Ok(Self {
            pci_dev: *dev,
            kind: NicDriverKind::RealtekRtl8169,
            mac,
            link_up,
            multiqueue_hw,
            hw_queue_cap,
            backend: NicBackend::RealtekRtl8169 {
                mmio_virt: mmio,
                rx_descs_phys,
                tx_descs_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                rx_cur: 0,
                tx_cur: 0,
            },
        })
    }

    fn init_virtio_net(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 || !dev.bar0_is_io {
            return Err("VirtIO-Net Legacy IO BAR0 unavailable");
        }
        let io = dev.bar0 as u16;
        let rx_vq_phys = alloc_contiguous_frames(2).ok_or("OOM VirtIO RX vq")?;
        let tx_vq_phys = alloc_contiguous_frames(2).ok_or("OOM VirtIO TX vq")?;
        let (rx_bufs_phys, tx_bufs_phys) = Self::alloc_desc_buffers()?;

        let mut mac = [0u8; 6];
        let mut virtio_feats = 0u32;
        let hhdm = hhdm_offset();
        unsafe {
            outb(io + 0x12, 0); // Reset
            outb(io + 0x12, 1 | 2); // ACKNOWLEDGE | DRIVER
            virtio_feats = inl(io + 0x00);
            let mut neg = 1u32 << 5; // VIRTIO_NET_F_MAC
            if (virtio_feats & VIRTIO_NET_F_MQ) != 0 {
                neg |= VIRTIO_NET_F_MQ;
            }
            outl(io + 0x04, neg);

            for (i, b) in mac.iter_mut().enumerate() {
                *b = inb(io + 0x14 + i as u16);
            }

            // Configure Queue 0 (RX)
            outw(io + 0x0E, 0);
            outl(io + 0x08, (rx_vq_phys >> 12) as u32);

            let rx_desc = (hhdm + rx_vq_phys) as *mut VirtqDesc;
            let rx_avail = (hhdm + rx_vq_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
            for i in 0..NIC_DESC_COUNT {
                core::ptr::write_volatile(
                    rx_desc.add(i),
                    VirtqDesc {
                        addr: rx_bufs_phys[i],
                        len: (size_of::<VirtioNetHdr>() + MAX_ETH_FRAME_BYTES) as u32,
                        flags: 2, // VRING_DESC_F_WRITE
                        next: 0,
                    },
                );
                (*rx_avail).ring[i] = i as u16;
            }
            (*rx_avail).idx = NIC_DESC_COUNT as u16;

            // Configure Queue 1 (TX)
            outw(io + 0x0E, 1);
            outl(io + 0x08, (tx_vq_phys >> 12) as u32);

            outb(io + 0x12, 1 | 2 | 4); // DRIVER_OK
            outw(io + 0x10, 0); // Notify RX queue 0
        }

        let (multiqueue_hw, hw_queue_cap) = detect_nic_hw_queues(dev, virtio_feats);
        Ok(Self {
            pci_dev: *dev,
            kind: NicDriverKind::VirtioNet,
            mac,
            link_up: true,
            multiqueue_hw,
            hw_queue_cap,
            backend: NicBackend::VirtioNet {
                io_base: io,
                rx_vq_phys,
                tx_vq_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                rx_last_used: 0,
                tx_cur: 0,
            },
        })
    }

    fn transmit_frame(&mut self, frame: &[u8]) {
        if frame.is_empty() || frame.len() > MAX_ETH_FRAME_BYTES {
            return;
        }
        let hhdm = hhdm_offset();
        match &mut self.backend {
            NicBackend::IntelE1000e {
                mmio_virt,
                tx_descs_phys,
                tx_bufs_phys,
                tx_cur,
                ..
            } => unsafe {
                let idx = *tx_cur;
                let buf = (hhdm + tx_bufs_phys[idx]) as *mut u8;
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
                let desc = ((hhdm + *tx_descs_phys) as *mut E1000TxDesc).add(idx);
                core::ptr::write_volatile(
                    desc,
                    E1000TxDesc {
                        addr: tx_bufs_phys[idx],
                        length: frame.len() as u16,
                        cso: 0,
                        cmd: (1 << 0) | (1 << 1) | (1 << 3), // EOP | IFCS | RS
                        status: 0,
                        css: 0,
                        special: 0,
                    },
                );
                *tx_cur = (idx + 1) % NIC_DESC_COUNT;
                fence(Ordering::SeqCst);
                mmio_w32(*mmio_virt, 0x3818, *tx_cur as u32);
            },
            NicBackend::RealtekRtl8169 {
                mmio_virt,
                tx_descs_phys,
                tx_bufs_phys,
                tx_cur,
                ..
            } => unsafe {
                let idx = *tx_cur;
                let buf = (hhdm + tx_bufs_phys[idx]) as *mut u8;
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
                let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                let desc = ((hhdm + *tx_descs_phys) as *mut Rtl8169Desc).add(idx);
                core::ptr::write_volatile(
                    desc,
                    Rtl8169Desc {
                        opts1: (1u32 << 31) | eor | (1 << 29) | (1 << 28) | (frame.len() as u32),
                        opts2: 0,
                        addr: tx_bufs_phys[idx],
                    },
                );
                *tx_cur = (idx + 1) % NIC_DESC_COUNT;
                fence(Ordering::SeqCst);
                mmio_w8(*mmio_virt, 0x38, 0x40); // TpPoll.NPQ
            },
            NicBackend::VirtioNet {
                io_base,
                tx_vq_phys,
                tx_bufs_phys,
                tx_cur,
                ..
            } => unsafe {
                let idx = *tx_cur;
                let hdr_len = size_of::<VirtioNetHdr>();
                let buf = (hhdm + tx_bufs_phys[idx]) as *mut u8;
                core::ptr::write_bytes(buf, 0, hdr_len);
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf.add(hdr_len), frame.len());

                let tx_desc = (hhdm + *tx_vq_phys) as *mut VirtqDesc;
                let tx_avail = (hhdm + *tx_vq_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
                core::ptr::write_volatile(
                    tx_desc.add(idx),
                    VirtqDesc {
                        addr: tx_bufs_phys[idx],
                        len: (hdr_len + frame.len()) as u32,
                        flags: 0,
                        next: 0,
                    },
                );
                let avail_idx = (*tx_avail).idx;
                (*tx_avail).ring[(avail_idx as usize) % NIC_DESC_COUNT] = idx as u16;
                fence(Ordering::SeqCst);
                (*tx_avail).idx = avail_idx.wrapping_add(1);
                *tx_cur = (idx + 1) % NIC_DESC_COUNT;
                outw(*io_base + 0x10, 1); // Notify TX queue 1
            },
        }
    }

    fn poll_rx_into_ring(&mut self, net_ring: &AsutraNetRing) -> usize {
        let hhdm = hhdm_offset();
        let mut received = 0usize;

        match &mut self.backend {
            NicBackend::IntelE1000e {
                mmio_virt,
                rx_descs_phys,
                rx_bufs_phys,
                rx_cur,
                ..
            } => unsafe {
                for _ in 0..NIC_DESC_COUNT {
                    let idx = *rx_cur;
                    let desc_ptr = ((hhdm + *rx_descs_phys) as *mut E1000RxDesc).add(idx);
                    let desc = core::ptr::read_volatile(desc_ptr);
                    if (desc.status & 1) == 0 {
                        break;
                    }
                    let len = (desc.length as usize).min(MAX_ETH_FRAME_BYTES);
                    let pkt = core::slice::from_raw_parts((hhdm + rx_bufs_phys[idx]) as *const u8, len);
                    let _ = net_ring.try_push_rx(pkt);
                    core::ptr::write_volatile(
                        desc_ptr,
                        E1000RxDesc {
                            addr: rx_bufs_phys[idx],
                            length: 0,
                            checksum: 0,
                            status: 0,
                            errors: 0,
                            special: 0,
                        },
                    );
                    mmio_w32(*mmio_virt, 0x2818, idx as u32);
                    *rx_cur = (idx + 1) % NIC_DESC_COUNT;
                    received += 1;
                }
            },
            NicBackend::RealtekRtl8169 {
                rx_descs_phys,
                rx_bufs_phys,
                rx_cur,
                ..
            } => unsafe {
                for _ in 0..NIC_DESC_COUNT {
                    let idx = *rx_cur;
                    let desc_ptr = ((hhdm + *rx_descs_phys) as *mut Rtl8169Desc).add(idx);
                    let desc = core::ptr::read_volatile(desc_ptr);
                    if (desc.opts1 & (1u32 << 31)) != 0 {
                        break;
                    }
                    let len = ((desc.opts1 & 0x3FFF) as usize).min(MAX_ETH_FRAME_BYTES);
                    let pkt = core::slice::from_raw_parts((hhdm + rx_bufs_phys[idx]) as *const u8, len);
                    let _ = net_ring.try_push_rx(pkt);
                    let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                    core::ptr::write_volatile(
                        desc_ptr,
                        Rtl8169Desc {
                            opts1: (1u32 << 31) | eor | (MAX_ETH_FRAME_BYTES as u32),
                            opts2: 0,
                            addr: rx_bufs_phys[idx],
                        },
                    );
                    *rx_cur = (idx + 1) % NIC_DESC_COUNT;
                    received += 1;
                }
            },
            NicBackend::VirtioNet {
                io_base,
                rx_vq_phys,
                rx_bufs_phys,
                rx_last_used,
                ..
            } => unsafe {
                let rx_avail = (hhdm + *rx_vq_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
                let rx_used = (hhdm + *rx_vq_phys + 4096) as *const VirtqUsed;
                let used_idx = core::ptr::read_volatile(&(*rx_used).idx);
                while *rx_last_used != used_idx {
                    let elem = (*rx_used).ring[(*rx_last_used as usize) % NIC_DESC_COUNT];
                    let desc_id = (elem.id as usize) % NIC_DESC_COUNT;
                    let hdr_len = size_of::<VirtioNetHdr>();
                    let total_len = elem.len as usize;
                    if total_len > hdr_len {
                        let pkt_len = (total_len - hdr_len).min(MAX_ETH_FRAME_BYTES);
                        let pkt = core::slice::from_raw_parts(
                            ((hhdm + rx_bufs_phys[desc_id]) as *const u8).add(hdr_len),
                            pkt_len,
                        );
                        let _ = net_ring.try_push_rx(pkt);
                    }
                    let avail_i = (*rx_avail).idx;
                    (*rx_avail).ring[(avail_i as usize) % NIC_DESC_COUNT] = desc_id as u16;
                    (*rx_avail).idx = avail_i.wrapping_add(1);
                    *rx_last_used = rx_last_used.wrapping_add(1);
                    received += 1;
                }
                if received > 0 {
                    outw(*io_base + 0x10, 0);
                }
            },
        }

        received
    }
}

pub fn register_primary_nic(ctrl: NicController) {
    unsafe {
        if NET_RING_PHYS != 0 {
            let ring = &mut *((hhdm_offset() + NET_RING_PHYS) as *mut AsutraNetRing);
            ring.init_in_place(ctrl.kind, ctrl.mac, ctrl.link_up);
        }
        PRIMARY_NIC = Some(ctrl);
    }
    let _ = init_rss_queues(1);
}

/// Configures full NUMA-local lock-free TX/RX DMA descriptor rings and packet pools for ALL
/// 4 per-core NIC queues (`Q0..Q3`), plus per-core MSI-X vectors on multi-queue capable NICs.
/// - Multi-queue hardware (`RTL8125`, `igb`/`ixgbe`, `VirtIO-Net` with `VIRTIO_NET_F_MQ`)
///   binds all queues directly to hardware MMIO/virtqueue rings and routes TX/RX lock-free.
/// - Legacy single-queue NICs (`e1000e`, `RTL8169`) still allocate NUMA-local packet pools
///   for `Q0..Q3` while safely restricting hardware MMIO writes to queue 0 only.
pub fn init_rss_queues(online_cores: u32) -> u16 {
    let target = (online_cores as usize).max(1).min(MAX_NIC_RSS_QUEUES);
    let pool_target = target.max(NIC_POOL_QUEUES).min(MAX_NIC_RSS_QUEUES);
    let mut msix_any = false;
    let hhdm = hhdm_offset();

    unsafe {
        let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NIC)).as_ref() else {
            NIC_RSS_COUNT.store(0, Ordering::Release);
            NIC_POOL_COUNT.store(0, Ordering::Release);
            NIC_MSIX_ACTIVE.store(false, Ordering::Release);
            NIC_MQ_HW.store(false, Ordering::Release);
            return 0;
        };

        let is_mq = ctrl.multiqueue_hw;
        let hw_queues = if is_mq {
            target.min(ctrl.hw_queue_cap.max(1) as usize)
        } else {
            1
        };
        let msix_entries = crate::arch::apic::msix_table_size(&ctrl.pci_dev);

        let (base_rx_phys, base_tx_phys, base_rx_bufs, base_tx_bufs) = match ctrl.backend {
            NicBackend::IntelE1000e {
                rx_descs_phys,
                tx_descs_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                ..
            } => (rx_descs_phys, tx_descs_phys, rx_bufs_phys, tx_bufs_phys),
            NicBackend::RealtekRtl8169 {
                rx_descs_phys,
                tx_descs_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                ..
            } => (rx_descs_phys, tx_descs_phys, rx_bufs_phys, tx_bufs_phys),
            NicBackend::VirtioNet {
                rx_vq_phys,
                tx_vq_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                ..
            } => (rx_vq_phys, tx_vq_phys, rx_bufs_phys, tx_bufs_phys),
        };

        let table = &mut *core::ptr::addr_of_mut!(NIC_QUEUES);

        let mut q = 0usize;
        let mut hw_active_count = 0u16;
        let mut pool_ready_count = 0u16;
        while q < pool_target {
            let core_node = crate::arch::smp::cpu_local(q)
                .map(|c| c.numa_node.load(Ordering::Relaxed))
                .unwrap_or(0);
            let is_hw_q = q < hw_queues;

            let (rx_phys, tx_phys, rx_bufs, tx_bufs) = if q == 0 {
                (base_rx_phys, base_tx_phys, base_rx_bufs, base_tx_bufs)
            } else {
                let is_virtio = matches!(ctrl.backend, NicBackend::VirtioNet { .. });
                let rx_p = if table[q].rx_descs_phys != 0 && !(is_virtio && is_hw_q) {
                    Some(table[q].rx_descs_phys)
                } else if is_virtio && is_hw_q {
                    alloc_contiguous_frames_numa(2, core_node)
                } else {
                    alloc_frame_numa(core_node)
                };
                let tx_p = if table[q].tx_descs_phys != 0 && !(is_virtio && is_hw_q) {
                    Some(table[q].tx_descs_phys)
                } else if is_virtio && is_hw_q {
                    alloc_contiguous_frames_numa(2, core_node)
                } else {
                    alloc_frame_numa(core_node)
                };
                let (Some(rx_p), Some(tx_p)) = (rx_p, tx_p) else {
                    break;
                };

                // Allocate (or reuse) full NUMA-local TX/RX packet frame pools for Q1..Q3.
                let mut rx_pool = table[q].rx_bufs_phys;
                let mut tx_pool = table[q].tx_bufs_phys;
                let mut pool_ok = true;
                for idx in 0..NIC_DESC_COUNT {
                    if rx_pool[idx] == 0 {
                        match alloc_frame_numa(core_node) {
                            Some(rb) => rx_pool[idx] = rb,
                            None => {
                                pool_ok = false;
                                break;
                            }
                        }
                    }
                    if tx_pool[idx] == 0 {
                        match alloc_frame_numa(core_node) {
                            Some(tb) => tx_pool[idx] = tb,
                            None => {
                                pool_ok = false;
                                break;
                            }
                        }
                    }
                }
                if !pool_ok {
                    break;
                }
                fence(Ordering::Release);

                // Populate descriptors and program hardware queue base registers on true MQ NICs.
                if is_hw_q {
                    match ctrl.backend {
                        NicBackend::IntelE1000e { mmio_virt, .. } if is_mq => {
                            let rx_ring = (hhdm + rx_p) as *mut E1000RxDesc;
                            let tx_ring = (hhdm + tx_p) as *mut E1000TxDesc;
                            for idx in 0..NIC_DESC_COUNT {
                                core::ptr::write_volatile(
                                    rx_ring.add(idx),
                                    E1000RxDesc {
                                        addr: rx_pool[idx],
                                        length: 0,
                                        checksum: 0,
                                        status: 0,
                                        errors: 0,
                                        special: 0,
                                    },
                                );
                                core::ptr::write_volatile(
                                    tx_ring.add(idx),
                                    E1000TxDesc {
                                        addr: tx_pool[idx],
                                        length: 0,
                                        cso: 0,
                                        cmd: 0,
                                        status: 1, // DD
                                        css: 0,
                                        special: 0,
                                    },
                                );
                            }
                            fence(Ordering::Release);
                            let rdbal = 0xC000usize + q * 0x40;
                            let tdbal = 0xE000usize + q * 0x40;
                            mmio_w32(mmio_virt, rdbal, rx_p as u32);
                            mmio_w32(mmio_virt, rdbal + 4, (rx_p >> 32) as u32);
                            mmio_w32(mmio_virt, rdbal + 8, (NIC_DESC_COUNT * size_of::<E1000RxDesc>()) as u32);
                            mmio_w32(mmio_virt, rdbal + 16, 0);
                            mmio_w32(mmio_virt, rdbal + 24, (NIC_DESC_COUNT - 1) as u32);
                            mmio_w32(mmio_virt, tdbal, tx_p as u32);
                            mmio_w32(mmio_virt, tdbal + 4, (tx_p >> 32) as u32);
                            mmio_w32(mmio_virt, tdbal + 8, (NIC_DESC_COUNT * size_of::<E1000TxDesc>()) as u32);
                            mmio_w32(mmio_virt, tdbal + 16, 0);
                            mmio_w32(mmio_virt, tdbal + 24, 0);
                        }
                        NicBackend::RealtekRtl8169 { mmio_virt, .. } if is_mq => {
                            let rx_ring = (hhdm + rx_p) as *mut Rtl8169Desc;
                            let tx_ring = (hhdm + tx_p) as *mut Rtl8169Desc;
                            for idx in 0..NIC_DESC_COUNT {
                                let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                                core::ptr::write_volatile(
                                    rx_ring.add(idx),
                                    Rtl8169Desc {
                                        opts1: (1u32 << 31) | eor | (MAX_ETH_FRAME_BYTES as u32),
                                        opts2: 0,
                                        addr: rx_pool[idx],
                                    },
                                );
                                core::ptr::write_volatile(
                                    tx_ring.add(idx),
                                    Rtl8169Desc {
                                        opts1: eor,
                                        opts2: 0,
                                        addr: tx_pool[idx],
                                    },
                                );
                            }
                            fence(Ordering::Release);
                            mmio_w8(mmio_virt, 0x50, 0xC0);
                            let rx_off = 0xE4usize + q * 8;
                            let tx_off = 0x20usize + q * 8;
                            mmio_w32(mmio_virt, rx_off, rx_p as u32);
                            mmio_w32(mmio_virt, rx_off + 4, (rx_p >> 32) as u32);
                            mmio_w32(mmio_virt, tx_off, tx_p as u32);
                            mmio_w32(mmio_virt, tx_off + 4, (tx_p >> 32) as u32);
                            mmio_w8(mmio_virt, 0x50, 0x00);
                        }
                        NicBackend::VirtioNet { io_base, .. } if is_mq => {
                            let rx_desc = (hhdm + rx_p) as *mut VirtqDesc;
                            let rx_avail = (hhdm + rx_p + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
                            for idx in 0..NIC_DESC_COUNT {
                                core::ptr::write_volatile(
                                    rx_desc.add(idx),
                                    VirtqDesc {
                                        addr: rx_pool[idx],
                                        len: (size_of::<VirtioNetHdr>() + MAX_ETH_FRAME_BYTES) as u32,
                                        flags: 2, // VRING_DESC_F_WRITE
                                        next: 0,
                                    },
                                );
                                (*rx_avail).ring[idx] = idx as u16;
                            }
                            (*rx_avail).idx = NIC_DESC_COUNT as u16;
                            fence(Ordering::Release);
                            let rx_vq_id = (q * 2) as u16;
                            let tx_vq_id = (q * 2 + 1) as u16;
                            outw(io_base + 0x0E, rx_vq_id);
                            outl(io_base + 0x08, (rx_p >> 12) as u32);
                            outw(io_base + 0x0E, tx_vq_id);
                            outl(io_base + 0x08, (tx_p >> 12) as u32);
                            outw(io_base + 0x10, rx_vq_id);
                        }
                        _ => {}
                    }
                }
                (rx_p, tx_p, rx_pool, tx_pool)
            };

            let desired_vec = crate::arch::apic::nic_vector_for_queue(q);
            let (msix_entry, x86_vec) = if is_hw_q && msix_entries > 0 {
                let entry_idx = if (q as u16) < msix_entries {
                    q as u16
                } else {
                    0
                };
                if let Some(route) = crate::arch::apic::route_pci_msix_entry(
                    &ctrl.pci_dev,
                    entry_idx,
                    desired_vec,
                    q as u32,
                ) {
                    msix_any = true;
                    (entry_idx, route.vector)
                } else {
                    (0, crate::arch::apic::IRQ_VEC_NIC)
                }
            } else {
                (0, crate::arch::apic::IRQ_VEC_NIC)
            };

            table[q] = NicRssQueue {
                qid: q as u16,
                bound_core: q as u16,
                msix_entry,
                msix_vector: x86_vec,
                numa_node: core_node,
                hw_backed: is_hw_q,
                active: is_hw_q,
                rx_descs_phys: rx_phys,
                tx_descs_phys: tx_phys,
                rx_bufs_phys: rx_bufs,
                tx_bufs_phys: tx_bufs,
                rx_head: AtomicUsize::new(0),
                rx_tail: AtomicUsize::new(0),
                tx_head: AtomicUsize::new(0),
                tx_tail: AtomicUsize::new(0),
                rx_cur: 0,
                tx_cur: 0,
                rx_packets: AtomicU64::new(0),
                tx_packets: AtomicU64::new(0),
                sg_tx_chains: AtomicU64::new(0),
                sg_rx_chains: AtomicU64::new(0),
                lock: AtomicBool::new(false),
            };
            pool_ready_count = pool_ready_count.saturating_add(1);
            if is_hw_q {
                hw_active_count = hw_active_count.saturating_add(1);
            }
            q += 1;
        }

        NIC_MQ_HW.store(is_mq, Ordering::Release);
        NIC_MSIX_ACTIVE.store(msix_any, Ordering::Release);
        NIC_POOL_COUNT.store(pool_ready_count as u8, Ordering::Release);
        NIC_RSS_COUNT.store(hw_active_count as u8, Ordering::Release);
        hw_active_count
    }
}

/// Returns the number of per-core NIC queues with full NUMA-local TX/RX packet pools (`Q0..Q3`).
#[inline(always)]
pub fn nic_pool_queue_count() -> u16 {
    NIC_POOL_COUNT.load(Ordering::Acquire) as u16
}

/// Returns `true` if per-core NIC RSS MSI-X entries were programmed by `init_rss_queues`.
#[inline(always)]
pub fn nic_rss_msix_active() -> bool {
    NIC_MSIX_ACTIVE.load(Ordering::Acquire)
}

/// Returns `true` if the bound NIC exposes true hardware multi-queue RSS.
#[inline(always)]
pub fn nic_is_multiqueue_hw() -> bool {
    NIC_MQ_HW.load(Ordering::Acquire)
}

/// Maps `core_id` to its assigned RSS queue slot (`0` fallback when single-queue).
#[inline(always)]
pub fn rss_queue_for_core(core_id: u32) -> usize {
    let count = NIC_RSS_COUNT.load(Ordering::Acquire) as usize;
    if count <= 1 {
        0
    } else {
        (core_id as usize) % count
    }
}

/// Returns the number of configured per-core hardware-backed NIC RSS queues.
#[inline(always)]
pub fn nic_rss_queue_count() -> u16 {
    NIC_RSS_COUNT.load(Ordering::Acquire) as u16
}

/// Arms interrupt delivery on the bound PCIe NIC (e1000e IMS / RTL8169 IMR / VirtIO IRQ).
pub fn arm_nic_irq() {
    unsafe {
        if let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NIC)).as_ref() {
            match ctrl.backend {
                NicBackend::IntelE1000e { mmio_virt, .. } => {
                    let _ = mmio_r32(mmio_virt, 0x00C0); // Clear pending ICR
                    mmio_w32(mmio_virt, 0x00D0, (1 << 7) | (1 << 2) | (1 << 0)); // RXT0 | LSC | TXDW
                }
                NicBackend::RealtekRtl8169 { mmio_virt, .. } => {
                    core::ptr::write_volatile((mmio_virt + 0x3E) as *mut u16, 0xFFFF);
                    core::ptr::write_volatile((mmio_virt + 0x3C) as *mut u16, 0x0005); // ROK | TOK
                }
                NicBackend::VirtioNet { io_base, .. } => {
                    let _ = inb(io_base + 0x13); // Ack ISR status
                }
            }
            NIC_IRQ_ARMED.store(true, Ordering::Release);
        }
    }
}

#[inline(always)]
pub fn nic_irq_seq() -> u64 {
    NIC_IRQ_SEQ.load(Ordering::Acquire)
}

#[inline(always)]
pub fn nic_rx_pending() -> bool {
    NIC_RX_READY.load(Ordering::Acquire)
}

/// Hardware ISR handler invoked from `IRQ_VEC_NIC` (`0x31`): clears controller ISR/ICR
/// without blocking on `NIC_LOCK`, bumps atomic sequence, and wakes waiting domains.
#[inline]
pub fn on_nic_irq() {
    unsafe {
        if let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NIC)).as_ref() {
            match ctrl.backend {
                NicBackend::IntelE1000e { mmio_virt, .. } => {
                    let _ = mmio_r32(mmio_virt, 0x00C0); // Read clears ICR
                }
                NicBackend::RealtekRtl8169 { mmio_virt, .. } => {
                    let isr = core::ptr::read_volatile((mmio_virt + 0x3E) as *const u16);
                    if isr != 0 {
                        core::ptr::write_volatile((mmio_virt + 0x3E) as *mut u16, isr);
                    }
                }
                NicBackend::VirtioNet { io_base, .. } => {
                    let _ = inb(io_base + 0x13); // Read clears VirtIO ISR
                }
            }
        }
    }
    NIC_IRQ_SEQ.fetch_add(1, Ordering::AcqRel);
    NIC_RX_READY.store(true, Ordering::Release);
    crate::arch::cpu::signal_irq_wake(crate::arch::cpu::IRQ_BIT_NET);
}

/// Submits a zero-copy multi-descriptor scatter-gather TX packet chain directly from
/// physical DMA segments (e.g. Ring-3 `AbGrantForge` frames) onto `NIC_QUEUES[q_idx]`.
pub fn transmit_sg_on_queue(q_idx: usize, segments: &[NicSgSegment]) -> Result<usize, &'static str> {
    if segments.is_empty() || segments.len() > NIC_DESC_COUNT {
        return Err("Invalid NIC scatter-gather chain length");
    }
    let hw_count = NIC_RSS_COUNT.load(Ordering::Acquire) as usize;
    if hw_count == 0 {
        return Err("No NIC RSS queue active");
    }
    let eff_q = if q_idx < hw_count { q_idx } else { 0 };
    let hhdm = hhdm_offset();
    let mut total_bytes = 0usize;
    unsafe {
        let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NIC)).as_ref() else {
            return Err("No primary NIC bound");
        };
        let queue = &mut (*core::ptr::addr_of_mut!(NIC_QUEUES))[eff_q];
        if !queue.active || !queue.hw_backed {
            return Err("NIC RSS queue inactive");
        }
        let is_mq = NIC_MQ_HW.load(Ordering::Acquire);
        if !is_mq && NIC_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return Err("Single-queue NIC busy");
        }

        let start = queue.tx_tail.load(Ordering::Acquire) % NIC_DESC_COUNT;
        let last_idx = segments.len() - 1;
        match ctrl.backend {
            NicBackend::IntelE1000e { mmio_virt, .. } => {
                let tx_ring = (hhdm + queue.tx_descs_phys) as *mut E1000TxDesc;
                for (i, seg) in segments.iter().enumerate() {
                    let slot = (start + i) % NIC_DESC_COUNT;
                    let cmd = if i == last_idx {
                        (1 << 0) | (1 << 1) | (1 << 3) // EOP | IFCS | RS
                    } else {
                        0
                    };
                    core::ptr::write_volatile(
                        tx_ring.add(slot),
                        E1000TxDesc {
                            addr: seg.phys,
                            length: seg.len as u16,
                            cso: 0,
                            cmd,
                            status: 0,
                            css: 0,
                            special: 0,
                        },
                    );
                    total_bytes = total_bytes.saturating_add(seg.len as usize);
                }
                let next_tail = (start + segments.len()) % NIC_DESC_COUNT;
                fence(Ordering::Release);
                queue.tx_tail.store(next_tail, Ordering::Release);
                let tdt_off = if eff_q == 0 { 0x3818 } else { 0xE000 + eff_q * 0x40 + 24 };
                mmio_w32(mmio_virt, tdt_off, next_tail as u32);
            }
            NicBackend::RealtekRtl8169 { mmio_virt, .. } => {
                let tx_ring = (hhdm + queue.tx_descs_phys) as *mut Rtl8169Desc;
                for (i, seg) in segments.iter().enumerate() {
                    let slot = (start + i) % NIC_DESC_COUNT;
                    let eor = if slot + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                    let fs = if i == 0 { 1u32 << 29 } else { 0 };
                    let ls = if i == last_idx { 1u32 << 28 } else { 0 };
                    core::ptr::write_volatile(
                        tx_ring.add(slot),
                        Rtl8169Desc {
                            opts1: (1u32 << 31) | eor | fs | ls | seg.len,
                            opts2: 0,
                            addr: seg.phys,
                        },
                    );
                    total_bytes = total_bytes.saturating_add(seg.len as usize);
                }
                let next_tail = (start + segments.len()) % NIC_DESC_COUNT;
                fence(Ordering::Release);
                queue.tx_tail.store(next_tail, Ordering::Release);
                mmio_w8(mmio_virt, 0x38, 0x40); // TpPoll.NPQ
            }
            NicBackend::VirtioNet { io_base, .. } => {
                let tx_desc = (hhdm + queue.tx_descs_phys) as *mut VirtqDesc;
                let tx_avail = (hhdm + queue.tx_descs_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
                for (i, seg) in segments.iter().enumerate() {
                    let slot = (start + i) % NIC_DESC_COUNT;
                    let next_slot = (slot + 1) % NIC_DESC_COUNT;
                    let flags = if i < last_idx { 1u16 } else { 0u16 }; // VRING_DESC_F_NEXT
                    core::ptr::write_volatile(
                        tx_desc.add(slot),
                        VirtqDesc {
                            addr: seg.phys,
                            len: seg.len,
                            flags,
                            next: if i < last_idx { next_slot as u16 } else { 0 },
                        },
                    );
                    total_bytes = total_bytes.saturating_add(seg.len as usize);
                }
                let avail_idx = (*tx_avail).idx;
                (*tx_avail).ring[(avail_idx as usize) % NIC_DESC_COUNT] = start as u16;
                let next_tail = (start + segments.len()) % NIC_DESC_COUNT;
                fence(Ordering::Release);
                (*tx_avail).idx = avail_idx.wrapping_add(1);
                queue.tx_tail.store(next_tail, Ordering::Release);
                let tx_vq_id = (eff_q * 2 + 1) as u16;
                outw(io_base + 0x10, tx_vq_id);
            }
        }
        queue.tx_packets.fetch_add(1, Ordering::Relaxed);
        queue.sg_tx_chains.fetch_add(1, Ordering::Relaxed);
        if !is_mq {
            NIC_LOCK.store(false, Ordering::Release);
        }
    }
    Ok(total_bytes)
}

/// Transmits a Ring-3 zero-copy `AbGrantForge` buffer directly over the calling core's
/// `NIC_QUEUES[core_id]` scatter-gather descriptor chain with zero bounce copies.
pub fn transmit_grant_sg(
    grant_id: u64,
    owner_domain: u64,
    byte_len: usize,
) -> Result<usize, &'static str> {
    let mut frames = [0u64; abanto_abi::grant::GRANT_MAX_PAGES_4K];
    let (page_count, grant_len, is_2m) =
        crate::proc::grant_owner_frames(grant_id, owner_domain, &mut frames)
            .ok_or("Invalid or unauthorized grant")?;
    if is_2m || page_count == 0 {
        return Err("Zero-copy NIC grant requires 4 KiB pages");
    }
    let total = byte_len.min(grant_len as usize).min(page_count * 4096);
    if total == 0 {
        return Err("Empty NIC grant TX length");
    }
    let mut segs = [NicSgSegment::EMPTY; NIC_DESC_COUNT];
    let mut seg_count = 0usize;
    let mut remaining = total;
    for &phys in frames.iter().take(page_count) {
        if remaining == 0 || seg_count >= NIC_DESC_COUNT {
            break;
        }
        let chunk = remaining.min(4096);
        segs[seg_count] = NicSgSegment {
            phys,
            len: chunk as u32,
            flags: 0,
        };
        seg_count += 1;
        remaining -= chunk;
    }
    let q_idx = rss_queue_for_core(crate::arch::smp::current_cpu_id());
    transmit_sg_on_queue(q_idx, &segs[..seg_count])
}

/// Lock-free per-queue TX packet submit directly using `NIC_QUEUES[q_idx]`'s own
/// NUMA-local DMA descriptor ring and packet frame pool (no global `NIC_LOCK`).
unsafe fn transmit_frame_on_queue(ctrl: &NicController, queue: &NicRssQueue, frame: &[u8]) {
    if frame.is_empty() || frame.len() > MAX_ETH_FRAME_BYTES {
        return;
    }
    let hhdm = hhdm_offset();
    let idx = queue.tx_tail.load(Ordering::Acquire) % NIC_DESC_COUNT;
    let next = (idx + 1) % NIC_DESC_COUNT;
    let q_idx = queue.qid as usize;

    match ctrl.backend {
        NicBackend::IntelE1000e { mmio_virt, .. } => unsafe {
            let buf = (hhdm + queue.tx_bufs_phys[idx]) as *mut u8;
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
            let desc = ((hhdm + queue.tx_descs_phys) as *mut E1000TxDesc).add(idx);
            core::ptr::write_volatile(
                desc,
                E1000TxDesc {
                    addr: queue.tx_bufs_phys[idx],
                    length: frame.len() as u16,
                    cso: 0,
                    cmd: (1 << 0) | (1 << 1) | (1 << 3),
                    status: 0,
                    css: 0,
                    special: 0,
                },
            );
            fence(Ordering::Release);
            queue.tx_tail.store(next, Ordering::Release);
            let tdt_off = if q_idx == 0 { 0x3818 } else { 0xE000 + q_idx * 0x40 + 24 };
            mmio_w32(mmio_virt, tdt_off, next as u32);
        },
        NicBackend::RealtekRtl8169 { mmio_virt, .. } => unsafe {
            let buf = (hhdm + queue.tx_bufs_phys[idx]) as *mut u8;
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
            let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
            let desc = ((hhdm + queue.tx_descs_phys) as *mut Rtl8169Desc).add(idx);
            core::ptr::write_volatile(
                desc,
                Rtl8169Desc {
                    opts1: (1u32 << 31) | eor | (1 << 29) | (1 << 28) | (frame.len() as u32),
                    opts2: 0,
                    addr: queue.tx_bufs_phys[idx],
                },
            );
            fence(Ordering::Release);
            queue.tx_tail.store(next, Ordering::Release);
            mmio_w8(mmio_virt, 0x38, 0x40);
        },
        NicBackend::VirtioNet { io_base, .. } => unsafe {
            let hdr_len = size_of::<VirtioNetHdr>();
            let buf = (hhdm + queue.tx_bufs_phys[idx]) as *mut u8;
            core::ptr::write_bytes(buf, 0, hdr_len);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf.add(hdr_len), frame.len());
            let tx_desc = (hhdm + queue.tx_descs_phys) as *mut VirtqDesc;
            let tx_avail = (hhdm + queue.tx_descs_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
            core::ptr::write_volatile(
                tx_desc.add(idx),
                VirtqDesc {
                    addr: queue.tx_bufs_phys[idx],
                    len: (hdr_len + frame.len()) as u32,
                    flags: 0,
                    next: 0,
                },
            );
            let avail_idx = (*tx_avail).idx;
            (*tx_avail).ring[(avail_idx as usize) % NIC_DESC_COUNT] = idx as u16;
            fence(Ordering::Release);
            (*tx_avail).idx = avail_idx.wrapping_add(1);
            queue.tx_tail.store(next, Ordering::Release);
            outw(io_base + 0x10, (q_idx * 2 + 1) as u16);
        },
    }
}

/// Lock-free per-queue RX poll directly using `NIC_QUEUES[q_idx]`'s own NUMA-local
/// DMA descriptor ring and packet frame pool (zero global `NIC_LOCK`).
unsafe fn poll_rx_on_queue(ctrl: &NicController, queue: &NicRssQueue, net_ring: &AsutraNetRing) -> usize {
    let hhdm = hhdm_offset();
    let q_idx = queue.qid as usize;
    let mut received = 0usize;
    let mut idx = queue.rx_head.load(Ordering::Acquire) % NIC_DESC_COUNT;

    match ctrl.backend {
        NicBackend::IntelE1000e { mmio_virt, .. } => unsafe {
            let rdt_off = if q_idx == 0 { 0x2818 } else { 0xC000 + q_idx * 0x40 + 24 };
            for _ in 0..NIC_DESC_COUNT {
                let desc_ptr = ((hhdm + queue.rx_descs_phys) as *mut E1000RxDesc).add(idx);
                let desc = core::ptr::read_volatile(desc_ptr);
                if (desc.status & 1) == 0 {
                    break;
                }
                let len = (desc.length as usize).min(MAX_ETH_FRAME_BYTES);
                let pkt = core::slice::from_raw_parts((hhdm + queue.rx_bufs_phys[idx]) as *const u8, len);
                let _ = net_ring.try_push_rx(pkt);
                core::ptr::write_volatile(
                    desc_ptr,
                    E1000RxDesc {
                        addr: queue.rx_bufs_phys[idx],
                        length: 0,
                        checksum: 0,
                        status: 0,
                        errors: 0,
                        special: 0,
                    },
                );
                fence(Ordering::Release);
                mmio_w32(mmio_virt, rdt_off, idx as u32);
                idx = (idx + 1) % NIC_DESC_COUNT;
                received += 1;
            }
        },
        NicBackend::RealtekRtl8169 { .. } => unsafe {
            for _ in 0..NIC_DESC_COUNT {
                let desc_ptr = ((hhdm + queue.rx_descs_phys) as *mut Rtl8169Desc).add(idx);
                let desc = core::ptr::read_volatile(desc_ptr);
                if (desc.opts1 & (1u32 << 31)) != 0 {
                    break;
                }
                let len = ((desc.opts1 & 0x3FFF) as usize).min(MAX_ETH_FRAME_BYTES);
                let pkt = core::slice::from_raw_parts((hhdm + queue.rx_bufs_phys[idx]) as *const u8, len);
                let _ = net_ring.try_push_rx(pkt);
                let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                core::ptr::write_volatile(
                    desc_ptr,
                    Rtl8169Desc {
                        opts1: (1u32 << 31) | eor | (MAX_ETH_FRAME_BYTES as u32),
                        opts2: 0,
                        addr: queue.rx_bufs_phys[idx],
                    },
                );
                fence(Ordering::Release);
                idx = (idx + 1) % NIC_DESC_COUNT;
                received += 1;
            }
        },
        NicBackend::VirtioNet { io_base, .. } => unsafe {
            let rx_avail = (hhdm + queue.rx_descs_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
            let rx_used = (hhdm + queue.rx_descs_phys + 4096) as *const VirtqUsed;
            let used_idx = core::ptr::read_volatile(&(*rx_used).idx) as usize;
            let mut last_used = queue.rx_head.load(Ordering::Acquire);
            while (last_used & 0xFFFF) != used_idx {
                let elem = (*rx_used).ring[last_used % NIC_DESC_COUNT];
                let desc_id = (elem.id as usize) % NIC_DESC_COUNT;
                let hdr_len = size_of::<VirtioNetHdr>();
                let total_len = elem.len as usize;
                if total_len > hdr_len {
                    let pkt_len = (total_len - hdr_len).min(MAX_ETH_FRAME_BYTES);
                    let pkt = core::slice::from_raw_parts(
                        ((hhdm + queue.rx_bufs_phys[desc_id]) as *const u8).add(hdr_len),
                        pkt_len,
                    );
                    let _ = net_ring.try_push_rx(pkt);
                }
                let avail_i = (*rx_avail).idx;
                (*rx_avail).ring[(avail_i as usize) % NIC_DESC_COUNT] = desc_id as u16;
                fence(Ordering::Release);
                (*rx_avail).idx = avail_i.wrapping_add(1);
                last_used = last_used.wrapping_add(1);
                received += 1;
            }
            if received > 0 {
                outw(io_base + 0x10, (q_idx * 2) as u16);
                queue.rx_head.store(last_used, Ordering::Release);
                return received;
            }
        },
    }

    if received > 0 {
        queue.rx_head.store(idx, Ordering::Release);
    }
    received
}

/// Flushes pending TX frames from `AsutraNetRing` to `NIC_QUEUES[core_id]` and polls RX.
/// - On multi-queue hardware (`NIC_MQ_HW == true`), dispatches directly through the calling
///   core's lock-free `NIC_QUEUES[q_idx]` ring with **zero global `NIC_LOCK`**.
/// - On single-queue legacy hardware (`e1000e`), safely serializes shared queue-0 MMIO via `NIC_LOCK`.
pub fn kick_and_poll_nic() -> usize {
    let q_idx = rss_queue_for_core(crate::arch::smp::current_cpu_id());
    let is_mq = NIC_MQ_HW.load(Ordering::Acquire);
    let mut total = 0usize;

    unsafe {
        let queue = &(*core::ptr::addr_of!(NIC_QUEUES))[q_idx];
        if !queue.active {
            return 0;
        }
        // Only acquire global NIC_LOCK on legacy single-queue hardware (`e1000e` Q0 fallback).
        if !is_mq {
            if NIC_LOCK
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return 0;
            }
        }

        NIC_RX_READY.store(false, Ordering::Release);
        if NET_RING_PHYS != 0 {
            let net_ring = &*((hhdm_offset() + NET_RING_PHYS) as *const AsutraNetRing);
            if let Some(ctrl) = (*core::ptr::addr_of!(PRIMARY_NIC)).as_ref() {
                let mut tx_buf = [0u8; MAX_ETH_FRAME_BYTES];
                let mut tx_sent = 0u64;
                while let Some(len) = net_ring.try_pop_tx(&mut tx_buf) {
                    transmit_frame_on_queue(ctrl, queue, &tx_buf[..len]);
                    tx_sent += 1;
                    total += 1;
                }
                let rx_got = poll_rx_on_queue(ctrl, queue, net_ring);
                total += rx_got;
                if tx_sent > 0 {
                    queue.tx_packets.fetch_add(tx_sent, Ordering::Relaxed);
                }
                if rx_got > 0 {
                    queue.rx_packets.fetch_add(rx_got as u64, Ordering::Relaxed);
                }
            }
        }

        if !is_mq {
            NIC_LOCK.store(false, Ordering::Release);
        }
    }
    total
}
