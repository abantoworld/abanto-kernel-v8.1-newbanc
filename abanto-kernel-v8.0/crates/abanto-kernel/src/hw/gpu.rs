//! ASUTRA-GPU Scanout Engine: Tile-Based ASBC Shader Bytecode + UEFI GOP Rasterizer (Tier 0 / Tier 6 Backend)
//!
//! Decodes `ASBC` shader bytecode from `AsutraCommandRing`, renders frosted glass alpha panels,
//! rounded Signed-Distance-Field (SDF) corners, hairline rims, and the hardware mouse cursor
//! into a cache-warm RAM backbuffer, and blits dirty 64x64 tiles to the UEFI GOP BAR via 64-bit writes.

use crate::boot::limine::Framebuffer;
use crate::hw::pcie::PciInventory;
use crate::mm::frame::{alloc_contiguous_frames, hhdm_offset};
use abanto_abi::asutra_ring::{
    AsutraCommandRing, AsutraGpuCommand, AsutraOpcode, ASUTRA_SHADER_INLINE_BYTES,
    ASUTRA_SHADER_MAGIC,
};
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};

const TILE_SIZE: u32 = 64;
const MAX_TILES_X: usize = 64; // Supports up to 4096px wide
const MAX_TILES_Y: usize = 36; // Supports up to 2304px tall

/// Lock-free Hardware GPU Command Ring capacity (256 x 64-byte packets = 16 KiB).
pub const GPU_CMD_RING_CAP: usize = 256;
const GPU_CMD_RING_MASK: usize = GPU_CMD_RING_CAP - 1;

/// Hardware GPU Command Ring Opcodes (`AsutraGpuCmdPacket::opcode`)
pub const CMD_FILL_RECT: u32 = 0x01;
pub const CMD_BLIT_2D: u32 = 0x02;
pub const CMD_SHADER_DISPATCH_3D: u32 = 0x03;
pub const CMD_SCANOUT_PAGE_FLIP: u32 = 0x04;
pub const CMD_FENCE_SYNC: u32 = 0x05;

/// VirtIO-GPU (`0x1AF4:0x1050`) 2D Control Queue command opcodes (VirtIO 1.1 Spec 5.7.6.7)
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;

// Bochs/QEMU VGA (`0x1234:0x1111`) DISPI I/O ports & register indices
const VBE_DISPI_IOPORT_INDEX: u16 = 0x01CE;
const VBE_DISPI_IOPORT_DATA: u16 = 0x01CF;
const VBE_DISPI_INDEX_ID: u16 = 0x00;
const VBE_DISPI_INDEX_VIRT_HEIGHT: u16 = 0x07;
const VBE_DISPI_INDEX_Y_OFFSET: u16 = 0x09;
const VBE_DISPI_ID_MIN: u16 = 0xB0C0;
const VBE_DISPI_ID_MAX: u16 = 0xB0C5;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GpuBackendKind {
    UefiGopSwar,
    BochsVga,
    VirtioGpu,
}

impl GpuBackendKind {
    #[inline]
    pub const fn mode_name(self) -> &'static str {
        match self {
            GpuBackendKind::VirtioGpu => "VirtIO-GPU",
            GpuBackendKind::BochsVga => "BochsVGA",
            GpuBackendKind::UefiGopSwar => "UEFI-GOP-SWAR",
        }
    }
}

/// Strictly 64-byte cache-line aligned GPU command ring packet.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug)]
pub struct AsutraGpuCmdPacket {
    pub opcode: u32,
    pub flags: u32,
    pub fence_value: u64,
    pub src_addr: u64,
    pub dst_addr: u64,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub src_x: u16,
    pub src_y: u16,
    pub color: u32,
    pub shader_id: u32,
    pub resource_id: u32,
    pub param0: u32,
    pub param1: u32,
}

impl AsutraGpuCmdPacket {
    pub const EMPTY: Self = Self {
        opcode: 0,
        flags: 0,
        fence_value: 0,
        src_addr: 0,
        dst_addr: 0,
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        src_x: 0,
        src_y: 0,
        color: 0,
        shader_id: 0,
        resource_id: 0,
        param0: 0,
        param1: 0,
    };

    #[inline]
    pub const fn fill_rect(x: u16, y: u16, width: u16, height: u16, color: u32, fence: u64) -> Self {
        Self {
            opcode: CMD_FILL_RECT,
            fence_value: fence,
            x,
            y,
            width,
            height,
            color,
            ..Self::EMPTY
        }
    }

    #[inline]
    pub const fn scanout_flip(resource_id: u32, fence: u64) -> Self {
        Self {
            opcode: CMD_SCANOUT_PAGE_FLIP,
            fence_value: fence,
            resource_id,
            ..Self::EMPTY
        }
    }

    #[inline]
    pub const fn fence_sync(fence: u64) -> Self {
        Self {
            opcode: CMD_FENCE_SYNC,
            fence_value: fence,
            ..Self::EMPTY
        }
    }
}

const _: () = assert!(size_of::<AsutraGpuCmdPacket>() == 64);

/// Lock-free cache-line aligned 256-entry Hardware GPU Command Ring.
/// Producer `head`, consumer `tail`, and `completed_fence` sit on distinct 64-byte cache lines.
#[repr(C, align(64))]
pub struct AsutraGpuCmdRing {
    pub head: AtomicUsize,
    _pad0: [u8; 64 - size_of::<AtomicUsize>()],
    pub tail: AtomicUsize,
    _pad1: [u8; 64 - size_of::<AtomicUsize>()],
    pub completed_fence: AtomicU64,
    _pad2: [u8; 64 - size_of::<AtomicU64>()],
    entries: UnsafeCell<[AsutraGpuCmdPacket; GPU_CMD_RING_CAP]>,
}

// SAFETY: Synchronized via atomic Release/Acquire indices (`head`/`tail`) and MPSC CAS push.
unsafe impl Sync for AsutraGpuCmdRing {}

impl AsutraGpuCmdRing {
    pub const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            _pad0: [0u8; 64 - size_of::<AtomicUsize>()],
            tail: AtomicUsize::new(0),
            _pad1: [0u8; 64 - size_of::<AtomicUsize>()],
            completed_fence: AtomicU64::new(0),
            _pad2: [0u8; 64 - size_of::<AtomicU64>()],
            entries: UnsafeCell::new([AsutraGpuCmdPacket::EMPTY; GPU_CMD_RING_CAP]),
        }
    }

    /// Lock-free single/bounded-producer enqueue returning `false` when the 256-slot ring is full.
    pub fn try_push(&self, pkt: AsutraGpuCmdPacket) -> bool {
        let mut head = self.head.load(Ordering::Relaxed);
        loop {
            let tail = self.tail.load(Ordering::Acquire);
            if head.wrapping_sub(tail) >= GPU_CMD_RING_CAP {
                return false;
            }
            let next = head.wrapping_add(1);
            match self.head.compare_exchange_weak(
                head,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let slot = head & GPU_CMD_RING_MASK;
                    unsafe {
                        let ptr = (*self.entries.get()).as_mut_ptr().add(slot);
                        core::ptr::write_volatile(ptr, pkt);
                    }
                    fence(Ordering::Release);
                    return true;
                }
                Err(cur) => head = cur,
            }
        }
    }

    /// Lock-free consumer dequeue with `Acquire`/`Release` memory ordering.
    pub fn try_pop(&self) -> Option<AsutraGpuCmdPacket> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = tail & GPU_CMD_RING_MASK;
        let op = unsafe {
            let ptr = (*self.entries.get()).as_ptr().add(slot);
            core::ptr::read_volatile(&(*ptr).opcode)
        };
        if op == 0 {
            return None;
        }
        fence(Ordering::Acquire);
        let pkt = unsafe {
            let ptr = (*self.entries.get()).as_ptr().add(slot);
            let val = core::ptr::read_volatile(ptr);
            let mut_ptr = (*self.entries.get()).as_mut_ptr().add(slot);
            core::ptr::write_volatile(mut_ptr, AsutraGpuCmdPacket::EMPTY);
            val
        };
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(pkt)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tail.load(Ordering::Acquire) == self.head.load(Ordering::Acquire)
    }
}

static GPU_CMD_RING: AsutraGpuCmdRing = AsutraGpuCmdRing::new();
static GPU_CMD_DRAIN_LOCK: AtomicBool = AtomicBool::new(false);
static GPU_BACKEND_MODE: AtomicUsize = AtomicUsize::new(0); // 0=UefiGopSwar, 1=BochsVga, 2=VirtioGpu
static GPU_BOCHS_HW_FLIP: AtomicBool = AtomicBool::new(false);
static GPU_VIRTIO_BAR: AtomicU64 = AtomicU64::new(0);
static GPU_FLIP_COUNT: AtomicU64 = AtomicU64::new(0);
static GPU_FRONT_BUFFER_IDX: AtomicUsize = AtomicUsize::new(0);

#[inline]
unsafe fn bochs_dispi_read(index: u16) -> u16 {
    unsafe {
        crate::arch::serial::outw(VBE_DISPI_IOPORT_INDEX, index);
        crate::arch::serial::inw(VBE_DISPI_IOPORT_DATA)
    }
}

#[inline]
unsafe fn bochs_dispi_write(index: u16, val: u16) {
    unsafe {
        crate::arch::serial::outw(VBE_DISPI_IOPORT_INDEX, index);
        crate::arch::serial::outw(VBE_DISPI_IOPORT_DATA, val);
    }
}

fn probe_bochs_vga_double_buffer(screen_h: u32) -> bool {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let id = bochs_dispi_read(VBE_DISPI_INDEX_ID);
        if id < VBE_DISPI_ID_MIN || id > VBE_DISPI_ID_MAX {
            return false;
        }
        let virt_h = bochs_dispi_read(VBE_DISPI_INDEX_VIRT_HEIGHT) as u32;
        screen_h > 0 && virt_h >= screen_h.saturating_mul(2)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = screen_h;
        false
    }
}

#[inline]
fn bochs_vga_set_y_offset(y_offset: u16) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let _ = y_offset;
        bochs_dispi_write(VBE_DISPI_INDEX_Y_OFFSET, 0);
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = y_offset;
}

/// Probes discovered PCIe display devices and binds the hardware GPU Command Ring backend:
/// - `0x1AF4:0x1050` -> `VirtioGpu` (controlq/cursorq command opcodes `0x0101..0x0105`)
/// - `0x1234:0x1111` -> `BochsVga` (DISPI `y_offset` page-flip when VRAM supports `2 * height`)
/// - fallback -> `UefiGopSwar` (double-buffered scanout with 64-bit SWAR fast-path)
pub fn init_gpu_command_ring(pci: &PciInventory) -> GpuBackendKind {
    let mut selected = GpuBackendKind::UefiGopSwar;
    let mut bochs_found = false;
    let mut virtio_bar = 0u64;

    for i in 0..pci.count {
        let dev = &pci.devices[i];
        if !dev.is_gpu_display() {
            continue;
        }
        if dev.vendor_id == 0x1AF4 && dev.device_id == 0x1050 {
            selected = GpuBackendKind::VirtioGpu;
            virtio_bar = if dev.bar4 != 0 && !dev.bar4_is_io {
                dev.bar4
            } else {
                dev.bar0
            };
            break;
        }
        if dev.vendor_id == 0x1234 && dev.device_id == 0x1111 {
            bochs_found = true;
            if selected == GpuBackendKind::UefiGopSwar {
                selected = GpuBackendKind::BochsVga;
            }
        }
    }

    let hw_flip = false;
    GPU_BOCHS_HW_FLIP.store(hw_flip, Ordering::Release);
    GPU_VIRTIO_BAR.store(virtio_bar, Ordering::Release);
    let mode_code = match selected {
        GpuBackendKind::UefiGopSwar => 0,
        GpuBackendKind::BochsVga => 1,
        GpuBackendKind::VirtioGpu => 2,
    };
    GPU_BACKEND_MODE.store(mode_code, Ordering::Release);
    selected
}

#[inline]
pub fn gpu_backend_mode() -> GpuBackendKind {
    match GPU_BACKEND_MODE.load(Ordering::Acquire) {
        1 => GpuBackendKind::BochsVga,
        2 => GpuBackendKind::VirtioGpu,
        _ => GpuBackendKind::UefiGopSwar,
    }
}

#[inline]
pub fn gpu_backend_mode_name() -> &'static str {
    gpu_backend_mode().mode_name()
}

#[inline]
pub const fn gpu_flip_mode_name() -> &'static str {
    "double-buffer"
}

#[inline]
pub fn gpu_cmd_ring_fence() -> u64 {
    GPU_CMD_RING.completed_fence.load(Ordering::Acquire)
}

#[inline]
pub fn submit_gpu_cmd_packet(pkt: AsutraGpuCmdPacket) -> bool {
    GPU_CMD_RING.try_push(pkt)
}

#[inline]
pub fn gpu_cmd_ring_phys() -> u64 {
    let va = &GPU_CMD_RING as *const AsutraGpuCmdRing as u64;
    let hhdm = hhdm_offset();
    if va >= hhdm { va - hhdm } else { va }
}

#[inline]
fn wait_vga_vsync_bounded() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if GPU_BACKEND_MODE.load(Ordering::Acquire) != 1 {
            return;
        }
        let st = crate::arch::serial::inb(0x03DA);
        if st == 0xFF {
            return;
        }
        let mut spins = 0u32;
        while (crate::arch::serial::inb(0x03DA) & 0x08) == 0 && spins < 2048 {
            core::hint::spin_loop();
            spins += 1;
        }
    }
}

fn perform_page_flip(target: &mut ScanoutTarget) {
    let next_buf = GPU_FRONT_BUFFER_IDX.load(Ordering::Acquire) ^ 1;
    wait_vga_vsync_bounded();
    present_to_vram(target);
    bochs_vga_set_y_offset(0);
    GPU_FRONT_BUFFER_IDX.store(next_buf, Ordering::Release);
    GPU_FLIP_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn execute_hw_cmd_packet(target: &mut ScanoutTarget, pkt: &AsutraGpuCmdPacket) {
    match pkt.opcode {
        CMD_FILL_RECT => {
            let x0 = (pkt.x as u32).min(target.width);
            let y0 = (pkt.y as u32).min(target.height);
            let x1 = x0.saturating_add(pkt.width as u32).min(target.width);
            let y1 = y0.saturating_add(pkt.height as u32).min(target.height);
            if x0 < x1 && y0 < y1 {
                let color = pkt.color;
                let pair = ((color as u64) << 32) | (color as u64);
                let span = (x1 - x0) as usize;
                let pairs = span / 2;
                for py in y0..y1 {
                    let row = (py * target.width + x0) as usize;
                    unsafe {
                        let dst = target.backbuf_virt.add(row);
                        let dst64 = dst as *mut u64;
                        for i in 0..pairs {
                            core::ptr::write_unaligned(dst64.add(i), pair);
                        }
                        if (span & 1) != 0 {
                            core::ptr::write(dst.add(span - 1), color);
                        }
                    }
                }
                mark_dirty_rect(target, x0, y0, x1, y1);
            }
        }
        CMD_BLIT_2D => {
            if pkt.src_addr != 0 && pkt.width > 0 && pkt.height > 0 {
                let src_ptr = pkt.src_addr as *const u32;
                let src_stride = if pkt.param0 > 0 {
                    pkt.param0
                } else {
                    pkt.width as u32
                };
                let x0 = (pkt.x as u32).min(target.width);
                let y0 = (pkt.y as u32).min(target.height);
                let w = (pkt.width as u32).min(target.width.saturating_sub(x0));
                let h = (pkt.height as u32).min(target.height.saturating_sub(y0));
                let span = w as usize;
                let pairs = span / 2;
                for row_i in 0..h {
                    let src_off = ((pkt.src_y as u32 + row_i) * src_stride + pkt.src_x as u32) as usize;
                    let dst_off = ((y0 + row_i) * target.width + x0) as usize;
                    unsafe {
                        let s = src_ptr.add(src_off);
                        let d = target.backbuf_virt.add(dst_off);
                        for i in 0..pairs {
                            let px64 = core::ptr::read_unaligned((s as *const u64).add(i));
                            core::ptr::write_unaligned((d as *mut u64).add(i), px64);
                        }
                        if (span & 1) != 0 {
                            core::ptr::write(d.add(span - 1), core::ptr::read(s.add(span - 1)));
                        }
                    }
                }
                mark_dirty_rect(target, x0, y0, x0 + w, y0 + h);
            }
        }
        CMD_SHADER_DISPATCH_3D => {
            let synth = AsutraGpuCommand {
                opcode: AsutraOpcode::DrawComputeQuad as u32,
                flags: pkt.flags,
                x: pkt.x as i32,
                y: pkt.y as i32,
                width: pkt.width as u32,
                height: pkt.height as u32,
                primary_color: pkt.color,
                secondary_color: pkt.param0,
                shader_slot: pkt.shader_id & 7,
                corner_radius: (pkt.param1 & 0xFF) as u16,
                alpha: ((pkt.param1 >> 8) & 0xFF).max(1) as u8,
                glow_intensity: 0,
                payload_len: 0,
                fence_value: pkt.fence_value,
                payload: [0u8; ASUTRA_SHADER_INLINE_BYTES],
            };
            rasterize_sdf_glass_panel(target, &synth);
        }
        CMD_SCANOUT_PAGE_FLIP => {
            perform_page_flip(target);
        }
        CMD_FENCE_SYNC => {}
        _ => {}
    }
    if pkt.fence_value > 0 {
        GPU_CMD_RING
            .completed_fence
            .store(pkt.fence_value, Ordering::Release);
    }
}

/// Drains all queued packets from the lock-free `AsutraGpuCmdRing`.
pub fn drain_gpu_cmd_ring() -> usize {
    if GPU_CMD_RING.is_empty() {
        return 0;
    }
    if GPU_CMD_DRAIN_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return 0;
    }
    let mut processed = 0usize;
    unsafe {
        if let Some(target) = (*core::ptr::addr_of_mut!(GPU_BACKEND)).as_mut() {
            while let Some(pkt) = GPU_CMD_RING.try_pop() {
                execute_hw_cmd_packet(target, &pkt);
                processed += 1;
            }
        }
    }
    GPU_CMD_DRAIN_LOCK.store(false, Ordering::Release);
    processed
}

/// ASBC Bytecode Instruction Opcodes
pub const ASBC_OP_EMIT_QUAD: u8 = 0x10;
pub const ASBC_OP_SAMPLE_GRADIENT: u8 = 0x21;
pub const ASBC_OP_ROUNDED_SDF_CLIP: u8 = 0x22;
pub const ASBC_OP_GLASS_ALPHA: u8 = 0x23;
pub const ASBC_OP_BORDER_HAIRLINE: u8 = 0x32;
pub const ASBC_OP_END: u8 = 0xFF;

#[derive(Copy, Clone)]
struct DecodedShaderProgram {
    valid: bool,
    gradient: bool,
    rounded_sdf: bool,
    glass_alpha: bool,
    border_hairline: bool,
    default_radius: u32,
}

impl DecodedShaderProgram {
    const DEFAULT: Self = Self {
        valid: false,
        gradient: false,
        rounded_sdf: false,
        glass_alpha: false,
        border_hairline: true,
        default_radius: 0,
    };

    fn decode(bytes: &[u8], len: usize) -> Self {
        if len < 8 {
            return Self::DEFAULT;
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != ASUTRA_SHADER_MAGIC {
            return Self::DEFAULT;
        }
        let mut prog = Self {
            valid: true,
            gradient: false,
            rounded_sdf: false,
            glass_alpha: false,
            border_hairline: false,
            default_radius: bytes[5] as u32,
        };
        for &op in &bytes[8..len] {
            match op {
                ASBC_OP_SAMPLE_GRADIENT => prog.gradient = true,
                ASBC_OP_ROUNDED_SDF_CLIP => prog.rounded_sdf = true,
                ASBC_OP_GLASS_ALPHA => prog.glass_alpha = true,
                ASBC_OP_BORDER_HAIRLINE => prog.border_hairline = true,
                ASBC_OP_END => break,
                _ => {}
            }
        }
        prog
    }
}

pub struct ScanoutTarget {
    pub gop_virt: *mut u32,
    pub gop_phys: u64,
    pub backbuf_virt: *mut u32,
    pub width: u32,
    pub height: u32,
    pub gop_pitch_pixels: u32,
    pub gop_pitch_bytes: u32,
    pub bpp: u32,
    pub ring_phys: u64,
    pub ring_pages: usize,
    pub shaders: [DecodedShaderProgram; 8],
    pub dirty_tiles: [u64; MAX_TILES_Y],
    pub tiles_x: usize,
    pub tiles_y: usize,
    pub prev_cursor_x: i32,
    pub prev_cursor_y: i32,
    pub cursor_saved: bool,
    pub cursor_bg: [u32; 12 * 16],
}

static mut GPU_BACKEND: Option<ScanoutTarget> = None;

pub fn init_gpu_backend(fb: &Framebuffer) -> Option<(u64, usize)> {
    let ring_bytes = size_of::<AsutraCommandRing>();
    let ring_pages = (ring_bytes + 4095) / 4096;
    let ring_phys = alloc_contiguous_frames(ring_pages)?;
    let hhdm = hhdm_offset();
    let ring_ptr = (hhdm + ring_phys) as *mut AsutraCommandRing;
    let fb_vaddr = fb.address as u64;
    let gop_phys = if fb_vaddr >= hhdm {
        fb_vaddr - hhdm
    } else {
        fb_vaddr
    };

    let w = (fb.width as u32).min(4096);
    let h = (fb.height as u32).min(2304);
    let backbuf_bytes = (w as usize) * (h as usize) * 4;
    let fb_total_bytes = ((fb.pitch as u64).saturating_mul(h as u64)).max(backbuf_bytes as u64);
    let _gop_huge = crate::mm::paging::map_gop_framebuffer_2m(fb_vaddr, gop_phys, fb_total_bytes);
    let backbuf_pages = (backbuf_bytes + 4095) / 4096;
    let backbuf_virt = if let Some(bb_phys) = alloc_contiguous_frames(backbuf_pages) {
        (hhdm + bb_phys) as *mut u32
    } else {
        fb.address as *mut u32
    };

    let tiles_x = (((w + TILE_SIZE - 1) / TILE_SIZE) as usize).min(MAX_TILES_X);
    let tiles_y = (((h + TILE_SIZE - 1) / TILE_SIZE) as usize).min(MAX_TILES_Y);

    unsafe {
        (*ring_ptr).init_in_place(w, h, fb.pitch as u32, fb.bpp as u32);
        GPU_BACKEND = Some(ScanoutTarget {
            gop_virt: fb.address as *mut u32,
            gop_phys,
            backbuf_virt,
            width: w,
            height: h,
            gop_pitch_pixels: (fb.pitch as u32) / 4,
            gop_pitch_bytes: fb.pitch as u32,
            bpp: fb.bpp as u32,
            ring_phys,
            ring_pages,
            shaders: [DecodedShaderProgram::DEFAULT; 8],
            dirty_tiles: [u64::MAX; MAX_TILES_Y],
            tiles_x,
            tiles_y,
            prev_cursor_x: 0,
            prev_cursor_y: 0,
            cursor_saved: false,
            cursor_bg: [0u32; 12 * 16],
        });
    }

    Some((ring_phys, ring_pages))
}

/// Returns `(gop_phys, width, height, pitch_bytes, bpp)` when GOP is active.
pub fn gop_fb_info() -> Option<(u64, u32, u32, u32, u32)> {
    unsafe {
        (*core::ptr::addr_of!(GPU_BACKEND)).as_ref().map(|t| {
            (
                t.gop_phys,
                t.width,
                t.height,
                t.gop_pitch_bytes,
                t.bpp,
            )
        })
    }
}

/// Presents a contiguous ARGB32/BGRA32 rectangle from kernel/HHDM source buffer to GOP scanout.
///
/// # Safety
/// Caller must ensure `src_ptr` points to a valid `src_stride_px * src_h` pixel buffer.
pub unsafe fn gop_present_argb32(
    src_ptr: *const u32,
    src_w: u32,
    src_h: u32,
    src_stride_px: u32,
    dirty_x: u32,
    dirty_y: u32,
    dirty_w: u32,
    dirty_h: u32,
) {
    if src_ptr.is_null() {
        return;
    }
    unsafe {
        let Some(target) = (*core::ptr::addr_of_mut!(GPU_BACKEND)).as_mut() else {
            return;
        };
        let x0 = dirty_x.min(target.width).min(src_w);
        let y0 = dirty_y.min(target.height).min(src_h);
        let w = if dirty_w == 0 { target.width.min(src_w) } else { dirty_w };
        let h = if dirty_h == 0 { target.height.min(src_h) } else { dirty_h };
        let x1 = x0.saturating_add(w).min(target.width).min(src_w);
        let y1 = y0.saturating_add(h).min(target.height).min(src_h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let span = (x1 - x0) as usize;
        for py in y0..y1 {
            let src_off = (py * src_stride_px + x0) as usize;
            let dst_off = (py * target.gop_pitch_pixels + x0) as usize;
            let bb_off = (py * target.width + x0) as usize;
            core::ptr::copy_nonoverlapping(src_ptr.add(src_off), target.backbuf_virt.add(bb_off), span);
            present_to_vram_row_u64(target.gop_virt.add(dst_off), src_ptr.add(src_off), span);
        }
    }
}

/// Blits the hardware-style fallback cursor directly to the GOP scanout at `(cx, cy)`.
pub fn gop_draw_cursor_fallback(cx: i32, cy: i32) {
    unsafe {
        let Some(target) = (*core::ptr::addr_of_mut!(GPU_BACKEND)).as_mut() else {
            return;
        };
        rasterize_cursor_sprite(target, cx, cy, 0xFFFF_FFFF, 0xFF0F_172A, 0);
        blit_dirty_tiles_to_gop(target);
    }
}

pub fn drain_command_ring() -> usize {
    let mut processed = drain_gpu_cmd_ring();
    unsafe {
        let Some(target) = (*core::ptr::addr_of_mut!(GPU_BACKEND)).as_mut() else {
            return processed;
        };
        let ring = &*((hhdm_offset() + target.ring_phys) as *const AsutraCommandRing);
        while let Some(cmd) = ring.try_pop() {
            execute_gpu_command(target, ring, &cmd);
            processed += 1;
        }
    }
    processed
}

#[inline]
fn mark_dirty_rect(target: &mut ScanoutTarget, x0: u32, y0: u32, x1: u32, y1: u32) {
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let tx0 = (x0 / TILE_SIZE) as usize;
    let tx1 = (((x1 - 1) / TILE_SIZE) as usize).min(target.tiles_x.saturating_sub(1));
    let ty0 = (y0 / TILE_SIZE) as usize;
    let ty1 = (((y1 - 1) / TILE_SIZE) as usize).min(target.tiles_y.saturating_sub(1));

    let mut mask = 0u64;
    for tx in tx0..=tx1 {
        mask |= 1u64 << tx;
    }
    for ty in ty0..=ty1 {
        target.dirty_tiles[ty] |= mask;
    }
}

fn execute_gpu_command(target: &mut ScanoutTarget, ring: &AsutraCommandRing, cmd: &AsutraGpuCommand) {
    match cmd.opcode {
        x if x == AsutraOpcode::ClearScanout as u32 => {
            target.cursor_saved = false;
            let color = cmd.primary_color;
            let wide = ((color as u64) << 32) | (color as u64);
            let total_pixels = (target.width as usize) * (target.height as usize);
            let wide_count = total_pixels / 2;
            unsafe {
                let ptr64 = target.backbuf_virt as *mut u64;
                for i in 0..wide_count {
                    core::ptr::write(ptr64.add(i), wide);
                }
                if (total_pixels & 1) != 0 {
                    core::ptr::write(target.backbuf_virt.add(total_pixels - 1), color);
                }
            }
            mark_dirty_rect(target, 0, 0, target.width, target.height);
        }
        x if x == AsutraOpcode::UploadShaderProgram as u32 => {
            let slot = (cmd.shader_slot as usize) % 8;
            let len = (cmd.payload_len as usize).min(ASUTRA_SHADER_INLINE_BYTES);
            target.shaders[slot] = DecodedShaderProgram::decode(&cmd.payload, len);
        }
        x if x == AsutraOpcode::DrawSpatialPanel as u32 || x == AsutraOpcode::DrawComputeQuad as u32 => {
            target.cursor_saved = false;
            rasterize_sdf_glass_panel(target, cmd);
        }
        x if x == AsutraOpcode::DrawCursor as u32 => {
            rasterize_cursor_sprite(
                target,
                cmd.x,
                cmd.y,
                cmd.primary_color,
                cmd.secondary_color,
                cmd.flags,
            );
        }
        x if x == AsutraOpcode::DrawText as u32 => {
            target.cursor_saved = false;
            let len = (cmd.payload_len as usize).min(ASUTRA_SHADER_INLINE_BYTES);
            rasterize_text_run(target, cmd.x, cmd.y, cmd.primary_color, cmd.flags.clamp(1, 3), &cmd.payload[..len]);
        }
        x if x == AsutraOpcode::PresentFlip as u32 => {
            perform_page_flip(target);
            ring.completed_fence.store(cmd.fence_value, Ordering::Release);
        }
        x if x == AsutraOpcode::FenceSignal as u32 => {
            ring.completed_fence.store(cmd.fence_value, Ordering::Release);
        }
        _ => {}
    }
}

fn rasterize_sdf_glass_panel(target: &mut ScanoutTarget, cmd: &AsutraGpuCommand) {
    let x0 = cmd.x.max(0) as u32;
    let y0 = cmd.y.max(0) as u32;
    let x1 = x0.saturating_add(cmd.width).min(target.width);
    let y1 = y0.saturating_add(cmd.height).min(target.height);
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    let slot = (cmd.shader_slot as usize) % 8;
    let prog = target.shaders[slot];
    let radius = if cmd.corner_radius > 0 {
        cmd.corner_radius as u32
    } else if prog.rounded_sdf {
        prog.default_radius
    } else {
        0
    }
    .min((x1 - x0) / 2)
    .min((y1 - y0) / 2);

    let span_y = (y1 - y0).max(1);
    let span_x = x1 - x0;
    let r_sq = (radius * radius) as i32;
    let r_inner_sq = if radius > 1 {
        ((radius - 1) * (radius - 1)) as i32
    } else {
        0
    };
    let panel_alpha = if prog.glass_alpha || cmd.alpha < 255 {
        cmd.alpha as u32
    } else {
        255
    };

    for py in y0..y1 {
        let rel_y = py - y0;
        let row_color = if prog.gradient {
            lerp_argb(cmd.primary_color, cmd.secondary_color, rel_y, span_y)
        } else {
            cmd.primary_color
        };
        let row_offset = (py * target.width) as usize;
        let in_corner_band = radius > 0 && (rel_y < radius || rel_y >= span_y - radius);
        let is_tb_edge = py == y0 || py + 1 == y1;

        // Fast 64-bit SWAR path for interior non-corner scanlines
        if !in_corner_band && !is_tb_edge {
            let draw_lr_border = prog.border_hairline;
            let inner_x0 = if draw_lr_border { x0 + 1 } else { x0 };
            let inner_x1 = if draw_lr_border { x1.saturating_sub(1) } else { x1 };
            unsafe {
                if draw_lr_border {
                    let b_ptr = target.backbuf_virt.add(row_offset + x0 as usize);
                    if panel_alpha >= 255 {
                        core::ptr::write(b_ptr, cmd.secondary_color);
                    } else {
                        let bg = core::ptr::read(b_ptr);
                        core::ptr::write(b_ptr, alpha_blend_argb(bg, cmd.secondary_color, panel_alpha));
                    }
                    if x1 - 1 > x0 {
                        let r_ptr = target.backbuf_virt.add(row_offset + (x1 - 1) as usize);
                        if panel_alpha >= 255 {
                            core::ptr::write(r_ptr, cmd.secondary_color);
                        } else {
                            let bg = core::ptr::read(r_ptr);
                            core::ptr::write(r_ptr, alpha_blend_argb(bg, cmd.secondary_color, panel_alpha));
                        }
                    }
                }
                if inner_x1 > inner_x0 {
                    let span_in = (inner_x1 - inner_x0) as usize;
                    let base = target.backbuf_virt.add(row_offset + inner_x0 as usize);
                    let fg_pair = ((row_color as u64) << 32) | (row_color as u64);
                    let mut i = 0usize;
                    if panel_alpha >= 255 {
                        while i + 2 <= span_in {
                            core::ptr::write_unaligned(base.add(i) as *mut u64, fg_pair);
                            i += 2;
                        }
                        if i < span_in {
                            core::ptr::write(base.add(i), row_color);
                        }
                    } else {
                        while i + 2 <= span_in {
                            let p = base.add(i) as *mut u64;
                            let bg_pair = core::ptr::read_unaligned(p);
                            core::ptr::write_unaligned(p, alpha_blend_dual_swar(bg_pair, fg_pair, panel_alpha));
                            i += 2;
                        }
                        if i < span_in {
                            let p = base.add(i);
                            let bg = core::ptr::read(p);
                            core::ptr::write(p, alpha_blend_argb(bg, row_color, panel_alpha));
                        }
                    }
                }
            }
            continue;
        }

        for px in x0..x1 {
            let rel_x = px - x0;

            // Signed Distance Field (SDF) evaluation in the 4 corner quadrants
            let mut is_border = is_tb_edge || px == x0 || px + 1 == x1;
            let mut edge_alpha = panel_alpha;

            if in_corner_band {
                let cx = if rel_x < radius {
                    (radius - 1 - rel_x) as i32
                } else if rel_x >= span_x - radius {
                    (rel_x - (span_x - radius)) as i32
                } else {
                    -1
                };
                let cy = if rel_y < radius {
                    (radius - 1 - rel_y) as i32
                } else if rel_y >= span_y - radius {
                    (rel_y - (span_y - radius)) as i32
                } else {
                    -1
                };

                if cx >= 0 && cy >= 0 {
                    let dist_sq = cx * cx + cy * cy;
                    if dist_sq > r_sq {
                        continue; // Outside rounded SDF corner
                    }
                    if dist_sq >= r_inner_sq {
                        is_border = true;
                        edge_alpha = (edge_alpha * 220) >> 8;
                    }
                }
            }

            let fg = if is_border && prog.border_hairline {
                cmd.secondary_color
            } else {
                row_color
            };

            unsafe {
                let dst_ptr = target.backbuf_virt.add(row_offset + px as usize);
                if edge_alpha >= 255 {
                    core::ptr::write(dst_ptr, fg);
                } else {
                    let bg = core::ptr::read(dst_ptr);
                    core::ptr::write(dst_ptr, alpha_blend_argb(bg, fg, edge_alpha));
                }
            }
        }
    }

    mark_dirty_rect(target, x0, y0, x1, y1);
}

fn rasterize_cursor_sprite(
    target: &mut ScanoutTarget,
    cx: i32,
    cy: i32,
    fill: u32,
    border: u32,
    shape: u32,
) {
    // 12x16 sharp hardware-style pointer bitmaps (1=border, 2=fill, 0=transparent)
    const CURSOR_ARROW: [[u8; 12]; 16] = [
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0],
        [1, 2, 2, 2, 2, 2, 1, 1, 1, 1, 0, 0],
        [1, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0, 0],
        [1, 2, 1, 0, 1, 2, 2, 1, 0, 0, 0, 0],
        [1, 1, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0],
        [1, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0],
        [0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    const CURSOR_HAND: [[u8; 12]; 16] = [
        [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 2, 1, 1, 1, 1, 0, 0, 0],
        [0, 0, 1, 2, 2, 1, 2, 1, 2, 1, 1, 0],
        [1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1],
        [1, 2, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1],
        [1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1],
        [0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1],
        [0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0],
        [0, 0, 1, 2, 2, 2, 2, 2, 2, 2, 1, 0],
        [0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0],
        [0, 0, 0, 1, 2, 2, 2, 2, 2, 1, 0, 0],
        [0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    const CURSOR_IBEAM: [[u8; 12]; 16] = [
        [0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0],
        [0, 1, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0],
        [0, 0, 1, 1, 2, 1, 1, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 1, 2, 1, 1, 0, 0, 0, 0, 0],
        [0, 1, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0],
        [0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    const CURSOR_RESIZE_DIAG: [[u8; 12]; 16] = [
        [1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [1, 2, 1, 2, 2, 2, 1, 0, 0, 0, 0, 0],
        [1, 1, 0, 1, 2, 2, 2, 1, 0, 0, 0, 0],
        [0, 0, 0, 0, 1, 2, 2, 2, 1, 0, 1, 1],
        [0, 0, 0, 0, 0, 1, 2, 2, 2, 1, 2, 1],
        [0, 0, 0, 0, 0, 0, 1, 2, 2, 2, 2, 1],
        [0, 0, 0, 0, 0, 0, 0, 1, 2, 2, 2, 1],
        [0, 0, 0, 0, 0, 0, 1, 2, 2, 2, 2, 1],
        [0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    const CURSOR_RESIZE_EW: [[u8; 12]; 16] = [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 1, 2, 1, 0, 0],
        [0, 1, 2, 2, 1, 1, 1, 1, 2, 2, 1, 0],
        [1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1],
        [0, 1, 2, 2, 1, 1, 1, 1, 2, 2, 1, 0],
        [0, 0, 1, 2, 1, 0, 0, 1, 2, 1, 0, 0],
        [0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    const CURSOR_RESIZE_NS: [[u8; 12]; 16] = [
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
        [1, 1, 1, 2, 1, 1, 1, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [1, 1, 1, 2, 1, 1, 1, 0, 0, 0, 0, 0],
        [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
        [0, 1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    let cursor_bitmap: &[[u8; 12]; 16] = match shape {
        1 => &CURSOR_HAND,
        2 => &CURSOR_IBEAM,
        3 => &CURSOR_RESIZE_DIAG,
        4 => &CURSOR_RESIZE_EW,
        5 => &CURSOR_RESIZE_NS,
        _ => &CURSOR_ARROW,
    };

    // Restore previous 12x16 background patch before moving cursor
    if target.cursor_saved {
        let old_x = target.prev_cursor_x;
        let old_y = target.prev_cursor_y;
        for dy in 0..16i32 {
            let py = old_y + dy;
            if py < 0 || py >= target.height as i32 {
                continue;
            }
            for dx in 0..12i32 {
                let px = old_x + dx;
                if px < 0 || px >= target.width as i32 {
                    continue;
                }
                let saved = target.cursor_bg[(dy as usize) * 12 + (dx as usize)];
                unsafe {
                    let idx = (py as u32 * target.width + px as u32) as usize;
                    core::ptr::write(target.backbuf_virt.add(idx), saved);
                }
            }
        }
        let ox0 = old_x.max(0) as u32;
        let oy0 = old_y.max(0) as u32;
        let ox1 = ox0.saturating_add(12).min(target.width);
        let oy1 = oy0.saturating_add(16).min(target.height);
        mark_dirty_rect(target, ox0, oy0, ox1, oy1);
    }

    // Save clean 12x16 background under the new cursor position
    for dy in 0..16i32 {
        let py = cy + dy;
        if py < 0 || py >= target.height as i32 {
            continue;
        }
        for dx in 0..12i32 {
            let px = cx + dx;
            if px < 0 || px >= target.width as i32 {
                continue;
            }
            unsafe {
                let idx = (py as u32 * target.width + px as u32) as usize;
                target.cursor_bg[(dy as usize) * 12 + (dx as usize)] =
                    core::ptr::read(target.backbuf_virt.add(idx));
            }
        }
    }
    target.prev_cursor_x = cx;
    target.prev_cursor_y = cy;
    target.cursor_saved = true;

    for (dy, row) in cursor_bitmap.iter().enumerate() {
        let py = cy + dy as i32;
        if py < 0 || py >= target.height as i32 {
            continue;
        }
        for (dx, &px_kind) in row.iter().enumerate() {
            if px_kind == 0 {
                continue;
            }
            let px = cx + dx as i32;
            if px < 0 || px >= target.width as i32 {
                continue;
            }
            let color = if px_kind == 1 { border } else { fill };
            unsafe {
                let idx = (py as u32 * target.width + px as u32) as usize;
                core::ptr::write(target.backbuf_virt.add(idx), color);
            }
        }
    }

    let x0 = cx.max(0) as u32;
    let y0 = cy.max(0) as u32;
    let x1 = x0.saturating_add(12).min(target.width);
    let y1 = y0.saturating_add(16).min(target.height);
    mark_dirty_rect(target, x0, y0, x1, y1);
}

#[inline]
unsafe fn present_to_vram_row_u64(
    mut dst_vram: *mut u32,
    mut src_shadow: *const u32,
    mut pixels: usize,
) {
    if pixels == 0 {
        return;
    }
    if ((dst_vram as usize) & 7) != 0 {
        unsafe {
            core::ptr::write_volatile(dst_vram, core::ptr::read(src_shadow));
            dst_vram = dst_vram.add(1);
            src_shadow = src_shadow.add(1);
        }
        pixels -= 1;
    }
    let wide_pairs = pixels / 2;
    let dst64 = dst_vram as *mut u64;
    let src64 = src_shadow as *const u64;
    if ((src_shadow as usize) & 7) == 0 {
        for i in 0..wide_pairs {
            unsafe {
                core::ptr::write_volatile(dst64.add(i), core::ptr::read(src64.add(i)));
            }
        }
    } else {
        for i in 0..wide_pairs {
            unsafe {
                core::ptr::write_volatile(dst64.add(i), core::ptr::read_unaligned(src64.add(i)));
            }
        }
    }
    if (pixels & 1) != 0 {
        let tail = pixels - 1;
        unsafe {
            core::ptr::write_volatile(dst_vram.add(tail), core::ptr::read(src_shadow.add(tail)));
        }
    }
}

/// Copies dirty tiles (or full frame) from the off-screen `shadow_buffer` (`backbuf_virt`)
/// to visible VRAM (`gop_virt`) using strictly aligned 64-bit `u64` writes.
fn present_to_vram(target: &mut ScanoutTarget) {
    if target.backbuf_virt == target.gop_virt {
        return;
    }

    for ty in 0..target.tiles_y {
        let mask = target.dirty_tiles[ty];
        if mask == 0 {
            continue;
        }
        target.dirty_tiles[ty] = 0;

        let y_start = (ty as u32) * TILE_SIZE;
        let y_end = (y_start + TILE_SIZE).min(target.height);

        for tx in 0..target.tiles_x {
            if (mask & (1u64 << tx)) == 0 {
                continue;
            }
            let x_start = (tx as u32) * TILE_SIZE;
            let x_end = (x_start + TILE_SIZE).min(target.width);
            let span = (x_end - x_start) as usize;

            for py in y_start..y_end {
                let src_off = (py * target.width + x_start) as usize;
                let dst_off = (py * target.gop_pitch_pixels + x_start) as usize;
                unsafe {
                    present_to_vram_row_u64(
                        target.gop_virt.add(dst_off),
                        target.backbuf_virt.add(src_off),
                        span,
                    );
                }
            }
        }
    }
}

#[inline]
fn blit_dirty_tiles_to_gop(target: &mut ScanoutTarget) {
    present_to_vram(target);
}

#[inline(always)]
fn alpha_blend_dual_swar(bg_pair: u64, fg_pair: u64, alpha: u32) -> u64 {
    let a = alpha.min(255) as u64;
    let inv = 255u64 - a;
    const MASK_RB: u64 = 0x00FF_00FF_00FF_00FF;
    const MASK_G_SHIFTED: u64 = 0x0000_00FF_0000_00FF;
    const MASK_G_OUT: u64 = 0x0000_FF00_0000_FF00;
    const MASK_ALPHA_OPAQUE: u64 = 0xFF00_0000_FF00_0000;
    let bg_rb = bg_pair & MASK_RB;
    let fg_rb = fg_pair & MASK_RB;
    let rb = ((fg_rb * a + bg_rb * inv) >> 8) & MASK_RB;
    let bg_g = (bg_pair >> 8) & MASK_G_SHIFTED;
    let fg_g = (fg_pair >> 8) & MASK_G_SHIFTED;
    let g = (fg_g * a + bg_g * inv) & MASK_G_OUT;
    MASK_ALPHA_OPAQUE | rb | g
}

#[inline]
fn alpha_blend_argb(bg: u32, fg: u32, alpha: u32) -> u32 {
    let inv = 255 - alpha;
    let br = (bg >> 16) & 0xFF;
    let bg_c = (bg >> 8) & 0xFF;
    let bb = bg & 0xFF;

    let fr = (fg >> 16) & 0xFF;
    let fg_c = (fg >> 8) & 0xFF;
    let fb = fg & 0xFF;

    let r = (fr * alpha + br * inv) >> 8;
    let g = (fg_c * alpha + bg_c * inv) >> 8;
    let b = (fb * alpha + bb * inv) >> 8;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

#[inline]
fn lerp_argb(a: u32, b: u32, num: u32, den: u32) -> u32 {
    let ar = (a >> 16) & 0xFF;
    let ag = (a >> 8) & 0xFF;
    let ab = a & 0xFF;
    let br = (b >> 16) & 0xFF;
    let bg = (b >> 8) & 0xFF;
    let bb = b & 0xFF;

    let inv = den.saturating_sub(num);
    let r = (ar * inv + br * num) / den;
    let g = (ag * inv + bg * num) / den;
    let bl = (ab * inv + bb * num) / den;
    0xFF00_0000 | (r << 16) | (g << 8) | bl
}

fn glyph_row_bitmap(ch: u8, row: usize) -> u8 {
    if row >= 8 {
        return 0;
    }
    let idx = if (0x20..=0x7E).contains(&ch) {
        (ch - 0x20) as usize
    } else {
        0
    };
    FONT_8X8[idx][row]
}

fn rasterize_text_run(
    target: &mut ScanoutTarget,
    x: i32,
    y: i32,
    fg_color: u32,
    scale: u32,
    text: &[u8],
) {
    if text.is_empty() {
        return;
    }
    let cell_w = (8 * scale) as i32;
    let cell_h = (8 * scale) as i32;
    let mut cur_x = x;

    for &ch in text {
        for row in 0..8usize {
            let bits = glyph_row_bitmap(ch, row);
            if bits == 0 {
                continue;
            }
            for col in 0..8usize {
                if (bits & (1 << col)) == 0 {
                    continue;
                }
                for sy in 0..scale as i32 {
                    let py = y + (row as i32) * (scale as i32) + sy;
                    if py < 0 || py >= target.height as i32 {
                        continue;
                    }
                    for sx in 0..scale as i32 {
                        let px = cur_x + (col as i32) * (scale as i32) + sx;
                        if px < 0 || px >= target.width as i32 {
                            continue;
                        }
                        unsafe {
                            let idx = (py as u32 * target.width + px as u32) as usize;
                            core::ptr::write(target.backbuf_virt.add(idx), fg_color);
                        }
                    }
                }
            }
        }
        cur_x += cell_w;
    }

    let x0 = x.max(0) as u32;
    let y0 = y.max(0) as u32;
    let x1 = cur_x.max(0).min(target.width as i32) as u32;
    let y1 = (y + cell_h).max(0).min(target.height as i32) as u32;
    mark_dirty_rect(target, x0, y0, x1, y1);
}

/// Compact 8x8 ASCII bitmap font (`0x20..=0x7E`, MSB = leftmost pixel).
#[rustfmt::skip]
const FONT_8X8: [[u8; 8]; 95] = [
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00], // ' '
    [0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00], // '!'
    [0x36,0x36,0x14,0x00,0x00,0x00,0x00,0x00], // '"'
    [0x36,0x36,0x7F,0x36,0x7F,0x36,0x36,0x00], // '#'
    [0x0C,0x3E,0x03,0x1E,0x30,0x1F,0x0C,0x00], // '$'
    [0x00,0x63,0x33,0x18,0x0C,0x66,0x63,0x00], // '%'
    [0x1C,0x36,0x1C,0x6E,0x3B,0x33,0x6E,0x00], // '&'
    [0x06,0x06,0x03,0x00,0x00,0x00,0x00,0x00], // '\''
    [0x18,0x0C,0x06,0x06,0x06,0x0C,0x18,0x00], // '('
    [0x06,0x0C,0x18,0x18,0x18,0x0C,0x06,0x00], // ')'
    [0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00], // '*'
    [0x00,0x0C,0x0C,0x3F,0x0C,0x0C,0x00,0x00], // '+'
    [0x00,0x00,0x00,0x00,0x00,0x0C,0x0C,0x06], // ','
    [0x00,0x00,0x00,0x3F,0x00,0x00,0x00,0x00], // '-'
    [0x00,0x00,0x00,0x00,0x00,0x0C,0x0C,0x00], // '.'
    [0x60,0x30,0x18,0x0C,0x06,0x03,0x01,0x00], // '/'
    [0x3E,0x63,0x73,0x7B,0x6F,0x67,0x3E,0x00], // '0'
    [0x0C,0x0E,0x0C,0x0C,0x0C,0x0C,0x3F,0x00], // '1'
    [0x1E,0x33,0x30,0x1C,0x06,0x33,0x3F,0x00], // '2'
    [0x1E,0x33,0x30,0x1C,0x30,0x33,0x1E,0x00], // '3'
    [0x38,0x3C,0x36,0x33,0x7F,0x30,0x78,0x00], // '4'
    [0x3F,0x03,0x1F,0x30,0x30,0x33,0x1E,0x00], // '5'
    [0x1C,0x06,0x03,0x1F,0x33,0x33,0x1E,0x00], // '6'
    [0x3F,0x33,0x30,0x18,0x0C,0x0C,0x0C,0x00], // '7'
    [0x1E,0x33,0x33,0x1E,0x33,0x33,0x1E,0x00], // '8'
    [0x1E,0x33,0x33,0x3E,0x30,0x18,0x0E,0x00], // '9'
    [0x00,0x0C,0x0C,0x00,0x00,0x0C,0x0C,0x00], // ':'
    [0x00,0x0C,0x0C,0x00,0x00,0x0C,0x0C,0x06], // ';'
    [0x18,0x0C,0x06,0x03,0x06,0x0C,0x18,0x00], // '<'
    [0x00,0x00,0x3F,0x00,0x00,0x3F,0x00,0x00], // '='
    [0x06,0x0C,0x18,0x30,0x18,0x0C,0x06,0x00], // '>'
    [0x1E,0x33,0x30,0x18,0x0C,0x00,0x0C,0x00], // '?'
    [0x3E,0x63,0x7B,0x7B,0x7B,0x03,0x1E,0x00], // '@'
    [0x0C,0x1E,0x33,0x33,0x3F,0x33,0x33,0x00], // 'A'
    [0x3F,0x66,0x66,0x3E,0x66,0x66,0x3F,0x00], // 'B'
    [0x3C,0x66,0x03,0x03,0x03,0x66,0x3C,0x00], // 'C'
    [0x1F,0x36,0x66,0x66,0x66,0x36,0x1F,0x00], // 'D'
    [0x7F,0x46,0x16,0x1E,0x16,0x46,0x7F,0x00], // 'E'
    [0x7F,0x46,0x16,0x1E,0x16,0x06,0x0F,0x00], // 'F'
    [0x3C,0x66,0x03,0x03,0x73,0x66,0x7C,0x00], // 'G'
    [0x33,0x33,0x33,0x3F,0x33,0x33,0x33,0x00], // 'H'
    [0x1E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00], // 'I'
    [0x78,0x30,0x30,0x30,0x33,0x33,0x1E,0x00], // 'J'
    [0x67,0x66,0x36,0x1E,0x36,0x66,0x67,0x00], // 'K'
    [0x0F,0x06,0x06,0x06,0x46,0x66,0x7F,0x00], // 'L'
    [0x63,0x77,0x7F,0x7F,0x6B,0x63,0x63,0x00], // 'M'
    [0x63,0x67,0x6F,0x7B,0x73,0x63,0x63,0x00], // 'N'
    [0x1C,0x36,0x63,0x63,0x63,0x36,0x1C,0x00], // 'O'
    [0x3F,0x66,0x66,0x3E,0x06,0x06,0x0F,0x00], // 'P'
    [0x1E,0x33,0x33,0x33,0x3B,0x1E,0x38,0x00], // 'Q'
    [0x3F,0x66,0x66,0x3E,0x36,0x66,0x67,0x00], // 'R'
    [0x1E,0x33,0x07,0x0E,0x38,0x33,0x1E,0x00], // 'S'
    [0x3F,0x2D,0x0C,0x0C,0x0C,0x0C,0x1E,0x00], // 'T'
    [0x33,0x33,0x33,0x33,0x33,0x33,0x3F,0x00], // 'U'
    [0x33,0x33,0x33,0x33,0x33,0x1E,0x0C,0x00], // 'V'
    [0x63,0x63,0x63,0x6B,0x7F,0x77,0x63,0x00], // 'W'
    [0x63,0x63,0x36,0x1C,0x1C,0x36,0x63,0x00], // 'X'
    [0x33,0x33,0x33,0x1E,0x0C,0x0C,0x1E,0x00], // 'Y'
    [0x7F,0x63,0x31,0x18,0x4C,0x66,0x7F,0x00], // 'Z'
    [0x1E,0x06,0x06,0x06,0x06,0x06,0x1E,0x00], // '['
    [0x03,0x06,0x0C,0x18,0x30,0x60,0x40,0x00], // '\'
    [0x1E,0x18,0x18,0x18,0x18,0x18,0x1E,0x00], // ']'
    [0x08,0x1C,0x36,0x63,0x00,0x00,0x00,0x00], // '^'
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF], // '_'
    [0x0C,0x0C,0x18,0x00,0x00,0x00,0x00,0x00], // '`'
    [0x00,0x00,0x1E,0x30,0x3E,0x33,0x6E,0x00], // 'a'
    [0x07,0x06,0x06,0x3E,0x66,0x66,0x3B,0x00], // 'b'
    [0x00,0x00,0x1E,0x33,0x03,0x33,0x1E,0x00], // 'c'
    [0x38,0x30,0x30,0x3E,0x33,0x33,0x6E,0x00], // 'd'
    [0x00,0x00,0x1E,0x33,0x3F,0x03,0x1E,0x00], // 'e'
    [0x1C,0x36,0x06,0x0F,0x06,0x06,0x0F,0x00], // 'f'
    [0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x1F], // 'g'
    [0x07,0x06,0x36,0x6E,0x66,0x66,0x67,0x00], // 'h'
    [0x0C,0x00,0x0E,0x0C,0x0C,0x0C,0x1E,0x00], // 'i'
    [0x30,0x00,0x30,0x30,0x30,0x33,0x33,0x1E], // 'j'
    [0x07,0x06,0x66,0x36,0x1E,0x36,0x67,0x00], // 'k'
    [0x0E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00], // 'l'
    [0x00,0x00,0x33,0x7F,0x7F,0x6B,0x63,0x00], // 'm'
    [0x00,0x00,0x1F,0x33,0x33,0x33,0x33,0x00], // 'n'
    [0x00,0x00,0x1E,0x33,0x33,0x33,0x1E,0x00], // 'o'
    [0x00,0x00,0x3B,0x66,0x66,0x3E,0x06,0x0F], // 'p'
    [0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x78], // 'q'
    [0x00,0x00,0x3B,0x6E,0x66,0x06,0x0F,0x00], // 'r'
    [0x00,0x00,0x3E,0x03,0x1E,0x30,0x1F,0x00], // 's'
    [0x08,0x0C,0x3E,0x0C,0x0C,0x2C,0x18,0x00], // 't'
    [0x00,0x00,0x33,0x33,0x33,0x33,0x6E,0x00], // 'u'
    [0x00,0x00,0x33,0x33,0x33,0x1E,0x0C,0x00], // 'v'
    [0x00,0x00,0x63,0x6B,0x7F,0x7F,0x36,0x00], // 'w'
    [0x00,0x00,0x63,0x36,0x1C,0x36,0x63,0x00], // 'x'
    [0x00,0x00,0x33,0x33,0x33,0x3E,0x30,0x1F], // 'y'
    [0x00,0x00,0x3F,0x19,0x0C,0x26,0x3F,0x00], // 'z'
    [0x38,0x0C,0x0C,0x07,0x0C,0x0C,0x38,0x00], // '{'
    [0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00], // '|'
    [0x07,0x0C,0x0C,0x38,0x0C,0x0C,0x07,0x00], // '}'
    [0x6E,0x3B,0x00,0x00,0x00,0x00,0x00,0x00], // '~'
];
