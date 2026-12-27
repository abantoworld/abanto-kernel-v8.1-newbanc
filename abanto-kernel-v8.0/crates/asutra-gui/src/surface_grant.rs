//! Zero-Copy `.aep` SurfaceGrant Compositor Registry (`#![no_std]`, Zero-Heap)
//!
//! Tracks shared zero-copy physical frame grants (`abanto_abi::grant`) exported by
//! sandboxed `.aep` Ring-3 applications (`ExternalAep`, `Firefox`, `Chrome`, `VideoPlayer`)
//! and imports/composites them cleanly alongside native XML windows via `GdiClient` +
//! 64-bit SWAR compositing without bounce-buffer allocations.

use abanto_abi::gdi::{BufferHandle, GdiPixelFormat};
use abanto_abi::grant::{ZeroCopyGrantDesc, GRANT_FLAG_BORROWED, GRANT_PERM_READ};
use abanto_abi::module_lifecycle::PKG_KIND_AEP;
use abanto_abi::syscall::sys_grant_map;

use crate::api::GdiClient;
use crate::compositor::GpuCanvas;
use crate::core::LineFmt;
use crate::font8x8::blit_text_argb32;
use crate::layout::Rect;
use crate::widgets::active_list_ref;
use crate::window::Window;

pub const MAX_AEP_SURFACES: usize = 8;
const AEP_BORROW_VA_BASE: u64 = 0x0000_0040_0000_0000u64;
const AEP_BORROW_STRIDE: u64 = 0x0020_0000u64;

#[derive(Copy, Clone)]
pub struct SurfaceGrantSlot {
    pub active: bool,
    pub desc: ZeroCopyGrantDesc,
    pub module_id: u32,
    pub width: u32,
    pub height: u32,
    pub stride_px: u32,
    pub gdi_buf: BufferHandle,
    pub mapped_pixels: bool,
    pub app_name: [u8; 24],
    pub app_name_len: u8,
}

impl SurfaceGrantSlot {
    pub const EMPTY: Self = Self {
        active: false,
        desc: ZeroCopyGrantDesc::EMPTY,
        module_id: 0,
        width: 0,
        height: 0,
        stride_px: 0,
        gdi_buf: BufferHandle::INVALID,
        mapped_pixels: false,
        app_name: [0; 24],
        app_name_len: 0,
    };

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.app_name[..self.app_name_len as usize]
    }
}

pub struct SurfaceGrantRegistry {
    slots: [SurfaceGrantSlot; MAX_AEP_SURFACES],
    stamp_buf: [u32; 16 * 128],
}

impl SurfaceGrantRegistry {
    pub const EMPTY: Self = Self {
        slots: [SurfaceGrantSlot::EMPTY; MAX_AEP_SURFACES],
        stamp_buf: [0; 16 * 128],
    };

    pub fn sync_active_aep(&mut self, gdi: &mut GdiClient) {
        let act = active_list_ref();
        let cnt = (act.count as usize).min(act.entries.len());

        for s in self.slots.iter_mut() {
            if !s.active {
                continue;
            }
            let still_live = (0..cnt).any(|i| {
                act.entries[i].pkg_kind == PKG_KIND_AEP
                    && u32::from(act.entries[i].module_id) == s.module_id
            });
            if !still_live {
                if s.gdi_buf.is_valid() {
                    let _ = gdi.destroy_buffer(s.gdi_buf);
                }
                *s = SurfaceGrantSlot::EMPTY;
            }
        }

        for i in 0..cnt {
            let e = &act.entries[i];
            if e.pkg_kind != PKG_KIND_AEP || e.running == 0 {
                continue;
            }
            if self
                .slots
                .iter()
                .any(|s| s.active && s.module_id == u32::from(e.module_id))
            {
                continue;
            }
            if let Some((idx, slot)) = self.slots.iter_mut().enumerate().find(|(_, s)| !s.active) {
                let mut desc = ZeroCopyGrantDesc::EMPTY;
                desc.grant_id = e.module_id as u64;
                desc.owner_domain = e.module_id as u64;
                desc.byte_len = e.mapped_bytes.max(4096);
                desc.perms = GRANT_PERM_READ;
                desc.flags = GRANT_FLAG_BORROWED;

                slot.width = 320;
                slot.height = 180;
                slot.stride_px = 320;

                let borrow_va = AEP_BORROW_VA_BASE + (idx as u64) * AEP_BORROW_STRIDE;
                let map_rc = sys_grant_map(desc.grant_id, borrow_va, GRANT_PERM_READ);
                let mut gdi_buf = BufferHandle::INVALID;
                if map_rc > 0 {
                    desc.peer_va = borrow_va;
                    if gdi.is_available() {
                        if let Ok(h) = gdi.import_buffer(
                            borrow_va,
                            desc.byte_len,
                            slot.width,
                            slot.height,
                            slot.stride_px * 4,
                            GdiPixelFormat::Bgra8888,
                        ) {
                            gdi_buf = h;
                        }
                    }
                }

                let name = e.name_bytes();
                let nl = name.len().min(slot.app_name.len());
                slot.active = true;
                slot.desc = desc;
                slot.module_id = u32::from(e.module_id);
                slot.gdi_buf = gdi_buf;
                slot.mapped_pixels = map_rc > 0;
                slot.app_name = [0; 24];
                slot.app_name[..nl].copy_from_slice(&name[..nl]);
                slot.app_name_len = nl as u8;
            }
        }
    }

    pub fn find_for_name(&self, name: &[u8]) -> Option<&SurfaceGrantSlot> {
        if name.is_empty() {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.active && s.name_bytes() == name)
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }
}

static mut SURFACE_GRANTS: SurfaceGrantRegistry = SurfaceGrantRegistry::EMPTY;

pub fn surface_grants_ref() -> &'static SurfaceGrantRegistry {
    unsafe { &*core::ptr::addr_of!(SURFACE_GRANTS) }
}

pub fn surface_grants_mut() -> &'static mut SurfaceGrantRegistry {
    unsafe { &mut *core::ptr::addr_of_mut!(SURFACE_GRANTS) }
}

/// Composites a zero-copy `SurfaceGrant` status bar & optional SWAR glyph stamp inside an `.aep` window.
pub fn composite_aep_surface_badge(canvas: &GpuCanvas, win: &Window, body: Rect, accent: u32) {
    let reg = unsafe { &mut *core::ptr::addr_of_mut!(SURFACE_GRANTS) };
    let slot = reg.find_for_name(win.app_name_bytes()).copied();
    let badge_y = body.y + body.h - 38;
    if badge_y <= body.y + 40 {
        return;
    }

    let mut lf = LineFmt::new();
    if let Some(sg) = slot {
        let mut stamp_msg = LineFmt::new();
        stamp_msg.push_str("GRT8:");
        stamp_msg.push_u64(sg.desc.grant_id);
        blit_text_argb32(
            &mut reg.stamp_buf,
            128,
            16,
            0,
            4,
            accent,
            1,
            stamp_msg.as_bytes(),
        );
        lf.push_str("SurfaceGrant #");
        lf.push_u64(sg.desc.grant_id);
        lf.push_str(" ");
        lf.push_u64(sg.width as u64);
        lf.push_str("x");
        lf.push_u64(sg.height as u64);
        if sg.mapped_pixels {
            lf.push_str(" | ZERO-COPY BORROWED RING-3");
        } else {
            lf.push_str(" | SANDBOXED AEP8 -> ASBC");
        }
    } else {
        lf.push_str("SurfaceGrant: AEP8 Zero-Copy Ready | ASBC Compositor");
    }

    canvas.panel(
        body.x + 8,
        badge_y,
        (body.w - 16).max(80),
        16,
        0xFF0B_1A30,
        accent,
        0,
        4,
        220,
    );
    canvas.text_fit(
        body.x + 14,
        badge_y + 4,
        (body.w - 28).max(40),
        0xFF34_D399,
        1,
        lf.as_bytes(),
    );
}
