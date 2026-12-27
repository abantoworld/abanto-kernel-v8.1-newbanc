//! ASUTRA-GUI (`asutra-gui.aui` — Windows 7 Aero Glass Desktop & Ring-3 Compositor, Tier 6)
//!
//! Pure hardware-decoupled modular compositor: zero direct PCIe BAR, MMIO, or raw
//! physical framebuffer pointer access. All GDI surfaces, dirty-region command batching,
//! hardware cursor updates, fence synchronization, and VirtIO-GPU scanout presentation
//! route through `GdiClient` (`CapabilityKind::GdiDevice`), while ASBC glass overlays and
//! bitmap glyph rendering flow through `AsutraCommandRing` (`GpuCanvas`).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod animation;
mod api;
mod command_palette;
mod compositor;
mod core;
mod font8x8;
mod input;
mod layout;
mod occlusion;
mod personalize;
mod renderer;
mod shell_modes;
mod surface_grant;
mod trash;
mod widgets;
mod window;
mod xml_ui;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::capability::{CapabilityKind, CapabilityToken};
use abanto_abi::handoff::{BootHandoffBlock, ProcessRole};
use abanto_abi::input_ring::AsutraInputRing;
use abanto_abi::syscall::{
    sys_console_write, sys_exit, sys_gpu_submit, sys_input_poll, sys_ipc_recv, sys_query_clock,
    sys_yield,
};
use ::core::panic::PanicInfo;
use ::core::sync::atomic::Ordering;

use crate::animation::tick_window_animations;
use crate::api::GdiClient;
use crate::compositor::{
    build_flat_fill_shader, build_glass_sdf_shader, build_header_sdf_shader,
    build_soft_glass_shader, prepare_gdi_shadow_pass, present_to_vram, ChronoPulse, FramePacer,
    GpuCanvas,
};
use crate::core::GuiVfsClient;
use crate::input::{
    compute_cursor_shape, compute_hover_target, drain_and_coalesce_input, hover_target_rect,
    process_input_frame, process_pointer_pulse,
};
use crate::layout::Rect;
use crate::personalize::personalize_ref;
use crate::renderer::compose_frame;
use crate::surface_grant::surface_grants_mut;
use crate::widgets::{
    refresh_adm_state, setup_is_installing, tick_firefox_downloads, tick_firefox_ember_1hz,
    tick_setup_installer,
};
use crate::window::{win_ref, WindowKind, WindowManager};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(201);
}

fn find_cap_token(handoff: &BootHandoffBlock, kind: CapabilityKind) -> Option<CapabilityToken> {
    let count = (handoff.capability_count as usize).min(handoff.capabilities.len());
    for i in 0..count {
        let tok = handoff.capabilities[i];
        if tok.is_valid() && tok.kind == kind {
            return Some(tok);
        }
    }
    None
}

static mut WM_STORAGE: Option<WindowManager> = None;

#[no_mangle]
pub extern "C" fn _start(handoff_ptr: *const BootHandoffBlock) -> ! {
    if handoff_ptr.is_null() {
        sys_exit(1);
    }
    let handoff = unsafe { &*handoff_ptr };
    if !handoff.is_compatible() || handoff.role != ProcessRole::AsutraGui {
        sys_exit(2);
    }

    let console_cap = find_cap_token(handoff, CapabilityKind::ConsolePort)
        .map(|c| c.handle)
        .unwrap_or(0);
    let ipc_cap = find_cap_token(handoff, CapabilityKind::IpcEndpoint).map(|c| c.handle);
    let input_cap = find_cap_token(handoff, CapabilityKind::InputEventRing);
    let mod_cap = find_cap_token(handoff, CapabilityKind::ModuleManager).map(|c| c.handle);
    let power_cap = find_cap_token(handoff, CapabilityKind::PowerControl).map(|c| c.handle);
    let net_sock_cap = find_cap_token(handoff, CapabilityKind::NetSocketEndpoint).map(|c| c.handle);
    let fs_cap = find_cap_token(handoff, CapabilityKind::FsVfsEndpoint)
        .map(|c| c.handle)
        .unwrap_or(0);
    let gdi_cap = find_cap_token(handoff, CapabilityKind::GdiDevice).map(|c| c.handle);

    let ring_cap = find_cap_token(handoff, CapabilityKind::GpuCommandRing).unwrap_or_else(|| {
        let _ = sys_console_write(console_cap, b"[ASUTRA-GUI] Warning: Missing GpuCommandRing capability, allocating fallback ring token.\n");
        CapabilityToken {
            handle: 0xFF,
            kind: CapabilityKind::GpuCommandRing,
            _pad: 0,
            rights: abanto_abi::capability::CapabilityRights(0x1F),
            base_vaddr: 0x0000_0020_0000_0000u64,
            byte_len: 4096 * 4,
            kernel_seal: 0,
        }
    });

    let vaddr = if ring_cap.base_vaddr == 0 {
        0x0000_0020_0000_0000u64
    } else {
        ring_cap.base_vaddr
    };

    let gpu_ring = unsafe { &mut *(vaddr as *mut AsutraCommandRing) };
    if gpu_ring.magic != AsutraCommandRing::RING_MAGIC {
        gpu_ring.init_in_place(1024, 768, 1024 * 4, 32);
    }

    let input_ring = input_cap
        .filter(|t| t.base_vaddr != 0)
        .map(|t| unsafe { &*(t.base_vaddr as *const AsutraInputRing) });

    let w = gpu_ring.scanout_width.max(640) as i32;
    let h = gpu_ring.scanout_height.max(480) as i32;

    let mut gdi = GdiClient::new(gdi_cap);
    if gdi.init_session(w as u32, h as u32) {
        gdi.subscribe_events();
        if gdi.is_virtio_gpu() {
            let _ = sys_console_write(
                console_cap,
                b"[ASUTRA-GUI] GDI v1.0 online: VirtIO-GPU scanout + hardware cursor.\n",
            );
        } else {
            let _ = sys_console_write(
                console_cap,
                b"[ASUTRA-GUI] GDI v1.0 online: UEFI GOP/AVX2 modular compositor.\n",
            );
        }
    } else {
        let _ = sys_console_write(
            console_cap,
            b"[ASUTRA-GUI] Aero Glass Desktop Engine online (ASBC ring compositor).\n",
        );
    }

    let glass_shader = build_glass_sdf_shader(10);
    let header_shader = build_header_sdf_shader(8);
    let soft_shader = build_soft_glass_shader(10);
    let flat_shader = build_flat_fill_shader();
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(0, &glass_shader));
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(1, &header_shader));
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(2, &soft_shader));
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(3, &flat_shader));
    let _ = sys_gpu_submit(ring_cap.handle);

    let wm: &mut WindowManager = unsafe {
        let slot = &mut *::core::ptr::addr_of_mut!(WM_STORAGE);
        *slot = Some(WindowManager::new(w, h));
        slot.as_mut().unwrap_unchecked()
    };

    let mut volume = GuiVfsClient::new(fs_cap);
    let _ = volume.refresh_status();
    let _ = crate::trash::init_and_auto_purge(&mut volume);
    refresh_adm_state(mod_cap);
    surface_grants_mut().sync_active_aep(&mut gdi);

    // Open initial APM Center window cleanly on desktop startup
    let _ = wm.spawn_window(WindowKind::ApmCenter, None, None);

    let mut input_cursor: u32 = input_ring
        .map(|iring| iring.tail.value.load(Ordering::Acquire))
        .unwrap_or(0);

    let mut prev_buttons = 0u32;
    let mut prev_cx: i32 = -1;
    let mut prev_cy: i32 = -1;
    let mut prev_cursor_shape: u32 = 0;
    let mut prev_hover_target: u32 = 0;
    let mut prev_clock_sec: u64 = u64::MAX;
    let mut prev_dl_tick: u64 = u64::MAX;
    let mut prev_setup_tick: u64 = u64::MAX;
    let mut force_full_redraw = true;
    let mut loop_idx: u64 = 0;
    let mut frame_idx: u64 = 0;
    let mut ipc_buf = [0u8; 64];
    let canvas = GpuCanvas::new(gpu_ring, ring_cap.handle, w, h);
    let mut frame_pacer = FramePacer::new(1);
    let mut chrono_pulse = ChronoPulse::new(120);

    loop {
        if force_full_redraw {
            wm.damage.mark_full();
            force_full_redraw = false;
        }

        if let Some(ipc) = ipc_cap {
            if sys_ipc_recv(ipc, &mut ipc_buf) > 0 {
                refresh_adm_state(mod_cap);
                surface_grants_mut().sync_active_aep(&mut gdi);
                let _ = volume.refresh_status();
                wm.damage.mark_full();
            }
        }
        // Throttle periodic ADM/VFS status refresh so it doesn't stall input/rendering
        if loop_idx > 0 && (loop_idx % 1000 == 0) {
            refresh_adm_state(mod_cap);
            surface_grants_mut().sync_active_aep(&mut gdi);
            let _ = volume.refresh_status();
        }

        if let Some(icap) = input_cap {
            let _ = sys_input_poll(icap.handle);
        }

        // 1. Coalesce all pending mouse packets from hybrid_input.adm / xHCI ring into (total_dx, total_dy)
        let batch = drain_and_coalesce_input(
            input_ring,
            &mut input_cursor,
            prev_cx,
            prev_cy,
            prev_buttons,
            w,
            h,
        );
        let cx = batch.cursor_x;
        let cy = batch.cursor_y;
        let total_dx = batch.total_dx;
        let total_dy = batch.total_dy;
        let buttons = batch.buttons;
        let cursor_moved = cx != prev_cx || cy != prev_cy || total_dx != 0 || total_dy != 0;
        let left_down = (buttons & 1) != 0;
        let left_pressed = batch.saw_left_press;
        let left_released = batch.saw_left_release;
        let right_pressed = batch.saw_right_press;
        let middle_pressed = batch.saw_middle_press;
        let buttons_changed = buttons != prev_buttons;
        prev_buttons = buttons;

        let clock_ticks = sys_query_clock();

        let key_ui_changed = process_input_frame(
            wm,
            &batch.events[..batch.event_count],
            cx,
            cy,
            clock_ticks,
            &mut volume,
            &handoff.hardware,
            mod_cap,
            power_cap,
            net_sock_cap,
        );

        let pointer_ui_changed = process_pointer_pulse(
            wm,
            total_dx,
            total_dy,
            cx,
            cy,
            left_down,
            left_pressed,
            left_released,
            right_pressed,
            middle_pressed,
            clock_ticks,
            &mut volume,
            mod_cap,
            power_cap,
            net_sock_cap,
            input_cap.map(|t| t.handle),
        );

        let input_ui_changed = key_ui_changed || pointer_ui_changed;
        if input_ui_changed && !wm.damage.is_dirty() {
            if let Some(slot) = wm.focused_window() {
                wm.damage.mark_dirty(WindowManager::padded_shadow_rect(win_ref(slot).rect));
            }
        }

        let cursor_shape = compute_cursor_shape(wm, cx, cy);
        let hover_target = compute_hover_target(wm, cx, cy);
        let cursor_shape_changed = cursor_shape != prev_cursor_shape;
        let hover_changed = hover_target != prev_hover_target;

        if wm.dragging_win.is_none() && hover_changed {
            if let Some(r) = hover_target_rect(wm, prev_hover_target) {
                wm.damage.mark_dirty(r);
            }
            if let Some(r) = hover_target_rect(wm, hover_target) {
                wm.damage.mark_dirty(r);
            }
        }

        if wm.dragging_win.is_none() {
            let _ = tick_window_animations(wm);
        }

        // Scoped 1Hz TopBar clock/FPS damage: mark ONLY topbar_clock_rect (never full screen)
        let clock_sec = clock_ticks / 120;
        if wm.dragging_win.is_none() && !wm.overview_open && clock_sec != prev_clock_sec {
            prev_clock_sec = clock_sec;
            wm.damage.mark_dirty(wm.topbar_clock_rect());
            tick_firefox_ember_1hz(wm);
        }
        let dl_tick = clock_ticks / 24;
        if wm.dragging_win.is_none() && dl_tick != prev_dl_tick {
            prev_dl_tick = dl_tick;
            tick_firefox_downloads(wm, &mut volume);
        }
        let setup_tick = clock_ticks / 8;
        if wm.dragging_win.is_none() && setup_tick != prev_setup_tick {
            prev_setup_tick = setup_tick;
            if setup_is_installing() {
                tick_setup_installer(wm, &mut volume);
            }
        }

        // Strict dirty-only rendering: zero scene redraws when idle
        let scene_dirty = wm.damage.is_dirty();
        if scene_dirty && !wm.damage.is_full_dirty() && !gdi.has_hw_cursor() {
            // Preserve clean background pixels under the software cursor before partial DrawSpatialPanel/DrawText resets cursor_saved
            if prev_cx >= 0 && prev_cy >= 0 {
                wm.damage.mark_dirty(Rect {
                    x: prev_cx,
                    y: prev_cy,
                    w: 14,
                    h: 18,
                });
            }
            if cx != prev_cx || cy != prev_cy {
                wm.damage.mark_dirty(Rect {
                    x: cx,
                    y: cy,
                    w: 14,
                    h: 18,
                });
            }
        }

        let mut dirty_gdi_rect = None;
        let mut shadow_dirty = false;
        if scene_dirty {
            // 2. Render damaged regions into off-screen shadow_buffer first (no immediate VRAM flip)
            chrono_pulse.record_frame(clock_ticks);
            compose_frame(
                &canvas,
                wm,
                &volume,
                cx,
                cy,
                left_down,
                cursor_shape,
                clock_ticks,
                frame_idx,
                chrono_pulse.current_fps,
            );
            let _ = sys_gpu_submit(ring_cap.handle);
            dirty_gdi_rect = prepare_gdi_shadow_pass(&mut gdi, wm, true);
            shadow_dirty = true;
        } else if (cursor_moved || cursor_shape_changed || buttons_changed) && !gdi.has_hw_cursor() {
            // GOP software cursor fast path into shadow_buffer before VSync flip
            let cursor_fill = if left_down {
                personalize_ref().theme.accent
            } else {
                0xFFF8_FAFC
            };
            canvas.push(AsutraGpuCommand::draw_cursor_shaped(
                cx,
                cy,
                cursor_fill,
                0xFF0F_172A,
                cursor_shape,
            ));
            let _ = sys_gpu_submit(ring_cap.handle);
            shadow_dirty = true;
        }

        if shadow_dirty || (gdi.has_hw_cursor() && cursor_moved) {
            // 3. Wait for VSync before blitting damaged region / full frame to visible VRAM
            if shadow_dirty {
                let _ = frame_pacer.wait_for_vsync(&mut gdi);
            }
            present_to_vram(
                &canvas,
                &mut gdi,
                dirty_gdi_rect,
                cx,
                cy,
                frame_idx,
                shadow_dirty,
                cursor_moved || cursor_shape_changed,
                scene_dirty,
            );
            if scene_dirty {
                wm.damage.clear();
                wm.drag_union_dirty = None;
                frame_idx = frame_idx.wrapping_add(1);
            }
        } else if loop_idx % 60 == 0 && gdi.is_available() {
            gdi.subscribe_events();
        }

        prev_cx = cx;
        prev_cy = cy;
        prev_cursor_shape = cursor_shape;
        prev_hover_target = hover_target;
        loop_idx = loop_idx.wrapping_add(1);
        sys_yield();
    }
}
