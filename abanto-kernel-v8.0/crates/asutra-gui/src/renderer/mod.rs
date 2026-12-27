//! Desktop, Windows 11 Glass & Shadows, COSMIC TopBar, GNOME Overview & Floating Dock Renderer (`#![no_std]`)

pub mod apps_view;
pub mod chrome_view;

use abanto_abi::asutra_ring::AsutraGpuCommand;

use crate::command_palette::render_command_palette;
use crate::compositor::{clip_window_rect, GpuCanvas, WINDOW_SURFACE_CACHE};
use crate::core::{GuiVfsClient, LineFmt};
use crate::font8x8::{clip_text_fit, format_clock_fps, measure_text_px};
use crate::layout::{DockTarget, Rect, DOCK_ITEMS, MAX_DOCK_ITEMS, TITLE_H, TOPBAR_H};
use crate::occlusion::{compute_occluded_mask, MAX_PANELS};
use crate::personalize::{personalize_ref, render_personalize_body};
use crate::shell_modes::{ShellParadigm, WIN11_PINNED_COUNT, WIN11_PINNED_ITEMS, WIN11_TASKBAR_H};
use crate::surface_grant::surface_grants_ref;
use crate::window::{
    win_ref, IconAction, LayoutMode, SnapMode, Window, WindowKind, WindowManager, MAX_GUI_DAMAGE,
    MAX_WINDOWS,
};
use crate::xml_ui::XmlTheme;

use apps_view::{
    render_apm_body, render_explorer_body, render_external_aep_body, render_firefox_body,
    render_terminal_body, render_video_body,
};
use chrome_view::{draw_chrome_logo, render_chrome_body, render_osk_body};
use crate::widgets::{render_filemanager_body, render_setup_body};

fn draw_wallpaper_full(canvas: &GpuCanvas, w: i32, h: i32, theme: &XmlTheme, glass_on: bool) {
    let shader = if glass_on { 2 } else { 0 };
    canvas.panel(0, 0, w, h, theme.wallpaper_bot, theme.wallpaper_bot, 3, 0, 255);
    canvas.panel(0, 0, w, h / 2, theme.wallpaper_top, theme.wallpaper_bot, shader, 0, 255);
    canvas.panel(
        w / 5,
        h / 8,
        (w * 3) / 5,
        (h * 3) / 5,
        theme.wallpaper_mid,
        theme.wallpaper_bot,
        shader,
        40,
        120,
    );
    canvas.panel(0, h - 180, w, 140, theme.wallpaper_bot, theme.wallpaper_mid, shader, 0, 160);
    canvas.text(w - 252, TOPBAR_H + 10, theme.accent, 1, b"ABANTO-KERNEL v8.1 FLAGSHIP DE");
}

fn draw_wallpaper_clipped(clip_c: &GpuCanvas, w: i32, h: i32, clip_r: Rect, theme: &XmlTheme) {
    // Opaque flat fill of exact damaged rect only (never sends full-screen ClearScanout)
    clip_c.panel_gradient_clipped(0, 0, w, h, theme.wallpaper_bot, theme.wallpaper_bot, 255);
    clip_c.panel_gradient_clipped(0, 0, w, h / 2, theme.wallpaper_top, theme.wallpaper_bot, 255);
    clip_c.panel_gradient_clipped(
        w / 5,
        h / 8,
        (w * 3) / 5,
        (h * 3) / 5,
        theme.wallpaper_mid,
        theme.wallpaper_bot,
        120,
    );
    clip_c.panel_gradient_clipped(0, h - 180, w, 140, theme.wallpaper_bot, theme.wallpaper_mid, 160);
    let tag_r = Rect {
        x: w - 252,
        y: TOPBAR_H + 10,
        w: 252,
        h: 12,
    };
    if tag_r.intersects(clip_r) {
        clip_c.text(w - 252, TOPBAR_H + 10, theme.accent, 1, b"ABANTO-KERNEL v8.1 FLAGSHIP DE");
    }
}

/// Composes the desktop scene (bounded damaged rects or full frame) + cursor into the off-screen
/// `shadow_buffer` (`GpuCanvas` / `ScanoutTarget::backbuf_virt`) without presenting to visible VRAM yet.
#[allow(clippy::too_many_arguments)]
pub fn compose_frame(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    cx: i32,
    cy: i32,
    left_down: bool,
    cursor_shape: u32,
    clock_ticks: u64,
    frame_idx: u64,
    fps: u32,
) {
    let w = wm.screen_w;
    let h = wm.screen_h;
    let ps = personalize_ref();
    let theme = &ps.theme;
    let glass_on = ps.glass_enabled;
    let corner_r = ps.corner_radius;

    let top_hit = if wm.context_menu_open || wm.start_menu_open || wm.overview_open {
        None
    } else {
        wm.hit_test_window(cx, cy)
    };

    let occluded = compute_occluded_mask(wm, glass_on);

    let mut dmg_rects = [Rect::ZERO; MAX_GUI_DAMAGE];
    let (dmg_count, full_dirty) = wm.damage.snapshot_into(&mut dmg_rects);

    if full_dirty || dmg_count == 0 {
        draw_wallpaper_full(canvas, w, h, theme, glass_on);
        render_scene_region(
            canvas,
            wm,
            volume,
            theme,
            glass_on,
            corner_r,
            top_hit,
            &occluded,
            None,
            cx,
            cy,
            left_down,
            clock_ticks,
            frame_idx,
            fps,
        );
    } else {
        for idx in 0..dmg_count {
            let raw_r = dmg_rects[idx];
            if let Some(c) = clip_window_rect(raw_r.x, raw_r.y, raw_r.w, raw_r.h, w, h) {
                let clamped_r = Rect {
                    x: c.clip_x0,
                    y: c.clip_y0,
                    w: c.copy_w,
                    h: c.copy_h,
                };
                let clipped_canvas = canvas.with_clip(clamped_r);
                draw_wallpaper_clipped(&clipped_canvas, w, h, clamped_r, theme);
                render_scene_region(
                    &clipped_canvas,
                    wm,
                    volume,
                    theme,
                    glass_on,
                    corner_r,
                    top_hit,
                    &occluded,
                    Some(clamped_r),
                    cx,
                    cy,
                    left_down,
                    clock_ticks,
                    frame_idx,
                    fps,
                );
            }
        }
    }

    canvas.push(AsutraGpuCommand::draw_cursor_shaped(
        cx,
        cy,
        if left_down { theme.accent } else { 0xFFF8_FAFC },
        0xFF0F_172A,
        cursor_shape,
    ));
}

#[allow(clippy::too_many_arguments)]
fn render_scene_region(
    dc: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    theme: &XmlTheme,
    glass_on: bool,
    corner_r: u8,
    top_hit: Option<usize>,
    occluded: &[bool; MAX_PANELS],
    clip_opt: Option<Rect>,
    cx: i32,
    cy: i32,
    left_down: bool,
    clock_ticks: u64,
    frame_idx: u64,
    fps: u32,
) {
    if !wm.overview_open {
        for (i, icon) in wm.icons.iter().enumerate() {
            let ir = icon.rect();
            if let Some(clip_r) = clip_opt {
                if !ir.intersects(clip_r) {
                    continue;
                }
            }
            let is_sel = wm.selected_icon == Some(i);
            let is_hover = !is_sel
                && !wm.context_menu_open
                && !wm.start_menu_open
                && top_hit.is_none()
                && ir.contains(cx, cy);
            let icon_r = corner_r.min(10);
            if is_sel {
                dc.panel(ir.x, ir.y, ir.w, ir.h, 0xFF25_63EB, theme.window_border, 0, icon_r, 165);
            } else if is_hover {
                dc.panel(
                    ir.x,
                    ir.y,
                    ir.w,
                    ir.h,
                    theme.window_bg,
                    theme.accent,
                    if glass_on { 2 } else { 0 },
                    icon_r,
                    125,
                );
            } else {
                dc.panel(
                    ir.x,
                    ir.y,
                    ir.w,
                    ir.h,
                    theme.topbar_bg,
                    theme.window_border_idle,
                    if glass_on { 2 } else { 0 },
                    icon_r,
                    72,
                );
            }
            if icon.action == IconAction::Chrome {
                dc.panel(ir.x + 18, ir.y + 8, 48, 36, 0xFF0F_172A, theme.window_border, 0, icon_r, 235);
                draw_chrome_logo(dc, ir.x + 30, ir.y + 14, 24);
            } else {
                dc.panel(ir.x + 18, ir.y + 8, 48, 36, icon.fill, icon.accent, 0, icon_r, 235);
                if glass_on {
                    dc.panel(ir.x + 20, ir.y + 10, 44, 10, 0xFFE0_F2FE, icon.fill, 2, 4, 85);
                }
                let bw = measure_text_px(icon.badge_bytes(), 1);
                dc.text(ir.x + 42 - bw / 2, ir.y + 22, 0xFFF8_FAFC, 1, icon.badge_bytes());
            }
            let lw = measure_text_px(icon.label_bytes(), 1);
            dc.text(ir.x + 42 - lw / 2, ir.y + 52, 0xFFF1_F5F9, 1, icon.label_bytes());
        }
    }

    let focused = wm.focused_window();
    if !wm.overview_open {
        for i in 0..wm.z_count {
            let slot = wm.z_order[i];
            let win = win_ref(slot);
            if !win.active || win.minimized {
                continue;
            }
            if slot < MAX_PANELS && occluded[slot] {
                continue;
            }
            let r = win.rect;
            let is_focus = focused == Some(slot);
            let hover_btns = top_hit == Some(slot);
            let is_dragging = wm.dragging_win == Some(slot);
            let eff_w = if is_dragging && wm.drag_locked_w > 0 {
                wm.drag_locked_w
            } else {
                r.w
            };
            let eff_h = if is_dragging && wm.drag_locked_h > 0 {
                wm.drag_locked_h
            } else {
                r.h
            };
            let padded = WindowManager::padded_shadow_rect(Rect {
                x: r.x,
                y: r.y,
                w: eff_w,
                h: eff_h,
            });
            if let Some(clip_r) = clip_opt {
                if !padded.intersects(clip_r) {
                    continue;
                }
            }

            // Windows 11 multi-layer soft drop shadow beneath active non-maximized windows
            if !win.maximized {
                let sh_r = corner_r.saturating_add(2);
                let sh_shader = if glass_on { 2 } else { 0 };
                dc.panel(
                    r.x - 4,
                    r.y + 4,
                    eff_w + 8,
                    eff_h + 6,
                    0xFF02_0617,
                    0xFF02_0617,
                    sh_shader,
                    sh_r,
                    if is_focus { 56 } else { 36 },
                );
                dc.panel(
                    r.x - 2,
                    r.y + 2,
                    eff_w + 4,
                    eff_h + 3,
                    0xFF02_0617,
                    0xFF0F_172A,
                    sh_shader,
                    sh_r,
                    if is_focus { 88 } else { 54 },
                );
            }

            let mut blitted_cached = false;
            if is_dragging {
                let cache = unsafe { &mut *::core::ptr::addr_of_mut!(WINDOW_SURFACE_CACHE) };
                if let Some(cached) = cache.find(win.id) {
                    if cached.surface_w == eff_w && cached.surface_h == eff_h && cached.is_focus == is_focus {
                        dc.blit_window_surface(cached, r.x, r.y);
                        blitted_cached = true;
                    }
                }
            }
            if !blitted_cached {
                let cache = unsafe { &mut *::core::ptr::addr_of_mut!(WINDOW_SURFACE_CACHE) };
                let surf = cache.alloc_slot(win.id, eff_w, eff_h, is_focus);
                let mut local_win = *win;
                local_win.rect = Rect {
                    x: 0,
                    y: 0,
                    w: eff_w,
                    h: eff_h,
                };
                {
                    let rec = dc.with_recorder(surf);
                    render_window(
                        &rec,
                        wm,
                        &local_win,
                        volume,
                        is_focus,
                        hover_btns,
                        cx - r.x,
                        cy - r.y,
                        left_down,
                        frame_idx,
                    );
                }
                dc.blit_window_surface(surf, r.x, r.y);
            }
        }
    } else {
        render_overview_grid(dc, wm, theme, glass_on, corner_r, cx, cy);
    }

    if wm.snap_preview != SnapMode::None {
        let preview = wm.snap_preview_rect(wm.snap_preview);
        if clip_opt.map(|c| preview.intersects(c)).unwrap_or(true) {
            dc.panel(
                preview.x + 4,
                preview.y + 4,
                (preview.w - 8).max(16),
                (preview.h - 8).max(16),
                theme.accent,
                theme.window_border,
                if glass_on { 2 } else { 0 },
                corner_r,
                88,
            );
        }
    }

    if wm.shell_paradigm.has_topbar() {
        let tb_rect = wm.topbar_rect();
        if clip_opt.map(|c| tb_rect.intersects(c)).unwrap_or(true) {
            render_topbar(dc, wm, volume, focused, clock_ticks, fps, cx, cy, theme, glass_on);
        }
    }

    if wm.shell_paradigm.has_macos_dock() {
        let dock_area = wm.dock_damage_rect();
        if clip_opt.map(|c| dock_area.intersects(c)).unwrap_or(true) {
            render_floating_dock(dc, wm, cx, cy, theme, glass_on, corner_r);
        }
    } else if wm.shell_paradigm.has_win11_bar() {
        let bar_rect = wm.win11_bar_rect();
        if clip_opt.map(|c| bar_rect.intersects(c)).unwrap_or(true) {
            render_win11_taskbar(dc, wm, volume, clock_ticks, fps, cx, cy, theme, glass_on, corner_r);
        }
    }

    if wm.start_menu_open
        && clip_opt
            .map(|c| wm.start_menu_rect().intersects(c))
            .unwrap_or(true)
    {
        render_start_menu(dc, wm, theme, corner_r);
    }

    if wm.context_menu_open
        && clip_opt
            .map(|c| wm.context_menu_rect().intersects(c))
            .unwrap_or(true)
    {
        render_context_menu(dc, wm, cx, cy, theme, corner_r);
    }

    if wm.palette.open
        && clip_opt
            .map(|c| {
                WindowManager::padded_shadow_rect(wm.palette.overlay_rect(wm.screen_w, wm.screen_h))
                    .intersects(c)
            })
            .unwrap_or(true)
    {
        render_command_palette(dc, wm, cx, cy, theme, glass_on, corner_r);
    }

    if wm.drag_payload.active != 0
        && clip_opt
            .map(|c| wm.drag_payload.ghost_rect.intersects(c))
            .unwrap_or(true)
    {
        let gr = wm.drag_payload.ghost_rect;
        let has_target = wm.drag_payload.target_app_id != 0;
        let fill = if has_target { 0xFF0E_7490 } else { 0xFF1E_3A5F };
        let border = if has_target { 0xFF67_E8F9 } else { 0xFF93_C5FD };
        dc.panel(gr.x, gr.y, gr.w, gr.h, fill, border, 0, 6, 196);
        dc.text_fit(gr.x + 8, gr.y + 11, gr.w - 16, 0xFFF8_FAFC, 1, wm.drag_payload.label_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn render_window(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    win: &Window,
    volume: &GuiVfsClient,
    is_focus: bool,
    hover_btns: bool,
    cx: i32,
    cy: i32,
    left_down: bool,
    frame_idx: u64,
) {
    let ps = personalize_ref();
    let theme = &ps.theme;
    let r = win.rect;
    let rad = if win.maximized { 0 } else { ps.corner_radius };
    let frame_top = theme.window_bg;
    let frame_bot = if is_focus {
        theme.window_border
    } else {
        theme.window_border_idle
    };
    let alpha = if ps.glass_enabled {
        if is_focus {
            theme.glass_alpha
        } else {
            theme.glass_alpha.saturating_sub(20)
        }
    } else {
        252
    };

    canvas.panel(
        r.x,
        r.y,
        r.w,
        r.h,
        frame_top,
        frame_bot,
        if ps.glass_enabled { 2 } else { 0 },
        rad,
        alpha,
    );

    if ps.glass_enabled {
        canvas.panel(
            r.x + 2,
            r.y + 2,
            r.w - 4,
            13,
            0xFFBA_E6FD,
            frame_top,
            2,
            rad.min(6),
            if is_focus { 88 } else { 40 },
        );
    }

    let clipped_title = clip_text_fit(win.title_bytes(), (r.w - 114).max(32), 1);
    canvas.text_fit(
        r.x + 12,
        r.y + 11,
        r.w - 114,
        if is_focus { theme.text_fg } else { theme.text_muted },
        1,
        clipped_title,
    );

    let bmin = r.btn_min();
    let min_hover = hover_btns && bmin.contains(cx, cy);
    canvas.panel(
        bmin.x,
        bmin.y,
        bmin.w,
        bmin.h,
        if min_hover { theme.accent } else { 0xFF1E_3A5F },
        if min_hover { 0xFFBA_E6FD } else { 0xFF93_C5FD },
        0,
        4,
        if min_hover { 250 } else { 230 },
    );
    canvas.text(bmin.x + 8, bmin.y + 6, 0xFFF8_FAFC, 1, b"_");

    let bmax = r.btn_max();
    let max_hover = hover_btns && bmax.contains(cx, cy);
    canvas.panel(
        bmax.x,
        bmax.y,
        bmax.w,
        bmax.h,
        if max_hover { theme.accent } else { 0xFF1E_3A5F },
        if max_hover { 0xFFBA_E6FD } else { 0xFF93_C5FD },
        0,
        4,
        if max_hover { 250 } else { 230 },
    );
    canvas.text(
        bmax.x + 8,
        bmax.y + 6,
        0xFFF8_FAFC,
        1,
        if win.maximized { b"=" } else { b"+" },
    );

    let bcls = r.btn_close();
    let cls_hover = hover_btns && bcls.contains(cx, cy);
    canvas.panel(
        bcls.x,
        bcls.y,
        bcls.w,
        bcls.h,
        if cls_hover { 0xFFEF_4444 } else { 0xFFDC_2626 },
        if cls_hover { 0xFFFE_E2E2 } else { 0xFFFCA5A5 },
        0,
        4,
        if cls_hover { 255 } else { 240 },
    );
    canvas.text(bcls.x + 10, bcls.y + 6, 0xFFFE_F2F2, 1, b"X");

    let body = Rect {
        x: r.x + 6,
        y: r.y + TITLE_H,
        w: r.w - 12,
        h: (r.h - TITLE_H - 6).max(40),
    };
    canvas.panel(
        body.x,
        body.y,
        body.w,
        body.h,
        theme.window_body,
        theme.window_border_idle,
        0,
        rad.min(6),
        242,
    );

    match win.kind {
        WindowKind::Terminal => render_terminal_body(canvas, win, body, is_focus, frame_idx),
        WindowKind::Explorer => render_explorer_body(canvas, win, body),
        WindowKind::ApmCenter => render_apm_body(canvas, win, body),
        WindowKind::Firefox => render_firefox_body(canvas, win, volume, body),
        WindowKind::Chrome => render_chrome_body(canvas, win, body, is_focus, frame_idx),
        WindowKind::Keyboard => render_osk_body(canvas, win, body, cx, cy),
        WindowKind::VideoPlayer => render_video_body(canvas, win, body),
        WindowKind::ExternalAep => render_external_aep_body(canvas, win, body),
        WindowKind::Personalize => render_personalize_body(canvas, wm, win, body, cx, cy, left_down),
        WindowKind::Setup => render_setup_body(canvas, win, body),
        WindowKind::FileManager => render_filemanager_body(canvas, win, body),
    }

    canvas.text(r.x + r.w - 14, r.y + r.h - 14, 0xFF64_748B, 1, b"/");
}

#[allow(clippy::too_many_arguments)]
fn render_topbar(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    focused: Option<usize>,
    clock_ticks: u64,
    fps: u32,
    cx: i32,
    cy: i32,
    theme: &XmlTheme,
    glass_on: bool,
) {
    let w = wm.screen_w;
    canvas.panel(
        0,
        0,
        w,
        TOPBAR_H,
        theme.topbar_bg,
        theme.window_border_idle,
        if glass_on { 2 } else { 0 },
        0,
        242,
    );
    if glass_on {
        canvas.panel(0, 1, w, 9, 0xFFBA_E6FD, theme.topbar_bg, 2, 0, 52);
    }

    let ov_btn = wm.topbar_overview_btn_rect();
    let ov_hover = ov_btn.contains(cx, cy);
    canvas.panel(
        ov_btn.x,
        ov_btn.y,
        ov_btn.w,
        ov_btn.h,
        if wm.overview_open || ov_hover {
            theme.accent
        } else {
            0xFF16_2C4F
        },
        theme.window_border,
        0,
        6,
        242,
    );
    canvas.text(ov_btn.x + 8, ov_btn.y + 7, 0xFFF8_FAFC, 1, b"OVERVIEW");

    let lay_btn = wm.topbar_layout_btn_rect();
    let lay_hover = lay_btn.contains(cx, cy);
    let is_tile = wm.layout_mode == LayoutMode::AutoTile;
    let is_hypr = wm.shell_paradigm == ShellParadigm::HyprlandTile;
    canvas.panel(
        lay_btn.x,
        lay_btn.y,
        lay_btn.w,
        lay_btn.h,
        if lay_hover {
            theme.accent
        } else if is_tile {
            0xFF06_5F46
        } else {
            0xFF1E_293B
        },
        if is_tile { 0xFF34_D399 } else { 0xFF64_748B },
        0,
        6,
        238,
    );
    let lay_lbl: &[u8] = if is_hypr {
        b"HYPRLAND"
    } else if is_tile {
        b"AUTO-TILE"
    } else {
        b"FLOATING"
    };
    let lw = measure_text_px(lay_lbl, 1);
    canvas.text_fit(
        lay_btn.x + ((lay_btn.w - lw) / 2).max(4),
        lay_btn.y + 7,
        lay_btn.w - 6,
        0xFFF8_FAFC,
        1,
        lay_lbl,
    );

    let search_btn = wm.topbar_search_btn_rect();
    let search_hover = search_btn.contains(cx, cy);
    canvas.panel(
        search_btn.x,
        search_btn.y,
        search_btn.w,
        search_btn.h,
        if wm.palette.open || search_hover {
            theme.accent
        } else {
            0xFF13_294B
        },
        if wm.palette.open { theme.accent } else { theme.window_border_idle },
        0,
        6,
        238,
    );
    canvas.text(search_btn.x + 8, search_btn.y + 7, 0xFFF8_FAFC, 1, b"SEARCH");

    let pers_btn = wm.topbar_personalize_btn_rect();
    let center_x0 = search_btn.x + search_btn.w + 10;
    let center_max_w = (pers_btn.x - center_x0 - 10).max(40);
    if center_max_w >= 80 {
        if let Some(slot) = focused {
            let title = clip_text_fit(win_ref(slot).title_bytes(), center_max_w, 1);
            let tw = measure_text_px(title, 1);
            canvas.text_fit(
                center_x0 + ((center_max_w - tw) / 2).max(0),
                11,
                center_max_w,
                theme.text_fg,
                1,
                title,
            );
        } else {
            let idle: &[u8] = if is_hypr {
                b"HYPRLAND TILE"
            } else {
                b"ASUTRA DESKTOP"
            };
            let tw = measure_text_px(idle, 1);
            canvas.text_fit(
                center_x0 + ((center_max_w - tw) / 2).max(0),
                11,
                center_max_w,
                theme.text_muted,
                1,
                idle,
            );
        }
    }

    let pers_hover = pers_btn.contains(cx, cy);
    canvas.panel(
        pers_btn.x,
        pers_btn.y,
        pers_btn.w,
        pers_btn.h,
        if pers_hover { theme.accent } else { 0xFF0F_3460 },
        theme.window_border,
        0,
        6,
        238,
    );
    canvas.text(pers_btn.x + 8, pers_btn.y + 7, 0xFFF8_FAFC, 1, b"PERSONALIZE");

    let kb_btn = wm.topbar_kb_btn_rect();
    let kb_open = wm.find_keyboard_window().is_some();
    let kb_hover = kb_btn.contains(cx, cy);
    canvas.panel(
        kb_btn.x,
        kb_btn.y,
        kb_btn.w,
        kb_btn.h,
        if kb_open || kb_hover {
            theme.accent
        } else {
            0xFF13_294B
        },
        theme.window_border_idle,
        0,
        5,
        238,
    );
    canvas.text(kb_btn.x + 6, kb_btn.y + 7, 0xFFF8_FAFC, 1, b"KB");

    let peek_btn = wm.topbar_peek_btn_rect();
    let right_x = kb_btn.x + kb_btn.w + 6;
    let sg_cnt = surface_grants_ref().active_count();
    let vfs_col = if volume.disk_backed {
        0xFF34_D399
    } else if sg_cnt > 0 {
        0xFFC4_B5FD
    } else {
        0xFFFB_BF24
    };
    canvas.text(right_x, 11, vfs_col, 1, if volume.disk_backed { b"AFS" } else { b"CAT" });

    let mut clk = LineFmt::new();
    format_clock_fps(clock_ticks, fps, &mut clk);
    canvas.text_fit(
        right_x + 28,
        11,
        (peek_btn.x - (right_x + 32)).max(40),
        0xFFF8_FAFC,
        1,
        clk.as_bytes(),
    );

    let peek_hover = peek_btn.contains(cx, cy);
    canvas.panel(
        peek_btn.x,
        peek_btn.y,
        peek_btn.w,
        peek_btn.h,
        if wm.show_desktop_active || peek_hover {
            theme.accent
        } else {
            0xFF1E_293B
        },
        if wm.show_desktop_active { theme.accent } else { theme.window_border_idle },
        0,
        5,
        238,
    );
    canvas.text(peek_btn.x + 5, peek_btn.y + 7, 0xFFF8_FAFC, 1, b"PEEK");
}

fn render_floating_dock(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    cx: i32,
    cy: i32,
    theme: &XmlTheme,
    glass_on: bool,
    corner_r: u8,
) {
    let dock = wm.dock_rect();
    let dock_rad = corner_r.max(12);
    canvas.panel(
        dock.x - 2,
        dock.y + 2,
        dock.w + 4,
        dock.h + 2,
        0xFF02_0617,
        0xFF02_0617,
        if glass_on { 2 } else { 0 },
        dock_rad,
        92,
    );
    canvas.panel(
        dock.x,
        dock.y,
        dock.w,
        dock.h,
        theme.dock_bg,
        theme.window_border,
        if glass_on { 2 } else { 0 },
        dock_rad,
        232,
    );
    if glass_on {
        canvas.panel(dock.x + 4, dock.y + 2, dock.w - 8, 12, 0xFFBA_E6FD, theme.dock_bg, 2, 8, 64);
    }

    let mut hovered_label: Option<(&[u8], i32)> = None;
    for i in 0..MAX_DOCK_ITEMS {
        let item = DOCK_ITEMS[i];
        let base_r = wm.dock_slot_rect(i);
        let is_hover = !wm.context_menu_open && base_r.contains(cx, cy);
        let is_open = wm.dock_target_is_open(i);
        let draw_y = if is_hover { base_r.y - 4 } else { base_r.y };
        let bdr = if is_hover {
            theme.accent
        } else if is_open {
            theme.window_border
        } else {
            item.accent
        };

        let tile_rad = corner_r.clamp(6, 10);
        if item.target == DockTarget::Chrome {
            canvas.panel(base_r.x, draw_y, base_r.w, base_r.h, 0xFF0F_172A, bdr, 0, tile_rad, 245);
            let logo_sz = (base_r.w - 10).clamp(16, 24);
            draw_chrome_logo(
                canvas,
                base_r.x + (base_r.w - logo_sz) / 2,
                draw_y + (base_r.h - logo_sz) / 2,
                logo_sz,
            );
        } else {
            canvas.panel(base_r.x, draw_y, base_r.w, base_r.h, item.fill, bdr, 0, tile_rad, 242);
            if glass_on {
                canvas.panel(
                    base_r.x + 2,
                    draw_y + 2,
                    (base_r.w - 4).max(8),
                    8,
                    0xFFE0_F2FE,
                    item.fill,
                    2,
                    4,
                    if is_hover { 110 } else { 64 },
                );
            }
            let bw = measure_text_px(item.badge, 1);
            canvas.text_fit(
                base_r.x + ((base_r.w - bw) / 2).max(2),
                draw_y + (base_r.h - 8) / 2,
                base_r.w - 4,
                0xFFF8_FAFC,
                1,
                item.badge,
            );
        }

        if is_open {
            canvas.panel(
                base_r.x + (base_r.w - 10) / 2,
                dock.y + dock.h - 5,
                10,
                3,
                theme.accent,
                0xFFFF_FFFF,
                0,
                1,
                255,
            );
        }
        if is_hover {
            hovered_label = Some((item.label, base_r.x + base_r.w / 2));
        }
    }

    if let Some((lbl, center_x)) = hovered_label {
        let tw = measure_text_px(lbl, 1) + 16;
        let tx = (center_x - tw / 2).clamp(8, (wm.screen_w - tw - 8).max(8));
        let ty = dock.y - 22;
        canvas.panel(tx, ty, tw, 18, 0xFF0B_1528, theme.accent, 0, 6, 245);
        canvas.text(tx + 8, ty + 5, 0xFFF8_FAFC, 1, lbl);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_win11_taskbar(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    clock_ticks: u64,
    fps: u32,
    cx: i32,
    cy: i32,
    theme: &XmlTheme,
    glass_on: bool,
    corner_r: u8,
) {
    let bar = wm.win11_bar_rect();
    let btn_r = corner_r.clamp(4, 7);
    canvas.panel(
        bar.x,
        bar.y,
        bar.w,
        WIN11_TASKBAR_H,
        theme.topbar_bg,
        theme.window_border_idle,
        if glass_on { 2 } else { 0 },
        0,
        244,
    );
    if glass_on {
        canvas.panel(bar.x, bar.y + 1, bar.w, 10, 0xFFBA_E6FD, theme.topbar_bg, 2, 0, 48);
    }

    let start = wm.win11_start_btn_rect();
    let start_hover = start.contains(cx, cy);
    canvas.panel(
        start.x,
        start.y,
        start.w,
        start.h,
        if wm.start_menu_open || start_hover {
            theme.accent
        } else {
            0xFF1D_4ED8
        },
        theme.window_border,
        0,
        btn_r,
        244,
    );
    canvas.text(start.x + 8, start.y + 10, 0xFFF8_FAFC, 1, b"START");

    let search = wm.win11_search_btn_rect();
    let search_hover = search.contains(cx, cy);
    canvas.panel(
        search.x,
        search.y,
        search.w,
        search.h,
        if wm.palette.open || search_hover {
            theme.accent
        } else {
            0xFF13_294B
        },
        if wm.palette.open { theme.accent } else { theme.window_border_idle },
        0,
        btn_r,
        240,
    );
    canvas.text(search.x + 8, search.y + 10, 0xFFF8_FAFC, 1, b"SEARCH");

    for i in 0..WIN11_PINNED_COUNT {
        let item = WIN11_PINNED_ITEMS[i];
        let r = wm.win11_pinned_slot_rect(i);
        let is_hover = !wm.context_menu_open && r.contains(cx, cy);
        let is_open = wm.win11_target_is_open(i);
        let bdr = if is_hover {
            theme.accent
        } else if is_open {
            theme.window_border
        } else {
            item.accent
        };
        if item.target == DockTarget::Chrome {
            canvas.panel(r.x, r.y, r.w, r.h, 0xFF0F_172A, bdr, 0, btn_r, 242);
            draw_chrome_logo(canvas, r.x + 10, r.y + 5, 18);
        } else {
            canvas.panel(
                r.x,
                r.y,
                r.w,
                r.h,
                if is_hover { theme.accent } else { item.fill },
                bdr,
                0,
                btn_r,
                240,
            );
            let bw = measure_text_px(item.badge, 1);
            canvas.text_fit(r.x + ((r.w - bw) / 2).max(2), r.y + 10, r.w - 4, 0xFFF8_FAFC, 1, item.badge);
        }
        if is_open {
            canvas.panel(
                r.x + (r.w - 14) / 2,
                bar.y + WIN11_TASKBAR_H - 4,
                14,
                3,
                theme.accent,
                0xFFFF_FFFF,
                0,
                1,
                255,
            );
        }
    }

    let restart = wm.win11_restart_btn_rect();
    let restart_hover = restart.contains(cx, cy);
    let off = wm.win11_off_btn_rect();
    let off_hover = off.contains(cx, cy);
    let peek = wm.win11_peek_btn_rect();
    let peek_hover = peek.contains(cx, cy);

    let clk_x = (wm.screen_w - 332).max(480);
    let sg_cnt = surface_grants_ref().active_count();
    let vfs_col = if volume.disk_backed {
        0xFF34_D399
    } else if sg_cnt > 0 {
        0xFFC4_B5FD
    } else {
        0xFFFB_BF24
    };
    canvas.text(clk_x, bar.y + 14, vfs_col, 1, if volume.disk_backed { b"AFS" } else { b"CAT" });

    let mut clk = LineFmt::new();
    format_clock_fps(clock_ticks, fps, &mut clk);
    canvas.text_fit(
        clk_x + 30,
        bar.y + 14,
        (restart.x - (clk_x + 34)).max(44),
        0xFFF8_FAFC,
        1,
        clk.as_bytes(),
    );

    canvas.panel(
        restart.x,
        restart.y,
        restart.w,
        restart.h,
        if restart_hover { 0xFFD9_7706 } else { 0xFF78_350F },
        0xFFFB_BF24,
        0,
        btn_r,
        242,
    );
    canvas.text(restart.x + 6, restart.y + 10, 0xFFF8_FAFC, 1, b"RESTART");

    canvas.panel(
        off.x,
        off.y,
        off.w,
        off.h,
        if off_hover { 0xFFDC_2626 } else { 0xFF7F_1D1D },
        0xFFF8_7171,
        0,
        btn_r,
        242,
    );
    canvas.text(off.x + 6, off.y + 10, 0xFFF8_FAFC, 1, b"OFF");

    canvas.panel(
        peek.x,
        peek.y,
        peek.w,
        peek.h,
        if wm.show_desktop_active || peek_hover {
            theme.accent
        } else {
            0xFF1E_293B
        },
        if wm.show_desktop_active { theme.accent } else { theme.window_border_idle },
        0,
        btn_r,
        242,
    );
    canvas.text(peek.x + 6, peek.y + 10, 0xFFF8_FAFC, 1, b"PEEK");
}

fn render_overview_grid(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    theme: &XmlTheme,
    glass_on: bool,
    corner_r: u8,
    cx: i32,
    cy: i32,
) {
    let wa = wm.work_area();
    canvas.panel(
        wa.x,
        wa.y,
        wa.w,
        wa.h,
        0xFF04_0A17,
        0xFF04_0A17,
        if glass_on { 2 } else { 0 },
        0,
        206,
    );

    let hdr = b"ACTIVITIES OVERVIEW - CLICK CARD TO FOCUS, [X] TO CLOSE, ESC TO EXIT";
    let hw = measure_text_px(hdr, 1);
    canvas.text_fit(
        wa.x + ((wa.w - hw) / 2).max(12),
        wa.y + 12,
        wa.w - 24,
        theme.accent,
        1,
        hdr,
    );

    let mut active_slots = [0usize; MAX_WINDOWS];
    let mut total = 0usize;
    for i in (0..wm.z_count).rev() {
        let slot = wm.z_order[i];
        if win_ref(slot).active {
            active_slots[total] = slot;
            total += 1;
        }
    }

    if total == 0 {
        let empty = b"NO OPEN WINDOWS - LAUNCH AN APP FROM THE DOCK BELOW";
        let ew = measure_text_px(empty, 1);
        canvas.text_fit(
            wa.x + ((wa.w - ew) / 2).max(12),
            wa.y + wa.h / 2 - 4,
            wa.w - 24,
            theme.text_muted,
            1,
            empty,
        );
        return;
    }

    let rad = corner_r.max(8);
    for idx in 0..total {
        let slot = active_slots[idx];
        let win = win_ref(slot);
        let card = wm.overview_card_rect(idx, total);
        let hovered = card.contains(cx, cy);
        let cls_r = WindowManager::overview_card_close_rect(card);
        let cls_hover = cls_r.contains(cx, cy);

        canvas.panel(card.x - 3, card.y + 3, card.w + 6, card.h + 5, 0xFF02_0617, 0xFF02_0617, 0, rad, 95);
        canvas.panel(
            card.x,
            card.y,
            card.w,
            card.h,
            theme.window_bg,
            if hovered { theme.accent } else { theme.window_border_idle },
            if glass_on { 2 } else { 0 },
            rad,
            if hovered { 246 } else { 228 },
        );
        canvas.panel(
            card.x + 2,
            card.y + 2,
            card.w - 4,
            24,
            if hovered { 0xFF1E_3A8A } else { theme.topbar_bg },
            theme.window_border_idle,
            0,
            rad.min(6),
            240,
        );
        let title = clip_text_fit(win.title_bytes(), card.w - 42, 1);
        canvas.text_fit(card.x + 10, card.y + 10, card.w - 42, theme.text_fg, 1, title);

        canvas.panel(
            cls_r.x,
            cls_r.y,
            cls_r.w,
            cls_r.h,
            if cls_hover { 0xFFEF_4444 } else { 0xFF99_1B1B },
            0xFFFCA5A5,
            0,
            4,
            245,
        );
        canvas.text(cls_r.x + 6, cls_r.y + 5, 0xFFFF_FFFF, 1, b"X");

        let body_y = card.y + 32;
        let body_h = (card.h - 40).max(40);
        canvas.panel(card.x + 8, body_y, card.w - 16, body_h, theme.window_body, 0xFF33_4155, 0, 6, 240);

        let mut meta = LineFmt::new();
        meta.push_str(if win.minimized { "STATE: MINIMIZED" } else { "STATE: ACTIVE" });
        canvas.text_fit(
            card.x + 16,
            body_y + 12,
            card.w - 32,
            if win.minimized { 0xFFFB_BF24 } else { 0xFF34_D399 },
            1,
            meta.as_bytes(),
        );

        let mut dims = LineFmt::new();
        dims.push_str("SIZE: ");
        dims.push_u64(win.rect.w.max(0) as u64);
        dims.push_str("x");
        dims.push_u64(win.rect.h.max(0) as u64);
        canvas.text_fit(card.x + 16, body_y + 32, card.w - 32, theme.text_muted, 1, dims.as_bytes());
        canvas.text_fit(card.x + 16, body_y + 52, card.w - 32, theme.text_fg, 1, win.status_bytes());

        canvas.panel(
            card.x + 16,
            card.y + card.h - 24,
            card.w - 32,
            10,
            if hovered { theme.accent } else { 0xFF1E_3A5F },
            theme.window_border_idle,
            0,
            4,
            210,
        );
    }
}

fn render_start_menu(canvas: &GpuCanvas, wm: &WindowManager, theme: &XmlTheme, corner_r: u8) {
    let sm = wm.start_menu_rect();
    canvas.panel(sm.x, sm.y, sm.w, sm.h, theme.window_bg, theme.window_border, 0, corner_r, 244);

    let left_w = 236;
    canvas.panel(sm.x + 8, sm.y + 8, left_w, sm.h - 16, theme.window_body, theme.window_border_idle, 0, 6, 248);
    canvas.text(sm.x + 18, sm.y + 18, theme.accent, 1, b"ABANTO APPLICATIONS");

    let apps: [(&[u8], &[u8], u32, bool); 10] = [
        (b"CH", b"Google Chrome", 0xFF38_BDF8, true),
        (b">_", b"Asutra Terminal", 0xFF38_BDF8, false),
        (b"FS", b"Abanto Files", 0xFF60_A5FA, false),
        (b"AP", b"APM App Center", 0xFF34_D399, false),
        (b"KB", b"On-Screen Keyboard", 0xFF38_BDF8, false),
        (b"FF", b"Firefox Browser", 0xFFFB_923C, false),
        (b"VD", b"4K Video Player", 0xFFA7_8BFA, false),
        (b"TH", b"Asutra Personalize", 0xFF2D_D4BF, false),
        (b"OS", b"Abanto OS Setup", 0xFF34_D399, false),
        (b"FM", b"File Manager (AEP)", 0xFFFA_CC15, false),
    ];
    for (i, &(badge, name, col, is_chrome)) in apps.iter().enumerate() {
        let ay = sm.y + 36 + (i as i32) * 38;
        if ay + 32 > sm.y + sm.h - 14 {
            break;
        }
        canvas.panel(sm.x + 14, ay, left_w - 12, 32, 0xFF16_2844, 0xFF33_4155, 0, 5, 230);
        if is_chrome {
            canvas.panel(sm.x + 20, ay + 4, 28, 24, 0xFF0B_1526, 0xFF93_C5FD, 0, 4, 245);
            draw_chrome_logo(canvas, sm.x + 25, ay + 7, 18);
        } else {
            canvas.panel(sm.x + 20, ay + 4, 28, 24, 0xFF0B_1526, col, 0, 4, 245);
            canvas.text(sm.x + 26, ay + 12, col, 1, badge);
        }
        canvas.text(sm.x + 56, ay + 12, 0xFFF8_FAFC, 1, name);
    }

    let rx = sm.x + left_w + 16;
    let rw = sm.w - left_w - 24;
    canvas.text(rx + 6, sm.y + 18, theme.accent, 1, b"ABANTO v8.1 USER");

    let links: [&[u8]; 7] = [
        b"abanto://users/",
        b"abanto://downloads/",
        b"abanto://trash/",
        b"C://",
        b"D://",
        b"E://",
        b"usb0://",
    ];
    for (i, &lnk) in links.iter().enumerate() {
        let ly = sm.y + 44 + (i as i32) * 34;
        if ly + 28 > sm.y + sm.h - 104 {
            break;
        }
        canvas.panel(rx, ly, rw, 28, 0xFF14_2E54, 0xFF47_5569, 0, 5, 220);
        canvas.text_fit(rx + 8, ly + 10, rw - 16, 0xFFBA_E6FD, 1, lnk);
    }

    let py_top = sm.y + sm.h - 94;
    canvas.panel(rx, py_top, rw, 26, 0xFF31_2E81, 0xFF81_8CF8, 0, 5, 245);
    canvas.text(rx + 14, py_top + 9, 0xFFE0_E7FF, 1, b"Sleep");

    let py_mid = py_top + 30;
    canvas.panel(rx, py_mid, rw, 26, 0xFF92_400E, 0xFFFB_BF24, 0, 5, 245);
    canvas.text(rx + 14, py_mid + 9, 0xFFFE_F3C7, 1, b"Restart");

    let py_bot = py_mid + 30;
    canvas.panel(rx, py_bot, rw, 26, 0xFF7F_1D1D, 0xFFF8_7171, 0, 5, 245);
    canvas.text(rx + 14, py_bot + 9, 0xFFFE_F2F2, 1, b"Shut Down (Off)");
}

fn render_context_menu(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    cx: i32,
    cy: i32,
    theme: &XmlTheme,
    corner_r: u8,
) {
    let cm = wm.context_menu_rect();
    canvas.panel(cm.x, cm.y, cm.w, cm.h, theme.window_bg, theme.window_border, 0, corner_r.min(8), 246);
    const ITEMS: [&[u8]; 6] = [
        b"New Terminal",
        b"Open Files",
        b"APM Manager",
        b"Personalize",
        b"Toggle Overview",
        b"Refresh",
    ];
    for (i, &label) in ITEMS.iter().enumerate() {
        let ry = cm.y + 8 + (i as i32) * 24;
        let row_rect = Rect {
            x: cm.x + 6,
            y: ry,
            w: cm.w - 12,
            h: 22,
        };
        let is_hover = row_rect.contains(cx, cy);
        if is_hover {
            canvas.panel(row_rect.x, row_rect.y, row_rect.w, row_rect.h, 0xFF1D_4ED8, theme.accent, 0, 4, 235);
        }
        canvas.text(
            row_rect.x + 10,
            row_rect.y + 7,
            if is_hover { 0xFFFF_FFFF } else { theme.text_fg },
            1,
            label,
        );
    }
}
