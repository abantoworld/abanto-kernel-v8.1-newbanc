//! Mouse, Keyboard, Taskbar, Start Menu & Window Input Pipeline (`#![no_std]`)

use abanto_abi::handoff::HardwareInventoryHeader;
use abanto_abi::input_ring::{
    AsutraInputEvent, AsutraInputRing, InputEventKind, ASUTRA_INPUT_RING_CAPACITY,
    INPUT_FLAG_ABSOLUTE,
};
use abanto_abi::module_lifecycle::{
    POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_USB0_ROOT, URI_USERS_ROOT,
};
use core::sync::atomic::Ordering;

use crate::command_palette::execute_palette_action;
use crate::core::GuiVfsClient;
use crate::layout::{
    DockTarget, Rect, DOCK_ITEMS, MAX_DOCK_ITEMS, MIN_WIN_H, MIN_WIN_W, TITLE_H,
};
use crate::personalize::handle_personalize_click;
use crate::shell_modes::{WIN11_PINNED_COUNT, WIN11_PINNED_ITEMS};
use crate::widgets::{
    dispatch_power_action, handle_aep_window_click, handle_apm_click, handle_chrome_click,
    handle_chrome_key, handle_explorer_click, handle_explorer_scroll, handle_firefox_click,
    handle_firefox_key, handle_firefox_scroll, handle_filemanager_click, handle_osk_click,
    handle_setup_click, handle_terminal_key, handle_terminal_scroll, launch_explorer_at,
    launch_icon_action, refresh_adm_state,
};
use crate::window::{
    win_mut, win_ref, IconAction, InteractionState, LayoutMode, ResizeEdge, SnapMode, WindowKind,
    WindowManager, MAX_WINDOWS,
};

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum KeyAction {
    None,
    Char(u8),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
}

/// Decodes `AsutraInputEvent` (`KeyPress`) from either PS/2, COM1, or USB xHCI HID.
pub fn decode_key_event(ev: &AsutraInputEvent) -> KeyAction {
    if ev.kind != InputEventKind::KeyPress as u16 {
        return KeyAction::None;
    }

    match ev.hid_usage {
        0x52 => return KeyAction::Up,
        0x51 => return KeyAction::Down,
        0x50 => return KeyAction::Left,
        0x4F => return KeyAction::Right,
        0x4B => return KeyAction::PageUp,
        0x4E => return KeyAction::PageDown,
        _ => {}
    }

    match ev.ascii {
        b'\n' | b'\r' => return KeyAction::Enter,
        0x08 | 0x7F => return KeyAction::Backspace,
        b'\t' => return KeyAction::Tab,
        0x1B => return KeyAction::Escape,
        b if (0x20..=0x7E).contains(&b) => return KeyAction::Char(b),
        _ => {}
    }

    let shift = (ev.modifiers & 0x22) != 0;
    let ch = match ev.hid_usage {
        0x2D => if shift { b'_' } else { b'-' },
        0x2E => if shift { b'+' } else { b'=' },
        0x2F => if shift { b'{' } else { b'[' },
        0x30 => if shift { b'}' } else { b']' },
        0x31 => if shift { b'|' } else { b'\\' },
        0x33 => if shift { b':' } else { b';' },
        0x34 => if shift { b'"' } else { b'\'' },
        0x35 => if shift { b'~' } else { b'`' },
        0x36 => if shift { b'<' } else { b',' },
        0x37 => if shift { b'>' } else { b'.' },
        0x38 => if shift { b'?' } else { b'/' },
        0x28 => return KeyAction::Enter,
        0x29 => return KeyAction::Escape,
        0x2A => return KeyAction::Backspace,
        0x2B => return KeyAction::Tab,
        _ => 0,
    };
    if ch != 0 {
        KeyAction::Char(ch)
    } else {
        KeyAction::None
    }
}

pub const MAX_COALESCED_EVENTS: usize = 64;

/// Coalesced per-tick input snapshot: consecutive `MouseMove` micro-events from
/// `hybrid_input.adm` / xHCI HID collapse into a single `(total_dx, total_dy)` and final
/// `(cursor_x, cursor_y)` before calling `process_pointer_pulse()`.
pub struct CoalescedInputBatch {
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub total_dx: i32,
    pub total_dy: i32,
    pub buttons: u32,
    pub saw_move: bool,
    pub saw_left_press: bool,
    pub saw_left_release: bool,
    pub saw_right_press: bool,
    pub saw_middle_press: bool,
    pub events: [AsutraInputEvent; MAX_COALESCED_EVENTS],
    pub event_count: usize,
}

pub fn drain_and_coalesce_input(
    input_ring: Option<&AsutraInputRing>,
    input_cursor: &mut u32,
    prev_cx: i32,
    prev_cy: i32,
    prev_buttons: u32,
    screen_w: i32,
    screen_h: i32,
) -> CoalescedInputBatch {
    let max_x = (screen_w - 1).max(0);
    let max_y = (screen_h - 1).max(0);
    let (init_x, init_y, init_btn) = sample_pointer_state(input_ring, screen_w, screen_h);
    let start_x = if prev_cx >= 0 {
        prev_cx.clamp(0, max_x)
    } else {
        init_x.clamp(0, max_x)
    };
    let start_y = if prev_cy >= 0 {
        prev_cy.clamp(0, max_y)
    } else {
        init_y.clamp(0, max_y)
    };
    let mut cur_x = start_x;
    let mut cur_y = start_y;
    let mut total_dx: i32 = 0;
    let mut total_dy: i32 = 0;
    let mut last_btn = prev_buttons;
    let mut cur_buttons = init_btn;
    let mut saw_move = false;
    let mut saw_left_press = false;
    let mut saw_left_release = false;
    let mut saw_right_press = false;
    let mut saw_middle_press = false;
    let mut events = [AsutraInputEvent::EMPTY; MAX_COALESCED_EVENTS];
    let mut event_count = 0usize;

    if let Some(iring) = input_ring {
        for _ in 0..ASUTRA_INPUT_RING_CAPACITY {
            let Some(ev) = iring.try_peek_at(input_cursor) else {
                break;
            };
            if ev.kind == InputEventKind::MouseMove as u16 {
                if ev._pad == INPUT_FLAG_ABSOLUTE {
                    let nx = (ev.dx as i32).clamp(0, max_x);
                    let ny = (ev.dy as i32).clamp(0, max_y);
                    total_dx = total_dx.saturating_add(nx - cur_x);
                    total_dy = total_dy.saturating_add(ny - cur_y);
                    cur_x = nx;
                    cur_y = ny;
                } else {
                    total_dx = total_dx.saturating_add(ev.dx as i32);
                    total_dy = total_dy.saturating_add(ev.dy as i32);
                    cur_x = cur_x.saturating_add(ev.dx as i32).clamp(0, max_x);
                    cur_y = cur_y.saturating_add(ev.dy as i32).clamp(0, max_y);
                }
                cur_buttons = ev.buttons as u32;
                saw_move = true;
            } else if ev.kind == InputEventKind::MouseButton as u16 {
                let eb = ev.buttons as u32;
                if (eb & 1) != 0 && (last_btn & 1) == 0 {
                    saw_left_press = true;
                }
                if (eb & 1) == 0 && (last_btn & 1) != 0 {
                    saw_left_release = true;
                }
                if (eb & 2) != 0 && (last_btn & 2) == 0 {
                    saw_right_press = true;
                }
                if (eb & 4) != 0 && (last_btn & 4) == 0 {
                    saw_middle_press = true;
                }
                if ev._pad == INPUT_FLAG_ABSOLUTE {
                    let nx = (ev.dx as i32).clamp(0, max_x);
                    let ny = (ev.dy as i32).clamp(0, max_y);
                    total_dx = total_dx.saturating_add(nx - cur_x);
                    total_dy = total_dy.saturating_add(ny - cur_y);
                    cur_x = nx;
                    cur_y = ny;
                    saw_move = true;
                } else if ev.dx != 0 || ev.dy != 0 {
                    total_dx = total_dx.saturating_add(ev.dx as i32);
                    total_dy = total_dy.saturating_add(ev.dy as i32);
                    cur_x = cur_x.saturating_add(ev.dx as i32).clamp(0, max_x);
                    cur_y = cur_y.saturating_add(ev.dy as i32).clamp(0, max_y);
                    saw_move = true;
                }
                last_btn = eb;
                cur_buttons = eb;
            } else if ev.kind == InputEventKind::KeyPress as u16
                || ev.kind == InputEventKind::MouseScroll as u16
            {
                if event_count < MAX_COALESCED_EVENTS {
                    events[event_count] = ev;
                    event_count += 1;
                }
            }
        }
    }

    // Reconcile with live atomic ring cursor after draining so out-of-band / overflowed updates stay in sync.
    let (live_x, live_y, live_btn) = sample_pointer_state(input_ring, screen_w, screen_h);
    let live_cx = live_x.clamp(0, max_x);
    let live_cy = live_y.clamp(0, max_y);
    if !saw_move && (live_cx != cur_x || live_cy != cur_y) {
        total_dx = live_cx - cur_x;
        total_dy = live_cy - cur_y;
        cur_x = live_cx;
        cur_y = live_cy;
        saw_move = true;
    } else if saw_move && (live_cx != cur_x || live_cy != cur_y) {
        cur_x = live_cx;
        cur_y = live_cy;
        total_dx = cur_x - start_x;
        total_dy = cur_y - start_y;
    }
    if cur_buttons == init_btn {
        cur_buttons = live_btn;
    }

    // Fallback edge detection if live atomic buttons updated without a MouseButton ring entry
    if (cur_buttons & 1) != 0 && (prev_buttons & 1) == 0 {
        saw_left_press = true;
    }
    if (cur_buttons & 1) == 0 && (prev_buttons & 1) != 0 {
        saw_left_release = true;
    }
    if (cur_buttons & 2) != 0 && (prev_buttons & 2) == 0 {
        saw_right_press = true;
    }
    if (cur_buttons & 4) != 0 && (prev_buttons & 4) == 0 {
        saw_middle_press = true;
    }

    CoalescedInputBatch {
        cursor_x: cur_x,
        cursor_y: cur_y,
        total_dx,
        total_dy,
        buttons: cur_buttons,
        saw_move,
        saw_left_press,
        saw_left_release,
        saw_right_press,
        saw_middle_press,
        events,
        event_count,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn process_input_frame(
    wm: &mut WindowManager,
    coalesced_events: &[AsutraInputEvent],
    cx: i32,
    cy: i32,
    _clock_ticks: u64,
    volume: &mut GuiVfsClient,
    hw: &HardwareInventoryHeader,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) -> bool {
    let mut ui_changed = false;
    for ev in coalesced_events {
        if ev.kind == InputEventKind::KeyPress as u16 {
            ui_changed = true;
            // Ctrl+K toggles the zero-heap Quick Command Palette globally
            let is_ctrl_k = ((ev.modifiers & 0x11) != 0
                && (ev.ascii == b'k' || ev.ascii == b'K' || ev.hid_usage == 0x0E))
                || ev.ascii == 0x0B;
            if is_ctrl_k {
                let pr = WindowManager::padded_shadow_rect(
                    wm.palette.overlay_rect(wm.screen_w, wm.screen_h),
                );
                wm.palette.toggle();
                wm.start_menu_open = false;
                wm.context_menu_open = false;
                wm.damage.mark_dirty(pr);
                if wm.shell_paradigm.has_topbar() {
                    wm.damage.mark_dirty(wm.topbar_search_btn_rect());
                } else if wm.shell_paradigm.has_win11_bar() {
                    wm.damage.mark_dirty(wm.win11_search_btn_rect());
                }
                continue;
            }
            let act = decode_key_event(ev);
            if wm.palette.open {
                let pr = WindowManager::padded_shadow_rect(
                    wm.palette.overlay_rect(wm.screen_w, wm.screen_h),
                );
                match act {
                    KeyAction::Escape => {
                        wm.palette.close();
                        wm.damage.mark_dirty(pr);
                        if wm.shell_paradigm.has_topbar() {
                            wm.damage.mark_dirty(wm.topbar_search_btn_rect());
                        } else if wm.shell_paradigm.has_win11_bar() {
                            wm.damage.mark_dirty(wm.win11_search_btn_rect());
                        }
                    }
                    KeyAction::Up => {
                        wm.palette.move_up();
                        wm.damage.mark_dirty(pr);
                    }
                    KeyAction::Down => {
                        wm.palette.move_down();
                        wm.damage.mark_dirty(pr);
                    }
                    KeyAction::Backspace => {
                        wm.palette.pop_char();
                        wm.damage.mark_dirty(pr);
                    }
                    KeyAction::Enter => {
                        if let Some(cmd) = wm.palette.selected_action() {
                            execute_palette_action(cmd, wm, volume, mod_cap, power_cap, net_sock_cap);
                        } else {
                            wm.palette.close();
                            wm.damage.mark_dirty(pr);
                        }
                    }
                    KeyAction::Char(ch) => {
                        wm.palette.push_char(ch);
                        wm.damage.mark_dirty(pr);
                    }
                    _ => {}
                }
                continue;
            }
            if act == KeyAction::Escape && (wm.context_menu_open || wm.start_menu_open || wm.overview_open) {
                wm.context_menu_open = false;
                wm.start_menu_open = false;
                wm.overview_open = false;
                wm.damage.mark_full();
                continue;
            }
            let is_ctrl = (ev.modifiers & 0x11) != 0;
            let ff_ctrl_f = (is_ctrl && (ev.ascii == b'f' || ev.ascii == b'F' || ev.hid_usage == 0x09))
                || ev.ascii == 0x06;
            let ff_ctrl_j = is_ctrl && (ev.ascii == b'j' || ev.ascii == b'J' || ev.hid_usage == 0x0D);
            if let Some(fw) = wm.focused_window() {
                match win_ref(fw).kind {
                    WindowKind::Terminal => handle_terminal_key(
                        fw,
                        act,
                        wm,
                        volume,
                        hw,
                        mod_cap,
                        power_cap,
                        net_sock_cap,
                    ),
                    WindowKind::Chrome => handle_chrome_key(fw, act, net_sock_cap),
                    WindowKind::Firefox => {
                        let ff_act = if ff_ctrl_f {
                            KeyAction::Char(b'f')
                        } else if ff_ctrl_j {
                            KeyAction::Char(b'j')
                        } else {
                            act
                        };
                        handle_firefox_key(
                            fw,
                            ff_act,
                            is_ctrl || ff_ctrl_f || ff_ctrl_j,
                            volume,
                            net_sock_cap,
                        );
                    }
                    _ => {}
                }
                if win_ref(fw).active {
                    wm.damage.mark_dirty(WindowManager::padded_shadow_rect(win_ref(fw).rect));
                }
            } else if act == KeyAction::Enter {
                if let Some(ic_idx) = wm.selected_icon {
                    let action = wm.icons[ic_idx].action;
                    launch_icon_action(wm, action, volume, mod_cap, net_sock_cap);
                }
            }
        } else if ev.kind == InputEventKind::MouseScroll as u16 && ev.wheel != 0 {
            ui_changed = true;
            if let Some(hit) = wm.hit_test_window(cx, cy).or_else(|| wm.focused_window()) {
                match win_ref(hit).kind {
                    WindowKind::Terminal => handle_terminal_scroll(hit, ev.wheel),
                    WindowKind::Explorer => handle_explorer_scroll(hit, ev.wheel),
                    WindowKind::Firefox => handle_firefox_scroll(hit, ev.wheel),
                    _ => {}
                }
                if win_ref(hit).active {
                    wm.damage.mark_dirty(WindowManager::padded_shadow_rect(win_ref(hit).rect));
                }
            }
        }
    }

    ui_changed
}

/// Processes the single per-frame coalesced pointer pulse `(total_dx, total_dy)` and button state.
#[allow(clippy::too_many_arguments)]
pub fn process_pointer_pulse(
    wm: &mut WindowManager,
    total_dx: i32,
    total_dy: i32,
    cx: i32,
    cy: i32,
    left_down: bool,
    left_pressed: bool,
    left_released: bool,
    right_pressed: bool,
    middle_pressed: bool,
    clock_ticks: u64,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
    input_cap: Option<u64>,
) -> bool {
    let w = wm.screen_w;
    let h = wm.screen_h;
    let mut ui_changed = left_pressed || left_released || right_pressed || middle_pressed;
    let top_inset = wm.shell_paradigm.top_inset();
    let bot_inset = wm.shell_paradigm.bottom_inset();
    if right_pressed {
        if wm.palette.open {
            wm.damage.mark_dirty(WindowManager::padded_shadow_rect(
                wm.palette.overlay_rect(w, h),
            ));
            wm.palette.close();
        }
        if wm.context_menu_open {
            wm.damage.mark_dirty(wm.context_menu_rect());
        }
        if wm.start_menu_open {
            wm.damage.mark_dirty(wm.start_menu_rect());
        }
        wm.start_menu_open = false;
        if wm.overview_open {
            wm.overview_open = false;
            wm.damage.mark_full();
        }
        if cy >= top_inset && cy < h - bot_inset {
            wm.context_menu_open = true;
            wm.context_menu_x = cx;
            wm.context_menu_y = cy;
            wm.damage.mark_dirty(wm.context_menu_rect());
        } else {
            wm.context_menu_open = false;
        }
    }

    if middle_pressed {
        if wm.context_menu_open {
            wm.damage.mark_dirty(wm.context_menu_rect());
            wm.context_menu_open = false;
        }
        if let Some(slot) = wm.hit_test_window(cx, cy) {
            let r = win_ref(slot).rect;
            if r.title_bar().contains(cx, cy) {
                win_mut(slot).minimized = true;
                wm.damage.mark_dirty(WindowManager::padded_shadow_rect(r));
                if wm.shell_paradigm.has_topbar() {
                    wm.damage.mark_dirty(wm.topbar_rect());
                }
                if wm.shell_paradigm.has_macos_dock() || wm.shell_paradigm.has_win11_bar() {
                    wm.damage.mark_dirty(wm.dock_damage_rect());
                }
            }
        }
    }

    if left_pressed {
        if wm.palette.open {
            let pr = wm.palette.overlay_rect(w, h);
            let padded = WindowManager::padded_shadow_rect(pr);
            if pr.contains(cx, cy) {
                if let Some(cmd) = wm.palette.hit_row_action(w, h, cx, cy) {
                    execute_palette_action(cmd, wm, volume, mod_cap, power_cap, net_sock_cap);
                } else {
                    wm.damage.mark_dirty(padded);
                }
            } else {
                wm.palette.close();
                wm.damage.mark_dirty(padded);
                if wm.shell_paradigm.has_topbar() {
                    wm.damage.mark_dirty(wm.topbar_search_btn_rect());
                } else if wm.shell_paradigm.has_win11_bar() {
                    wm.damage.mark_dirty(wm.win11_search_btn_rect());
                }
            }
        } else if wm.context_menu_open {
            wm.damage.mark_dirty(wm.context_menu_rect());
            if wm.context_menu_rect().contains(cx, cy) {
                handle_context_menu_click(wm, cx, cy, volume, mod_cap, net_sock_cap);
            }
            wm.context_menu_open = false;
        } else {
            wm.context_menu_open = false;
            if wm.shell_paradigm.has_topbar() && cy < top_inset {
                handle_topbar_press(wm, cx, cy, volume, mod_cap, net_sock_cap);
                if wm.shell_paradigm.has_topbar() {
                    wm.damage.mark_dirty(wm.topbar_rect());
                }
            } else if wm.shell_paradigm.has_macos_dock() && cy >= h - bot_inset {
                handle_dock_press(wm, cx, cy, volume, mod_cap, net_sock_cap);
                wm.damage.mark_dirty(wm.dock_damage_rect());
            } else if wm.shell_paradigm.has_win11_bar() && cy >= h - bot_inset {
                handle_win11_bar_press(wm, cx, cy, volume, mod_cap, power_cap, net_sock_cap);
                wm.damage.mark_dirty(wm.win11_bar_rect());
            } else if wm.start_menu_open && wm.start_menu_rect().contains(cx, cy) {
                wm.damage.mark_dirty(wm.start_menu_rect());
                handle_start_menu_click(wm, cx, cy, volume, mod_cap, power_cap, net_sock_cap);
            } else if wm.overview_open {
                handle_overview_click(wm, cx, cy);
            } else {
                if wm.start_menu_open {
                    wm.damage.mark_dirty(wm.start_menu_rect());
                    wm.start_menu_open = false;
                }
                if let Some(slot) = wm.hit_test_window(cx, cy) {
                    if !win_ref(slot).no_focus_steal {
                        if let Some(old_ic) = wm.selected_icon {
                            wm.damage.mark_dirty(wm.icons[old_ic].rect());
                        }
                        wm.selected_icon = None;
                        wm.bring_to_front(slot);
                        wm.damage.mark_dirty(wm.topbar_rect());
                    }
                    handle_window_press(
                        wm,
                        slot,
                        cx,
                        cy,
                        clock_ticks,
                        volume,
                        mod_cap,
                        power_cap,
                        net_sock_cap,
                        input_cap,
                    );
                    if win_ref(slot).active {
                        wm.damage.mark_dirty(WindowManager::padded_shadow_rect(win_ref(slot).rect));
                    }
                } else {
                    if let Some(old_ic) = wm.selected_icon {
                        wm.damage.mark_dirty(wm.icons[old_ic].rect());
                    }
                    handle_desktop_icon_press(wm, cx, cy);
                    if let Some(new_ic) = wm.selected_icon {
                        wm.damage.mark_dirty(wm.icons[new_ic].rect());
                    }
                }
            }
        }
    }

    if left_down {
        if let Some(ic_idx) = wm.dragging_icon {
            if !wm.icon_moved
                && ((cx - wm.icon_press_cx).abs() > 4 || (cy - wm.icon_press_cy).abs() > 4)
            {
                wm.icon_moved = true;
                let wa = wm.work_area();
                let ghost = Rect {
                    x: (cx - 12).clamp(0, (wm.screen_w - 116).max(0)),
                    y: (cy - 12).clamp(wa.y, (wa.y + wa.h - 36).max(wa.y)),
                    w: 116,
                    h: 32,
                };
                let label = wm.icons[ic_idx].label_bytes();
                let mut label_copy = [0u8; 16];
                let ln = label.len().min(16);
                label_copy[..ln].copy_from_slice(&label[..ln]);
                wm.drag_payload.begin(0xD000 + ic_idx as u32, 1, ghost, &label_copy[..ln]);
                wm.damage.mark_dirty(ghost);
                wm.interaction_state = InteractionState::PayloadDragging;
            }
            if wm.icon_moved {
                let wa = wm.work_area();
                let old_ghost = wm.drag_payload.ghost_rect;
                let gx = (cx + 10).clamp(4, (wa.w - old_ghost.w - 4).max(4));
                let gy = (cy + 8).clamp(wa.y + 4, (wa.y + wa.h - old_ghost.h - 4).max(wa.y + 4));
                let target_id = wm.hit_test_window(cx, cy).map(|s| win_ref(s).id).unwrap_or(0);
                wm.drag_payload.update_ghost(gx, gy, target_id);
                wm.damage.mark_pair_dirty(old_ghost, wm.drag_payload.ghost_rect);
                wm.interaction_state = InteractionState::PayloadDragging;
            }
        } else if let Some(slot) = wm.dragging_win {
            // Switch auto-tiling -> floating automatically so tiling never fights user dragging.
            if wm.layout_mode == LayoutMode::AutoTile {
                wm.layout_mode = LayoutMode::Floating;
            }
            wm.interaction_state = InteractionState::WindowDragging;
            let wa = wm.work_area();
            let old_rect = win_ref(slot).rect;
            let w_mut = win_mut(slot);
            if w_mut.maximized || w_mut.snap != SnapMode::None {
                let restored = w_mut.saved_rect;
                w_mut.rect.w = restored.w;
                w_mut.rect.h = restored.h;
                w_mut.maximized = false;
                w_mut.snap = SnapMode::None;
                wm.drag_locked_w = restored.w;
                wm.drag_locked_h = restored.h;
                wm.win_drag_off_x = (restored.w / 2).clamp(0, (restored.w - 1).max(0));
            } else if wm.drag_locked_w > 0 && wm.drag_locked_h > 0 {
                // Freeze window dimensions as an immutable rigid bitmap until PointerUp
                w_mut.rect.w = wm.drag_locked_w;
                w_mut.rect.h = wm.drag_locked_h;
            }
            let ww = w_mut.rect.w;
            let min_x = -(ww - 48).max(0);
            let max_x = (wa.w - 48).max(min_x);
            let new_x = (cx - wm.win_drag_off_x).clamp(min_x, max_x);
            let new_y = (cy - wm.win_drag_off_y).clamp(wa.y, (wa.y + wa.h - 32).max(wa.y));
            // 1px movement dead-zone using coalesced pointer delta: skip redundant damage & redraws
            if (total_dx != 0 || total_dy != 0 || left_pressed)
                && (new_x != old_rect.x
                    || new_y != old_rect.y
                    || w_mut.rect.w != old_rect.w
                    || w_mut.rect.h != old_rect.h)
            {
                w_mut.rect.x = new_x;
                w_mut.rect.y = new_y;
                let new_rect = w_mut.rect;
                let u = WindowManager::padded_shadow_rect(old_rect.union(new_rect));
                wm.drag_union_dirty = Some(match wm.drag_union_dirty {
                    Some(prev) => prev.union(u),
                    None => u,
                });
                wm.damage.mark_dirty(u);
                ui_changed = true;
            }

            let next_snap = if cy <= wa.y + 4 {
                SnapMode::Top
            } else if cx <= 8 {
                SnapMode::Left
            } else if cx >= w - 8 {
                SnapMode::Right
            } else {
                SnapMode::None
            };
            if next_snap != wm.snap_preview {
                let old_snap_r = wm.snap_preview_rect(wm.snap_preview);
                let new_snap_r = wm.snap_preview_rect(next_snap);
                let snap_dirty = old_snap_r.union(new_snap_r);
                wm.snap_preview = next_snap;
                wm.damage.mark_dirty(snap_dirty);
                wm.drag_union_dirty = Some(match wm.drag_union_dirty {
                    Some(prev) => prev.union(snap_dirty),
                    None => snap_dirty,
                });
                ui_changed = true;
            }
        } else if let Some(slot) = wm.resizing_win {
            wm.interaction_state = InteractionState::WindowDragging;
            let wa = wm.work_area();
            let old_rect = win_ref(slot).rect;
            let dx = cx - wm.resize_start_cx;
            let dy = cy - wm.resize_start_cy;
            let orig = wm.resize_orig_rect;
            let w_mut = win_mut(slot);
            if matches!(wm.resize_edge, ResizeEdge::Right | ResizeEdge::Corner) {
                w_mut.rect.w = (orig.w + dx).clamp(MIN_WIN_W, (wa.w - orig.x).max(MIN_WIN_W));
            }
            if matches!(wm.resize_edge, ResizeEdge::Bottom | ResizeEdge::Corner) {
                w_mut.rect.h = (orig.h + dy).clamp(MIN_WIN_H, (wa.y + wa.h - orig.y).max(MIN_WIN_H));
            }
            let new_rect = w_mut.rect;
            wm.damage.mark_pair_dirty(
                WindowManager::padded_shadow_rect(old_rect),
                WindowManager::padded_shadow_rect(new_rect),
            );
        }
    }

    if left_released {
        if let Some(ic_idx) = wm.dragging_icon {
            if !wm.icon_moved {
                let is_dbl = wm.last_icon_click_idx == Some(ic_idx)
                    && clock_ticks.saturating_sub(wm.last_icon_click_frame) <= 45
                    && (cx - wm.last_icon_click_x).abs() <= 6
                    && (cy - wm.last_icon_click_y).abs() <= 6;
                if is_dbl {
                    wm.last_icon_click_idx = None;
                    let action = wm.icons[ic_idx].action;
                    launch_icon_action(wm, action, volume, mod_cap, net_sock_cap);
                } else {
                    wm.last_icon_click_idx = Some(ic_idx);
                    wm.last_icon_click_frame = clock_ticks;
                    wm.last_icon_click_x = cx;
                    wm.last_icon_click_y = cy;
                }
            } else {
                let ghost_rect = wm.drag_payload.ghost_rect;
                if wm.drag_payload.target_app_id != 0 {
                    if let Some(target_slot) = wm.hit_test_window(cx, cy) {
                        let tw = win_mut(target_slot);
                        tw.set_status(b"Drop payload received (128B zero-heap DragPayload)");
                        wm.damage.mark_dirty(tw.rect);
                    }
                    wm.damage.mark_dirty(ghost_rect);
                } else {
                    let wa = wm.work_area();
                    let old_icon = wm.icons[ic_idx].rect();
                    wm.icons[ic_idx].x = (cx - wm.icon_drag_off_x).clamp(4, (wa.w - 88).max(4));
                    wm.icons[ic_idx].y = (cy - wm.icon_drag_off_y).clamp(wa.y + 4, (wa.y + wa.h - 76).max(wa.y + 4));
                    let new_icon = wm.icons[ic_idx].rect();
                    wm.damage.mark_pair_dirty(old_icon, new_icon);
                    wm.damage.mark_dirty(ghost_rect);
                }
                wm.drag_payload.clear();
            }
            wm.dragging_icon = None;
        }
        if let Some(slot) = wm.dragging_win {
            if wm.snap_preview != SnapMode::None {
                let preview_r = wm.snap_preview_rect(wm.snap_preview);
                wm.apply_snap(slot, wm.snap_preview);
                wm.damage.mark_dirty(preview_r);
            } else if win_ref(slot).active {
                wm.damage.mark_dirty(WindowManager::padded_shadow_rect(win_ref(slot).rect));
            }
            wm.dragging_win = None;
            wm.drag_locked_w = 0;
            wm.drag_locked_h = 0;
            wm.drag_union_dirty = None;
            wm.snap_preview = SnapMode::None;
        }
        wm.resizing_win = None;
        wm.resize_edge = ResizeEdge::None;
        wm.interaction_state = if compute_hover_target(wm, cx, cy) != 0 {
            InteractionState::Hover
        } else {
            InteractionState::Idle
        };
    } else if !left_down && wm.dragging_win.is_none() && wm.resizing_win.is_none() && wm.drag_payload.active == 0 {
        wm.interaction_state = if compute_hover_target(wm, cx, cy) != 0 {
            InteractionState::Hover
        } else {
            InteractionState::Idle
        };
    }

    ui_changed
}

pub fn sample_pointer_state(
    input_ring: Option<&AsutraInputRing>,
    fallback_w: i32,
    fallback_h: i32,
) -> (i32, i32, u32) {
    if let Some(iring) = input_ring {
        (
            iring.cursor_x.load(Ordering::Acquire),
            iring.cursor_y.load(Ordering::Acquire),
            iring.buttons.load(Ordering::Acquire),
        )
    } else {
        (fallback_w / 2, fallback_h / 2, 0)
    }
}

fn open_or_focus_dock_target(
    wm: &mut WindowManager,
    tgt: DockTarget,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    wm.start_menu_open = false;
    wm.overview_open = false;
    match tgt {
        DockTarget::Overview => {
            wm.overview_open = true;
            wm.damage.mark_full();
            return;
        }
        DockTarget::StartMenu => {
            wm.start_menu_open = true;
            return;
        }
        DockTarget::Keyboard => {
            launch_icon_action(wm, IconAction::Keyboard, volume, mod_cap, net_sock_cap);
            return;
        }
        _ => {}
    }
    let focused = wm.focused_window();
    if let Some(existing) = wm.find_window_by_dock_target(tgt) {
        let old_rect = win_ref(existing).rect;
        if focused == Some(existing) && !win_ref(existing).minimized {
            win_mut(existing).minimized = true;
        } else {
            wm.bring_to_front(existing);
        }
        wm.damage.mark_dirty(WindowManager::padded_shadow_rect(old_rect));
        wm.damage.mark_dirty(wm.topbar_rect());
        wm.damage.mark_dirty(wm.dock_damage_rect());
        return;
    }
    let act = match tgt {
        DockTarget::Explorer => IconAction::Explorer,
        DockTarget::Terminal => IconAction::Terminal,
        DockTarget::ApmCenter => IconAction::ApmCenter,
        DockTarget::Chrome => IconAction::Chrome,
        DockTarget::Firefox => IconAction::Firefox,
        DockTarget::VideoPlayer => IconAction::VideoPlayer,
        DockTarget::Personalize => IconAction::Personalize,
        DockTarget::Overview | DockTarget::StartMenu | DockTarget::Keyboard => return,
    };
    launch_icon_action(wm, act, volume, mod_cap, net_sock_cap);
}

fn handle_topbar_press(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    if wm.topbar_overview_btn_rect().contains(cx, cy) {
        wm.overview_open = !wm.overview_open;
        wm.start_menu_open = false;
        wm.damage.mark_full();
        return;
    }
    if wm.topbar_layout_btn_rect().contains(cx, cy) {
        wm.toggle_layout_mode();
        return;
    }
    if wm.topbar_search_btn_rect().contains(cx, cy) {
        let pr = WindowManager::padded_shadow_rect(wm.palette.overlay_rect(wm.screen_w, wm.screen_h));
        wm.palette.toggle();
        wm.start_menu_open = false;
        wm.context_menu_open = false;
        wm.damage.mark_dirty(pr);
        return;
    }
    if wm.topbar_personalize_btn_rect().contains(cx, cy) {
        open_or_focus_dock_target(wm, DockTarget::Personalize, volume, mod_cap, net_sock_cap);
        return;
    }
    if wm.topbar_kb_btn_rect().contains(cx, cy) {
        wm.start_menu_open = false;
        launch_icon_action(wm, IconAction::Keyboard, volume, mod_cap, net_sock_cap);
        return;
    }
    if wm.topbar_peek_btn_rect().contains(cx, cy) {
        wm.toggle_show_desktop();
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_win11_bar_press(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    if wm.win11_start_btn_rect().contains(cx, cy) {
        wm.start_menu_open = !wm.start_menu_open;
        wm.overview_open = false;
        wm.damage.mark_dirty(wm.start_menu_rect());
        return;
    }
    if wm.win11_search_btn_rect().contains(cx, cy) {
        let pr = WindowManager::padded_shadow_rect(wm.palette.overlay_rect(wm.screen_w, wm.screen_h));
        wm.palette.toggle();
        wm.start_menu_open = false;
        wm.context_menu_open = false;
        wm.damage.mark_dirty(pr);
        return;
    }
    for i in 0..WIN11_PINNED_COUNT {
        if wm.win11_pinned_slot_rect(i).contains(cx, cy) {
            let tgt = WIN11_PINNED_ITEMS[i].target;
            open_or_focus_dock_target(wm, tgt, volume, mod_cap, net_sock_cap);
            return;
        }
    }
    if wm.win11_restart_btn_rect().contains(cx, cy) {
        dispatch_power_action(power_cap, volume, POWER_MODE_RESTART, wm);
        wm.damage.mark_full();
        return;
    }
    if wm.win11_off_btn_rect().contains(cx, cy) {
        dispatch_power_action(power_cap, volume, POWER_MODE_OFF, wm);
        wm.damage.mark_full();
        return;
    }
    if wm.win11_peek_btn_rect().contains(cx, cy) {
        wm.toggle_show_desktop();
        return;
    }
    if wm.start_menu_open {
        wm.damage.mark_dirty(wm.start_menu_rect());
        wm.start_menu_open = false;
    }
}

fn handle_dock_press(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    for i in 0..MAX_DOCK_ITEMS {
        if wm.dock_slot_rect(i).contains(cx, cy) {
            let tgt = DOCK_ITEMS[i].target;
            if tgt == DockTarget::Overview {
                wm.overview_open = !wm.overview_open;
                wm.start_menu_open = false;
                wm.damage.mark_full();
            } else if tgt == DockTarget::StartMenu {
                wm.start_menu_open = !wm.start_menu_open;
                if wm.overview_open {
                    wm.overview_open = false;
                    wm.damage.mark_full();
                } else {
                    wm.damage.mark_dirty(wm.start_menu_rect());
                    wm.damage.mark_dirty(wm.dock_damage_rect());
                }
            } else {
                open_or_focus_dock_target(wm, tgt, volume, mod_cap, net_sock_cap);
            }
            return;
        }
    }
    if wm.start_menu_open {
        wm.damage.mark_dirty(wm.start_menu_rect());
        wm.start_menu_open = false;
    }
}

fn handle_overview_click(wm: &mut WindowManager, cx: i32, cy: i32) {
    let mut active_slots = [0usize; MAX_WINDOWS];
    let mut total = 0usize;
    for i in (0..wm.z_count).rev() {
        let slot = wm.z_order[i];
        if win_ref(slot).active {
            active_slots[total] = slot;
            total += 1;
        }
    }
    for idx in 0..total {
        let slot = active_slots[idx];
        let card = wm.overview_card_rect(idx, total);
        if WindowManager::overview_card_close_rect(card).contains(cx, cy) {
            wm.close_window(slot);
            if total <= 1 {
                wm.overview_open = false;
            }
            wm.damage.mark_full();
            return;
        }
        if card.contains(cx, cy) {
            win_mut(slot).minimized = false;
            wm.bring_to_front(slot);
            wm.overview_open = false;
            wm.damage.mark_full();
            return;
        }
    }
    wm.overview_open = false;
    wm.damage.mark_full();
}

fn handle_start_menu_click(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let sm = wm.start_menu_rect();
    let left_w = 236;
    let actions: [IconAction; 10] = [
        IconAction::Chrome,
        IconAction::Terminal,
        IconAction::Explorer,
        IconAction::ApmCenter,
        IconAction::Keyboard,
        IconAction::Firefox,
        IconAction::VideoPlayer,
        IconAction::Personalize,
        IconAction::Setup,
        IconAction::FileManager,
    ];
    for (i, &act) in actions.iter().enumerate() {
        let ay = sm.y + 36 + (i as i32) * 38;
        if ay + 32 > sm.y + sm.h - 14 {
            break;
        }
        let r = Rect {
            x: sm.x + 14,
            y: ay,
            w: left_w - 12,
            h: 32,
        };
        if r.contains(cx, cy) {
            launch_icon_action(wm, act, volume, mod_cap, net_sock_cap);
            wm.start_menu_open = false;
            return;
        }
    }

    let rx = sm.x + left_w + 16;
    let rw = sm.w - left_w - 24;
    let links: [&[u8]; 7] = [
        URI_USERS_ROOT,
        b"abanto://downloads",
        b"abanto://trash",
        b"C://",
        b"D://",
        b"E://",
        URI_USB0_ROOT,
    ];
    for (i, &uri) in links.iter().enumerate() {
        let ly = sm.y + 44 + (i as i32) * 34;
        if ly + 28 > sm.y + sm.h - 104 {
            break;
        }
        let r = Rect { x: rx, y: ly, w: rw, h: 28 };
        if r.contains(cx, cy) {
            launch_explorer_at(wm, uri, volume);
            wm.start_menu_open = false;
            return;
        }
    }

    let py_top = sm.y + sm.h - 94;
    let btn_sleep = Rect { x: rx, y: py_top, w: rw, h: 26 };
    let btn_restart = Rect { x: rx, y: py_top + 30, w: rw, h: 26 };
    let btn_off = Rect { x: rx, y: py_top + 60, w: rw, h: 26 };

    if btn_sleep.contains(cx, cy) {
        wm.start_menu_open = false;
        dispatch_power_action(power_cap, volume, POWER_MODE_SLEEP, wm);
    } else if btn_restart.contains(cx, cy) {
        wm.start_menu_open = false;
        dispatch_power_action(power_cap, volume, POWER_MODE_RESTART, wm);
    } else if btn_off.contains(cx, cy) {
        wm.start_menu_open = false;
        dispatch_power_action(power_cap, volume, POWER_MODE_OFF, wm);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_window_press(
    wm: &mut WindowManager,
    slot: usize,
    cx: i32,
    cy: i32,
    clock_ticks: u64,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
    input_cap: Option<u64>,
) {
    let r = win_ref(slot).rect;

    if r.btn_close().contains(cx, cy) {
        wm.close_window(slot);
        return;
    }
    if r.btn_max().contains(cx, cy) {
        wm.toggle_maximize(slot);
        return;
    }
    if r.btn_min().contains(cx, cy) {
        win_mut(slot).minimized = true;
        wm.damage.mark_dirty(WindowManager::padded_shadow_rect(r));
        return;
    }

    if !win_ref(slot).maximized {
        let edge = if r.resize_corner().contains(cx, cy) {
            ResizeEdge::Corner
        } else if r.resize_right().contains(cx, cy) {
            ResizeEdge::Right
        } else if r.resize_bottom().contains(cx, cy) {
            ResizeEdge::Bottom
        } else {
            ResizeEdge::None
        };
        if edge != ResizeEdge::None {
            wm.resizing_win = Some(slot);
            wm.resize_edge = edge;
            wm.resize_orig_rect = r;
            wm.resize_start_cx = cx;
            wm.resize_start_cy = cy;
            wm.interaction_state = InteractionState::WindowDragging;
            return;
        }
    }

    if r.title_bar().contains(cx, cy) {
        let is_dbl = wm.last_title_click_win == Some(slot)
            && clock_ticks.saturating_sub(wm.last_title_click_frame) <= 45
            && (cx - wm.last_title_click_x).abs() <= 6
            && (cy - wm.last_title_click_y).abs() <= 6;
        if is_dbl {
            wm.last_title_click_win = None;
            wm.toggle_maximize(slot);
        } else {
            wm.last_title_click_win = Some(slot);
            wm.last_title_click_frame = clock_ticks;
            wm.last_title_click_x = cx;
            wm.last_title_click_y = cy;
            wm.dragging_win = Some(slot);
            wm.switch_to_floating();
            wm.win_drag_off_x = cx - r.x;
            wm.win_drag_off_y = cy - r.y;
            wm.drag_locked_w = r.w;
            wm.drag_locked_h = r.h;
            wm.drag_union_dirty = None;
            wm.interaction_state = InteractionState::WindowDragging;
        }
        return;
    }

    match win_ref(slot).kind {
        WindowKind::Explorer => {
            handle_explorer_click(slot, cx, cy, clock_ticks, wm, volume, mod_cap, net_sock_cap)
        }
        WindowKind::ApmCenter => handle_apm_click(slot, cx, cy, wm, volume, mod_cap, net_sock_cap),
        WindowKind::Chrome => handle_chrome_click(slot, cx, cy, net_sock_cap),
        WindowKind::Keyboard => handle_osk_click(slot, cx, cy, wm, volume, input_cap),
        WindowKind::Firefox => handle_firefox_click(slot, cx, cy, volume, net_sock_cap),
        WindowKind::VideoPlayer => handle_aep_window_click(slot, cx, cy, volume),
        WindowKind::Personalize => handle_personalize_click(slot, wm, cx, cy, volume),
        WindowKind::Setup => handle_setup_click(slot, cx, cy, wm, volume, power_cap),
        WindowKind::FileManager => {
            handle_filemanager_click(slot, cx, cy, clock_ticks, wm, volume, mod_cap, net_sock_cap)
        }
        _ => {}
    }
}

fn handle_desktop_icon_press(wm: &mut WindowManager, cx: i32, cy: i32) {
    for (i, icon) in wm.icons.iter().enumerate() {
        if icon.rect().contains(cx, cy) {
            wm.selected_icon = Some(i);
            wm.dragging_icon = Some(i);
            wm.icon_drag_off_x = cx - icon.x;
            wm.icon_drag_off_y = cy - icon.y;
            wm.icon_press_cx = cx;
            wm.icon_press_cy = cy;
            wm.icon_moved = false;
            return;
        }
    }
    wm.selected_icon = None;
}

fn handle_context_menu_click(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let cm = wm.context_menu_rect();
    let rel_y = cy - (cm.y + 8);
    if cx < cm.x || cx >= cm.x + cm.w || rel_y < 0 {
        return;
    }
    match rel_y / 24 {
        0 => {
            let _ = wm.spawn_window(WindowKind::Terminal, None, None);
        }
        1 => {
            launch_explorer_at(wm, URI_USERS_ROOT, volume);
        }
        2 => {
            launch_icon_action(wm, IconAction::ApmCenter, volume, mod_cap, net_sock_cap);
        }
        3 => {
            launch_icon_action(wm, IconAction::Personalize, volume, mod_cap, net_sock_cap);
        }
        4 => {
            wm.overview_open = !wm.overview_open;
            wm.damage.mark_full();
        }
        5 => {
            let _ = volume.refresh_status();
            refresh_adm_state(mod_cap);
        }
        _ => {}
    }
}

/// Computes dynamic cursor shape ID for `AsutraGpuCommand::draw_cursor_shaped`:
/// 0=Arrow, 1=Hand, 2=IBeam, 3=ResizeDiag, 4=ResizeEW, 5=ResizeNS.
pub fn compute_cursor_shape(wm: &WindowManager, cx: i32, cy: i32) -> u32 {
    if wm.resizing_win.is_some() {
        return match wm.resize_edge {
            ResizeEdge::Corner => 3,
            ResizeEdge::Right => 4,
            ResizeEdge::Bottom => 5,
            ResizeEdge::None => 0,
        };
    }
    if wm.dragging_win.is_some() || wm.dragging_icon.is_some() {
        return 0;
    }
    if wm.palette.open {
        let pr = wm.palette.overlay_rect(wm.screen_w, wm.screen_h);
        if pr.contains(cx, cy) {
            if wm.palette.input_rect(wm.screen_w, wm.screen_h).contains(cx, cy) {
                return 2;
            }
            if wm.palette.hover_row(wm.screen_w, wm.screen_h, cx, cy).is_some() {
                return 1;
            }
        }
        return 0;
    }
    if wm.context_menu_open && wm.context_menu_rect().contains(cx, cy) {
        return 1;
    }
    if wm.shell_paradigm.has_topbar() && cy < wm.shell_paradigm.top_inset() {
        if wm.topbar_overview_btn_rect().contains(cx, cy)
            || wm.topbar_layout_btn_rect().contains(cx, cy)
            || wm.topbar_search_btn_rect().contains(cx, cy)
            || wm.topbar_personalize_btn_rect().contains(cx, cy)
            || wm.topbar_kb_btn_rect().contains(cx, cy)
            || wm.topbar_peek_btn_rect().contains(cx, cy)
        {
            return 1;
        }
        return 0;
    }
    if wm.shell_paradigm.has_macos_dock() && cy >= wm.screen_h - wm.shell_paradigm.bottom_inset() {
        for i in 0..MAX_DOCK_ITEMS {
            if wm.dock_slot_rect(i).contains(cx, cy) {
                return 1;
            }
        }
        return 0;
    }
    if wm.shell_paradigm.has_win11_bar() && cy >= wm.screen_h - wm.shell_paradigm.bottom_inset() {
        if wm.win11_start_btn_rect().contains(cx, cy)
            || wm.win11_search_btn_rect().contains(cx, cy)
            || wm.win11_restart_btn_rect().contains(cx, cy)
            || wm.win11_off_btn_rect().contains(cx, cy)
            || wm.win11_peek_btn_rect().contains(cx, cy)
        {
            return 1;
        }
        for i in 0..WIN11_PINNED_COUNT {
            if wm.win11_pinned_slot_rect(i).contains(cx, cy) {
                return 1;
            }
        }
        return 0;
    }
    if wm.start_menu_open && wm.start_menu_rect().contains(cx, cy) {
        return 1;
    }
    if wm.overview_open {
        let mut total = 0usize;
        for i in 0..wm.z_count {
            if win_ref(wm.z_order[i]).active {
                total += 1;
            }
        }
        for idx in 0..total {
            if wm.overview_card_rect(idx, total).contains(cx, cy) {
                return 1;
            }
        }
        return 0;
    }
    if let Some(slot) = wm.hit_test_window(cx, cy) {
        let w = win_ref(slot);
        let r = w.rect;
        if r.btn_close().contains(cx, cy)
            || r.btn_max().contains(cx, cy)
            || r.btn_min().contains(cx, cy)
        {
            return 1;
        }
        if !w.maximized {
            if r.resize_corner().contains(cx, cy) {
                return 3;
            }
            if r.resize_right().contains(cx, cy) {
                return 4;
            }
            if r.resize_bottom().contains(cx, cy) {
                return 5;
            }
        }
        if cy >= r.y + TITLE_H
            && wm.focused_window() == Some(slot)
            && matches!(w.kind, WindowKind::Terminal | WindowKind::Chrome)
        {
            return 2;
        }
        return 0;
    }
    for icon in wm.icons.iter() {
        if icon.rect().contains(cx, cy) {
            return 1;
        }
    }
    0
}

/// Returns a compact unique ID for the hovered UI target (`0` if none).
pub fn compute_hover_target(wm: &WindowManager, cx: i32, cy: i32) -> u32 {
    if wm.palette.open {
        let pr = wm.palette.overlay_rect(wm.screen_w, wm.screen_h);
        if pr.contains(cx, cy) {
            if let Some(v) = wm.palette.hover_row(wm.screen_w, wm.screen_h, cx, cy) {
                return 0x8000 | (v as u32);
            }
            return 0x80FF;
        }
        return 0;
    }
    if wm.context_menu_open {
        let cm = wm.context_menu_rect();
        if cm.contains(cx, cy) {
            let rel_y = cy - (cm.y + 8);
            if rel_y >= 0 {
                let row = rel_y / 24;
                if row < 6 {
                    return 0x1000 | (row as u32);
                }
            }
            return 0x10FF;
        }
    }
    if wm.shell_paradigm.has_topbar() && cy < wm.shell_paradigm.top_inset() {
        if wm.topbar_overview_btn_rect().contains(cx, cy) {
            return 0x4001;
        }
        if wm.topbar_layout_btn_rect().contains(cx, cy) {
            return 0x4002;
        }
        if wm.topbar_personalize_btn_rect().contains(cx, cy) {
            return 0x4003;
        }
        if wm.topbar_kb_btn_rect().contains(cx, cy) {
            return 0x4004;
        }
        if wm.topbar_search_btn_rect().contains(cx, cy) {
            return 0x4005;
        }
        if wm.topbar_peek_btn_rect().contains(cx, cy) {
            return 0x4006;
        }
        return 0;
    }
    if wm.shell_paradigm.has_macos_dock() && cy >= wm.screen_h - wm.shell_paradigm.bottom_inset() {
        for i in 0..MAX_DOCK_ITEMS {
            if wm.dock_slot_rect(i).contains(cx, cy) {
                return 0x5000 | (i as u32);
            }
        }
        return 0;
    }
    if wm.shell_paradigm.has_win11_bar() && cy >= wm.screen_h - wm.shell_paradigm.bottom_inset() {
        if wm.win11_start_btn_rect().contains(cx, cy) {
            return 0x9001;
        }
        if wm.win11_search_btn_rect().contains(cx, cy) {
            return 0x9002;
        }
        if wm.win11_restart_btn_rect().contains(cx, cy) {
            return 0x9003;
        }
        if wm.win11_off_btn_rect().contains(cx, cy) {
            return 0x9004;
        }
        if wm.win11_peek_btn_rect().contains(cx, cy) {
            return 0x9005;
        }
        for i in 0..WIN11_PINNED_COUNT {
            if wm.win11_pinned_slot_rect(i).contains(cx, cy) {
                return 0x9100 | (i as u32);
            }
        }
        return 0;
    }
    if wm.overview_open {
        let mut total = 0usize;
        for i in 0..wm.z_count {
            if win_ref(wm.z_order[i]).active {
                total += 1;
            }
        }
        for idx in 0..total {
            let card = wm.overview_card_rect(idx, total);
            if WindowManager::overview_card_close_rect(card).contains(cx, cy) {
                return 0x6000 | ((idx as u32) << 1) | 1;
            }
            if card.contains(cx, cy) {
                return 0x6000 | ((idx as u32) << 1);
            }
        }
        return 0;
    }
    if let Some(slot) = wm.hit_test_window(cx, cy) {
        let w = win_ref(slot);
        let r = w.rect;
        if r.btn_min().contains(cx, cy) {
            return 0x2000 | ((slot as u32) << 4) | 1;
        }
        if r.btn_max().contains(cx, cy) {
            return 0x2000 | ((slot as u32) << 4) | 2;
        }
        if r.btn_close().contains(cx, cy) {
            return 0x2000 | ((slot as u32) << 4) | 3;
        }
        if w.kind == WindowKind::Personalize && cy >= r.y + TITLE_H {
            let qx = ((cx - r.x).max(0) / 14) as u32;
            let qy = ((cy - r.y).max(0) / 10) as u32;
            return 0x7000 | ((qy & 0x3F) << 6) | (qx & 0x3F);
        }
        return 0;
    }
    for (i, icon) in wm.icons.iter().enumerate() {
        if icon.rect().contains(cx, cy) {
            return 0x3000 | (i as u32);
        }
    }
    0
}

/// Maps any `compute_hover_target` ID back to a tightly scoped `Rect` for dirty-only redraws.
pub fn hover_target_rect(wm: &WindowManager, target: u32) -> Option<Rect> {
    if target == 0 {
        return None;
    }
    let kind = target & 0xF000;
    match kind {
        0x1000 => Some(wm.context_menu_rect()),
        0x2000 => {
            let slot = ((target >> 4) & 0xFF) as usize;
            if slot < MAX_WINDOWS && win_ref(slot).active {
                Some(win_ref(slot).rect.title_bar())
            } else {
                None
            }
        }
        0x3000 => {
            let idx = (target & 0x0FFF) as usize;
            if idx < wm.icons.len() {
                Some(wm.icons[idx].rect())
            } else {
                None
            }
        }
        0x4000 => match target {
            0x4001 => Some(wm.topbar_overview_btn_rect()),
            0x4002 => Some(wm.topbar_layout_btn_rect()),
            0x4003 => Some(wm.topbar_personalize_btn_rect()),
            0x4004 => Some(wm.topbar_kb_btn_rect()),
            0x4005 => Some(wm.topbar_search_btn_rect()),
            0x4006 => Some(wm.topbar_peek_btn_rect()),
            _ => Some(wm.topbar_rect()),
        },
        0x5000 => Some(wm.dock_damage_rect()),
        0x6000 => {
            let mut total = 0usize;
            for i in 0..wm.z_count {
                if win_ref(wm.z_order[i]).active {
                    total += 1;
                }
            }
            let idx = ((target & 0x0FFF) >> 1) as usize;
            if idx < total {
                Some(WindowManager::padded_shadow_rect(wm.overview_card_rect(idx, total)))
            } else {
                None
            }
        }
        0x7000 => wm.focused_window().map(|s| win_ref(s).rect),
        0x8000 => Some(WindowManager::padded_shadow_rect(
            wm.palette.overlay_rect(wm.screen_w, wm.screen_h),
        )),
        0x9000 => match target {
            0x9001 => Some(wm.win11_start_btn_rect()),
            0x9002 => Some(wm.win11_search_btn_rect()),
            0x9003 => Some(wm.win11_restart_btn_rect()),
            0x9004 => Some(wm.win11_off_btn_rect()),
            0x9005 => Some(wm.win11_peek_btn_rect()),
            t if (t & 0xFF00) == 0x9100 => {
                let idx = (t & 0x00FF) as usize;
                if idx < WIN11_PINNED_COUNT {
                    Some(wm.win11_pinned_slot_rect(idx))
                } else {
                    None
                }
            }
            _ => Some(wm.win11_bar_rect()),
        },
        _ => None,
    }
}

