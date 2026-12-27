//! Live Switchable Desktop Shell Paradigms (`macOS`, `Windows 11`, `Hyprland Tiling`) (`#![no_std]`)
//!
//! Switches cleanly at runtime without closing running `.aep` windows, using zero heap
//! allocation and pure integer layout geometry compatible with dirty-rect composition.

use crate::layout::{DockItem, DockTarget, Rect, DOCK_H, TOPBAR_H};
use crate::window::{win_mut, win_ref, LayoutMode, SnapMode, WindowManager, MAX_WINDOWS};

/// Height of the full-width Windows 11 bottom taskbar in pixels.
pub const WIN11_TASKBAR_H: i32 = 36;
/// Number of pinned app buttons inside the Windows 11 taskbar.
pub const WIN11_PINNED_COUNT: usize = 8;

/// Active desktop shell paradigm.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum ShellParadigm {
    /// Top status bar (`TOPBAR_H`) + centered floating glass dock (`DOCK_H`).
    MacOsDock = 0,
    /// Full-width bottom taskbar (`WIN11_TASKBAR_H`) with Start, pinned apps, clock, power, and Peek.
    Windows11Bar = 1,
    /// Full-screen Master-Stack Auto-Tiling with top bar and hidden dock.
    HyprlandTile = 2,
}

impl ShellParadigm {
    #[inline]
    pub fn name_bytes(self) -> &'static [u8] {
        match self {
            ShellParadigm::MacOsDock => b"MACOS",
            ShellParadigm::Windows11Bar => b"WIN11",
            ShellParadigm::HyprlandTile => b"HYPRLAND",
        }
    }

    #[inline]
    pub fn label_bytes(self) -> &'static [u8] {
        match self {
            ShellParadigm::MacOsDock => b"macOS Dock",
            ShellParadigm::Windows11Bar => b"Windows 11 Bar",
            ShellParadigm::HyprlandTile => b"Hyprland Tile",
        }
    }

    #[inline]
    pub fn from_action(act: &[u8]) -> Option<Self> {
        if act == b"shell:macos" {
            Some(ShellParadigm::MacOsDock)
        } else if act == b"shell:win11" {
            Some(ShellParadigm::Windows11Bar)
        } else if act == b"shell:hyprland" {
            Some(ShellParadigm::HyprlandTile)
        } else {
            None
        }
    }

    #[inline]
    pub fn has_topbar(self) -> bool {
        matches!(self, ShellParadigm::MacOsDock | ShellParadigm::HyprlandTile)
    }

    #[inline]
    pub fn has_macos_dock(self) -> bool {
        matches!(self, ShellParadigm::MacOsDock)
    }

    #[inline]
    pub fn has_win11_bar(self) -> bool {
        matches!(self, ShellParadigm::Windows11Bar)
    }

    #[inline]
    pub fn top_inset(self) -> i32 {
        if self.has_topbar() {
            TOPBAR_H
        } else {
            0
        }
    }

    #[inline]
    pub fn bottom_inset(self) -> i32 {
        match self {
            ShellParadigm::MacOsDock => DOCK_H,
            ShellParadigm::Windows11Bar => WIN11_TASKBAR_H,
            ShellParadigm::HyprlandTile => 0,
        }
    }
}

/// Pinned applications shown in the Windows 11 full-width taskbar.
pub const WIN11_PINNED_ITEMS: [DockItem; WIN11_PINNED_COUNT] = [
    DockItem { target: DockTarget::Explorer, badge: b"FILE", label: b"Files", fill: 0xFF1D_4ED8, accent: 0xFF60_A5FA },
    DockItem { target: DockTarget::Terminal, badge: b">_", label: b"Term", fill: 0xFF0F_172A, accent: 0xFF38_BDF8 },
    DockItem { target: DockTarget::ApmCenter, badge: b"APM", label: b"APM", fill: 0xFF06_5F46, accent: 0xFF34_D399 },
    DockItem { target: DockTarget::Chrome, badge: b"CHR", label: b"Chrome", fill: 0xFF1D_4ED8, accent: 0xFFFA_CC15 },
    DockItem { target: DockTarget::Firefox, badge: b"FF", label: b"Firefox", fill: 0xFF9A_3412, accent: 0xFFFB_923C },
    DockItem { target: DockTarget::VideoPlayer, badge: b"VID", label: b"Video", fill: 0xFF5B_21B6, accent: 0xFFA7_8BFA },
    DockItem { target: DockTarget::Personalize, badge: b"CFG", label: b"Settings", fill: 0xFF0F_766E, accent: 0xFF2D_D4BF },
    DockItem { target: DockTarget::Keyboard, badge: b"KB", label: b"Keys", fill: 0xFF1E_293B, accent: 0xFF93_C5FD },
];

// ---------------------------------------------------------------------------
// Top Bar geometry (MacOsDock & HyprlandTile)
// ---------------------------------------------------------------------------

#[inline]
pub fn topbar_overview_rect() -> Rect {
    Rect { x: 8, y: 4, w: 80, h: TOPBAR_H - 8 }
}

#[inline]
pub fn topbar_layout_rect() -> Rect {
    Rect { x: 94, y: 4, w: 88, h: TOPBAR_H - 8 }
}

#[inline]
pub fn topbar_search_rect() -> Rect {
    Rect { x: 188, y: 4, w: 64, h: TOPBAR_H - 8 }
}

#[inline]
pub fn topbar_personalize_rect(screen_w: i32) -> Rect {
    Rect { x: (screen_w - 358).max(264), y: 4, w: 102, h: TOPBAR_H - 8 }
}

#[inline]
pub fn topbar_kb_rect(screen_w: i32) -> Rect {
    Rect { x: (screen_w - 250).max(372), y: 4, w: 28, h: TOPBAR_H - 8 }
}

#[inline]
pub fn topbar_peek_rect(screen_w: i32) -> Rect {
    Rect { x: (screen_w - 48).max(460), y: 4, w: 42, h: TOPBAR_H - 8 }
}

#[inline]
pub fn topbar_clock_damage_rect(screen_w: i32) -> Rect {
    let kb = topbar_kb_rect(screen_w);
    let peek = topbar_peek_rect(screen_w);
    let x0 = (kb.x + kb.w + 4).max(0);
    let x1 = (peek.x - 2).max(x0 + 48);
    Rect { x: x0, y: 0, w: (x1 - x0).max(48), h: TOPBAR_H }
}

// ---------------------------------------------------------------------------
// Windows 11 full-width bottom taskbar geometry
// ---------------------------------------------------------------------------

#[inline]
pub fn win11_taskbar_rect(screen_w: i32, screen_h: i32) -> Rect {
    Rect { x: 0, y: screen_h - WIN11_TASKBAR_H, w: screen_w, h: WIN11_TASKBAR_H }
}

#[inline]
pub fn win11_start_rect(_screen_w: i32, screen_h: i32) -> Rect {
    Rect { x: 6, y: screen_h - WIN11_TASKBAR_H + 4, w: 54, h: WIN11_TASKBAR_H - 8 }
}

#[inline]
pub fn win11_search_rect(_screen_w: i32, screen_h: i32) -> Rect {
    Rect { x: 66, y: screen_h - WIN11_TASKBAR_H + 4, w: 62, h: WIN11_TASKBAR_H - 8 }
}

#[inline]
pub fn win11_pinned_rect(_screen_w: i32, screen_h: i32, idx: usize) -> Rect {
    let x0 = 138 + (idx as i32) * 42;
    Rect { x: x0, y: screen_h - WIN11_TASKBAR_H + 4, w: 38, h: WIN11_TASKBAR_H - 8 }
}

#[inline]
pub fn win11_peek_rect(screen_w: i32, screen_h: i32) -> Rect {
    Rect { x: (screen_w - 48).max(520), y: screen_h - WIN11_TASKBAR_H + 4, w: 44, h: WIN11_TASKBAR_H - 8 }
}

#[inline]
pub fn win11_off_rect(screen_w: i32, screen_h: i32) -> Rect {
    Rect { x: (screen_w - 88).max(480), y: screen_h - WIN11_TASKBAR_H + 4, w: 36, h: WIN11_TASKBAR_H - 8 }
}

#[inline]
pub fn win11_restart_rect(screen_w: i32, screen_h: i32) -> Rect {
    Rect { x: (screen_w - 158).max(410), y: screen_h - WIN11_TASKBAR_H + 4, w: 66, h: WIN11_TASKBAR_H - 8 }
}

#[inline]
pub fn win11_clock_damage_rect(screen_w: i32, screen_h: i32) -> Rect {
    let restart = win11_restart_rect(screen_w, screen_h);
    let x0 = (screen_w - 336).max(300);
    let x1 = (restart.x - 2).max(x0 + 48);
    Rect { x: x0, y: screen_h - WIN11_TASKBAR_H, w: (x1 - x0).max(48), h: WIN11_TASKBAR_H }
}

/// Switches the active desktop shell paradigm live without closing any open `.aep` windows.
pub fn set_shell_paradigm(wm: &mut WindowManager, paradigm: ShellParadigm) {
    wm.shell_paradigm = paradigm;
    wm.start_menu_open = false;
    wm.context_menu_open = false;
    wm.overview_open = false;
    wm.dragging_win = None;
    wm.resizing_win = None;
    wm.snap_preview = SnapMode::None;

    let wa = wm.work_area();
    for slot in 0..MAX_WINDOWS {
        let active = win_ref(slot).active;
        if !active {
            continue;
        }
        let w = win_mut(slot);
        if w.maximized {
            w.rect = wa;
            w.snap = SnapMode::None;
        } else {
            let new_w = w.rect.w.min(wa.w).max(200);
            let new_h = w.rect.h.min(wa.h).max(120);
            let max_x = (wa.x + wa.w - new_w).max(wa.x);
            let max_y = (wa.y + wa.h - new_h).max(wa.y);
            w.rect.w = new_w;
            w.rect.h = new_h;
            w.rect.x = w.rect.x.clamp(wa.x, max_x);
            w.rect.y = w.rect.y.clamp(wa.y, max_y);
        }
    }

    if paradigm == ShellParadigm::HyprlandTile {
        wm.layout_mode = LayoutMode::AutoTile;
        wm.apply_auto_tile();
    } else if wm.layout_mode == LayoutMode::AutoTile {
        wm.apply_auto_tile();
    }

    wm.set_tray_status(match paradigm {
        ShellParadigm::MacOsDock => b"Shell: macOS Dock (Top Bar + Floating Glass Dock)",
        ShellParadigm::Windows11Bar => b"Shell: Windows 11 Bar (Full-Width Bottom Taskbar)",
        ShellParadigm::HyprlandTile => b"Shell: Hyprland Tile (Master-Stack, Hidden Dock)",
    });
    wm.damage.mark_full();
}
