//! Zero-Heap `Ctrl+K` Quick Command Palette (`#![no_std]`)
//!
//! Centered frosted-glass overlay (`380x220`) with a fixed 24-byte ASCII query buffer,
//! zero-heap case-insensitive substring matching (`crate::core::find_bytes`), keyboard
//! navigation (`Up`/`Down`/`Enter`/`Esc`), and pointer hover/click execution.

use abanto_abi::module_lifecycle::{POWER_MODE_OFF, POWER_MODE_RESTART};

use crate::compositor::GpuCanvas;
use crate::core::{find_bytes, GuiVfsClient};
use crate::font8x8::measure_text_px;
use crate::layout::Rect;
use crate::personalize::{personalize_mut, ThemeId};
use crate::shell_modes::{set_shell_paradigm, ShellParadigm};
use crate::widgets::{dispatch_power_action, launch_icon_action};
use crate::window::{IconAction, WindowManager};
use crate::xml_ui::XmlTheme;

pub const PALETTE_W: i32 = 380;
pub const PALETTE_H: i32 = 220;
pub const PALETTE_MAX_QUERY: usize = 24;
pub const PALETTE_VISIBLE_ROWS: usize = 6;
pub const PALETTE_ROW_H: i32 = 22;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum CommandAction {
    LaunchFirefox,
    LaunchVideoPlayer,
    LaunchTerminal,
    LaunchSettings,
    LaunchSetup,
    ThemeCosmic,
    ThemeLight,
    ThemeNeon,
    ThemeEmerald,
    ShellWin11,
    ShellMacOs,
    ShellHyprland,
    PowerRestart,
    PowerOff,
}

#[derive(Copy, Clone)]
pub struct PaletteItem {
    pub action: CommandAction,
    pub label: &'static [u8],
    pub category: &'static [u8],
    pub keywords: &'static [u8],
    pub accent: u32,
}

pub const COMMAND_COUNT: usize = 14;

pub const PALETTE_ITEMS: [PaletteItem; COMMAND_COUNT] = [
    PaletteItem { action: CommandAction::LaunchFirefox, label: b"Firefox", category: b"APP", keywords: b"firefox ff browser web", accent: 0xFFFB_923C },
    PaletteItem { action: CommandAction::LaunchVideoPlayer, label: b"VideoPlayer", category: b"APP", keywords: b"videoplayer video vid media player", accent: 0xFFA7_8BFA },
    PaletteItem { action: CommandAction::LaunchTerminal, label: b"Terminal", category: b"APP", keywords: b"terminal term shell cli console", accent: 0xFF38_BDF8 },
    PaletteItem { action: CommandAction::LaunchSettings, label: b"Settings", category: b"APP", keywords: b"settings personalize cfg config themes", accent: 0xFF2D_D4BF },
    PaletteItem { action: CommandAction::LaunchSetup, label: b"Install OS / Setup", category: b"APP", keywords: b"setup install os gpt partition esp disk", accent: 0xFF34_D399 },
    PaletteItem { action: CommandAction::ThemeCosmic, label: b"Cosmic", category: b"THEME", keywords: b"theme cosmic blue cyan glass dark", accent: 0xFF38_BDF8 },
    PaletteItem { action: CommandAction::ThemeLight, label: b"Light", category: b"THEME", keywords: b"theme light daylight bright white", accent: 0xFF93_C5FD },
    PaletteItem { action: CommandAction::ThemeNeon, label: b"Neon", category: b"THEME", keywords: b"theme neon cyber purple pink glow", accent: 0xFFF4_72B6 },
    PaletteItem { action: CommandAction::ThemeEmerald, label: b"Emerald", category: b"THEME", keywords: b"theme emerald green boreal teal", accent: 0xFF34_D399 },
    PaletteItem { action: CommandAction::ShellWin11, label: b"Win11", category: b"SHELL", keywords: b"shell win11 windows taskbar bottom", accent: 0xFF60_A5FA },
    PaletteItem { action: CommandAction::ShellMacOs, label: b"MacOS", category: b"SHELL", keywords: b"shell macos mac dock topbar floating", accent: 0xFF7D_D3FC },
    PaletteItem { action: CommandAction::ShellHyprland, label: b"Hyprland", category: b"SHELL", keywords: b"shell hyprland tile autotile tiling", accent: 0xFF34_D399 },
    PaletteItem { action: CommandAction::PowerRestart, label: b"Restart", category: b"POWER", keywords: b"power restart reboot acpi", accent: 0xFFFB_BF24 },
    PaletteItem { action: CommandAction::PowerOff, label: b"Off", category: b"POWER", keywords: b"power off shutdown halt acpi", accent: 0xFFF8_7171 },
];

#[derive(Copy, Clone)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: [u8; PALETTE_MAX_QUERY],
    pub query_len: u8,
    pub selected: usize,
    pub scroll: usize,
}

impl CommandPaletteState {
    pub const EMPTY: Self = Self {
        open: false,
        query: [0; PALETTE_MAX_QUERY],
        query_len: 0,
        selected: 0,
        scroll: 0,
    };

    #[inline]
    pub fn query_bytes(&self) -> &[u8] {
        &self.query[..self.query_len as usize]
    }

    pub fn toggle(&mut self) {
        if self.open {
            self.close();
        } else {
            self.open = true;
            self.query_len = 0;
            self.selected = 0;
            self.scroll = 0;
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query_len = 0;
        self.selected = 0;
        self.scroll = 0;
    }

    pub fn push_char(&mut self, ch: u8) {
        if !(0x20..=0x7E).contains(&ch) {
            return;
        }
        let len = self.query_len as usize;
        if len >= PALETTE_MAX_QUERY {
            return;
        }
        self.query[len] = ch;
        self.query_len = (len + 1) as u8;
        self.selected = 0;
        self.scroll = 0;
    }

    pub fn pop_char(&mut self) {
        if self.query_len > 0 {
            self.query_len -= 1;
            self.selected = 0;
            self.scroll = 0;
        }
    }

    pub fn filtered_indices(&self, out: &mut [usize; COMMAND_COUNT]) -> usize {
        let q = self.query_bytes();
        let mut count = 0usize;
        for (i, item) in PALETTE_ITEMS.iter().enumerate() {
            let matched = q.is_empty()
                || find_bytes(item.label, q).is_some()
                || find_bytes(item.category, q).is_some()
                || find_bytes(item.keywords, q).is_some();
            if matched {
                out[count] = i;
                count += 1;
            }
        }
        count
    }

    pub fn clamp_selection(&mut self, count: usize) {
        if count == 0 {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        if self.selected >= count {
            self.selected = count - 1;
        }
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + PALETTE_VISIBLE_ROWS {
            self.scroll = self.selected + 1 - PALETTE_VISIBLE_ROWS;
        }
        let max_scroll = count.saturating_sub(PALETTE_VISIBLE_ROWS);
        if self.scroll > max_scroll {
            self.scroll = max_scroll;
        }
    }

    pub fn move_up(&mut self) {
        let mut buf = [0usize; COMMAND_COUNT];
        let count = self.filtered_indices(&mut buf);
        if count == 0 {
            return;
        }
        if self.selected == 0 {
            self.selected = count - 1;
        } else {
            self.selected -= 1;
        }
        self.clamp_selection(count);
    }

    pub fn move_down(&mut self) {
        let mut buf = [0usize; COMMAND_COUNT];
        let count = self.filtered_indices(&mut buf);
        if count == 0 {
            return;
        }
        self.selected = (self.selected + 1) % count;
        self.clamp_selection(count);
    }

    pub fn selected_action(&mut self) -> Option<CommandAction> {
        let mut buf = [0usize; COMMAND_COUNT];
        let count = self.filtered_indices(&mut buf);
        if count == 0 {
            return None;
        }
        self.clamp_selection(count);
        Some(PALETTE_ITEMS[buf[self.selected]].action)
    }

    #[inline]
    pub fn overlay_rect(&self, screen_w: i32, screen_h: i32) -> Rect {
        let w = PALETTE_W.min((screen_w - 16).max(220));
        let h = PALETTE_H.min((screen_h - 48).max(160));
        Rect {
            x: ((screen_w - w) / 2).max(8),
            y: ((screen_h - h) / 2 - 20).max(36),
            w,
            h,
        }
    }

    #[inline]
    pub fn input_rect(&self, screen_w: i32, screen_h: i32) -> Rect {
        let r = self.overlay_rect(screen_w, screen_h);
        Rect {
            x: r.x + 12,
            y: r.y + 28,
            w: r.w - 24,
            h: 26,
        }
    }

    #[inline]
    pub fn row_rect(&self, screen_w: i32, screen_h: i32, visible_idx: usize) -> Rect {
        let r = self.overlay_rect(screen_w, screen_h);
        Rect {
            x: r.x + 12,
            y: r.y + 62 + (visible_idx as i32) * PALETTE_ROW_H,
            w: r.w - 24,
            h: PALETTE_ROW_H - 2,
        }
    }

    pub fn hit_row_action(&mut self, screen_w: i32, screen_h: i32, cx: i32, cy: i32) -> Option<CommandAction> {
        let mut buf = [0usize; COMMAND_COUNT];
        let count = self.filtered_indices(&mut buf);
        self.clamp_selection(count);
        let vis = count.saturating_sub(self.scroll).min(PALETTE_VISIBLE_ROWS);
        for v in 0..vis {
            if self.row_rect(screen_w, screen_h, v).contains(cx, cy) {
                let idx = self.scroll + v;
                self.selected = idx;
                return Some(PALETTE_ITEMS[buf[idx]].action);
            }
        }
        None
    }

    pub fn hover_row(&self, screen_w: i32, screen_h: i32, cx: i32, cy: i32) -> Option<usize> {
        let mut buf = [0usize; COMMAND_COUNT];
        let count = self.filtered_indices(&mut buf);
        let vis = count.saturating_sub(self.scroll).min(PALETTE_VISIBLE_ROWS);
        for v in 0..vis {
            if self.row_rect(screen_w, screen_h, v).contains(cx, cy) {
                return Some(v);
            }
        }
        None
    }
}

/// Executes a selected `CommandAction` using existing zero-heap GUI handlers.
pub fn execute_palette_action(
    action: CommandAction,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let old_r = WindowManager::padded_shadow_rect(wm.palette.overlay_rect(wm.screen_w, wm.screen_h));
    wm.palette.close();
    wm.damage.mark_dirty(old_r);

    match action {
        CommandAction::LaunchFirefox => {
            launch_icon_action(wm, IconAction::Firefox, volume, mod_cap, net_sock_cap);
            wm.damage.mark_full();
        }
        CommandAction::LaunchVideoPlayer => {
            launch_icon_action(wm, IconAction::VideoPlayer, volume, mod_cap, net_sock_cap);
            wm.damage.mark_full();
        }
        CommandAction::LaunchTerminal => {
            launch_icon_action(wm, IconAction::Terminal, volume, mod_cap, net_sock_cap);
            wm.damage.mark_full();
        }
        CommandAction::LaunchSettings => {
            launch_icon_action(wm, IconAction::Personalize, volume, mod_cap, net_sock_cap);
            wm.damage.mark_full();
        }
        CommandAction::LaunchSetup => {
            launch_icon_action(wm, IconAction::Setup, volume, mod_cap, net_sock_cap);
            wm.damage.mark_full();
        }
        CommandAction::ThemeCosmic => {
            personalize_mut().apply_theme(ThemeId::Cosmic);
            wm.set_tray_status(b"Applied COSMIC XML theme");
            wm.damage.mark_full();
        }
        CommandAction::ThemeLight => {
            personalize_mut().apply_theme(ThemeId::Light);
            wm.set_tray_status(b"Applied LIGHT XML theme");
            wm.damage.mark_full();
        }
        CommandAction::ThemeNeon => {
            personalize_mut().apply_theme(ThemeId::Neon);
            wm.set_tray_status(b"Applied NEON XML theme");
            wm.damage.mark_full();
        }
        CommandAction::ThemeEmerald => {
            personalize_mut().apply_theme(ThemeId::Emerald);
            wm.set_tray_status(b"Applied EMERALD XML theme");
            wm.damage.mark_full();
        }
        CommandAction::ShellWin11 => {
            set_shell_paradigm(wm, ShellParadigm::Windows11Bar);
        }
        CommandAction::ShellMacOs => {
            set_shell_paradigm(wm, ShellParadigm::MacOsDock);
        }
        CommandAction::ShellHyprland => {
            set_shell_paradigm(wm, ShellParadigm::HyprlandTile);
        }
        CommandAction::PowerRestart => {
            dispatch_power_action(power_cap, volume, POWER_MODE_RESTART, wm);
            wm.damage.mark_full();
        }
        CommandAction::PowerOff => {
            dispatch_power_action(power_cap, volume, POWER_MODE_OFF, wm);
            wm.damage.mark_full();
        }
    }
}

/// Renders the centered `380x220` frosted-glass Quick Command Palette.
pub fn render_command_palette(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    cx: i32,
    cy: i32,
    theme: &XmlTheme,
    glass_on: bool,
    corner_r: u8,
) {
    let r = wm.palette.overlay_rect(wm.screen_w, wm.screen_h);
    let rad = corner_r.max(10);
    let shader = if glass_on { 2 } else { 0 };

    // Outer drop shadow + frosted glass frame
    canvas.panel(r.x + 2, r.y + 4, r.w, r.h, 0xFF02_0617, 0xFF02_0617, 0, rad, 118);
    canvas.panel(r.x, r.y, r.w, r.h, theme.window_bg, theme.accent, shader, rad, 240);
    if glass_on {
        canvas.panel(r.x + 4, r.y + 2, r.w - 8, 12, 0xFFBA_E6FD, theme.window_bg, 2, 6, 48);
    }

    // Header
    canvas.text(r.x + 14, r.y + 11, theme.accent, 1, b"QUICK COMMAND PALETTE");
    let badge = b"CTRL+K";
    let bw = measure_text_px(badge, 1);
    canvas.text(r.x + r.w - bw - 14, r.y + 11, theme.text_muted, 1, badge);

    // Query input box
    let inp = wm.palette.input_rect(wm.screen_w, wm.screen_h);
    canvas.panel(inp.x, inp.y, inp.w, inp.h, 0xFF06_0D1A, theme.window_border, 0, 6, 248);
    canvas.text(inp.x + 8, inp.y + 9, theme.accent, 1, b">");
    let q = wm.palette.query_bytes();
    if q.is_empty() {
        canvas.text_fit(
            inp.x + 20,
            inp.y + 9,
            inp.w - 28,
            theme.text_muted,
            1,
            b"Type app, theme, shell, power...",
        );
    } else {
        canvas.text_fit(inp.x + 20, inp.y + 9, inp.w - 30, theme.text_fg, 1, q);
        let q_px = measure_text_px(q, 1);
        let caret_x = (inp.x + 22 + q_px).min(inp.x + inp.w - 10);
        canvas.panel(caret_x, inp.y + 6, 2, 14, theme.accent, theme.accent, 0, 0, 255);
    }

    // Filtered results
    let mut indices = [0usize; COMMAND_COUNT];
    let count = wm.palette.filtered_indices(&mut indices);
    let mut scroll = wm.palette.scroll;
    let sel = if count == 0 { 0 } else { wm.palette.selected.min(count - 1) };
    if sel < scroll {
        scroll = sel;
    } else if sel >= scroll + PALETTE_VISIBLE_ROWS {
        scroll = sel + 1 - PALETTE_VISIBLE_ROWS;
    }

    if count == 0 {
        canvas.text_fit(
            r.x + 18,
            r.y + 84,
            r.w - 36,
            theme.text_muted,
            1,
            b"No matching commands",
        );
    } else {
        let vis = count.saturating_sub(scroll).min(PALETTE_VISIBLE_ROWS);
        for v in 0..vis {
            let list_idx = scroll + v;
            let item = &PALETTE_ITEMS[indices[list_idx]];
            let row_r = wm.palette.row_rect(wm.screen_w, wm.screen_h, v);
            let is_sel = list_idx == sel;
            let is_hover = row_r.contains(cx, cy);
            if is_sel || is_hover {
                let bg = if is_sel { 0xFF1D_4ED8 } else { 0xFF16_2C4F };
                let bdr = if is_sel { theme.accent } else { theme.window_border_idle };
                canvas.panel(row_r.x, row_r.y, row_r.w, row_r.h, bg, bdr, 0, 5, 240);
            }
            // Small category dot
            canvas.panel(row_r.x + 6, row_r.y + 6, 6, 8, item.accent, item.accent, 0, 2, 255);
            // Label
            canvas.text_fit(
                row_r.x + 18,
                row_r.y + 6,
                row_r.w - 86,
                if is_sel { 0xFFF8_FAFC } else { theme.text_fg },
                1,
                item.label,
            );
            // Category tag (right-aligned)
            let cw = measure_text_px(item.category, 1);
            canvas.text(
                row_r.x + row_r.w - cw - 8,
                row_r.y + 6,
                if is_sel { 0xFFE0_F2FE } else { item.accent },
                1,
                item.category,
            );
        }
    }

    // Footer hint bar
    let foot_y = r.y + r.h - 20;
    canvas.panel(r.x + 12, foot_y - 3, r.w - 24, 1, theme.window_border_idle, theme.window_border_idle, 0, 0, 140);
    canvas.text_fit(
        r.x + 14,
        foot_y + 2,
        r.w - 28,
        theme.text_muted,
        1,
        b"UP/DN: SELECT  ENTER: RUN  ESC: CLOSE",
    );
}
