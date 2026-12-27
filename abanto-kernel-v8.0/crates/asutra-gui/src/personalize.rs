//! Built-in Live Theme Engine & `ASUTRA PERSONALIZE` Settings App (`#![no_std]`)
//!
//! Powered directly by `xml_ui`: parses declarative `<theme .../>` XML presets
//! (`COSMIC`, `LIGHT`, `NEON`, `EMERALD`) and renders/dispatches the interactive
//! `ASUTRA PERSONALIZE` window controls with zero heap allocation.

use crate::compositor::GpuCanvas;
use crate::core::{GuiVfsClient, LineFmt};
use crate::layout::{Rect, CORNER_RADIUS_DEFAULT};
use crate::shell_modes::{set_shell_paradigm, ShellParadigm};
use crate::trash::{set_retention_days, DEFAULT_TRASH_RETENTION_DAYS};
use crate::window::{win_mut, LayoutMode, Window, WindowManager};
use crate::xml_ui::{eval_xml_ui, parse_theme_xml, XmlTheme};

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum ThemeId {
    Cosmic = 0,
    Light = 1,
    Neon = 2,
    Emerald = 3,
}

impl ThemeId {
    pub fn name_bytes(self) -> &'static [u8] {
        match self {
            ThemeId::Cosmic => b"COSMIC",
            ThemeId::Light => b"LIGHT",
            ThemeId::Neon => b"NEON",
            ThemeId::Emerald => b"EMERALD",
        }
    }

    pub fn xml_doc(self) -> &'static [u8] {
        match self {
            ThemeId::Cosmic => {
                b"<asutra-desktop><theme name=\"COSMIC\" grad_top=\"#0D2E5C\" grad_mid=\"#154C8A\" grad_bot=\"#07162D\" bg=\"#122747\" fg=\"#F8FAFC\" border=\"#7DD3FC\" hover_bg=\"#38BDF8\" pressed_bg=\"#0C223E\" radius=\"10\" alpha=\"232\"/></asutra-desktop>"
            }
            ThemeId::Light => {
                b"<asutra-desktop><theme name=\"LIGHT\" grad_top=\"#93C5FD\" grad_mid=\"#DBEAFE\" grad_bot=\"#E2E8F0\" bg=\"#EFF6FF\" fg=\"#0F172A\" border=\"#2563EB\" hover_bg=\"#1D4ED8\" pressed_bg=\"#CBD5E1\" radius=\"12\" alpha=\"240\"/></asutra-desktop>"
            }
            ThemeId::Neon => {
                b"<asutra-desktop><theme name=\"NEON\" grad_top=\"#2E1065\" grad_mid=\"#4C1D95\" grad_bot=\"#090414\" bg=\"#17092B\" fg=\"#FDF4FF\" border=\"#F472B6\" hover_bg=\"#22D3EE\" pressed_bg=\"#1E0B38\" radius=\"8\" alpha=\"228\"/></asutra-desktop>"
            }
            ThemeId::Emerald => {
                b"<asutra-desktop><theme name=\"EMERALD\" grad_top=\"#064E3B\" grad_mid=\"#047857\" grad_bot=\"#021A14\" bg=\"#072E24\" fg=\"#ECFDF5\" border=\"#34D399\" hover_bg=\"#10B981\" pressed_bg=\"#05241C\" radius=\"10\" alpha=\"234\"/></asutra-desktop>"
            }
        }
    }
}

#[derive(Copy, Clone)]
pub struct PersonalizeState {
    pub theme_id: ThemeId,
    pub theme: XmlTheme,
    pub glass_enabled: bool,
    pub corner_radius: u8,
    pub trash_retention_days: u16,
}

impl PersonalizeState {
    pub const fn new() -> Self {
        Self {
            theme_id: ThemeId::Cosmic,
            theme: XmlTheme::COSMIC_DEFAULT,
            glass_enabled: true,
            corner_radius: CORNER_RADIUS_DEFAULT,
            trash_retention_days: DEFAULT_TRASH_RETENTION_DAYS,
        }
    }

    pub fn apply_theme(&mut self, id: ThemeId) {
        self.theme_id = id;
        if let Some(parsed) = parse_theme_xml(id.xml_doc()) {
            self.theme = parsed;
            if id == ThemeId::Light {
                self.theme.window_body = 0xFFE2_E8F0;
                self.theme.window_border_idle = 0xFF64_748B;
                self.theme.text_muted = 0xFF47_5569;
            } else if id == ThemeId::Neon {
                self.theme.window_body = 0xFF0E_051C;
                self.theme.window_border_idle = 0xFF7E_22CE;
                self.theme.text_muted = 0xFFD8_B4FE;
            } else if id == ThemeId::Emerald {
                self.theme.window_body = 0xFF04_1E18;
                self.theme.window_border_idle = 0xFF05_9669;
                self.theme.text_muted = 0xFFA7_F3D0;
            }
        }
    }

    pub fn cycle_radius(&mut self) {
        self.corner_radius = match self.corner_radius {
            0 => 6,
            6 => 10,
            10 => 14,
            _ => 0,
        };
    }
}

static mut PERSONALIZE_STATE: PersonalizeState = PersonalizeState::new();

pub fn personalize_ref() -> &'static PersonalizeState {
    unsafe { &*core::ptr::addr_of!(PERSONALIZE_STATE) }
}

pub fn personalize_mut() -> &'static mut PersonalizeState {
    unsafe { &mut *core::ptr::addr_of_mut!(PERSONALIZE_STATE) }
}

struct XmlWriter {
    buf: [u8; 4096],
    len: usize,
}

impl XmlWriter {
    const fn new() -> Self {
        Self {
            buf: [0; 4096],
            len: 0,
        }
    }

    fn push_bytes(&mut self, s: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len);
        let n = s.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    fn push_u64(&mut self, val: u64) {
        let mut lf = LineFmt::new();
        lf.push_u64(val);
        self.push_bytes(lf.as_bytes());
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn build_personalize_xml(wm: &WindowManager, ps: &PersonalizeState, out: &mut XmlWriter) {
    let layout_lbl = if wm.layout_mode == LayoutMode::AutoTile {
        "LAYOUT: AUTO-TILE"
    } else {
        "LAYOUT: FLOATING"
    };
    let glass_lbl = if ps.glass_enabled {
        "GLASS: FROSTED ON"
    } else {
        "GLASS: SOLID OFF"
    };
    let radius_val = ((ps.corner_radius as i32) * 100) / 14;
    let theme_pct = match ps.theme_id {
        ThemeId::Cosmic => 100,
        ThemeId::Light => 80,
        ThemeId::Neon => 95,
        ThemeId::Emerald => 90,
    };

    out.push_str("<asutra-desktop><window title=\"ASUTRA PERSONALIZE - LIVE XML THEME & COMPOSITOR\" pad=\"10\" gap=\"8\" radius=\"");
    out.push_u64(ps.corner_radius as u64);
    out.push_str("\">");

    out.push_str("<label text=\"1. LIVE XML THEMES (ZERO-COPY ENGINE)\"/>");
    out.push_str("<row h=\"30\" gap=\"8\" pad=\"0\">");
    out.push_str("<button w=\"92\" h=\"28\" text=\"COSMIC\" bg=\"#1D4ED8\" hover_bg=\"#38BDF8\" pressed_bg=\"#0284C7\" action=\"theme:cosmic\"/>");
    out.push_str("<button w=\"92\" h=\"28\" text=\"LIGHT\" bg=\"#475569\" hover_bg=\"#93C5FD\" pressed_bg=\"#2563EB\" action=\"theme:light\"/>");
    out.push_str("<button w=\"92\" h=\"28\" text=\"NEON\" bg=\"#7E22CE\" hover_bg=\"#F472B6\" pressed_bg=\"#22D3EE\" action=\"theme:neon\"/>");
    out.push_str("<button w=\"96\" h=\"28\" text=\"EMERALD\" bg=\"#065F46\" hover_bg=\"#34D399\" pressed_bg=\"#10B981\" action=\"theme:emerald\"/>");
    out.push_str("</row>");

    out.push_str("<label text=\"2. DESKTOP COMPOSITOR & COSMIC HYBRID TILING\"/>");
    out.push_str("<row h=\"30\" gap=\"8\" pad=\"0\">");
    out.push_str("<button w=\"164\" h=\"28\" text=\"");
    out.push_str(layout_lbl);
    out.push_str("\" bg=\"#0F3460\" hover_bg=\"#38BDF8\" pressed_bg=\"#0284C7\" action=\"toggle:layout\"/>");
    out.push_str("<button w=\"164\" h=\"28\" text=\"");
    out.push_str(glass_lbl);
    out.push_str("\" bg=\"#0F3460\" hover_bg=\"#38BDF8\" pressed_bg=\"#0284C7\" action=\"toggle:glass\"/>");
    out.push_str("</row>");

    out.push_str("<row h=\"30\" gap=\"8\" pad=\"0\">");
    out.push_str("<button w=\"164\" h=\"28\" text=\"RADIUS: ");
    out.push_u64(ps.corner_radius as u64);
    out.push_str(" PX (CYCLE)\" bg=\"#1E293B\" hover_bg=\"#60A5FA\" pressed_bg=\"#2563EB\" action=\"cycle:radius\"/>");
    out.push_str("<button w=\"164\" h=\"28\" text=\"OPEN ACTIVITIES GRID\" bg=\"#1E3A8A\" hover_bg=\"#38BDF8\" pressed_bg=\"#0284C7\" action=\"open:overview\"/>");
    out.push_str("</row>");

    let mac_bg = if wm.shell_paradigm == ShellParadigm::MacOsDock { "#0284C7" } else { "#1E293B" };
    let win_bg = if wm.shell_paradigm == ShellParadigm::Windows11Bar { "#0284C7" } else { "#1E293B" };
    let hyp_bg = if wm.shell_paradigm == ShellParadigm::HyprlandTile { "#059669" } else { "#1E293B" };
    out.push_str("<label text=\"3. LIVE SHELL PARADIGM (KEEP APPS OPEN)\"/>");
    out.push_str("<row h=\"30\" gap=\"8\" pad=\"0\">");
    out.push_str("<button w=\"106\" h=\"28\" text=\"MACOS\" bg=\"");
    out.push_str(mac_bg);
    out.push_str("\" hover_bg=\"#38BDF8\" pressed_bg=\"#0284C7\" action=\"shell:macos\"/>");
    out.push_str("<button w=\"106\" h=\"28\" text=\"WIN11\" bg=\"");
    out.push_str(win_bg);
    out.push_str("\" hover_bg=\"#38BDF8\" pressed_bg=\"#0284C7\" action=\"shell:win11\"/>");
    out.push_str("<button w=\"108\" h=\"28\" text=\"HYPRLAND\" bg=\"");
    out.push_str(hyp_bg);
    out.push_str("\" hover_bg=\"#34D399\" pressed_bg=\"#059669\" action=\"shell:hyprland\"/>");
    out.push_str("</row>");

    let td = ps.trash_retention_days;
    out.push_str("<label text=\"4. TRASH AUTO-DELETE RETENTION (");
    if td == 0 {
        out.push_str("NEVER");
    } else {
        out.push_u64(td as u64);
        out.push_str(" DAYS");
    }
    out.push_str(")\"/>");
    out.push_str("<row h=\"30\" gap=\"5\" pad=\"0\">");
    let presets: [(u16, &str, &str); 5] = [
        (7, "7D", "trash:days:7"),
        (14, "14D", "trash:days:14"),
        (30, "30D", "trash:days:30"),
        (60, "60D", "trash:days:60"),
        (0, "NEVER", "trash:days:0"),
    ];
    for &(pval, plbl, pact) in &presets {
        let pbg = if td == pval { "#059669" } else { "#1E293B" };
        let pw = if pval == 0 { "58" } else { "44" };
        out.push_str("<button w=\"");
        out.push_str(pw);
        out.push_str("\" h=\"26\" text=\"");
        out.push_str(plbl);
        out.push_str("\" bg=\"");
        out.push_str(pbg);
        out.push_str("\" hover_bg=\"#34D399\" pressed_bg=\"#059669\" action=\"");
        out.push_str(pact);
        out.push_str("\"/>");
    }
    out.push_str("<button w=\"34\" h=\"26\" text=\"-\" bg=\"#334155\" hover_bg=\"#60A5FA\" pressed_bg=\"#2563EB\" action=\"trash:days:dec\"/>");
    out.push_str("<button w=\"34\" h=\"26\" text=\"+\" bg=\"#334155\" hover_bg=\"#60A5FA\" pressed_bg=\"#2563EB\" action=\"trash:days:inc\"/>");
    out.push_str("</row>");

    out.push_str("<panel title=\"ACTIVE COMPOSITOR TELEMETRY\" h=\"88\" pad=\"8\" gap=\"5\">");
    out.push_str("<label text=\"SHELL: ");
    out.push_bytes(wm.shell_paradigm.name_bytes());
    out.push_str(" | THEME: ");
    out.push_bytes(ps.theme_id.name_bytes());
    out.push_str(" | TRASH:");
    if td == 0 {
        out.push_str("OFF");
    } else {
        out.push_u64(td as u64);
        out.push_str("D");
    }
    out.push_str("\"/>");
    out.push_str("<progress h=\"16\" value=\"");
    out.push_u64(theme_pct);
    out.push_str("\" max=\"100\" fg=\"#38BDF8\" hover_bg=\"#7DD3FC\" text=\"ASBC SHADER + XML THEME SYNC\"/>");
    out.push_str("<progress h=\"16\" value=\"");
    out.push_u64(radius_val.max(8) as u64);
    out.push_str("\" max=\"100\" fg=\"#34D399\" hover_bg=\"#6EE7B7\" text=\"CORNER SDF SMOOTHNESS\"/>");
    out.push_str("</panel>");

    out.push_str("</window></asutra-desktop>");
}

pub fn render_personalize_body(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    win: &Window,
    body: Rect,
    cx: i32,
    cy: i32,
    left_down: bool,
) {
    let ps = personalize_ref();
    let mut xml = XmlWriter::new();
    build_personalize_xml(wm, ps, &mut xml);
    let inner = Rect {
        x: body.x + 4,
        y: body.y + 4,
        w: (body.w - 8).max(120),
        h: (body.h - 24).max(120),
    };
    let res = eval_xml_ui(
        Some(canvas),
        xml.as_bytes(),
        inner,
        &ps.theme,
        ps.glass_enabled,
        cx,
        cy,
        left_down,
        false,
    );
    let hover_act = res.hover_bytes();
    let (status_col, status_msg): (u32, &[u8]) = if !hover_act.is_empty() {
        (ps.theme.accent, hover_act)
    } else if !win.status_bytes().is_empty() {
        (ps.theme.accent, win.status_bytes())
    } else {
        (ps.theme.text_muted, b"Ready")
    };
    canvas.text_fit(
        body.x + 10,
        body.y + body.h - 16,
        body.w - 20,
        status_col,
        1,
        status_msg,
    );
}

pub fn handle_personalize_click(
    slot: usize,
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
) {
    let r = win_mut(slot).rect;
    let body = Rect {
        x: r.x + 6,
        y: r.y + crate::layout::TITLE_H,
        w: r.w - 12,
        h: (r.h - crate::layout::TITLE_H - 6).max(40),
    };
    let inner = Rect {
        x: body.x + 4,
        y: body.y + 4,
        w: (body.w - 8).max(120),
        h: (body.h - 24).max(120),
    };
    let ps_snap = *personalize_ref();
    let mut xml = XmlWriter::new();
    build_personalize_xml(wm, &ps_snap, &mut xml);
    let res = eval_xml_ui(
        None,
        xml.as_bytes(),
        inner,
        &ps_snap.theme,
        ps_snap.glass_enabled,
        cx,
        cy,
        true,
        true,
    );
    let act = res.clicked_bytes();
    if act.is_empty() {
        return;
    }
    let ps = personalize_mut();
    if act == b"theme:cosmic" {
        ps.apply_theme(ThemeId::Cosmic);
        win_mut(slot).set_status(b"Applied COSMIC XML theme (Electric Cyan Glass)");
    } else if act == b"theme:light" {
        ps.apply_theme(ThemeId::Light);
        win_mut(slot).set_status(b"Applied LIGHT XML theme (Frosted Daylight)");
    } else if act == b"theme:neon" {
        ps.apply_theme(ThemeId::Neon);
        win_mut(slot).set_status(b"Applied NEON XML theme (Cyberpunk Glow)");
    } else if act == b"theme:emerald" {
        ps.apply_theme(ThemeId::Emerald);
        win_mut(slot).set_status(b"Applied EMERALD XML theme (Boreal Glass)");
    } else if act == b"toggle:layout" {
        wm.toggle_layout_mode();
        let msg: &[u8] = if wm.layout_mode == LayoutMode::AutoTile {
            b"Switched to COSMIC Master-Stack Auto-Tiling"
        } else {
            b"Switched to Free Floating Window Layout"
        };
        win_mut(slot).set_status(msg);
    } else if act == b"toggle:glass" {
        ps.glass_enabled = !ps.glass_enabled;
        win_mut(slot).set_status(if ps.glass_enabled {
            b"64-bit SWAR Frosted Glass enabled"
        } else {
            b"Solid matte surfaces enabled (Glass OFF)"
        });
    } else if act == b"cycle:radius" {
        ps.cycle_radius();
        win_mut(slot).set_status(b"Updated SDF Corner Radius across all windows");
    } else if act == b"open:overview" {
        wm.overview_open = true;
    } else if let Some(paradigm) = ShellParadigm::from_action(act) {
        set_shell_paradigm(wm, paradigm);
        let msg: &[u8] = match paradigm {
            ShellParadigm::MacOsDock => b"Live-switched to macOS Dock shell",
            ShellParadigm::Windows11Bar => b"Live-switched to Windows 11 Taskbar shell",
            ShellParadigm::HyprlandTile => b"Live-switched to Hyprland Auto-Tile shell",
        };
        win_mut(slot).set_status(msg);
    } else if act.starts_with(b"trash:days:") {
        let tail = &act[11..];
        let next_days: u16 = if tail == b"7" {
            7
        } else if tail == b"14" {
            14
        } else if tail == b"30" {
            30
        } else if tail == b"60" {
            60
        } else if tail == b"0" {
            0
        } else if tail == b"dec" {
            ps.trash_retention_days.saturating_sub(1)
        } else if tail == b"inc" {
            ps.trash_retention_days.saturating_add(1).min(365)
        } else {
            ps.trash_retention_days
        };
        let purged = set_retention_days(next_days, volume);
        let mut msg = LineFmt::new();
        msg.push_str("Trash auto-delete: ");
        if next_days == 0 {
            msg.push_str("NEVER");
        } else {
            msg.push_u64(next_days as u64);
            msg.push_str(" days");
        }
        if purged > 0 {
            msg.push_str(" (purged ");
            msg.push_u64(purged as u64);
            msg.push_str(")");
        }
        win_mut(slot).set_status(msg.as_bytes());
    }
    wm.damage.mark_full();
}
