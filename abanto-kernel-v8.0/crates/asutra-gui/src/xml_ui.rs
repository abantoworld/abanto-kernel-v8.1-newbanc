//! Zero-Copy Declarative XML UI & Theme Engine (`#![no_std]`, Zero-Heap)
//!
//! Parses `&[u8]` XML documents in-place without allocation (`no alloc`, `no Vec`, `no String`).
//! Supported tags: `<asutra-desktop>`, `<theme>`, `<topbar>`, `<dock>`, `<window>`, `<row>`,
//! `<col>`, `<panel>`, `<button>`, `<label>`, `<progress>`.
//! Supported styling & interaction attributes: `id`, `title`, `name`, `x`, `y`, `w`, `h`,
//! `gap`, `pad`, `bg`, `fg`, `border`, `hover_bg`, `pressed_bg`, `alpha`, `radius`,
//! `value`, `max`, `text`, `action`, `grad_top`, `grad_mid`, `grad_bot`, `glass`.

use crate::compositor::GpuCanvas;
use crate::core::{ascii_eq_ignore_case, parse_u64_ascii, trim_ascii};
use crate::font8x8::{clip_text_fit, measure_text_px};
use crate::layout::Rect;

pub const MAX_XML_STACK: usize = 16;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum XmlTagKind {
    AsutraDesktop,
    Theme,
    Topbar,
    Dock,
    Window,
    Row,
    Col,
    Panel,
    Button,
    Label,
    Progress,
    Unknown,
}

#[derive(Copy, Clone)]
pub struct XmlTheme {
    pub wallpaper_top: u32,
    pub wallpaper_mid: u32,
    pub wallpaper_bot: u32,
    pub window_bg: u32,
    pub window_body: u32,
    pub window_border: u32,
    pub window_border_idle: u32,
    pub topbar_bg: u32,
    pub dock_bg: u32,
    pub accent: u32,
    pub text_fg: u32,
    pub text_muted: u32,
    pub default_radius: u8,
    pub glass_alpha: u8,
}

impl XmlTheme {
    pub const COSMIC_DEFAULT: Self = Self {
        wallpaper_top: 0xFF0D_2E5C,
        wallpaper_mid: 0xFF15_4C8A,
        wallpaper_bot: 0xFF07_162D,
        window_bg: 0xFF12_2747,
        window_body: 0xFF0A_1324,
        window_border: 0xFF7D_D3FC,
        window_border_idle: 0xFF47_5569,
        topbar_bg: 0xFF0B_1C36,
        dock_bg: 0xFF0C_223E,
        accent: 0xFF38_BDF8,
        text_fg: 0xFFF8_FAFC,
        text_muted: 0xFF94_A3B8,
        default_radius: 10,
        glass_alpha: 232,
    };
}

#[derive(Copy, Clone)]
struct XmlAttrs<'a> {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    gap: i32,
    pad: i32,
    bg: u32,
    fg: u32,
    border: u32,
    hover_bg: u32,
    pressed_bg: u32,
    alpha: u8,
    radius: u8,
    value: i32,
    max: i32,
    glass: Option<bool>,
    grad_top: u32,
    grad_mid: u32,
    grad_bot: u32,
    title: &'a [u8],
    text: &'a [u8],
    action: &'a [u8],
}

impl<'a> XmlAttrs<'a> {
    fn default_for(tag: XmlTagKind, theme: &XmlTheme) -> Self {
        let def_bg = match tag {
            XmlTagKind::Topbar => theme.topbar_bg,
            XmlTagKind::Dock => theme.dock_bg,
            XmlTagKind::Window => theme.window_bg,
            XmlTagKind::Button => 0xFF1B_3358,
            XmlTagKind::Panel => theme.window_body,
            XmlTagKind::Progress => 0xFF0F_172A,
            _ => theme.window_body,
        };
        Self {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            gap: 6,
            pad: 8,
            bg: def_bg,
            fg: theme.text_fg,
            border: theme.window_border_idle,
            hover_bg: theme.accent,
            pressed_bg: 0xFF02_84C7,
            alpha: theme.glass_alpha,
            radius: theme.default_radius.min(8),
            value: 50,
            max: 100,
            glass: None,
            grad_top: theme.wallpaper_top,
            grad_mid: theme.wallpaper_mid,
            grad_bot: theme.wallpaper_bot,
            title: b"",
            text: b"",
            action: b"",
        }
    }
}

#[inline]
fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
}

fn classify_tag(name: &[u8]) -> XmlTagKind {
    if ascii_eq_ignore_case(name, b"asutra-desktop") {
        XmlTagKind::AsutraDesktop
    } else if ascii_eq_ignore_case(name, b"theme") {
        XmlTagKind::Theme
    } else if ascii_eq_ignore_case(name, b"topbar") {
        XmlTagKind::Topbar
    } else if ascii_eq_ignore_case(name, b"dock") {
        XmlTagKind::Dock
    } else if ascii_eq_ignore_case(name, b"window") {
        XmlTagKind::Window
    } else if ascii_eq_ignore_case(name, b"row") {
        XmlTagKind::Row
    } else if ascii_eq_ignore_case(name, b"col") {
        XmlTagKind::Col
    } else if ascii_eq_ignore_case(name, b"panel") {
        XmlTagKind::Panel
    } else if ascii_eq_ignore_case(name, b"button") {
        XmlTagKind::Button
    } else if ascii_eq_ignore_case(name, b"label") {
        XmlTagKind::Label
    } else if ascii_eq_ignore_case(name, b"progress") {
        XmlTagKind::Progress
    } else {
        XmlTagKind::Unknown
    }
}

fn parse_argb_hex(val: &[u8]) -> Option<u32> {
    let s = trim_ascii(val);
    if !s.starts_with(b"#") {
        return None;
    }
    let hex = &s[1..];
    if hex.len() != 6 && hex.len() != 8 {
        return None;
    }
    let mut acc = 0u32;
    for &b in hex {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        acc = (acc << 4) | d;
    }
    if hex.len() == 6 {
        Some(0xFF00_0000 | acc)
    } else {
        Some(acc)
    }
}

fn parse_i32_ascii(val: &[u8]) -> i32 {
    let s = trim_ascii(val);
    if s.is_empty() {
        return 0;
    }
    if s[0] == b'-' {
        -(parse_u64_ascii(&s[1..]) as i32)
    } else {
        parse_u64_ascii(s) as i32
    }
}

fn parse_attrs<'a>(mut s: &'a [u8], tag: XmlTagKind, theme: &XmlTheme) -> XmlAttrs<'a> {
    let mut out = XmlAttrs::default_for(tag, theme);
    while !s.is_empty() {
        while !s.is_empty() && is_ws(s[0]) {
            s = &s[1..];
        }
        if s.is_empty() || s[0] == b'/' {
            break;
        }
        let mut k_end = 0usize;
        while k_end < s.len() && !is_ws(s[k_end]) && s[k_end] != b'=' && s[k_end] != b'/' {
            k_end += 1;
        }
        let key = &s[..k_end];
        s = &s[k_end..];
        while !s.is_empty() && is_ws(s[0]) {
            s = &s[1..];
        }
        if s.is_empty() || s[0] != b'=' {
            continue;
        }
        s = &s[1..];
        while !s.is_empty() && is_ws(s[0]) {
            s = &s[1..];
        }
        if s.is_empty() {
            break;
        }
        let val: &[u8] = if s[0] == b'"' || s[0] == b'\'' {
            let q = s[0];
            s = &s[1..];
            let mut end = 0usize;
            while end < s.len() && s[end] != q {
                end += 1;
            }
            let v = &s[..end];
            s = if end < s.len() { &s[end + 1..] } else { b"" };
            v
        } else {
            let mut end = 0usize;
            while end < s.len() && !is_ws(s[end]) && s[end] != b'/' {
                end += 1;
            }
            let v = &s[..end];
            s = &s[end..];
            v
        };

        if ascii_eq_ignore_case(key, b"x") {
            out.x = parse_i32_ascii(val);
        } else if ascii_eq_ignore_case(key, b"y") {
            out.y = parse_i32_ascii(val);
        } else if ascii_eq_ignore_case(key, b"w") {
            out.w = parse_i32_ascii(val);
        } else if ascii_eq_ignore_case(key, b"h") {
            out.h = parse_i32_ascii(val);
        } else if ascii_eq_ignore_case(key, b"gap") {
            out.gap = parse_i32_ascii(val).max(0);
        } else if ascii_eq_ignore_case(key, b"pad") {
            out.pad = parse_i32_ascii(val).max(0);
        } else if ascii_eq_ignore_case(key, b"bg") {
            if let Some(c) = parse_argb_hex(val) {
                out.bg = c;
            }
        } else if ascii_eq_ignore_case(key, b"fg") {
            if let Some(c) = parse_argb_hex(val) {
                out.fg = c;
            }
        } else if ascii_eq_ignore_case(key, b"border") {
            if let Some(c) = parse_argb_hex(val) {
                out.border = c;
            }
        } else if ascii_eq_ignore_case(key, b"hover_bg") {
            if let Some(c) = parse_argb_hex(val) {
                out.hover_bg = c;
            }
        } else if ascii_eq_ignore_case(key, b"pressed_bg") {
            if let Some(c) = parse_argb_hex(val) {
                out.pressed_bg = c;
            }
        } else if ascii_eq_ignore_case(key, b"grad_top") {
            if let Some(c) = parse_argb_hex(val) {
                out.grad_top = c;
            }
        } else if ascii_eq_ignore_case(key, b"grad_mid") {
            if let Some(c) = parse_argb_hex(val) {
                out.grad_mid = c;
            }
        } else if ascii_eq_ignore_case(key, b"grad_bot") {
            if let Some(c) = parse_argb_hex(val) {
                out.grad_bot = c;
            }
        } else if ascii_eq_ignore_case(key, b"alpha") {
            out.alpha = parse_i32_ascii(val).clamp(0, 255) as u8;
        } else if ascii_eq_ignore_case(key, b"radius") {
            out.radius = parse_i32_ascii(val).clamp(0, 24) as u8;
        } else if ascii_eq_ignore_case(key, b"value") {
            out.value = parse_i32_ascii(val);
        } else if ascii_eq_ignore_case(key, b"max") {
            out.max = parse_i32_ascii(val).max(1);
        } else if ascii_eq_ignore_case(key, b"glass") {
            out.glass = Some(val == b"1" || ascii_eq_ignore_case(val, b"true"));
        } else if ascii_eq_ignore_case(key, b"title") {
            out.title = val;
        } else if ascii_eq_ignore_case(key, b"text") {
            out.text = val;
        } else if ascii_eq_ignore_case(key, b"action") {
            out.action = val;
        }
    }
    out
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum FlexAxis {
    Col,
    Row,
}

#[derive(Copy, Clone)]
struct LayoutFrame {
    tag: XmlTagKind,
    rect: Rect,
    cursor_x: i32,
    cursor_y: i32,
    axis: FlexAxis,
    gap: i32,
    pad: i32,
}

/// Parses the first `<theme .../>` element inside a declarative `&[u8]` XML stylesheet.
pub fn parse_theme_xml(xml: &[u8]) -> Option<XmlTheme> {
    let mut theme = XmlTheme::COSMIC_DEFAULT;
    let mut idx = 0usize;
    while idx < xml.len() {
        let Some(lt_rel) = xml[idx..].iter().position(|&b| b == b'<') else {
            break;
        };
        let lt = idx + lt_rel;
        let Some(gt_rel) = xml[lt + 1..].iter().position(|&b| b == b'>') else {
            break;
        };
        let gt = lt + 1 + gt_rel;
        let raw_inner = trim_ascii(&xml[lt + 1..gt]);
        idx = gt + 1;
        if raw_inner.is_empty() || raw_inner[0] == b'/' || raw_inner[0] == b'!' || raw_inner[0] == b'?' {
            continue;
        }
        let mut n_end = 0usize;
        while n_end < raw_inner.len() && !is_ws(raw_inner[n_end]) && raw_inner[n_end] != b'/' {
            n_end += 1;
        }
        if classify_tag(&raw_inner[..n_end]) == XmlTagKind::Theme {
            let a = parse_attrs(&raw_inner[n_end..], XmlTagKind::Theme, &theme);
            theme.wallpaper_top = a.grad_top;
            theme.wallpaper_mid = a.grad_mid;
            theme.wallpaper_bot = a.grad_bot;
            if a.bg != XmlTheme::COSMIC_DEFAULT.window_body {
                theme.window_bg = a.bg;
            }
            if a.fg != XmlTheme::COSMIC_DEFAULT.text_fg {
                theme.text_fg = a.fg;
            }
            if a.border != XmlTheme::COSMIC_DEFAULT.window_border_idle {
                theme.window_border = a.border;
            }
            if a.hover_bg != XmlTheme::COSMIC_DEFAULT.accent {
                theme.accent = a.hover_bg;
            }
            if a.pressed_bg != 0xFF02_84C7 {
                theme.topbar_bg = a.pressed_bg;
                theme.dock_bg = a.pressed_bg;
            }
            theme.default_radius = a.radius;
            theme.glass_alpha = a.alpha;
            return Some(theme);
        }
    }
    None
}

pub struct XmlUiEvalResult {
    pub hover_action: [u8; 32],
    pub hover_len: u8,
    pub clicked_action: [u8; 32],
    pub clicked_len: u8,
}

impl XmlUiEvalResult {
    pub const EMPTY: Self = Self {
        hover_action: [0; 32],
        hover_len: 0,
        clicked_action: [0; 32],
        clicked_len: 0,
    };

    #[inline]
    pub fn hover_bytes(&self) -> &[u8] {
        &self.hover_action[..self.hover_len as usize]
    }

    #[inline]
    pub fn clicked_bytes(&self) -> &[u8] {
        &self.clicked_action[..self.clicked_len as usize]
    }

    fn set_hover(&mut self, s: &[u8]) {
        let n = s.len().min(32);
        self.hover_action[..n].copy_from_slice(&s[..n]);
        self.hover_len = n as u8;
    }

    fn set_clicked(&mut self, s: &[u8]) {
        let n = s.len().min(32);
        self.clicked_action[..n].copy_from_slice(&s[..n]);
        self.clicked_len = n as u8;
    }
}

/// Evaluates and optionally renders a zero-copy `&[u8]` XML UI subtree inside `container`.
/// Uses the exact same box-model pass for rendering (`canvas: Some(..)`) and pointer hit-testing
/// (`hit_click: true`), guaranteeing pixel-exact `hover_bg`, `pressed_bg`, and `action="..."`.
#[allow(clippy::too_many_arguments)]
pub fn eval_xml_ui(
    canvas: Option<&GpuCanvas>,
    xml: &[u8],
    container: Rect,
    theme: &XmlTheme,
    glass_enabled: bool,
    cx: i32,
    cy: i32,
    pointer_down: bool,
    trigger_click: bool,
) -> XmlUiEvalResult {
    let mut res = XmlUiEvalResult::EMPTY;
    let mut active_theme = *theme;
    let mut stack = [LayoutFrame {
        tag: XmlTagKind::AsutraDesktop,
        rect: container,
        cursor_x: container.x + 8,
        cursor_y: container.y + 8,
        axis: FlexAxis::Col,
        gap: 6,
        pad: 8,
    }; MAX_XML_STACK];
    let mut depth: usize = 1;

    let mut idx = 0usize;
    while idx < xml.len() {
        let Some(lt_rel) = xml[idx..].iter().position(|&b| b == b'<') else {
            break;
        };
        let lt = idx + lt_rel;
        let Some(gt_rel) = xml[lt + 1..].iter().position(|&b| b == b'>') else {
            break;
        };
        let gt = lt + 1 + gt_rel;
        let raw_inner = trim_ascii(&xml[lt + 1..gt]);
        idx = gt + 1;

        if raw_inner.is_empty() || raw_inner[0] == b'!' || raw_inner[0] == b'?' {
            continue;
        }
        if raw_inner[0] == b'/' {
            if depth > 1 {
                let closed = stack[depth - 1];
                depth -= 1;
                let parent = &mut stack[depth - 1];
                if parent.axis == FlexAxis::Row {
                    parent.cursor_x += closed.rect.w + parent.gap;
                } else {
                    parent.cursor_y += closed.rect.h + parent.gap;
                }
            }
            continue;
        }

        let self_closing = raw_inner[raw_inner.len() - 1] == b'/';
        let inner = if self_closing {
            trim_ascii(&raw_inner[..raw_inner.len() - 1])
        } else {
            raw_inner
        };

        let mut n_end = 0usize;
        while n_end < inner.len() && !is_ws(inner[n_end]) {
            n_end += 1;
        }
        let tag = classify_tag(&inner[..n_end]);
        let attrs = parse_attrs(&inner[n_end..], tag, &active_theme);

        if tag == XmlTagKind::Theme {
            active_theme.wallpaper_top = attrs.grad_top;
            active_theme.wallpaper_mid = attrs.grad_mid;
            active_theme.wallpaper_bot = attrs.grad_bot;
            if attrs.hover_bg != active_theme.accent {
                active_theme.accent = attrs.hover_bg;
            }
            continue;
        }

        if tag == XmlTagKind::AsutraDesktop {
            if !self_closing && depth < MAX_XML_STACK {
                stack[depth] = LayoutFrame {
                    tag,
                    rect: container,
                    cursor_x: container.x + attrs.pad,
                    cursor_y: container.y + attrs.pad,
                    axis: FlexAxis::Col,
                    gap: attrs.gap,
                    pad: attrs.pad,
                };
                depth += 1;
            }
            continue;
        }

        let parent = stack[depth - 1];
        let avail_w = (parent.rect.x + parent.rect.w - parent.pad - parent.cursor_x).max(24);
        let avail_h = (parent.rect.y + parent.rect.h - parent.pad - parent.cursor_y).max(20);

        let default_h = match tag {
            XmlTagKind::Topbar => 28,
            XmlTagKind::Dock => 44,
            XmlTagKind::Window => avail_h,
            XmlTagKind::Row => if attrs.h > 0 { attrs.h } else { 32 },
            XmlTagKind::Col => avail_h,
            XmlTagKind::Panel => if attrs.h > 0 { attrs.h } else { 52 },
            XmlTagKind::Button => 26,
            XmlTagKind::Label => 16,
            XmlTagKind::Progress => 18,
            _ => 24,
        };
        let default_w = match tag {
            XmlTagKind::Button => {
                let lbl_w = measure_text_px(attrs.text, 1) + 18;
                lbl_w.clamp(68, avail_w)
            }
            XmlTagKind::Label => avail_w,
            XmlTagKind::Progress => avail_w,
            XmlTagKind::Row | XmlTagKind::Col | XmlTagKind::Panel | XmlTagKind::Window => avail_w,
            _ => avail_w,
        };

        let box_x = if attrs.x > 0 { parent.rect.x + attrs.x } else { parent.cursor_x };
        let box_y = if attrs.y > 0 { parent.rect.y + attrs.y } else { parent.cursor_y };
        let box_w = if attrs.w > 0 { attrs.w.min(avail_w) } else { default_w };
        let box_h = if attrs.h > 0 { attrs.h.min(avail_h) } else { default_h.min(avail_h) };
        let item_rect = Rect {
            x: box_x,
            y: box_y,
            w: box_w.max(8),
            h: box_h.max(8),
        };

        let hovered = item_rect.contains(cx, cy);
        let pressed = hovered && pointer_down;
        if hovered && !attrs.action.is_empty() {
            res.set_hover(attrs.action);
            if trigger_click {
                res.set_clicked(attrs.action);
            }
        }

        if let Some(c) = canvas {
            let shader = if attrs.glass.unwrap_or(glass_enabled) && tag != XmlTagKind::Button {
                2
            } else {
                0
            };
            let radius = attrs.radius.min(active_theme.default_radius.max(2));
            match tag {
                XmlTagKind::Topbar | XmlTagKind::Dock | XmlTagKind::Window | XmlTagKind::Panel => {
                    c.panel(
                        item_rect.x,
                        item_rect.y,
                        item_rect.w,
                        item_rect.h,
                        attrs.bg,
                        attrs.border,
                        shader,
                        radius,
                        attrs.alpha,
                    );
                    if !attrs.title.is_empty() {
                        let clipped = clip_text_fit(attrs.title, item_rect.w - 16, 1);
                        c.text_fit(
                            item_rect.x + 8,
                            item_rect.y + 6,
                            item_rect.w - 16,
                            attrs.fg,
                            1,
                            clipped,
                        );
                    }
                }
                XmlTagKind::Row | XmlTagKind::Col => {
                    if attrs.bg != active_theme.window_body {
                        c.panel(
                            item_rect.x,
                            item_rect.y,
                            item_rect.w,
                            item_rect.h,
                            attrs.bg,
                            attrs.border,
                            0,
                            radius,
                            attrs.alpha,
                        );
                    }
                }
                XmlTagKind::Button => {
                    let fill = if pressed {
                        attrs.pressed_bg
                    } else if hovered {
                        attrs.hover_bg
                    } else {
                        attrs.bg
                    };
                    let bdr = if hovered || pressed {
                        active_theme.window_border
                    } else {
                        attrs.border
                    };
                    c.panel(
                        item_rect.x,
                        item_rect.y,
                        item_rect.w,
                        item_rect.h,
                        fill,
                        bdr,
                        0,
                        radius,
                        245,
                    );
                    if glass_enabled {
                        c.panel(
                            item_rect.x + 2,
                            item_rect.y + 2,
                            (item_rect.w - 4).max(4),
                            6,
                            0xFFE0_F2FE,
                            fill,
                            2,
                            2,
                            if hovered { 105 } else { 58 },
                        );
                    }
                    let txt = if !attrs.text.is_empty() { attrs.text } else { attrs.title };
                    let clipped = clip_text_fit(txt, item_rect.w - 10, 1);
                    let tw = measure_text_px(clipped, 1);
                    let tx = item_rect.x + ((item_rect.w - tw) / 2).max(4);
                    let ty = item_rect.y + ((item_rect.h - 8) / 2).max(2);
                    c.text_fit(tx, ty, (item_rect.w - 8).max(8), attrs.fg, 1, clipped);
                }
                XmlTagKind::Label => {
                    let txt = if !attrs.text.is_empty() { attrs.text } else { attrs.title };
                    let clipped = clip_text_fit(txt, item_rect.w - 4, 1);
                    c.text_fit(item_rect.x + 2, item_rect.y + 4, item_rect.w - 4, attrs.fg, 1, clipped);
                }
                XmlTagKind::Progress => {
                    c.panel(
                        item_rect.x,
                        item_rect.y,
                        item_rect.w,
                        item_rect.h,
                        attrs.bg,
                        attrs.border,
                        0,
                        radius.min(6),
                        240,
                    );
                    let clamped = attrs.value.clamp(0, attrs.max.max(1));
                    let fill_w = ((item_rect.w - 4) * clamped) / attrs.max.max(1);
                    if fill_w > 2 {
                        c.panel(
                            item_rect.x + 2,
                            item_rect.y + 2,
                            fill_w,
                            (item_rect.h - 4).max(4),
                            attrs.fg,
                            attrs.hover_bg,
                            0,
                            radius.min(4),
                            245,
                        );
                    }
                    if !attrs.text.is_empty() {
                        let clipped = clip_text_fit(attrs.text, item_rect.w - 12, 1);
                        c.text_fit(
                            item_rect.x + 8,
                            item_rect.y + ((item_rect.h - 8) / 2).max(2),
                            item_rect.w - 14,
                            0xFFF8_FAFC,
                            1,
                            clipped,
                        );
                    }
                }
                XmlTagKind::AsutraDesktop | XmlTagKind::Theme | XmlTagKind::Unknown => {}
            }
        }

        let is_container = matches!(
            tag,
            XmlTagKind::Window | XmlTagKind::Row | XmlTagKind::Col | XmlTagKind::Panel | XmlTagKind::Topbar | XmlTagKind::Dock
        );
        if !self_closing && is_container && depth < MAX_XML_STACK {
            let y_off = if !attrs.title.is_empty() { 22 } else { attrs.pad };
            let axis = if tag == XmlTagKind::Row || tag == XmlTagKind::Topbar || tag == XmlTagKind::Dock {
                FlexAxis::Row
            } else {
                FlexAxis::Col
            };
            stack[depth] = LayoutFrame {
                tag,
                rect: item_rect,
                cursor_x: item_rect.x + attrs.pad,
                cursor_y: item_rect.y + y_off,
                axis,
                gap: attrs.gap,
                pad: attrs.pad,
            };
            depth += 1;
        } else {
            let parent_mut = &mut stack[depth - 1];
            if parent_mut.axis == FlexAxis::Row {
                parent_mut.cursor_x += item_rect.w + parent_mut.gap;
            } else {
                parent_mut.cursor_y += item_rect.h + parent_mut.gap;
            }
        }
    }

    res
}
