//! Zero-Heap Streaming HTML-to-UI Renderer for `firefox.aep` (`#![no_std]`, Zero-POSIX)
//!
//! Renders real HTML documents (up to 16 KiB) with zero dynamic allocation (`no alloc`,
//! `no Box`, `no Vec`, `no String`):
//! - Extracts `<title>` for the active tab label
//! - Skips `<script>`, `<style>`, `<!-- comments -->`, and `<head>` content
//! - Renders `<h1>`–`<h3>` accent-colored headings, `<p>`/`<div>`/`<br>` blocks, and `<li>` bullets
//! - Word-wraps lines across the full window width and supports vertical `scroll_y`
//! - Records clickable `<a href="...">` hit boxes in a static `[FfLinkHit; 24]` table
//! - Decodes common HTML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&nbsp;`, etc.)

use crate::compositor::GpuCanvas;
use crate::core::find_bytes;
use crate::layout::Rect;
use crate::widgets::firefox::FF_MAX_URL;

pub const FF_MAX_LINKS: usize = 24;
const MAX_LINE_BYTES: usize = 112;
const MAX_HREF_BYTES: usize = FF_MAX_URL;

#[derive(Copy, Clone)]
pub struct FfLinkHit {
    pub active: bool,
    pub rect: Rect,
    pub href: [u8; MAX_HREF_BYTES],
    pub href_len: u8,
}

impl FfLinkHit {
    pub const EMPTY: Self = Self {
        active: false,
        rect: Rect { x: 0, y: 0, w: 0, h: 0 },
        href: [0; MAX_HREF_BYTES],
        href_len: 0,
    };

    #[inline]
    pub fn href_bytes(&self) -> &[u8] {
        &self.href[..(self.href_len as usize).min(MAX_HREF_BYTES)]
    }
}

static mut FF_LINK_HITS: [FfLinkHit; FF_MAX_LINKS] = [FfLinkHit::EMPTY; FF_MAX_LINKS];
static mut FF_LINK_COUNT: usize = 0;

pub fn clear_link_hits() {
    unsafe {
        *core::ptr::addr_of_mut!(FF_LINK_COUNT) = 0;
    }
}

fn push_link_hit(rect: Rect, href: &[u8]) {
    if href.is_empty() || rect.w <= 0 || rect.h <= 0 {
        return;
    }
    unsafe {
        let cnt_ptr = core::ptr::addr_of_mut!(FF_LINK_COUNT);
        let cnt = *cnt_ptr;
        if cnt >= FF_MAX_LINKS {
            return;
        }
        let slot = &mut (*core::ptr::addr_of_mut!(FF_LINK_HITS))[cnt];
        slot.active = true;
        slot.rect = rect;
        slot.href.fill(0);
        let n = href.len().min(MAX_HREF_BYTES);
        slot.href[..n].copy_from_slice(&href[..n]);
        slot.href_len = n as u8;
        *cnt_ptr = cnt + 1;
    }
}

/// Checks if `(cx, cy)` hits a rendered `<a href="...">` link and copies its resolved URL into `out`.
pub fn hit_test_html_link(cx: i32, cy: i32, base_url: &[u8], out: &mut [u8; FF_MAX_URL]) -> usize {
    unsafe {
        let cnt = (*core::ptr::addr_of!(FF_LINK_COUNT)).min(FF_MAX_LINKS);
        let hits = &*core::ptr::addr_of!(FF_LINK_HITS);
        for i in 0..cnt {
            if hits[i].active && hits[i].rect.contains(cx, cy) {
                return resolve_href(base_url, hits[i].href_bytes(), out);
            }
        }
    }
    0
}

fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if ascii_lower(a[i]) != ascii_lower(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    if hay.len() < needle.len() {
        return false;
    }
    eq_ci(&hay[..needle.len()], needle)
}

fn resolve_href(base_url: &[u8], href: &[u8], out: &mut [u8; FF_MAX_URL]) -> usize {
    out.fill(0);
    if href.is_empty() || href.starts_with(b"#") || starts_with_ci(href, b"javascript:") {
        return 0;
    }
    if find_bytes(href, b"://").is_some() {
        let n = href.len().min(FF_MAX_URL);
        out[..n].copy_from_slice(&href[..n]);
        return n;
    }
    if href.starts_with(b"//") {
        let prefix: &[u8] = if starts_with_ci(base_url, b"https://") {
            b"https:"
        } else {
            b"http:"
        };
        let mut pos = 0usize;
        let pn = prefix.len().min(FF_MAX_URL);
        out[..pn].copy_from_slice(&prefix[..pn]);
        pos += pn;
        let hn = href.len().min(FF_MAX_URL.saturating_sub(pos));
        out[pos..pos + hn].copy_from_slice(&href[..hn]);
        return pos + hn;
    }
    // Extract scheme://host from base_url
    let scheme_end = if let Some(p) = find_bytes(base_url, b"://") { p + 3 } else { 0 };
    let rest = &base_url[scheme_end..];
    let host_len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let origin = &base_url[..scheme_end + host_len];

    let mut pos = 0usize;
    let on = origin.len().min(FF_MAX_URL);
    out[..on].copy_from_slice(&origin[..on]);
    pos += on;
    if href.starts_with(b"/") {
        let hn = href.len().min(FF_MAX_URL.saturating_sub(pos));
        out[pos..pos + hn].copy_from_slice(&href[..hn]);
        pos + hn
    } else {
        if pos < FF_MAX_URL {
            out[pos] = b'/';
            pos += 1;
        }
        let hn = href.len().min(FF_MAX_URL.saturating_sub(pos));
        out[pos..pos + hn].copy_from_slice(&href[..hn]);
        pos + hn
    }
}

/// Extracts `<title>...</title>` text from raw HTML into `out` (returns length written).
pub fn extract_html_title(html: &[u8], out: &mut [u8]) -> usize {
    let mut i = 0usize;
    while i + 7 < html.len() {
        if html[i] == b'<' && starts_with_ci(&html[i..], b"<title") {
            let mut gt = i + 6;
            while gt < html.len() && html[gt] != b'>' {
                gt += 1;
            }
            if gt >= html.len() {
                break;
            }
            let start = gt + 1;
            let mut end = start;
            while end + 8 <= html.len() {
                if html[end] == b'<' && starts_with_ci(&html[end..], b"</title>") {
                    break;
                }
                end += 1;
            }
            let mut pos = 0usize;
            let mut j = start;
            let mut prev_sp = true;
            while j < end && pos < out.len() {
                let mut b = html[j];
                if b == b'&' {
                    let (ch, adv) = decode_entity(&html[j..end]);
                    b = ch;
                    j += adv;
                } else {
                    j += 1;
                }
                if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                    if !prev_sp {
                        out[pos] = b' ';
                        pos += 1;
                        prev_sp = true;
                    }
                } else if (0x20..=0x7E).contains(&b) {
                    out[pos] = b;
                    pos += 1;
                    prev_sp = false;
                }
            }
            while pos > 0 && out[pos - 1] == b' ' {
                pos -= 1;
            }
            return pos;
        }
        i += 1;
    }
    0
}

fn decode_entity(s: &[u8]) -> (u8, usize) {
    if s.len() >= 5 && starts_with_ci(s, b"&amp;") {
        return (b'&', 5);
    }
    if s.len() >= 4 && starts_with_ci(s, b"&lt;") {
        return (b'<', 4);
    }
    if s.len() >= 4 && starts_with_ci(s, b"&gt;") {
        return (b'>', 4);
    }
    if s.len() >= 6 && starts_with_ci(s, b"&quot;") {
        return (b'"', 6);
    }
    if s.len() >= 5 && starts_with_ci(s, b"&#39;") {
        return (b'\'', 5);
    }
    if s.len() >= 6 && starts_with_ci(s, b"&apos;") {
        return (b'\'', 6);
    }
    if s.len() >= 6 && starts_with_ci(s, b"&nbsp;") {
        return (b' ', 6);
    }
    if s.len() >= 6 && starts_with_ci(s, b"&copy;") {
        return (b'c', 6);
    }
    if s.len() >= 7 && starts_with_ci(s, b"&mdash;") {
        return (b'-', 7);
    }
    if s.len() >= 7 && starts_with_ci(s, b"&ndash;") {
        return (b'-', 7);
    }
    (b'&', 1)
}

fn extract_href_attr(tag_body: &[u8], out: &mut [u8; MAX_HREF_BYTES]) -> usize {
    let mut i = 0usize;
    while i + 5 <= tag_body.len() {
        if starts_with_ci(&tag_body[i..], b"href") {
            let mut j = i + 4;
            while j < tag_body.len() && tag_body[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= tag_body.len() || tag_body[j] != b'=' {
                i += 1;
                continue;
            }
            j += 1;
            while j < tag_body.len() && tag_body[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= tag_body.len() {
                return 0;
            }
            let quote = if tag_body[j] == b'"' || tag_body[j] == b'\'' {
                let q = tag_body[j];
                j += 1;
                q
            } else {
                0
            };
            let start = j;
            while j < tag_body.len() {
                let b = tag_body[j];
                if (quote != 0 && b == quote)
                    || (quote == 0 && (b.is_ascii_whitespace() || b == b'>'))
                {
                    break;
                }
                j += 1;
            }
            let val = &tag_body[start..j];
            let n = val.len().min(MAX_HREF_BYTES);
            out[..n].copy_from_slice(&val[..n]);
            return n;
        }
        i += 1;
    }
    0
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum BlockStyle {
    Body,
    H1,
    H2,
    H3,
    ListItem,
    Link,
}

struct HtmlRendererCtx<'a, 'b> {
    canvas: Option<&'a GpuCanvas<'b>>,
    view: Rect,
    scroll_y: i32,
    cur_y: i32,
    line_buf: [u8; MAX_LINE_BYTES],
    line_len: usize,
    line_style: BlockStyle,
    cur_href: [u8; MAX_HREF_BYTES],
    cur_href_len: usize,
    accent: u32,
    fg: u32,
    muted: u32,
    link_col: u32,
    find_query: &'a [u8],
    find_open: bool,
    find_hits: u32,
    max_cols_body: usize,
    max_cols_h1: usize,
    content_height: i32,
}

impl<'a, 'b> HtmlRendererCtx<'a, 'b> {
    fn flush_line(&mut self, add_gap: i32) {
        if self.line_len == 0 {
            if add_gap > 0 {
                self.cur_y += add_gap;
            }
            return;
        }
        let scale: u8 = if self.line_style == BlockStyle::H1 { 2 } else { 1 };
        let line_h: i32 = if scale == 2 { 22 } else { 16 };
        let draw_y = self.view.y + 8 + self.cur_y - self.scroll_y;
        let line = &self.line_buf[..self.line_len];
        let is_hit = self.find_open && !self.find_query.is_empty() && find_bytes(line, self.find_query).is_some();
        if is_hit {
            self.find_hits = self.find_hits.saturating_add(1);
        }

        if let Some(canvas) = self.canvas {
            if draw_y + line_h > self.view.y && draw_y < self.view.y + self.view.h {
                let x = self.view.x + 12;
                let max_w = (self.view.w - 28).max(80);
                if is_hit {
                    canvas.panel(x - 4, draw_y - 1, max_w + 4, line_h - 1, 0xFF85_4D0E, 0xFFFB_BF24, 0, 3, 215);
                }
                let col = if is_hit {
                    0xFFFE_F3C7
                } else {
                    match self.line_style {
                        BlockStyle::H1 | BlockStyle::H2 => self.accent,
                        BlockStyle::H3 => self.muted,
                        BlockStyle::Link => self.link_col,
                        BlockStyle::Body | BlockStyle::ListItem => self.fg,
                    }
                };
                canvas.text_fit(x, draw_y + 1, max_w, col, scale, line);
                if self.line_style == BlockStyle::H2 {
                    canvas.panel(x, draw_y + line_h - 3, max_w.min((self.line_len as i32) * 8), 1, self.accent, self.accent, 0, 0, 255);
                } else if self.line_style == BlockStyle::Link && self.cur_href_len > 0 {
                    let lw = ((self.line_len as i32) * 8).clamp(24, max_w);
                    canvas.panel(x, draw_y + 11, lw, 1, self.link_col, self.link_col, 0, 0, 255);
                    push_link_hit(
                        Rect { x, y: draw_y, w: lw, h: line_h },
                        &self.cur_href[..self.cur_href_len],
                    );
                }
            }
        }
        self.cur_y += line_h + add_gap;
        self.line_len = 0;
    }

    fn push_byte(&mut self, b: u8, style: BlockStyle) {
        let max_cols = if style == BlockStyle::H1 {
            self.max_cols_h1
        } else {
            self.max_cols_body
        }
        .clamp(16, MAX_LINE_BYTES);

        if self.line_len == 0 {
            self.line_style = style;
            if style == BlockStyle::ListItem && max_cols > 4 {
                self.line_buf[0] = b'*';
                self.line_buf[1] = b' ';
                self.line_len = 2;
            }
        } else if self.line_style != style && (style == BlockStyle::Link || self.line_style == BlockStyle::Link) {
            // Keep link clickable on its own clean row only when starting a link after plain text
            self.flush_line(0);
            self.line_style = style;
        }

        if self.line_len >= max_cols {
            // Try wrapping at last space
            if let Some(sp) = self.line_buf[..self.line_len].iter().rposition(|&c| c == b' ') {
                let mut carry = [0u8; MAX_LINE_BYTES];
                let clen = self.line_len - sp - 1;
                carry[..clen].copy_from_slice(&self.line_buf[sp + 1..self.line_len]);
                let saved_style = self.line_style;
                let saved_href = self.cur_href;
                let saved_hlen = self.cur_href_len;
                self.line_len = sp;
                self.flush_line(0);
                self.line_style = saved_style;
                self.cur_href = saved_href;
                self.cur_href_len = saved_hlen;
                let copy = clen.min(MAX_LINE_BYTES.saturating_sub(1));
                self.line_buf[..copy].copy_from_slice(&carry[..copy]);
                self.line_len = copy;
            } else {
                self.flush_line(0);
                self.line_style = style;
            }
        }

        if self.line_len < MAX_LINE_BYTES {
            self.line_buf[self.line_len] = b;
            self.line_len += 1;
        }
    }
}

/// Streams raw HTML (or plain text / diagnostic banners) into the viewport with zero heap.
/// Returns `(content_height_px, find_match_count)`.
#[allow(clippy::too_many_arguments)]
pub fn render_streaming_html(
    canvas: Option<&GpuCanvas<'_>>,
    html: &[u8],
    view: Rect,
    scroll_y: i32,
    accent: u32,
    fg: u32,
    muted: u32,
    is_error: bool,
    find_open: bool,
    find_query: &[u8],
) -> (i32, u32) {
    if canvas.is_some() {
        clear_link_hits();
    }
    let usable_w = (view.w - 30).max(120) as usize;
    let mut ctx = HtmlRendererCtx {
        canvas,
        view,
        scroll_y,
        cur_y: 0,
        line_buf: [0; MAX_LINE_BYTES],
        line_len: 0,
        line_style: BlockStyle::Body,
        cur_href: [0; MAX_HREF_BYTES],
        cur_href_len: 0,
        accent: if is_error { 0xFFF8_7171 } else { accent },
        fg,
        muted,
        link_col: 0xFF38_BDF8,
        find_query,
        find_open,
        find_hits: 0,
        max_cols_body: (usable_w / 8).clamp(20, MAX_LINE_BYTES),
        max_cols_h1: (usable_w / 16).clamp(12, MAX_LINE_BYTES),
        content_height: 0,
    };

    let looks_html = find_bytes(html, b"<html").is_some()
        || find_bytes(html, b"<body").is_some()
        || find_bytes(html, b"<h1").is_some()
        || find_bytes(html, b"<p").is_some()
        || find_bytes(html, b"<a ").is_some()
        || find_bytes(html, b"<div").is_some();

    if !looks_html {
        // Plain text / honest diagnostic error banner path
        let mut first = true;
        let mut i = 0usize;
        while i < html.len() {
            let b = html[i];
            i += 1;
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                ctx.flush_line(2);
                first = false;
                continue;
            }
            if (0x20..=0x7E).contains(&b) {
                let st = if first && is_error { BlockStyle::H1 } else if first { BlockStyle::H2 } else { BlockStyle::Body };
                ctx.push_byte(b, st);
            }
        }
        ctx.flush_line(0);
        ctx.content_height = ctx.cur_y;
        return (ctx.content_height, ctx.find_hits);
    }

    let mut i = 0usize;
    let mut style = BlockStyle::Body;
    let mut skip_mode: u8 = 0; // 1=script, 2=style, 3=head
    let mut prev_space = true;

    while i < html.len() {
        let b = html[i];
        if b == b'<' {
            // Skip HTML comments <!-- ... -->
            if i + 4 <= html.len() && &html[i..i + 4] == b"<!--" {
                i += 4;
                while i + 3 <= html.len() && &html[i..i + 3] != b"-->" {
                    i += 1;
                }
                i = (i + 3).min(html.len());
                continue;
            }
            let tag_start = i + 1;
            let mut gt = tag_start;
            while gt < html.len() && html[gt] != b'>' {
                gt += 1;
            }
            let tag_raw = &html[tag_start..gt.min(html.len())];
            i = (gt + 1).min(html.len());

            // Trim leading spaces & extract tag name
            let mut t = tag_raw;
            while !t.is_empty() && t[0].is_ascii_whitespace() {
                t = &t[1..];
            }
            let is_close = !t.is_empty() && t[0] == b'/';
            if is_close {
                t = &t[1..];
            }
            let mut nend = 0usize;
            while nend < t.len() && !t[nend].is_ascii_whitespace() && t[nend] != b'/' {
                nend += 1;
            }
            let name = &t[..nend];

            if eq_ci(name, b"script") {
                skip_mode = if is_close { 0 } else { 1 };
                continue;
            }
            if eq_ci(name, b"style") {
                skip_mode = if is_close { 0 } else { 2 };
                continue;
            }
            if eq_ci(name, b"head") {
                skip_mode = if is_close { 0 } else { 3 };
                continue;
            }
            if skip_mode != 0 {
                continue;
            }

            if eq_ci(name, b"h1") {
                ctx.flush_line(if is_close { 6 } else { 4 });
                style = if is_close { BlockStyle::Body } else { BlockStyle::H1 };
                prev_space = true;
            } else if eq_ci(name, b"h2") {
                ctx.flush_line(if is_close { 5 } else { 4 });
                style = if is_close { BlockStyle::Body } else { BlockStyle::H2 };
                prev_space = true;
            } else if eq_ci(name, b"h3") || eq_ci(name, b"h4") {
                ctx.flush_line(if is_close { 4 } else { 3 });
                style = if is_close { BlockStyle::Body } else { BlockStyle::H3 };
                prev_space = true;
            } else if eq_ci(name, b"p") || eq_ci(name, b"div") || eq_ci(name, b"section") || eq_ci(name, b"tr") {
                ctx.flush_line(if is_close { 4 } else { 2 });
                if is_close && style != BlockStyle::Link {
                    style = BlockStyle::Body;
                }
                prev_space = true;
            } else if eq_ci(name, b"br") || eq_ci(name, b"hr") {
                ctx.flush_line(if eq_ci(name, b"hr") { 6 } else { 2 });
                prev_space = true;
            } else if eq_ci(name, b"li") {
                ctx.flush_line(2);
                style = if is_close { BlockStyle::Body } else { BlockStyle::ListItem };
                prev_space = true;
            } else if eq_ci(name, b"a") {
                if is_close {
                    ctx.flush_line(0);
                    ctx.cur_href_len = 0;
                    style = BlockStyle::Body;
                    prev_space = true;
                } else {
                    let mut href = [0u8; MAX_HREF_BYTES];
                    let hl = extract_href_attr(&t[nend..], &mut href);
                    if hl > 0 {
                        ctx.cur_href = href;
                        ctx.cur_href_len = hl;
                        style = BlockStyle::Link;
                    }
                }
            }
            continue;
        }

        if skip_mode != 0 {
            i += 1;
            continue;
        }

        let ch = if b == b'&' {
            let (dec, adv) = decode_entity(&html[i..]);
            i += adv;
            dec
        } else {
            i += 1;
            b
        };

        if ch == b' ' || ch == b'\t' || ch == b'\r' || ch == b'\n' {
            if !prev_space && ctx.line_len > 0 {
                ctx.push_byte(b' ', style);
                prev_space = true;
            }
        } else if (0x20..=0x7E).contains(&ch) {
            ctx.push_byte(ch, style);
            prev_space = false;
        }
    }
    ctx.flush_line(0);
    ctx.content_height = ctx.cur_y;

    // Draw minimal scrollbar indicator on the right edge if page overflows viewport
    if let Some(canvas) = canvas {
        if ctx.content_height > view.h && view.h > 24 {
            let track_h = view.h - 12;
            let thumb_h = ((view.h as i64 * track_h as i64) / ctx.content_height as i64).clamp(18, track_h as i64) as i32;
            let max_scroll = (ctx.content_height - view.h).max(1);
            let thumb_y = view.y + 6 + ((scroll_y.clamp(0, max_scroll) as i64 * (track_h - thumb_h) as i64) / max_scroll as i64) as i32;
            canvas.panel(view.x + view.w - 6, view.y + 6, 4, track_h, 0xFF1E_293B, 0xFF1E_293B, 0, 0, 255);
            canvas.panel(view.x + view.w - 6, thumb_y, 4, thumb_h, accent, accent, 0, 0, 255);
        }
    }

    (ctx.content_height, ctx.find_hits)
}
