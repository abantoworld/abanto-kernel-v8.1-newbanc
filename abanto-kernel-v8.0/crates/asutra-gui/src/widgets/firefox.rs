//! Interactive Madify-Inspired Firefox UI (`firefox.aep` — `#![no_std]`, Zero-Heap)
//!
//! Renders and drives the live desktop `WindowKind::Firefox` browser with:
//! - Static `[FirefoxTab; 4]` tab strip (`[+]`, `[E]` Ember private tab, `[X]` close)
//! - Immediate volatile zero-fill (`fill(0)`) on Ember close / TTL expiry
//! - Fire Meter static arena `KiB` gauge + inactive Tab Sleep
//! - Static ROM ad/tracker blocklist (`SHIELD: N BLOCKED`) checked before `netstack.adm`
//! - Encrypted DNS-over-TLS (`DoT`) switcher (`Cloudflare`, `Quad9`, `Google`, `AdGuard`)
//! - Living Crater `abanto://home`, 12 built-in themes, `DARKEN` override, `Ctrl+F` find,
//!   and `Ctrl+Enter` (`www.<name>.com`) URL autocomplete.

use abanto_abi::net_socket::{NetIpAddr, NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::sys_net_send;

use crate::compositor::GpuCanvas;
use crate::core::{find_bytes, trim_ascii, GuiVfsClient, LineFmt};
use crate::font8x8::measure_text_px;
use crate::input::KeyAction;
use crate::layout::Rect;
use crate::personalize::personalize_ref;
use crate::surface_grant::composite_aep_surface_badge;
use crate::widgets::firefox_dl::{
    ff_is_downloadable_url, handle_downloads_click, handle_downloads_key, render_downloads_drawer,
    start_firefox_download, FirefoxDownloads,
};
use crate::widgets::firefox_html::{
    extract_html_title, hit_test_html_link, render_streaming_html,
};
use crate::widgets::{split_url_host_path, CHROME_NET_SCRATCH};
use crate::window::{win_mut, win_ref, Window, WindowKind, WindowManager, MAX_WINDOWS};

pub const FF_MAX_TABS: usize = 4;
pub const FF_MAX_URL: usize = 96;
pub const FF_MAX_TITLE: usize = 20;
pub const FF_MAX_HISTORY: usize = 4;
pub const FF_MAX_LINES: usize = 9;
pub const FF_MAX_LINE_LEN: usize = 74;
pub const FF_MAX_PAGE_BUF: usize = 16384;
pub const FF_MAX_FIND: usize = 24;
pub const FF_EMBER_TTL_SECS: u32 = 120;

pub const FF_BLOCKLIST: [&[u8]; 5] = [
    b"doubleclick.net",
    b"googlesyndication.com",
    b"google-analytics.com",
    b"adservice.",
    b"tracker.",
];

#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub enum FfDnsProvider {
    Cloudflare = 0,
    Quad9 = 1,
    Google = 2,
    AdGuard = 3,
}

impl FfDnsProvider {
    #[inline]
    pub fn next(self) -> Self {
        match self {
            FfDnsProvider::Cloudflare => FfDnsProvider::Quad9,
            FfDnsProvider::Quad9 => FfDnsProvider::Google,
            FfDnsProvider::Google => FfDnsProvider::AdGuard,
            FfDnsProvider::AdGuard => FfDnsProvider::Cloudflare,
        }
    }

    #[inline]
    pub fn label(self) -> &'static [u8] {
        match self {
            FfDnsProvider::Cloudflare => b"Cloudflare",
            FfDnsProvider::Quad9 => b"Quad9",
            FfDnsProvider::Google => b"Google",
            FfDnsProvider::AdGuard => b"AdGuard",
        }
    }

    #[inline]
    pub fn short_label(self) -> &'static [u8] {
        match self {
            FfDnsProvider::Cloudflare => b"DNS:CF",
            FfDnsProvider::Quad9 => b"DNS:Q9",
            FfDnsProvider::Google => b"DNS:GG",
            FfDnsProvider::AdGuard => b"DNS:AG",
        }
    }

    #[inline]
    pub fn ipv4(self) -> [u8; 4] {
        match self {
            FfDnsProvider::Cloudflare => [1, 1, 1, 1],
            FfDnsProvider::Quad9 => [9, 9, 9, 9],
            FfDnsProvider::Google => [8, 8, 8, 8],
            FfDnsProvider::AdGuard => [94, 140, 14, 14],
        }
    }

    #[inline]
    pub fn dot_host(self) -> &'static [u8] {
        match self {
            FfDnsProvider::Cloudflare => b"one.one.one.one",
            FfDnsProvider::Quad9 => b"dns.quad9.net",
            FfDnsProvider::Google => b"dns.google",
            FfDnsProvider::AdGuard => b"dns.adguard-dns.com",
        }
    }
}

#[derive(Copy, Clone)]
pub struct FfTheme {
    pub name: &'static [u8],
    pub bg: u32,
    pub surface: u32,
    pub bar: u32,
    pub border: u32,
    pub accent: u32,
    pub text: u32,
    pub muted: u32,
    pub is_light: bool,
}

pub const FF_THEMES: [FfTheme; 12] = [
    FfTheme { name: b"Dark",       bg: 0xFF0F_172A, surface: 0xFF16_2033, bar: 0xFF0B_1220, border: 0xFF33_4155, accent: 0xFFFB_923C, text: 0xFFF1_F5F9, muted: 0xFF94_A3B8, is_light: false },
    FfTheme { name: b"AMOLED",     bg: 0xFF00_0000, surface: 0xFF09_090B, bar: 0xFF00_0000, border: 0xFF27_272A, accent: 0xFFF9_7316, text: 0xFFFA_FAFA, muted: 0xFFA1_A1AA, is_light: false },
    FfTheme { name: b"Ocean",      bg: 0xFF08_2032, surface: 0xFF0E_2E47, bar: 0xFF06_1826, border: 0xFF1E_5174, accent: 0xFF38_BDF8, text: 0xFFE0_F2FE, muted: 0xFF7D_D3FC, is_light: false },
    FfTheme { name: b"Light",      bg: 0xFFF1_F5F9, surface: 0xFFFF_FFFF, bar: 0xFFE2_E8F0, border: 0xFF94_A3B8, accent: 0xFFEA_580C, text: 0xFF0F_172A, muted: 0xFF47_5569, is_light: true  },
    FfTheme { name: b"Neon",       bg: 0xFF14_0726, surface: 0xFF1E_0B38, bar: 0xFF0D_041A, border: 0xFFA8_55F7, accent: 0xFF22_D3EE, text: 0xFFFDF4FF,  muted: 0xFFF0_ABFC, is_light: false },
    FfTheme { name: b"Dracula",    bg: 0xFF28_2A36, surface: 0xFF34_3746, bar: 0xFF1E_1F29, border: 0xFF62_72A4, accent: 0xFFBD_93F9, text: 0xFFF8_F8F2, muted: 0xFF8B_E9FD, is_light: false },
    FfTheme { name: b"Nord",       bg: 0xFF2E_3440, surface: 0xFF3B_4252, bar: 0xFF24_2933, border: 0xFF4C_566A, accent: 0xFF88_C0D0, text: 0xFFEC_EFF4, muted: 0xFFD8_DEE9, is_light: false },
    FfTheme { name: b"Catppuccin", bg: 0xFF1E_1E2E, surface: 0xFF31_3244, bar: 0xFF18_1825, border: 0xFF58_5B70, accent: 0xFFCB_A6F7, text: 0xFFCD_D6F4, muted: 0xFFA6_ADC8, is_light: false },
    FfTheme { name: b"Emerald",    bg: 0xFF05_2E22, surface: 0xFF06_4E3B, bar: 0xFF02_1F17, border: 0xFF10_B981, accent: 0xFF34_D399, text: 0xFFEC_FDF5, muted: 0xFF6E_E7B7, is_light: false },
    FfTheme { name: b"Sunset",     bg: 0xFF2B_131E, surface: 0xFF3F_1B2B, bar: 0xFF1D_0C14, border: 0xFFFB_7185, accent: 0xFFFB_BF24, text: 0xFFFF_F1F2, muted: 0xFFFDA4AF,  is_light: false },
    FfTheme { name: b"Gruvbox",    bg: 0xFF28_2828, surface: 0xFF3C_3836, bar: 0xFF1D_2021, border: 0xFF66_5C54, accent: 0xFFFE_8019, text: 0xFFEB_DBB2, muted: 0xFFA8_9984, is_light: false },
    FfTheme { name: b"Rose",       bg: 0xFF2A_0E1A, surface: 0xFF3D_1526, bar: 0xFF1B_0810, border: 0xFFBE_185D, accent: 0xFFF4_72B6, text: 0xFFFDF2F8,  muted: 0xFFF9_A8D4, is_light: false },
];

#[inline]
fn volatile_zero(buf: &mut [u8]) {
    buf.fill(0);
    for i in 0..buf.len() {
        unsafe { core::ptr::write_volatile(buf.as_mut_ptr().add(i), 0) };
    }
}

#[inline]
pub fn ff_blocked_rule(url: &[u8]) -> Option<&'static [u8]> {
    for &pat in &FF_BLOCKLIST {
        if find_bytes(url, pat).is_some() {
            return Some(pat);
        }
    }
    None
}

fn ff_autocomplete_url(raw: &[u8], ctrl_enter: bool, out: &mut [u8; FF_MAX_URL]) -> usize {
    let s = trim_ascii(raw);
    if s.is_empty() {
        return 0;
    }
    if find_bytes(s, b"://").is_some() {
        let n = s.len().min(FF_MAX_URL);
        out[..n].copy_from_slice(&s[..n]);
        return n;
    }
    if ctrl_enter && !s.iter().any(|&b| b == b'.') {
        let p = b"http://www.";
        let sf = b".com/";
        let mut pos = 0usize;
        out[..p.len()].copy_from_slice(p);
        pos += p.len();
        let rn = s.len().min(FF_MAX_URL.saturating_sub(pos + sf.len()));
        out[pos..pos + rn].copy_from_slice(&s[..rn]);
        pos += rn;
        out[pos..pos + sf.len()].copy_from_slice(sf);
        pos += sf.len();
        return pos;
    }
    let p = b"http://";
    let mut pos = 0usize;
    out[..p.len()].copy_from_slice(p);
    pos += p.len();
    let rn = s.len().min(FF_MAX_URL - pos);
    out[pos..pos + rn].copy_from_slice(&s[..rn]);
    pos += rn;
    pos
}

#[derive(Copy, Clone)]
pub struct FirefoxTab {
    pub active: bool,
    pub ember: bool,
    pub sleeping: bool,
    pub blocked: bool,
    pub is_error: bool,
    pub is_home: bool,
    pub scroll_y: i32,
    pub content_h: i32,
    pub ember_ttl: u32,
    pub url: [u8; FF_MAX_URL],
    pub url_len: u8,
    pub title: [u8; FF_MAX_TITLE],
    pub title_len: u8,
    pub history: [[u8; 48]; FF_MAX_HISTORY],
    pub history_len: [u8; FF_MAX_HISTORY],
    pub history_count: u8,
    pub page_buf: [u8; FF_MAX_PAGE_BUF],
    pub page_len: u16,
    pub lines: [[u8; FF_MAX_LINE_LEN]; FF_MAX_LINES],
    pub line_lens: [u8; FF_MAX_LINES],
    pub line_count: u8,
}

impl FirefoxTab {
    pub const EMPTY: Self = Self {
        active: false,
        ember: false,
        sleeping: false,
        blocked: false,
        is_error: false,
        is_home: false,
        scroll_y: 0,
        content_h: 0,
        ember_ttl: 0,
        url: [0; FF_MAX_URL],
        url_len: 0,
        title: [0; FF_MAX_TITLE],
        title_len: 0,
        history: [[0; 48]; FF_MAX_HISTORY],
        history_len: [0; FF_MAX_HISTORY],
        history_count: 0,
        page_buf: [0; FF_MAX_PAGE_BUF],
        page_len: 0,
        lines: [[0; FF_MAX_LINE_LEN]; FF_MAX_LINES],
        line_lens: [0; FF_MAX_LINES],
        line_count: 0,
    };

    #[inline]
    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..(self.url_len as usize).min(FF_MAX_URL)]
    }

    #[inline]
    pub fn title_bytes(&self) -> &[u8] {
        &self.title[..(self.title_len as usize).min(FF_MAX_TITLE)]
    }

    pub fn set_url(&mut self, u: &[u8]) {
        self.url.fill(0);
        let n = u.len().min(FF_MAX_URL);
        self.url[..n].copy_from_slice(&u[..n]);
        self.url_len = n as u8;
    }

    pub fn set_title(&mut self, t: &[u8]) {
        self.title.fill(0);
        let n = t.len().min(FF_MAX_TITLE);
        self.title[..n].copy_from_slice(&t[..n]);
        self.title_len = n as u8;
    }

    pub fn push_history(&mut self, u: &[u8]) {
        let idx = (self.history_count as usize).min(FF_MAX_HISTORY - 1);
        if (self.history_count as usize) >= FF_MAX_HISTORY {
            for k in 0..(FF_MAX_HISTORY - 1) {
                self.history[k] = self.history[k + 1];
                self.history_len[k] = self.history_len[k + 1];
            }
        } else {
            self.history_count += 1;
        }
        self.history[idx].fill(0);
        let n = u.len().min(48);
        self.history[idx][..n].copy_from_slice(&u[..n]);
        self.history_len[idx] = n as u8;
    }

    pub fn set_page_text(&mut self, raw: &[u8]) {
        self.page_buf.fill(0);
        let n = raw.len().min(FF_MAX_PAGE_BUF);
        self.page_buf[..n].copy_from_slice(&raw[..n]);
        self.page_len = n as u16;
        self.line_count = 0;
        let mut start = 0usize;
        while start < n && (self.line_count as usize) < FF_MAX_LINES {
            let mut end = start;
            while end < n && raw[end] != b'\n' && (end - start) < FF_MAX_LINE_LEN {
                end += 1;
            }
            let li = self.line_count as usize;
            self.lines[li].fill(0);
            let len = end - start;
            self.lines[li][..len].copy_from_slice(&raw[start..end]);
            self.line_lens[li] = len as u8;
            self.line_count += 1;
            start = if end < n && raw[end] == b'\n' { end + 1 } else { end };
        }
    }

    pub fn zero_wipe(&mut self) {
        volatile_zero(&mut self.url);
        volatile_zero(&mut self.title);
        for h in self.history.iter_mut() {
            volatile_zero(h);
        }
        self.history_len.fill(0);
        volatile_zero(&mut self.page_buf);
        for ln in self.lines.iter_mut() {
            volatile_zero(ln);
        }
        self.line_lens.fill(0);
        self.url_len = 0;
        self.title_len = 0;
        self.history_count = 0;
        self.page_len = 0;
        self.line_count = 0;
        self.ember_ttl = 0;
        self.active = false;
        self.ember = false;
        self.sleeping = false;
        self.blocked = false;
        self.is_error = false;
        self.is_home = false;
        self.scroll_y = 0;
        self.content_h = 0;
    }

    #[inline]
    pub fn active_bytes(&self) -> usize {
        if !self.active || self.sleeping {
            0
        } else {
            (self.url_len as usize) + (self.title_len as usize) + (self.page_len as usize) + 256
        }
    }
}

pub struct FirefoxState {
    pub initialized: bool,
    pub tabs: [FirefoxTab; FF_MAX_TABS],
    pub active_tab: usize,
    pub blocked_count: u32,
    pub dns: FfDnsProvider,
    pub theme_idx: u8,
    pub darken: bool,
    pub url_focused: bool,
    pub url_input: [u8; FF_MAX_URL],
    pub url_len: u8,
    pub find_open: bool,
    pub find_query: [u8; FF_MAX_FIND],
    pub find_len: u8,
    pub downloads: FirefoxDownloads,
}

impl FirefoxState {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            tabs: [FirefoxTab::EMPTY; FF_MAX_TABS],
            active_tab: 0,
            blocked_count: 0,
            dns: FfDnsProvider::Cloudflare,
            theme_idx: 0,
            darken: false,
            url_focused: false,
            url_input: [0; FF_MAX_URL],
            url_len: 0,
            find_open: false,
            find_query: [0; FF_MAX_FIND],
            find_len: 0,
            downloads: FirefoxDownloads::new(),
        }
    }

    pub fn ensure_init(&mut self) {
        if !self.initialized {
            self.initialized = true;
            self.downloads.ensure_init();
            self.load_home(0, false);
            self.active_tab = 0;
        }
    }

    fn set_url_input(&mut self, u: &[u8]) {
        self.url_input.fill(0);
        let n = u.len().min(FF_MAX_URL);
        self.url_input[..n].copy_from_slice(&u[..n]);
        self.url_len = n as u8;
    }

    fn load_home(&mut self, slot: usize, ember: bool) {
        let t = &mut self.tabs[slot];
        *t = FirefoxTab::EMPTY;
        t.active = true;
        t.ember = ember;
        t.sleeping = false;
        t.is_home = true;
        t.ember_ttl = if ember { FF_EMBER_TTL_SECS } else { 0 };
        t.set_url(b"abanto://home");
        t.set_title(if ember { b"Ember" } else { b"Home" });
        t.set_page_text(
            b"LIVING CRATER HOME - Zero-Heap Privacy Browser\nBookmarks: example.com | google.com | abanto://docs\nShield filters ads before netstack.adm",
        );
        self.set_url_input(b"abanto://home");
    }

    pub fn new_tab(&mut self, ember: bool) {
        let Some(slot) = (0..FF_MAX_TABS).find(|&i| !self.tabs[i].active) else {
            return;
        };
        for t in self.tabs.iter_mut() {
            if t.active {
                t.sleeping = true;
            }
        }
        self.active_tab = slot;
        self.load_home(slot, ember);
        self.url_focused = false;
    }

    pub fn switch_tab(&mut self, idx: usize) {
        if idx >= FF_MAX_TABS || !self.tabs[idx].active {
            return;
        }
        for i in 0..FF_MAX_TABS {
            if self.tabs[i].active {
                self.tabs[i].sleeping = i != idx;
            }
        }
        self.active_tab = idx;
        let mut u = [0u8; FF_MAX_URL];
        let ul = self.tabs[idx].url_len as usize;
        u[..ul].copy_from_slice(&self.tabs[idx].url[..ul]);
        self.set_url_input(&u[..ul]);
    }

    pub fn close_tab(&mut self, idx: usize) {
        if idx >= FF_MAX_TABS || !self.tabs[idx].active {
            return;
        }
        self.tabs[idx].zero_wipe();
        if let Some(next_i) = (0..FF_MAX_TABS).find(|&i| self.tabs[i].active) {
            self.switch_tab(next_i);
        } else {
            self.active_tab = 0;
            self.load_home(0, false);
        }
    }

    pub fn tab_counts(&self) -> (usize, usize) {
        let mut active = 0usize;
        let mut sleeping = 0usize;
        for t in &self.tabs {
            if t.active {
                active += 1;
                if t.sleeping {
                    sleeping += 1;
                }
            }
        }
        (active, sleeping)
    }

    pub fn arena_bytes(&self) -> usize {
        let mut sum = 192usize + self.downloads.arena_bytes();
        for t in &self.tabs {
            sum += t.active_bytes();
        }
        sum
    }

    #[inline]
    pub fn arena_kib(&self) -> u32 {
        ((self.arena_bytes() + 1023) / 1024) as u32
    }

    #[inline]
    pub fn theme(&self) -> &'static FfTheme {
        &FF_THEMES[(self.theme_idx as usize) % FF_THEMES.len()]
    }

    pub fn find_match_count(&self) -> u32 {
        let q = &self.find_query[..(self.find_len as usize).min(FF_MAX_FIND)];
        if q.is_empty() {
            return 0;
        }
        let tab = &self.tabs[self.active_tab];
        let view = Rect { x: 0, y: 0, w: 620, h: 320 };
        let (_, hits) = render_streaming_html(
            None,
            &tab.page_buf[..(tab.page_len as usize).min(FF_MAX_PAGE_BUF)],
            view,
            0,
            0xFFFB_923C,
            0xFFF1_F5F9,
            0xFF94_A3B8,
            tab.is_error,
            true,
            q,
        );
        hits
    }

    pub fn navigate(
        &mut self,
        win_slot: usize,
        raw_url: &[u8],
        ctrl_enter: bool,
        volume: &mut GuiVfsClient,
        net_sock_cap: Option<u64>,
    ) {
        self.ensure_init();
        let mut full = [0u8; FF_MAX_URL];
        let flen = ff_autocomplete_url(raw_url, ctrl_enter, &mut full);
        if flen == 0 {
            return;
        }
        let url = &full[..flen];
        self.set_url_input(url);
        self.url_focused = false;

        if url == b"abanto://home" {
            let is_ember = self.tabs[self.active_tab].ember;
            self.load_home(self.active_tab, is_ember);
            win_mut(win_slot).set_status(b"Living Crater Home | Zero-Heap Privacy Mode");
            return;
        }

        // Auto-trigger built-in Download Manager for downloadable file links
        if ff_is_downloadable_url(url) {
            start_firefox_download(self, win_slot, url, volume, net_sock_cap);
            return;
        }

        // Static ROM ad/tracker blocklist enforced BEFORE dispatching NetSocketRequest
        if let Some(rule) = ff_blocked_rule(url) {
            self.blocked_count = self.blocked_count.saturating_add(1);
            let tab = &mut self.tabs[self.active_tab];
            tab.is_home = false;
            tab.blocked = true;
            tab.set_url(url);
            tab.set_title(b"Blocked");
            let mut msg = LineFmt::new();
            msg.push_str("SHIELD BLOCKED REQUEST\nRule matched: ");
            msg.push_bytes(rule);
            msg.push_str("\nDropped BEFORE dispatching to netstack.adm\nTotal blocked: ");
            msg.push_u64(self.blocked_count as u64);
            tab.set_page_text(msg.as_bytes());
            let mut sf = LineFmt::new();
            sf.push_str("SHIELD: ");
            sf.push_u64(self.blocked_count as u64);
            sf.push_str(" BLOCKED");
            win_mut(win_slot).set_status(sf.as_bytes());
            return;
        }

        if find_bytes(url, b"abanto://docs").is_some() {
            let tab = &mut self.tabs[self.active_tab];
            tab.is_home = false;
            tab.blocked = false;
            tab.is_error = false;
            tab.scroll_y = 0;
            tab.set_url(url);
            tab.set_title(b"Abanto Docs");
            tab.set_page_text(
                b"ABANTO DOCS - Zero-HW Ring-3 Browser Architecture\nPackage: abanto://samples/firefox.aep (AEP8)\nCaps: AFS + NetClient + AsutraSurfaceGrant ONLY\nNetworking: HTTP/1.1 + TLS 1.3 + 16 KiB RX + Streaming HTML\nShortcuts: Ctrl+F Find | Ctrl+J Downloads | Ctrl+Enter www.<name>.com",
            );
            win_mut(win_slot).set_status(b"Local docs loaded (abanto://docs)");
            return;
        }

        let (host, path, port, tls) = split_url_host_path(url);
        let tab = &mut self.tabs[self.active_tab];
        tab.is_home = false;
        tab.blocked = false;
        tab.is_error = false;
        tab.scroll_y = 0;
        tab.content_h = 0;
        tab.set_url(url);
        tab.push_history(url);

        if let Some(nc) = net_sock_cap {
            let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CHROME_NET_SCRATCH) };
            let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
            req.set_host(host);
            req.set_path(path);
            req.port = port;
            req.dns_ipv4 = self.dns.ipv4();
            req.proto = if tls { NetProto::Tls13 as u8 } else { NetProto::Http1 as u8 };
            req.tls_version = if tls { 13 } else { 0 };
            req.alpn_proto = 1; // Default HTTP/1.1 for real live web fetch
            req.data_ptr = scratch.as_mut_ptr() as u64;
            req.data_cap = scratch.len() as u32;
            let rc = sys_net_send(nc, &mut req);
            let blen = (req.bytes_transferred as usize).min(scratch.len());
            if rc >= 0 && blen > 0 {
                let page_slice = &scratch[..blen];
                let mut tbuf = [0u8; FF_MAX_TITLE];
                let tlen = extract_html_title(page_slice, &mut tbuf);
                if tlen > 0 {
                    tab.set_title(&tbuf[..tlen]);
                } else {
                    tab.set_title(host);
                }
                tab.set_page_text(page_slice);
                let mut sf = LineFmt::new();
                if req.http_status > 0 {
                    sf.push_str("HTTP ");
                    sf.push_u64(req.http_status as u64);
                } else {
                    sf.push_str("Fetched");
                }
                sf.push_str(" | ");
                sf.push_u64(blen as u64);
                sf.push_str("B | ");
                sf.push_bytes(host);
                win_mut(win_slot).set_status(sf.as_bytes());
                return;
            }

            // Honest diagnostic error banners (NO fake/hardcoded fallback websites)
            let code = if rc < 0 { rc as i32 } else if req.status_code < 0 { req.status_code } else { -6 };
            let (err_title, err_detail): (&[u8], &[u8]) = match code {
                -3 => (
                    b"ERR: DNS FAILED",
                    b"ERR: DNS FAILED\nCould not resolve host IPv4 via netstack.adm.\nCheck QEMU -netdev user,id=n0 and DNS reachability.",
                ),
                -4 => (
                    b"ERR: TCP TIMEOUT",
                    b"ERR: TCP TIMEOUT\nTCP SYN-ACK timed out waiting for remote server.\nVerify outbound network access from QEMU guest.",
                ),
                -5 => (
                    b"ERR: TLS HANDSHAKE",
                    b"ERR: TLS HANDSHAKE\nTLS 1.3 handshake failed or cipher rejected.\nTry http:// instead of https:// (e.g. http://example.com).",
                ),
                _ => (
                    b"ERR: EMPTY RESPONSE",
                    b"ERR: EMPTY RESPONSE\nServer closed connection or returned 0 body bytes.\nCheck URL path or try http://example.com or http://neverssl.com.",
                ),
            };
            tab.is_error = true;
            tab.set_title(err_title);
            let mut msg = LineFmt::new();
            msg.push_bytes(err_detail);
            msg.push_str("\nURL: ");
            msg.push_bytes(url);
            tab.set_page_text(msg.as_bytes());
            win_mut(win_slot).set_status(err_title);
            return;
        }

        tab.is_error = true;
        tab.set_title(b"ERR: NO NET CAP");
        let mut msg = LineFmt::new();
        msg.push_str("ERR: NO NET CAPABILITY\nMissing NetSocketEndpoint capability from kernel.\nURL: ");
        msg.push_bytes(url);
        tab.set_page_text(msg.as_bytes());
        win_mut(win_slot).set_status(b"ERR: NO NET CAPABILITY");
    }

    pub fn cycle_dns(&mut self, win_slot: usize, net_sock_cap: Option<u64>) {
        self.dns = self.dns.next();
        let ip = self.dns.ipv4();
        if let Some(nc) = net_sock_cap {
            let mut req = NetSocketRequest::new(NetSocketOp::DnsResolve);
            req.proto = NetProto::DoH as u8;
            req.tls_version = 13;
            req.port = 853;
            req.dns_ipv4 = ip;
            req.peer_ip = NetIpAddr::v4(ip[0], ip[1], ip[2], ip[3]);
            req.set_host(self.dns.dot_host());
            let _ = sys_net_send(nc, &mut req);
        }
        let mut msg = LineFmt::new();
        msg.push_str("DoT DNS -> ");
        msg.push_bytes(self.dns.label());
        msg.push_str(" (");
        msg.push_u64(ip[0] as u64);
        msg.push_str(".");
        msg.push_u64(ip[1] as u64);
        msg.push_str(".");
        msg.push_u64(ip[2] as u64);
        msg.push_str(".");
        msg.push_u64(ip[3] as u64);
        msg.push_str(":853)");
        win_mut(win_slot).set_status(msg.as_bytes());
    }
}

static mut FF_STATE: FirefoxState = FirefoxState::new();

pub fn ff_ref() -> &'static FirefoxState {
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(FF_STATE);
        s.ensure_init();
        &*core::ptr::addr_of!(FF_STATE)
    }
}

pub fn ff_mut() -> &'static mut FirefoxState {
    unsafe {
        let s = &mut *core::ptr::addr_of_mut!(FF_STATE);
        s.ensure_init();
        s
    }
}

/// 1Hz tick for Ember private tab countdown timers; only dirties open Firefox windows if an Ember tab is active.
pub fn tick_firefox_ember_1hz(wm: &mut WindowManager) {
    let ff = unsafe { &mut *core::ptr::addr_of_mut!(FF_STATE) };
    if !ff.initialized {
        return;
    }
    let mut changed = false;
    for i in 0..FF_MAX_TABS {
        if ff.tabs[i].active && ff.tabs[i].ember {
            if ff.tabs[i].ember_ttl > 0 {
                ff.tabs[i].ember_ttl -= 1;
                changed = true;
            }
            if ff.tabs[i].ember_ttl == 0 {
                ff.close_tab(i);
                changed = true;
            }
        }
    }
    if changed {
        for slot in 0..MAX_WINDOWS {
            let w = win_ref(slot);
            if w.active && !w.minimized && w.kind == WindowKind::Firefox {
                wm.damage.mark_dirty(WindowManager::padded_shadow_rect(w.rect));
            }
        }
    }
}

pub fn handle_firefox_scroll(_win_slot: usize, wheel: i8) {
    let ff = ff_mut();
    let tab = &mut ff.tabs[ff.active_tab];
    if tab.is_home || tab.content_h <= 0 {
        return;
    }
    let delta = -(wheel as i32) * 32;
    let max_s = (tab.content_h - 140).max(0);
    tab.scroll_y = (tab.scroll_y + delta).clamp(0, max_s);
}

pub fn handle_firefox_key(
    win_slot: usize,
    action: KeyAction,
    is_ctrl: bool,
    volume: &mut GuiVfsClient,
    net_sock_cap: Option<u64>,
) {
    let ff = ff_mut();
    if is_ctrl && matches!(action, KeyAction::Char(b'j') | KeyAction::Char(b'J')) {
        ff.downloads.open = !ff.downloads.open;
        if ff.downloads.open {
            ff.url_focused = false;
            ff.find_open = false;
        } else {
            ff.downloads.dir_focused = false;
        }
        return;
    }
    if is_ctrl && matches!(action, KeyAction::Char(b'f') | KeyAction::Char(b'F')) {
        ff.find_open = !ff.find_open;
        if ff.find_open {
            ff.url_focused = false;
            ff.downloads.dir_focused = false;
        }
        return;
    }
    if handle_downloads_key(win_slot, action, volume) {
        return;
    }
    if ff.find_open {
        match action {
            KeyAction::Escape => ff.find_open = false,
            KeyAction::Backspace => {
                if ff.find_len > 0 {
                    ff.find_len -= 1;
                }
            }
            KeyAction::Char(b) => {
                let len = ff.find_len as usize;
                if len < FF_MAX_FIND {
                    ff.find_query[len] = b;
                    ff.find_len = (len + 1) as u8;
                }
            }
            _ => {}
        }
        return;
    }
    if !ff.url_focused {
        let tab = &mut ff.tabs[ff.active_tab];
        if !tab.is_home {
            let max_s = (tab.content_h - 140).max(0);
            match action {
                KeyAction::Up => tab.scroll_y = (tab.scroll_y - 24).max(0),
                KeyAction::Down => tab.scroll_y = (tab.scroll_y + 24).min(max_s),
                KeyAction::PageUp => tab.scroll_y = (tab.scroll_y - 140).max(0),
                KeyAction::PageDown => tab.scroll_y = (tab.scroll_y + 140).min(max_s),
                _ => {}
            }
        }
        return;
    }
    match action {
        KeyAction::Escape => ff.url_focused = false,
        KeyAction::Backspace => {
            if ff.url_len > 0 {
                ff.url_len -= 1;
            }
        }
        KeyAction::Char(b) => {
            let len = ff.url_len as usize;
            if len < FF_MAX_URL {
                ff.url_input[len] = b;
                ff.url_len = (len + 1) as u8;
            }
        }
        KeyAction::Enter => {
            let mut tmp = [0u8; FF_MAX_URL];
            let n = ff.url_len as usize;
            tmp[..n].copy_from_slice(&ff.url_input[..n]);
            ff.navigate(win_slot, &tmp[..n], is_ctrl, volume, net_sock_cap);
        }
        _ => {}
    }
}

pub fn handle_firefox_click(
    win_slot: usize,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    net_sock_cap: Option<u64>,
) {
    let r = win_ref(win_slot).rect;
    let body = Rect {
        x: r.x + 6,
        y: r.y + crate::layout::TITLE_H,
        w: r.w - 12,
        h: (r.h - crate::layout::TITLE_H - 6).max(40),
    };
    let ff = ff_mut();

    // Tab strip
    let tab_y = body.y + 4;
    let btn_new = Rect { x: body.x + body.w - 58, y: tab_y, w: 24, h: 22 };
    let btn_ember = Rect { x: body.x + body.w - 30, y: tab_y, w: 24, h: 22 };
    if btn_new.contains(cx, cy) {
        ff.new_tab(false);
        win_mut(win_slot).set_status(b"Opened new tab (background tabs sleeping)");
        return;
    }
    if btn_ember.contains(cx, cy) {
        ff.new_tab(true);
        win_mut(win_slot).set_status(b"Opened Ember Private Tab (auto zero-fill on close)");
        return;
    }
    let avail_w = (body.w - 70).max(160);
    let mut active_indices = [0usize; FF_MAX_TABS];
    let mut ac = 0usize;
    for i in 0..FF_MAX_TABS {
        if ff.tabs[i].active {
            active_indices[ac] = i;
            ac += 1;
        }
    }
    let tw = (avail_w / (ac.max(1) as i32)).clamp(62, 128);
    for k in 0..ac {
        let idx = active_indices[k];
        let tr = Rect { x: body.x + 6 + (k as i32) * (tw + 3), y: tab_y, w: tw, h: 22 };
        let close_r = Rect { x: tr.x + tr.w - 18, y: tr.y + 2, w: 16, h: 18 };
        if close_r.contains(cx, cy) {
            let was_ember = ff.tabs[idx].ember;
            ff.close_tab(idx);
            win_mut(win_slot).set_status(if was_ember {
                b"Ember tab closed & memory zero-filled (fill(0))"
            } else {
                b"Closed tab"
            });
            return;
        }
        if tr.contains(cx, cy) {
            ff.switch_tab(idx);
            return;
        }
    }

    // Toolbar row 1: URL + Shield + SAVE + GO
    let row1_y = body.y + 30;
    let go_r = Rect { x: body.x + body.w - 38, y: row1_y, w: 32, h: 22 };
    let save_r = Rect { x: go_r.x - 46, y: row1_y, w: 42, h: 22 };
    let shield_r = Rect { x: save_r.x - 88, y: row1_y, w: 84, h: 22 };
    let url_r = Rect { x: body.x + 6, y: row1_y, w: (shield_r.x - (body.x + 12)).max(80), h: 22 };
    if url_r.contains(cx, cy) {
        ff.url_focused = true;
        ff.find_open = false;
        ff.downloads.dir_focused = false;
        return;
    }
    if shield_r.contains(cx, cy) {
        ff.navigate(win_slot, b"https://doubleclick.net/test", false, volume, net_sock_cap);
        return;
    }
    if save_r.contains(cx, cy) {
        let mut tmp = [0u8; FF_MAX_URL];
        let n = ff.url_len as usize;
        tmp[..n].copy_from_slice(&ff.url_input[..n]);
        start_firefox_download(ff, win_slot, &tmp[..n], volume, net_sock_cap);
        return;
    }
    if go_r.contains(cx, cy) {
        let mut tmp = [0u8; FF_MAX_URL];
        let n = ff.url_len as usize;
        tmp[..n].copy_from_slice(&ff.url_input[..n]);
        ff.navigate(win_slot, &tmp[..n], false, volume, net_sock_cap);
        return;
    }

    // Toolbar row 2: Fire Meter + DNS + DARKEN + Theme + Find + [DL]
    let row2_y = body.y + 56;
    let dns_r = Rect { x: body.x + 104, y: row2_y, w: 56, h: 20 };
    let dark_r = Rect { x: body.x + 164, y: row2_y, w: 52, h: 20 };
    let theme_r = Rect { x: body.x + 220, y: row2_y, w: 78, h: 20 };
    let find_r = Rect { x: body.x + 302, y: row2_y, w: 42, h: 20 };
    let dl_r = Rect { x: body.x + 348, y: row2_y, w: 58, h: 20 };
    if dns_r.contains(cx, cy) {
        ff.cycle_dns(win_slot, net_sock_cap);
        return;
    }
    if dark_r.contains(cx, cy) {
        ff.darken = !ff.darken;
        win_mut(win_slot).set_status(if ff.darken {
            b"DARKEN enabled: forcing dark bg & high-contrast text"
        } else {
            b"DARKEN disabled: using theme surface colors"
        });
        return;
    }
    if theme_r.contains(cx, cy) {
        ff.theme_idx = (ff.theme_idx + 1) % (FF_THEMES.len() as u8);
        let mut sf = LineFmt::new();
        sf.push_str("Theme: ");
        sf.push_bytes(ff.theme().name);
        win_mut(win_slot).set_status(sf.as_bytes());
        return;
    }
    if find_r.contains(cx, cy) {
        ff.find_open = !ff.find_open;
        if ff.find_open {
            ff.url_focused = false;
            ff.downloads.dir_focused = false;
        }
        return;
    }
    if dl_r.contains(cx, cy) {
        ff.downloads.open = !ff.downloads.open;
        if ff.downloads.open {
            ff.url_focused = false;
            ff.find_open = false;
        } else {
            ff.downloads.dir_focused = false;
        }
        return;
    }

    // Optional find bar close button
    let page_y = if ff.find_open {
        let fb_close = Rect { x: body.x + body.w - 28, y: body.y + 80, w: 20, h: 18 };
        if fb_close.contains(cx, cy) {
            ff.find_open = false;
            return;
        }
        body.y + 104
    } else {
        body.y + 82
    };
    let page_h = (body.y + body.h - page_y - 20).max(70);

    // Downloads drawer panel consumes clicks when open
    if handle_downloads_click(win_slot, cx, cy, body, page_y, page_h, volume) {
        return;
    }

    // Living Crater home page interactive pills + downloadable sample links
    if ff.tabs[ff.active_tab].is_home {
        let by = page_y + 72;
        let b0 = Rect { x: body.x + 20, y: by, w: 108, h: 24 };
        let b1 = Rect { x: body.x + 136, y: by, w: 108, h: 24 };
        let b2 = Rect { x: body.x + 252, y: by, w: 120, h: 24 };
        let d0 = Rect { x: body.x + 20, y: by + 84, w: 112, h: 20 };
        let d1 = Rect { x: body.x + 140, y: by + 84, w: 112, h: 20 };
        let d2 = Rect { x: body.x + 260, y: by + 84, w: 104, h: 20 };
        let theme_pill = Rect { x: body.x + 20, y: by + 56, w: 224, h: 22 };
        if b0.contains(cx, cy) {
            ff.navigate(win_slot, b"http://example.com/", false, volume, net_sock_cap);
        } else if b1.contains(cx, cy) {
            ff.navigate(win_slot, b"http://neverssl.com/", false, volume, net_sock_cap);
        } else if b2.contains(cx, cy) {
            ff.navigate(win_slot, b"abanto://docs", false, volume, net_sock_cap);
        } else if theme_pill.contains(cx, cy) {
            ff.theme_idx = (ff.theme_idx + 1) % (FF_THEMES.len() as u8);
            let mut sf = LineFmt::new();
            sf.push_str("Theme: ");
            sf.push_bytes(ff.theme().name);
            win_mut(win_slot).set_status(sf.as_bytes());
        } else if d0.contains(cx, cy) {
            ff.navigate(win_slot, b"http://example.com/release.txt", false, volume, net_sock_cap);
        } else if d1.contains(cx, cy) {
            ff.navigate(win_slot, b"http://example.com/config.json", false, volume, net_sock_cap);
        } else if d2.contains(cx, cy) {
            ff.navigate(win_slot, b"abanto://docs/notes.xml", false, volume, net_sock_cap);
        }
    } else {
        // Clickable <a href="..."> links inside rendered live HTML
        let mut base = [0u8; FF_MAX_URL];
        let bl = ff.tabs[ff.active_tab].url_len as usize;
        base[..bl].copy_from_slice(&ff.tabs[ff.active_tab].url[..bl]);
        let mut target = [0u8; FF_MAX_URL];
        let tlen = hit_test_html_link(cx, cy, &base[..bl], &mut target);
        if tlen > 0 {
            ff.navigate(win_slot, &target[..tlen], false, volume, net_sock_cap);
            return;
        }
    }
    ff.url_focused = false;
    ff.downloads.dir_focused = false;
}

pub fn render_madify_firefox_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
    let ff = ff_ref();
    let th = ff.theme();
    let force_dark = ff.darken && th.is_light;
    let bg = if force_dark { 0xFF0B_0F19 } else { th.bg };
    let surf = if force_dark { 0xFF11_1827 } else { th.surface };
    let bar = if force_dark { 0xFF07_0A12 } else { th.bar };
    let fg = if force_dark { 0xFFF8_FAFC } else { th.text };
    let muted = if force_dark { 0xFF94_A3B8 } else { th.muted };

    canvas.panel(body.x, body.y, body.w, body.h, bar, th.border, 0, 6, 250);

    // 1. Tab strip: [BrowserTab; 4], [+], [E], [X]
    let tab_y = body.y + 4;
    let avail_w = (body.w - 70).max(160);
    let mut active_indices = [0usize; FF_MAX_TABS];
    let mut ac = 0usize;
    for i in 0..FF_MAX_TABS {
        if ff.tabs[i].active {
            active_indices[ac] = i;
            ac += 1;
        }
    }
    let tw = (avail_w / (ac.max(1) as i32)).clamp(62, 128);
    for k in 0..ac {
        let idx = active_indices[k];
        let tab = &ff.tabs[idx];
        let is_cur = idx == ff.active_tab;
        let tx = body.x + 6 + (k as i32) * (tw + 3);
        let tbg = if tab.ember {
            if is_cur { 0xFF9A_3412 } else { 0xFF43_1407 }
        } else if is_cur {
            surf
        } else {
            bg
        };
        let tbdr = if tab.ember {
            0xFFFB_BF24
        } else if is_cur {
            th.accent
        } else {
            th.border
        };
        canvas.panel(tx, tab_y, tw, 22, tbg, tbdr, 0, 4, 245);
        let mut tlbl = LineFmt::new();
        if tab.ember {
            tlbl.push_str("* ");
            tlbl.push_u64(tab.ember_ttl as u64);
            tlbl.push_str("s ");
        } else if tab.sleeping {
            tlbl.push_str("z ");
        }
        tlbl.push_bytes(tab.title_bytes());
        canvas.text_fit(tx + 5, tab_y + 7, tw - 24, if is_cur { fg } else { muted }, 1, tlbl.as_bytes());
        canvas.text(tx + tw - 14, tab_y + 7, 0xFFF8_7171, 1, b"X");
    }
    canvas.panel(body.x + body.w - 58, tab_y, 24, 22, surf, th.border, 0, 4, 245);
    canvas.text(body.x + body.w - 50, tab_y + 7, fg, 1, b"+");
    canvas.panel(body.x + body.w - 30, tab_y, 24, 22, 0xFF9A_3412, 0xFFFB_BF24, 0, 4, 245);
    canvas.text(body.x + body.w - 22, tab_y + 7, 0xFFFE_F3C7, 1, b"E");

    // 2. Toolbar row 1: URL bar + Shield + SAVE + GO
    let row1_y = body.y + 30;
    let go_x = body.x + body.w - 38;
    let save_x = go_x - 46;
    let shield_x = save_x - 88;
    let url_w = (shield_x - (body.x + 12)).max(80);
    canvas.panel(
        body.x + 6,
        row1_y,
        url_w,
        22,
        bg,
        if ff.url_focused { th.accent } else { th.border },
        0,
        4,
        248,
    );
    let ubytes = &ff.url_input[..(ff.url_len as usize).min(FF_MAX_URL)];
    canvas.text_fit(body.x + 12, row1_y + 7, url_w - 14, fg, 1, ubytes);

    let mut sh = LineFmt::new();
    sh.push_str("SHLD:");
    sh.push_u64(ff.blocked_count as u64);
    sh.push_str(" BLK");
    canvas.panel(
        shield_x,
        row1_y,
        84,
        22,
        if ff.blocked_count > 0 { 0xFF7C_2D12 } else { 0xFF06_4E3B },
        if ff.blocked_count > 0 { 0xFFFB_923C } else { 0xFF34_D399 },
        0,
        4,
        242,
    );
    canvas.text_fit(shield_x + 5, row1_y + 7, 74, 0xFFF8_FAFC, 1, sh.as_bytes());
    canvas.panel(save_x, row1_y, 42, 22, 0xFF0C_4A6E, 0xFF38_BDF8, 0, 4, 244);
    canvas.text(save_x + 5, row1_y + 7, 0xFFE0_F2FE, 1, b"SAVE");
    canvas.panel(go_x, row1_y, 32, 22, th.accent, th.accent, 0, 4, 245);
    canvas.text(go_x + 9, row1_y + 7, 0xFF0F_172A, 1, b"GO");

    // 3. Toolbar row 2: Fire Meter + DNS pill + DARKEN + Theme + Find + [DL]
    let row2_y = body.y + 56;
    let kib = ff.arena_kib();
    canvas.panel(body.x + 6, row2_y, 94, 20, bg, 0xFFFB_923C, 0, 4, 245);
    let meter_w = ((kib.min(8) * 90) / 8).max(12) as i32;
    canvas.panel(body.x + 8, row2_y + 2, meter_w, 16, 0xFF9A_3412, 0xFFEA_580C, 0, 3, 210);
    let mut fm = LineFmt::new();
    fm.push_str("FIRE:");
    fm.push_u64(kib as u64);
    fm.push_str("K");
    canvas.text_fit(body.x + 12, row2_y + 6, 82, 0xFFFE_F3C7, 1, fm.as_bytes());

    canvas.panel(body.x + 104, row2_y, 56, 20, 0xFF0C_4A6E, 0xFF38_BDF8, 0, 4, 242);
    canvas.text_fit(body.x + 108, row2_y + 6, 48, 0xFFE0_F2FE, 1, ff.dns.short_label());

    canvas.panel(
        body.x + 164,
        row2_y,
        52,
        20,
        if ff.darken { th.accent } else { surf },
        th.border,
        0,
        4,
        242,
    );
    canvas.text_fit(body.x + 168, row2_y + 6, 44, if ff.darken { 0xFF0F_172A } else { fg }, 1, b"DARK");

    canvas.panel(body.x + 220, row2_y, 78, 20, surf, th.accent, 0, 4, 242);
    canvas.text_fit(body.x + 225, row2_y + 6, 68, fg, 1, th.name);

    canvas.panel(
        body.x + 302,
        row2_y,
        42,
        20,
        if ff.find_open { th.accent } else { surf },
        th.border,
        0,
        4,
        242,
    );
    canvas.text(body.x + 307, row2_y + 6, if ff.find_open { 0xFF0F_172A } else { fg }, 1, b"FIND");

    let dl_cnt = ff.downloads.active_dl_count();
    let dl_used = ff.downloads.used_count();
    let mut dl_lbl = LineFmt::new();
    dl_lbl.push_str("[DL]");
    if dl_cnt > 0 || dl_used > 0 {
        dl_lbl.push_u64(dl_used as u64);
    }
    canvas.panel(
        body.x + 348,
        row2_y,
        58,
        20,
        if ff.downloads.open || dl_cnt > 0 { 0xFF06_5F46 } else { surf },
        if ff.downloads.open || dl_cnt > 0 { 0xFF34_D399 } else { th.border },
        0,
        4,
        242,
    );
    canvas.text_fit(
        body.x + 354,
        row2_y + 6,
        48,
        if ff.downloads.open || dl_cnt > 0 { 0xFFEC_FDF5 } else { fg },
        1,
        dl_lbl.as_bytes(),
    );

    if body.w >= 472 {
        canvas.text_fit(body.x + 412, row2_y + 6, (body.w - 418).max(40), muted, 1, b"DoT:853");
    }

    // 4. Optional Ctrl+F Find Bar
    let page_y = if ff.find_open {
        let fy = body.y + 80;
        canvas.panel(body.x + 6, fy, body.w - 12, 20, bg, th.accent, 0, 4, 248);
        let mut fl = LineFmt::new();
        fl.push_str("FIND: ");
        fl.push_bytes(&ff.find_query[..(ff.find_len as usize).min(FF_MAX_FIND)]);
        fl.push_str("  (");
        fl.push_u64(ff.find_match_count() as u64);
        fl.push_str(" hit)");
        canvas.text_fit(body.x + 12, fy + 6, body.w - 46, fg, 1, fl.as_bytes());
        canvas.text(body.x + body.w - 22, fy + 6, 0xFFF8_7171, 1, b"X");
        body.y + 104
    } else {
        body.y + 82
    };

    // 5. Content pane (ONLY active non-sleeping tab renders!)
    let page_h = (body.y + body.h - page_y - 20).max(70);
    let active_tab = &ff.tabs[ff.active_tab];
    canvas.panel(body.x + 6, page_y, body.w - 12, page_h, bg, th.border, 0, 6, 250);

    if active_tab.active && !active_tab.sleeping {
        if active_tab.is_home {
            canvas.text(body.x + 20, page_y + 14, th.accent, 2, b"LIVING CRATER");
            canvas.text_fit(
                body.x + 20,
                page_y + 38,
                body.w - 40,
                muted,
                1,
                b"Zero-Heap Privacy Browser | Ember + Shield + DoT DNS",
            );
            canvas.text_fit(
                body.x + 20,
                page_y + 54,
                body.w - 40,
                fg,
                1,
                b"Quick Bookmarks (click to open):",
            );
            let by = page_y + 72;
            canvas.panel(body.x + 20, by, 108, 24, surf, th.accent, 0, 5, 245);
            canvas.text(body.x + 30, by + 8, fg, 1, b"example.com");
            canvas.panel(body.x + 136, by, 108, 24, surf, th.accent, 0, 5, 245);
            canvas.text(body.x + 144, by + 8, fg, 1, b"neverssl.com");
            canvas.panel(body.x + 252, by, 120, 24, surf, th.accent, 0, 5, 245);
            canvas.text(body.x + 264, by + 8, fg, 1, b"abanto://docs");

            let (act_cnt, slp_cnt) = ff.tab_counts();
            let mut stats = LineFmt::new();
            stats.push_str("Fire Meter: ");
            stats.push_u64(kib as u64);
            stats.push_str(" KiB | Tabs: ");
            stats.push_u64(act_cnt as u64);
            stats.push_str(" (");
            stats.push_u64(slp_cnt as u64);
            stats.push_str(" sleeping) | Shield: ");
            stats.push_u64(ff.blocked_count as u64);
            canvas.text_fit(body.x + 20, by + 34, body.w - 40, 0xFF34_D399, 1, stats.as_bytes());

            let mut tp = LineFmt::new();
            tp.push_str("Theme: ");
            tp.push_bytes(th.name);
            tp.push_str(" (");
            tp.push_u64((ff.theme_idx as u64) + 1);
            tp.push_str("/12) - Cycle");
            canvas.panel(body.x + 20, by + 56, 224, 22, surf, th.border, 0, 5, 245);
            let tw_px = measure_text_px(tp.as_bytes(), 1);
            canvas.text_fit(
                body.x + 20 + ((224 - tw_px) / 2).max(6),
                by + 63,
                210,
                fg,
                1,
                tp.as_bytes(),
            );
            canvas.panel(body.x + 20, by + 84, 112, 20, 0xFF0C_4A6E, 0xFF38_BDF8, 0, 4, 244);
            canvas.text(body.x + 28, by + 90, 0xFFE0_F2FE, 1, b"release.txt");
            canvas.panel(body.x + 140, by + 84, 112, 20, 0xFF0C_4A6E, 0xFF38_BDF8, 0, 4, 244);
            canvas.text(body.x + 148, by + 90, 0xFFE0_F2FE, 1, b"config.json");
            canvas.panel(body.x + 260, by + 84, 104, 20, 0xFF0C_4A6E, 0xFF38_BDF8, 0, 4, 244);
            canvas.text(body.x + 268, by + 90, 0xFFE0_F2FE, 1, b"notes.xml");
        } else {
            let fq = &ff.find_query[..(ff.find_len as usize).min(FF_MAX_FIND)];
            let view = Rect {
                x: body.x + 8,
                y: page_y + 2,
                w: (body.w - 16).max(120),
                h: (page_h - 4).max(60),
            };
            let (ch, _) = render_streaming_html(
                Some(canvas),
                &active_tab.page_buf[..(active_tab.page_len as usize).min(FF_MAX_PAGE_BUF)],
                view,
                active_tab.scroll_y,
                th.accent,
                fg,
                muted,
                active_tab.is_error || active_tab.blocked,
                ff.find_open,
                fq,
            );
            unsafe {
                let st = &mut *core::ptr::addr_of_mut!(FF_STATE);
                st.tabs[st.active_tab].content_h = ch;
            }
        }
    }

    if ff.downloads.open {
        render_downloads_drawer(canvas, ff, th, body, page_y, page_h, bg, surf, fg, muted);
    }

    composite_aep_surface_badge(canvas, win, body, personalize_ref().theme.accent);
    canvas.text_fit(body.x + 10, body.y + body.h - 15, body.w - 20, th.accent, 1, win.status_bytes());
}
