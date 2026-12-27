//! Madify-Inspired Zero-Heap Browser Core (`firefox.aep` — `#![no_std]`, Zero-POSIX)
//!
//! Static arena architecture with zero dynamic allocation (`no alloc`, `no Box`, `no Vec`,
//! `no String`):
//! - `[BrowserTab; MAX_TABS]` (`MAX_TABS = 4`) with inactive Tab Sleep & self-closing Ember tabs
//! - Volatile `fill(0)` memory sanitization on Ember close / TTL expiry
//! - Static ROM ad/tracker blocklist enforced BEFORE `NetSocketRequest` dispatch to `netstack.adm`
//! - Encrypted DNS-over-TLS (DoT) provider switcher (`Cloudflare`, `Quad9`, `Google`, `AdGuard`)
//! - 12 built-in visual themes + `DARKEN` reader contrast override
//! - `Ctrl+F` in-page search match counter & `Ctrl+Enter` (`www.<name>.com`) URL autocomplete

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::net_socket::{NetIpAddr, NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::sys_gpu_submit;

use crate::downloads::{build_download_request, DownloadManager};

pub const MAX_TABS: usize = 4;
pub const MAX_URL_LEN: usize = 96;
pub const MAX_TITLE_LEN: usize = 24;
pub const MAX_HISTORY: usize = 4;
pub const MAX_HISTORY_LEN: usize = 64;
pub const MAX_PAGE_BUF: usize = 1024;
pub const MAX_PAGE_LINES: usize = 8;
pub const MAX_PAGE_LINE_LEN: usize = 72;
pub const MAX_FIND_LEN: usize = 24;
pub const EMBER_TTL_TICKS: u32 = 120;

/// Static ROM ad & tracker blocklist enforced prior to dispatching `NetSocketRequest`.
pub const AD_BLOCKLIST: [&[u8]; 5] = [
    b"doubleclick.net",
    b"googlesyndication.com",
    b"google-analytics.com",
    b"adservice.",
    b"tracker.",
];

/// Encrypted DNS-over-TLS (DoT) upstream providers.
#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub enum DnsProvider {
    Cloudflare = 0,
    Quad9 = 1,
    Google = 2,
    AdGuard = 3,
}

impl DnsProvider {
    #[inline]
    pub fn next(self) -> Self {
        match self {
            DnsProvider::Cloudflare => DnsProvider::Quad9,
            DnsProvider::Quad9 => DnsProvider::Google,
            DnsProvider::Google => DnsProvider::AdGuard,
            DnsProvider::AdGuard => DnsProvider::Cloudflare,
        }
    }

    #[inline]
    pub fn label(self) -> &'static [u8] {
        match self {
            DnsProvider::Cloudflare => b"Cloudflare",
            DnsProvider::Quad9 => b"Quad9",
            DnsProvider::Google => b"Google",
            DnsProvider::AdGuard => b"AdGuard",
        }
    }

    #[inline]
    pub fn ipv4(self) -> [u8; 4] {
        match self {
            DnsProvider::Cloudflare => [1, 1, 1, 1],
            DnsProvider::Quad9 => [9, 9, 9, 9],
            DnsProvider::Google => [8, 8, 8, 8],
            DnsProvider::AdGuard => [94, 140, 14, 14],
        }
    }

    #[inline]
    pub fn dot_host(self) -> &'static [u8] {
        match self {
            DnsProvider::Cloudflare => b"one.one.one.one",
            DnsProvider::Quad9 => b"dns.quad9.net",
            DnsProvider::Google => b"dns.google",
            DnsProvider::AdGuard => b"dns.adguard-dns.com",
        }
    }
}

/// 12 built-in zero-heap color themes.
#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub enum ThemeId {
    Dark = 0,
    Amoled = 1,
    Ocean = 2,
    Light = 3,
    Neon = 4,
    Dracula = 5,
    Nord = 6,
    Catppuccin = 7,
    Emerald = 8,
    Sunset = 9,
    Gruvbox = 10,
    Rose = 11,
}

#[derive(Copy, Clone)]
pub struct ThemePalette {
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

pub const THEMES: [ThemePalette; 12] = [
    ThemePalette { name: b"Dark",       bg: 0xFF0F_172A, surface: 0xFF16_2033, bar: 0xFF0B_1220, border: 0xFF33_4155, accent: 0xFFFB_923C, text: 0xFFF1_F5F9, muted: 0xFF94_A3B8, is_light: false },
    ThemePalette { name: b"AMOLED",     bg: 0xFF00_0000, surface: 0xFF09_090B, bar: 0xFF00_0000, border: 0xFF27_272A, accent: 0xFFF9_7316, text: 0xFFFA_FAFA, muted: 0xFFA1_A1AA, is_light: false },
    ThemePalette { name: b"Ocean",      bg: 0xFF08_2032, surface: 0xFF0E_2E47, bar: 0xFF06_1826, border: 0xFF1E_5174, accent: 0xFF38_BDF8, text: 0xFFE0_F2FE, muted: 0xFF7D_D3FC, is_light: false },
    ThemePalette { name: b"Light",      bg: 0xFFF1_F5F9, surface: 0xFFFF_FFFF, bar: 0xFFE2_E8F0, border: 0xFF94_A3B8, accent: 0xFFEA_580C, text: 0xFF0F_172A, muted: 0xFF47_5569, is_light: true  },
    ThemePalette { name: b"Neon",       bg: 0xFF14_0726, surface: 0xFF1E_0B38, bar: 0xFF0D_041A, border: 0xFFA8_55F7, accent: 0xFF22_D3EE, text: 0xFFFDF4FF,  muted: 0xFFF0_ABFC, is_light: false },
    ThemePalette { name: b"Dracula",    bg: 0xFF28_2A36, surface: 0xFF34_3746, bar: 0xFF1E_1F29, border: 0xFF62_72A4, accent: 0xFFBD_93F9, text: 0xFFF8_F8F2, muted: 0xFF8B_E9FD, is_light: false },
    ThemePalette { name: b"Nord",       bg: 0xFF2E_3440, surface: 0xFF3B_4252, bar: 0xFF24_2933, border: 0xFF4C_566A, accent: 0xFF88_C0D0, text: 0xFFEC_EFF4, muted: 0xFFD8_DEE9, is_light: false },
    ThemePalette { name: b"Catppuccin", bg: 0xFF1E_1E2E, surface: 0xFF31_3244, bar: 0xFF18_1825, border: 0xFF58_5B70, accent: 0xFFCB_A6F7, text: 0xFFCD_D6F4, muted: 0xFFA6_ADC8, is_light: false },
    ThemePalette { name: b"Emerald",    bg: 0xFF05_2E22, surface: 0xFF06_4E3B, bar: 0xFF02_1F17, border: 0xFF10_B981, accent: 0xFF34_D399, text: 0xFFEC_FDF5, muted: 0xFF6E_E7B7, is_light: false },
    ThemePalette { name: b"Sunset",     bg: 0xFF2B_131E, surface: 0xFF3F_1B2B, bar: 0xFF1D_0C14, border: 0xFFFB_7185, accent: 0xFFFB_BF24, text: 0xFFFF_F1F2, muted: 0xFFFDA4AF,  is_light: false },
    ThemePalette { name: b"Gruvbox",    bg: 0xFF28_2828, surface: 0xFF3C_3836, bar: 0xFF1D_2021, border: 0xFF66_5C54, accent: 0xFFFE_8019, text: 0xFFEB_DBB2, muted: 0xFFA8_9984, is_light: false },
    ThemePalette { name: b"Rose",       bg: 0xFF2A_0E1A, surface: 0xFF3D_1526, bar: 0xFF1B_0810, border: 0xFFBE_185D, accent: 0xFFF4_72B6, text: 0xFFFDF2F8,  muted: 0xFFF9_A8D4, is_light: false },
];

impl ThemeId {
    #[inline]
    pub fn next(self) -> Self {
        let idx = (self as u8 + 1) % (THEMES.len() as u8);
        match idx {
            0 => ThemeId::Dark,
            1 => ThemeId::Amoled,
            2 => ThemeId::Ocean,
            3 => ThemeId::Light,
            4 => ThemeId::Neon,
            5 => ThemeId::Dracula,
            6 => ThemeId::Nord,
            7 => ThemeId::Catppuccin,
            8 => ThemeId::Emerald,
            9 => ThemeId::Sunset,
            10 => ThemeId::Gruvbox,
            _ => ThemeId::Rose,
        }
    }

    #[inline]
    pub fn palette(self) -> &'static ThemePalette {
        &THEMES[(self as usize).min(THEMES.len() - 1)]
    }
}

/// Zero-heap case-insensitive ASCII substring search.
pub fn find_ascii_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        let mut j = 0;
        let mut ok = true;
        while j < needle.len() {
            if hay[i + j].to_ascii_lowercase() != needle[j].to_ascii_lowercase() {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Checks whether a URL or host matches the static ROM ad/tracker blocklist.
pub fn is_blocked_url(url: &[u8]) -> Option<&'static [u8]> {
    for &pat in &AD_BLOCKLIST {
        if find_ascii_ci(url, pat).is_some() {
            return Some(pat);
        }
    }
    None
}

/// Expands bare names (`"google"`) into `"https://www.google.com/"` for `Ctrl+Enter`.
pub fn autocomplete_ctrl_enter(raw: &[u8], out: &mut [u8; MAX_URL_LEN]) -> usize {
    if raw.is_empty() {
        return 0;
    }
    if find_ascii_ci(raw, b"://").is_some() || raw.iter().any(|&b| b == b'.') {
        let prefix = if find_ascii_ci(raw, b"://").is_some() {
            b"".as_slice()
        } else {
            b"https://".as_slice()
        };
        let mut pos = 0usize;
        let pn = prefix.len().min(out.len());
        out[..pn].copy_from_slice(&prefix[..pn]);
        pos += pn;
        let rn = raw.len().min(out.len() - pos);
        out[pos..pos + rn].copy_from_slice(&raw[..rn]);
        pos += rn;
        return pos;
    }
    let p = b"https://www.";
    let s = b".com/";
    let mut pos = 0usize;
    let pn = p.len().min(out.len());
    out[..pn].copy_from_slice(&p[..pn]);
    pos += pn;
    let rn = raw.len().min(out.len().saturating_sub(pos + s.len()));
    out[pos..pos + rn].copy_from_slice(&raw[..rn]);
    pos += rn;
    let sn = s.len().min(out.len() - pos);
    out[pos..pos + sn].copy_from_slice(&s[..sn]);
    pos += sn;
    pos
}

/// Writes zeros with volatile stores so Ember private data sanitization cannot be elided.
#[inline]
fn volatile_zero_slice(buf: &mut [u8]) {
    buf.fill(0);
    let mut i = 0usize;
    while i < buf.len() {
        unsafe {
            core::ptr::write_volatile(buf.as_mut_ptr().add(i), 0);
        }
        i += 1;
    }
}

#[derive(Copy, Clone)]
pub struct BrowserTab {
    pub active: bool,
    pub ember: bool,
    pub sleeping: bool,
    pub ember_ttl: u32,
    pub url: [u8; MAX_URL_LEN],
    pub url_len: u8,
    pub title: [u8; MAX_TITLE_LEN],
    pub title_len: u8,
    pub history: [[u8; MAX_HISTORY_LEN]; MAX_HISTORY],
    pub history_len: [u8; MAX_HISTORY],
    pub history_count: u8,
    pub page_buf: [u8; MAX_PAGE_BUF],
    pub page_len: u16,
    pub lines: [[u8; MAX_PAGE_LINE_LEN]; MAX_PAGE_LINES],
    pub line_lens: [u8; MAX_PAGE_LINES],
    pub line_count: u8,
}

impl BrowserTab {
    pub const EMPTY: Self = Self {
        active: false,
        ember: false,
        sleeping: false,
        ember_ttl: 0,
        url: [0; MAX_URL_LEN],
        url_len: 0,
        title: [0; MAX_TITLE_LEN],
        title_len: 0,
        history: [[0; MAX_HISTORY_LEN]; MAX_HISTORY],
        history_len: [0; MAX_HISTORY],
        history_count: 0,
        page_buf: [0; MAX_PAGE_BUF],
        page_len: 0,
        lines: [[0; MAX_PAGE_LINE_LEN]; MAX_PAGE_LINES],
        line_lens: [0; MAX_PAGE_LINES],
        line_count: 0,
    };

    #[inline]
    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..(self.url_len as usize).min(MAX_URL_LEN)]
    }

    #[inline]
    pub fn title_bytes(&self) -> &[u8] {
        &self.title[..(self.title_len as usize).min(MAX_TITLE_LEN)]
    }

    pub fn set_url(&mut self, u: &[u8]) {
        self.url.fill(0);
        let n = u.len().min(MAX_URL_LEN);
        self.url[..n].copy_from_slice(&u[..n]);
        self.url_len = n as u8;
    }

    pub fn set_title(&mut self, t: &[u8]) {
        self.title.fill(0);
        let n = t.len().min(MAX_TITLE_LEN);
        self.title[..n].copy_from_slice(&t[..n]);
        self.title_len = n as u8;
    }

    pub fn push_history(&mut self, u: &[u8]) {
        let idx = (self.history_count as usize).min(MAX_HISTORY - 1);
        if (self.history_count as usize) >= MAX_HISTORY {
            let mut k = 0;
            while k + 1 < MAX_HISTORY {
                self.history[k] = self.history[k + 1];
                self.history_len[k] = self.history_len[k + 1];
                k += 1;
            }
        } else {
            self.history_count += 1;
        }
        self.history[idx].fill(0);
        let n = u.len().min(MAX_HISTORY_LEN);
        self.history[idx][..n].copy_from_slice(&u[..n]);
        self.history_len[idx] = n as u8;
    }

    pub fn set_page_text(&mut self, body: &[u8]) {
        self.page_buf.fill(0);
        let n = body.len().min(MAX_PAGE_BUF);
        self.page_buf[..n].copy_from_slice(&body[..n]);
        self.page_len = n as u16;
        self.line_count = 0;
        let mut start = 0usize;
        while start < n && (self.line_count as usize) < MAX_PAGE_LINES {
            let mut end = start;
            while end < n && body[end] != b'\n' && (end - start) < MAX_PAGE_LINE_LEN {
                end += 1;
            }
            let li = self.line_count as usize;
            self.lines[li].fill(0);
            let len = end - start;
            self.lines[li][..len].copy_from_slice(&body[start..end]);
            self.line_lens[li] = len as u8;
            self.line_count += 1;
            start = if end < n && body[end] == b'\n' { end + 1 } else { end };
        }
    }

    /// Immediately zero-fills URL, title, history, and page buffers (Ember privacy wipe).
    pub fn zero_wipe(&mut self) {
        volatile_zero_slice(&mut self.url);
        volatile_zero_slice(&mut self.title);
        for h in self.history.iter_mut() {
            volatile_zero_slice(h);
        }
        self.history_len.fill(0);
        volatile_zero_slice(&mut self.page_buf);
        for ln in self.lines.iter_mut() {
            volatile_zero_slice(ln);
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
    }

    #[inline]
    pub fn active_bytes(&self) -> usize {
        if !self.active || self.sleeping {
            0
        } else {
            (self.url_len as usize)
                + (self.title_len as usize)
                + (self.page_len as usize)
                + 256
        }
    }
}

pub struct MadifyBrowser {
    pub tabs: [BrowserTab; MAX_TABS],
    pub active_tab: usize,
    pub blocked_count: u32,
    pub dns: DnsProvider,
    pub theme: ThemeId,
    pub darken: bool,
    pub find_open: bool,
    pub find_query: [u8; MAX_FIND_LEN],
    pub find_len: u8,
    pub find_matches: u16,
    pub url_input: [u8; MAX_URL_LEN],
    pub url_len: u8,
    pub downloads: DownloadManager,
}

impl MadifyBrowser {
    pub const fn new() -> Self {
        Self {
            tabs: [BrowserTab::EMPTY; MAX_TABS],
            active_tab: 0,
            blocked_count: 0,
            dns: DnsProvider::Cloudflare,
            theme: ThemeId::Dark,
            darken: false,
            find_open: false,
            find_query: [0; MAX_FIND_LEN],
            find_len: 0,
            find_matches: 0,
            url_input: [0; MAX_URL_LEN],
            url_len: 0,
            downloads: DownloadManager::new(),
        }
    }

    pub fn init_home(&mut self) {
        self.tabs[0] = BrowserTab::EMPTY;
        self.active_tab = 0;
        self.downloads.init_defaults();
        self.load_home_into_slot(0, false);
    }

    fn load_home_into_slot(&mut self, slot: usize, ember: bool) {
        let t = &mut self.tabs[slot];
        *t = BrowserTab::EMPTY;
        t.active = true;
        t.ember = ember;
        t.sleeping = false;
        t.ember_ttl = if ember { EMBER_TTL_TICKS } else { 0 };
        t.set_url(b"abanto://home");
        t.set_title(if ember { b"Ember Private" } else { b"Crater Home" });
        t.set_page_text(
            b"LIVING CRATER HOME - Zero-Heap Privacy Browser\nBookmarks: example.com | google.com | abanto://docs\nShield: Blocks trackers before netstack.adm\nDoT DNS: Cloudflare / Quad9 / Google / AdGuard",
        );
        self.url_input.fill(0);
        let h = b"abanto://home";
        self.url_input[..h.len()].copy_from_slice(h);
        self.url_len = h.len() as u8;
    }

    pub fn new_tab(&mut self, ember: bool) -> Option<usize> {
        let target = (0..MAX_TABS).find(|&i| !self.tabs[i].active)?;
        for t in self.tabs.iter_mut() {
            if t.active {
                t.sleeping = true;
            }
        }
        self.active_tab = target;
        self.load_home_into_slot(target, ember);
        Some(target)
    }

    pub fn switch_tab(&mut self, idx: usize) {
        if idx >= MAX_TABS || !self.tabs[idx].active {
            return;
        }
        for i in 0..MAX_TABS {
            if self.tabs[i].active {
                self.tabs[i].sleeping = i != idx;
            }
        }
        self.active_tab = idx;
    }

    pub fn close_tab(&mut self, idx: usize) {
        if idx >= MAX_TABS || !self.tabs[idx].active {
            return;
        }
        self.tabs[idx].zero_wipe();
        if let Some(next_idx) = (0..MAX_TABS).find(|&i| self.tabs[i].active) {
            self.switch_tab(next_idx);
        } else {
            self.init_home();
        }
    }

    /// Ticks Ember private tab countdown timers and immediately zero-wipes expired tabs.
    pub fn tick_ember_1hz(&mut self) -> bool {
        let mut changed = false;
        for i in 0..MAX_TABS {
            if self.tabs[i].active && self.tabs[i].ember {
                if self.tabs[i].ember_ttl > 0 {
                    self.tabs[i].ember_ttl -= 1;
                    changed = true;
                }
                if self.tabs[i].ember_ttl == 0 {
                    self.close_tab(i);
                    changed = true;
                }
            }
        }
        changed
    }

    /// Live Fire Meter reading of active static arena memory usage in bytes.
    pub fn arena_used_bytes(&self) -> usize {
        let mut total = core::mem::size_of::<DnsProvider>()
            + core::mem::size_of::<ThemeId>()
            + 128
            + self.downloads.arena_used_bytes();
        for t in &self.tabs {
            total += t.active_bytes();
        }
        total
    }

    #[inline]
    pub fn arena_usage_kib(&self) -> u32 {
        ((self.arena_used_bytes() + 1023) / 1024) as u32
    }

    /// Cycles the encrypted DoT DNS provider and builds a `NetSocketRequest` for `netstack.adm`.
    pub fn cycle_dns(&mut self) -> NetSocketRequest {
        self.dns = self.dns.next();
        self.build_dot_config_request()
    }

    pub fn build_dot_config_request(&self) -> NetSocketRequest {
        let mut req = NetSocketRequest::new(NetSocketOp::DnsResolve);
        req.proto = NetProto::DoH as u8;
        req.tls_version = 13;
        req.port = 853;
        req.dns_ipv4 = self.dns.ipv4();
        req.peer_ip = NetIpAddr::v4(
            req.dns_ipv4[0],
            req.dns_ipv4[1],
            req.dns_ipv4[2],
            req.dns_ipv4[3],
        );
        req.set_host(self.dns.dot_host());
        req
    }

    /// Filters a URL against the static ROM blocklist BEFORE returning a `NetSocketRequest`.
    pub fn prepare_fetch(&mut self, raw_url: &[u8]) -> Result<NetSocketRequest, &'static [u8]> {
        if let Some(pat) = is_blocked_url(raw_url) {
            self.blocked_count = self.blocked_count.saturating_add(1);
            let tab = &mut self.tabs[self.active_tab];
            tab.set_url(raw_url);
            tab.set_title(b"Shield Blocked");
            tab.set_page_text(b"BLOCKED BY PRIVACY SHIELD\nMatched static ROM tracker/ad blocklist.\nRequest dropped before netstack.adm.");
            return Err(pat);
        }
        let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
        req.proto = NetProto::Tls13 as u8;
        req.tls_version = 13;
        req.alpn_proto = 2;
        req.port = 443;
        req.dns_ipv4 = self.dns.ipv4();
        req.set_host(raw_url);
        req.set_path(b"/");
        Ok(req)
    }

    /// Blocks tracker URLs before enqueuing a download and building a `NetSocketRequest`.
    pub fn start_download(
        &mut self,
        raw_url: &[u8],
        estimated_bytes: u32,
    ) -> Result<(usize, NetSocketRequest), &'static [u8]> {
        if let Some(pat) = is_blocked_url(raw_url) {
            self.blocked_count = self.blocked_count.saturating_add(1);
            return Err(pat);
        }
        let slot = self
            .downloads
            .enqueue(raw_url, estimated_bytes)
            .ok_or(b"Download queue full (6/6)".as_slice())?;
        let req = build_download_request(raw_url, self.dns.ipv4());
        Ok((slot, req))
    }

    pub fn cycle_theme(&mut self) -> ThemeId {
        self.theme = self.theme.next();
        self.theme
    }

    pub fn toggle_darken(&mut self) {
        self.darken = !self.darken;
    }

    pub fn recompute_find_matches(&mut self) {
        let q = &self.find_query[..(self.find_len as usize).min(MAX_FIND_LEN)];
        if q.is_empty() {
            self.find_matches = 0;
            return;
        }
        let tab = &self.tabs[self.active_tab];
        let mut count = 0u16;
        let lc = (tab.line_count as usize).min(MAX_PAGE_LINES);
        for i in 0..lc {
            let ln = &tab.lines[i][..(tab.line_lens[i] as usize).min(MAX_PAGE_LINE_LEN)];
            if find_ascii_ci(ln, q).is_some() {
                count = count.saturating_add(1);
            }
        }
        self.find_matches = count;
    }

    /// Renders ONLY the active non-sleeping tab to `AsutraCommandRing` / `SurfaceGrant`.
    pub fn render_active_to_ring(
        &self,
        ring: &AsutraCommandRing,
        ring_cap_handle: u64,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        appdata_ready: bool,
    ) {
        let pal = self.theme.palette();
        let bg = if self.darken && pal.is_light { 0xFF0B_0F19 } else { pal.bg };
        let fg = if self.darken && pal.is_light { 0xFFF8_FAFC } else { pal.text };
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            x, y, w, h, bg, pal.accent, 0, 12, 244,
        ));
        let tab = &self.tabs[self.active_tab];
        if tab.active && !tab.sleeping {
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                x + 14,
                y + 12,
                pal.accent,
                1,
                if tab.ember {
                    b"firefox.aep [EMBER PRIVATE] | Tab Sleep Active"
                } else {
                    b"firefox.aep [Madify Zero-Heap] | Living Crater"
                },
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                x + 14,
                y + 34,
                fg,
                1,
                tab.url_bytes(),
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                x + 14,
                y + 56,
                pal.muted,
                1,
                if appdata_ready {
                    b"AppData: abanto://users/appdata/firefox/ | ZERO HW Caps"
                } else {
                    b"Zero-HW Sandbox: AFS + NetClient + SurfaceGrant"
                },
            ));
        }
        let _ = sys_gpu_submit(ring_cap_handle);
        self.downloads
            .render_drawer_to_ring(ring, ring_cap_handle, x, y, w, pal.accent);
    }

    pub fn wipe_all_ember_tabs(&mut self) {
        for i in 0..MAX_TABS {
            if self.tabs[i].active && self.tabs[i].ember {
                self.tabs[i].zero_wipe();
            }
        }
    }
}
