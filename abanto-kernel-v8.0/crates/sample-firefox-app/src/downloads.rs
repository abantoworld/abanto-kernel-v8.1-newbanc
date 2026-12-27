//! Zero-Heap Built-in Download Manager (`firefox.aep` — `#![no_std]`, Zero-POSIX)
//!
//! Static 6-slot download queue with user-configurable `abanto://` save location:
//! - Default directory: `abanto://downloads/` (`save_dir: [u8; 64]`)
//! - Quick-select presets: `abanto://downloads/`, `abanto://users/appdata/firefox/`, `abanto://docs/`
//! - Auto-detects downloadable links (`.txt`, `.xml`, `.json`, `.html`, `.aep`, `.adm`, `.bin`)
//! - Tracks `file_name: [u8; 32]`, `save_dir: [u8; 64]`, `bytes_received: u32`, `total_bytes: u32`,
//!   and `DownloadState` (`Empty`, `Downloading`, `Paused`, `Completed`, `Failed`)
//! - Streams chunks via static arena buffers with zero heap allocation (`no alloc`, `no Box`,
//!   `no Vec`, `no String`, `no POSIX`).

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AbantoUri, AppContext};
use abanto_abi::net_socket::{NetProto, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::sys_gpu_submit;

pub const MAX_DOWNLOADS: usize = 6;
pub const MAX_FILE_NAME: usize = 32;
pub const MAX_SAVE_DIR: usize = 64;
pub const MAX_DL_URL: usize = 96;
pub const DL_CHUNK_BYTES: usize = 1024;

pub const DEFAULT_SAVE_DIR: &[u8] = b"abanto://downloads/";

pub const PRESET_SAVE_DIRS: [&[u8]; 3] = [
    b"abanto://downloads/",
    b"abanto://users/appdata/firefox/",
    b"abanto://docs/",
];

pub const DOWNLOAD_EXTENSIONS: [&[u8]; 7] = [
    b".txt", b".xml", b".json", b".html", b".aep", b".adm", b".bin",
];

#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub enum DownloadState {
    Empty = 0,
    Downloading = 1,
    Paused = 2,
    Completed = 3,
    Failed = 4,
}

impl DownloadState {
    #[inline]
    pub fn label(self) -> &'static [u8] {
        match self {
            DownloadState::Empty => b"IDLE",
            DownloadState::Downloading => b"DL",
            DownloadState::Paused => b"PAUSE",
            DownloadState::Completed => b"DONE",
            DownloadState::Failed => b"FAIL",
        }
    }
}

#[derive(Copy, Clone)]
pub struct DownloadEntry {
    pub file_name: [u8; MAX_FILE_NAME],
    pub file_name_len: u8,
    pub save_dir: [u8; MAX_SAVE_DIR],
    pub save_dir_len: u8,
    pub url: [u8; MAX_DL_URL],
    pub url_len: u8,
    pub bytes_received: u32,
    pub total_bytes: u32,
    pub state: DownloadState,
}

impl DownloadEntry {
    pub const EMPTY: Self = Self {
        file_name: [0; MAX_FILE_NAME],
        file_name_len: 0,
        save_dir: [0; MAX_SAVE_DIR],
        save_dir_len: 0,
        url: [0; MAX_DL_URL],
        url_len: 0,
        bytes_received: 0,
        total_bytes: 0,
        state: DownloadState::Empty,
    };

    #[inline]
    pub fn is_used(&self) -> bool {
        self.state != DownloadState::Empty
    }

    #[inline]
    pub fn file_name_bytes(&self) -> &[u8] {
        &self.file_name[..(self.file_name_len as usize).min(MAX_FILE_NAME)]
    }

    #[inline]
    pub fn save_dir_bytes(&self) -> &[u8] {
        &self.save_dir[..(self.save_dir_len as usize).min(MAX_SAVE_DIR)]
    }

    #[inline]
    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..(self.url_len as usize).min(MAX_DL_URL)]
    }

    #[inline]
    pub fn progress_pct(&self) -> u8 {
        if self.state == DownloadState::Completed {
            return 100;
        }
        if self.total_bytes == 0 {
            return 0;
        }
        let pct = ((self.bytes_received as u64) * 100) / (self.total_bytes as u64);
        pct.min(100) as u8
    }

    #[inline]
    pub fn format_full_uri(&self, out: &mut [u8; 96]) -> usize {
        out.fill(0);
        let dir = self.save_dir_bytes();
        let name = self.file_name_bytes();
        let mut pos = 0usize;
        let dn = dir.len().min(out.len());
        out[..dn].copy_from_slice(&dir[..dn]);
        pos += dn;
        if pos > 0 && out[pos - 1] != b'/' && pos < out.len() {
            out[pos] = b'/';
            pos += 1;
        }
        let nn = name.len().min(out.len().saturating_sub(pos));
        out[pos..pos + nn].copy_from_slice(&name[..nn]);
        pos += nn;
        pos
    }

    pub fn zero_wipe(&mut self) {
        self.file_name.fill(0);
        self.save_dir.fill(0);
        self.url.fill(0);
        self.file_name_len = 0;
        self.save_dir_len = 0;
        self.url_len = 0;
        self.bytes_received = 0;
        self.total_bytes = 0;
        self.state = DownloadState::Empty;
    }
}

fn strip_query_frag(url: &[u8]) -> &[u8] {
    let mut end = url.len();
    for (i, &b) in url.iter().enumerate() {
        if b == b'?' || b == b'#' {
            end = i;
            break;
        }
    }
    &url[..end]
}

fn ends_with_ascii_ci(hay: &[u8], suffix: &[u8]) -> bool {
    if suffix.len() > hay.len() {
        return false;
    }
    let off = hay.len() - suffix.len();
    let mut i = 0usize;
    while i < suffix.len() {
        if hay[off + i].to_ascii_lowercase() != suffix[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` if `url` points to a supported downloadable file extension.
pub fn is_downloadable_url(url: &[u8]) -> bool {
    let base = strip_query_frag(url);
    for &ext in &DOWNLOAD_EXTENSIONS {
        if ends_with_ascii_ci(base, ext) {
            return true;
        }
    }
    false
}

/// Extracts a safe `[u8; 32]` filename from a URL, falling back to `page.html`.
pub fn extract_file_name(url: &[u8], out: &mut [u8; MAX_FILE_NAME]) -> usize {
    out.fill(0);
    let mut base = strip_query_frag(url);
    while base.ends_with(b"/") {
        base = &base[..base.len() - 1];
    }
    let mut after_scheme = base;
    if let Some(pos) = crate::browser::find_ascii_ci(base, b"://") {
        after_scheme = &base[pos + 3..];
    }
    let candidate = if let Some(slash) = after_scheme.iter().rposition(|&b| b == b'/') {
        &after_scheme[slash + 1..]
    } else {
        after_scheme
    };
    let mut n = 0usize;
    for &b in candidate.iter() {
        if n >= MAX_FILE_NAME {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' {
            out[n] = b;
            n += 1;
        }
    }
    if n == 0 {
        let fb = b"page.html";
        out[..fb.len()].copy_from_slice(fb);
        return fb.len();
    }
    let has_dot = out[..n].iter().any(|&b| b == b'.');
    if !has_dot && n + 5 <= MAX_FILE_NAME {
        let ext = b".html";
        out[n..n + ext.len()].copy_from_slice(ext);
        n += ext.len();
    }
    n
}

/// Validates and normalizes an `abanto://` or `usb0://` directory URI with a trailing `/`.
pub fn normalize_save_dir(raw: &[u8], out: &mut [u8; MAX_SAVE_DIR]) -> Result<usize, &'static [u8]> {
    let mut start = 0usize;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &raw[start..end];
    if trimmed.is_empty() {
        return Err(b"Empty save directory");
    }
    let parsed = AbantoUri::parse(trimmed).map_err(|_| b"Invalid abanto:// URI".as_slice())?;
    let mut uri_buf = [0u8; 96];
    let norm = parsed.format_into(&mut uri_buf);
    let need_slash = !norm.ends_with(b"/");
    let total = norm.len() + if need_slash { 1 } else { 0 };
    if total > MAX_SAVE_DIR {
        return Err(b"Save directory exceeds 64 bytes");
    }
    out.fill(0);
    out[..norm.len()].copy_from_slice(norm);
    if need_slash {
        out[norm.len()] = b'/';
    }
    Ok(total)
}

/// Verifies directory URI validity (and AppData scope if targeting `users/appdata/`).
pub fn verify_dest_dir(
    ctx: &AppContext,
    save_dir: &[u8],
    out_norm: &mut [u8; MAX_SAVE_DIR],
) -> Result<usize, &'static [u8]> {
    let n = normalize_save_dir(save_dir, out_norm)?;
    let dir = &out_norm[..n];
    if crate::browser::find_ascii_ci(dir, b"users/appdata/").is_some()
        && ctx.authorize_appdata_uri(dir, true).is_err()
    {
        return Err(b"AppData sandbox denied target dir");
    }
    Ok(n)
}

/// Builds a streaming `NetSocketRequest` for `netstack.adm`.
pub fn build_download_request(url: &[u8], dns_ipv4: [u8; 4]) -> NetSocketRequest {
    let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
    let is_https = crate::browser::find_ascii_ci(url, b"https://").is_some();
    req.proto = if is_https {
        NetProto::Tls13 as u8
    } else {
        NetProto::Http1 as u8
    };
    req.tls_version = if is_https { 13 } else { 0 };
    req.alpn_proto = if is_https { 2 } else { 1 };
    req.port = if is_https { 443 } else { 80 };
    req.dns_ipv4 = dns_ipv4;

    let rest = if let Some(pos) = crate::browser::find_ascii_ci(url, b"://") {
        &url[pos + 3..]
    } else {
        url
    };
    let (host, path) = if let Some(slash) = rest.iter().position(|&b| b == b'/') {
        (&rest[..slash], &rest[slash..])
    } else {
        (rest, b"/".as_slice())
    };
    req.set_host(host);
    req.set_path(path);
    req
}

pub struct DownloadManager {
    pub drawer_open: bool,
    pub save_dir: [u8; MAX_SAVE_DIR],
    pub save_dir_len: u8,
    pub entries: [DownloadEntry; MAX_DOWNLOADS],
    pub chunk_buf: [u8; DL_CHUNK_BYTES],
    pub total_completed: u32,
}

impl DownloadManager {
    pub const fn new() -> Self {
        Self {
            drawer_open: false,
            save_dir: [0; MAX_SAVE_DIR],
            save_dir_len: 0,
            entries: [DownloadEntry::EMPTY; MAX_DOWNLOADS],
            chunk_buf: [0; DL_CHUNK_BYTES],
            total_completed: 0,
        }
    }

    pub fn init_defaults(&mut self) {
        self.save_dir.fill(0);
        let n = DEFAULT_SAVE_DIR.len().min(MAX_SAVE_DIR);
        self.save_dir[..n].copy_from_slice(&DEFAULT_SAVE_DIR[..n]);
        self.save_dir_len = n as u8;
    }

    #[inline]
    pub fn save_dir_bytes(&self) -> &[u8] {
        if self.save_dir_len == 0 {
            DEFAULT_SAVE_DIR
        } else {
            &self.save_dir[..(self.save_dir_len as usize).min(MAX_SAVE_DIR)]
        }
    }

    pub fn set_save_dir(&mut self, raw: &[u8]) -> Result<(), &'static [u8]> {
        let mut norm = [0u8; MAX_SAVE_DIR];
        let n = normalize_save_dir(raw, &mut norm)?;
        self.save_dir = norm;
        self.save_dir_len = n as u8;
        Ok(())
    }

    pub fn enqueue(&mut self, url: &[u8], total_bytes: u32) -> Option<usize> {
        let slot = (0..MAX_DOWNLOADS).find(|&i| self.entries[i].state == DownloadState::Empty)?;
        let mut fname = [0u8; MAX_FILE_NAME];
        let flen = extract_file_name(url, &mut fname);
        let dir = self.save_dir_bytes();
        let mut dcopy = [0u8; MAX_SAVE_DIR];
        let dlen = dir.len().min(MAX_SAVE_DIR);
        dcopy[..dlen].copy_from_slice(&dir[..dlen]);

        let e = &mut self.entries[slot];
        e.zero_wipe();
        e.file_name[..flen].copy_from_slice(&fname[..flen]);
        e.file_name_len = flen as u8;
        e.save_dir[..dlen].copy_from_slice(&dcopy[..dlen]);
        e.save_dir_len = dlen as u8;
        let ulen = url.len().min(MAX_DL_URL);
        e.url[..ulen].copy_from_slice(&url[..ulen]);
        e.url_len = ulen as u8;
        e.bytes_received = 0;
        e.total_bytes = total_bytes;
        e.state = DownloadState::Downloading;
        Some(slot)
    }

    pub fn toggle_pause(&mut self, idx: usize) {
        if idx >= MAX_DOWNLOADS {
            return;
        }
        match self.entries[idx].state {
            DownloadState::Downloading => self.entries[idx].state = DownloadState::Paused,
            DownloadState::Paused => self.entries[idx].state = DownloadState::Downloading,
            _ => {}
        }
    }

    pub fn clear_slot(&mut self, idx: usize) {
        if idx >= MAX_DOWNLOADS {
            return;
        }
        self.entries[idx].zero_wipe();
    }

    pub fn advance_chunk(&mut self, idx: usize, added: u32, finished: bool) {
        if idx >= MAX_DOWNLOADS {
            return;
        }
        let e = &mut self.entries[idx];
        if e.state != DownloadState::Downloading {
            return;
        }
        e.bytes_received = e.bytes_received.saturating_add(added);
        if finished || (e.total_bytes > 0 && e.bytes_received >= e.total_bytes) {
            if e.total_bytes > 0 {
                e.bytes_received = e.total_bytes;
            }
            e.state = DownloadState::Completed;
            self.total_completed = self.total_completed.saturating_add(1);
        }
    }

    pub fn mark_failed(&mut self, idx: usize) {
        if idx >= MAX_DOWNLOADS {
            return;
        }
        self.entries[idx].state = DownloadState::Failed;
    }

    pub fn active_count(&self) -> usize {
        let mut c = 0usize;
        for e in &self.entries {
            if e.is_used() {
                c += 1;
            }
        }
        c
    }

    pub fn arena_used_bytes(&self) -> usize {
        self.active_count() * (MAX_FILE_NAME + MAX_SAVE_DIR + 16)
    }

    /// Renders a compact Downloads drawer summary onto `AsutraCommandRing` / `SurfaceGrant`.
    pub fn render_drawer_to_ring(
        &self,
        ring: &AsutraCommandRing,
        ring_cap_handle: u64,
        x: i32,
        y: i32,
        w: u32,
        accent: u32,
    ) {
        if !self.drawer_open {
            return;
        }
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            x + 12,
            y + 78,
            w.saturating_sub(24),
            128,
            0xFF0F_172A,
            accent,
            0,
            8,
            245,
        ));
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            x + 22,
            y + 88,
            accent,
            1,
            b"DOWNLOADS (Zero-Heap 6-slot Queue) | Dest:",
        ));
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            x + 22,
            y + 104,
            0xFFF1_F5F9,
            1,
            self.save_dir_bytes(),
        ));
        let mut row = 0i32;
        for e in &self.entries {
            if e.is_used() && row < 4 {
                let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                    x + 22,
                    y + 124 + row * 16,
                    0xFF94_A3B8,
                    1,
                    e.file_name_bytes(),
                ));
                row += 1;
            }
        }
        let _ = sys_gpu_submit(ring_cap_handle);
    }
}
