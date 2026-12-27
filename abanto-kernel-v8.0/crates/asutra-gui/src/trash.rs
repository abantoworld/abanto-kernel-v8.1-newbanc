//! Zero-Heap Auto-Expiring Recycle Bin Engine (`abanto://trash/` — `#![no_std]`, Zero-POSIX)
//!
//! Static bounded registry `[TrashEntry; 32]` persisted to `abanto://trash/index.bin`:
//! - Tracks `item_name: [u8; 32]`, `original_path: [u8; 64]`, `kind` (`File`, `Folder`, `AepApp`),
//!   `size_bytes: u32`, and `deleted_epoch_sec: u64` (monotonic ChronoPulse / RTC seconds).
//! - Default retention: `30` days (`0` = NEVER auto-delete).
//! - Auto-purges any item where `now_sec.saturating_sub(deleted_epoch_sec) >= u64::from(retention_days) * 86_400`
//!   on boot and whenever Trash is inspected.
//! - Uses safe little-endian serialization with zero heap allocation (`no alloc`, `no Box`,
//!   `no Vec`, `no String`, `no POSIX`).

use abanto_abi::module_lifecycle::AbantoUri;
use abanto_abi::syscall::sys_query_clock;

use crate::core::{GuiVfsClient, LineFmt};
use crate::personalize::personalize_mut;
use crate::widgets::VFS_SCRATCH;

pub const MAX_TRASH_ENTRIES: usize = 32;
pub const MAX_TRASH_NAME: usize = 32;
pub const MAX_TRASH_PATH: usize = 64;
pub const DEFAULT_TRASH_RETENTION_DAYS: u16 = 30;
pub const SECS_PER_DAY: u64 = 86_400;

pub const TRASH_DIR_URI: &[u8] = b"abanto://trash";
pub const TRASH_INDEX_URI: &[u8] = b"abanto://trash/index.bin";

const TRASH_MAGIC: u32 = 0x5452_5348; // "TRSH"
const TRASH_VERSION: u16 = 1;
const TRASH_HDR_BYTES: usize = 16;
const TRASH_ENTRY_BYTES: usize = 112; // 1+1+1+1 + 4 + 8 + 32 + 64
const TRASH_INDEX_BYTES: usize = TRASH_HDR_BYTES + MAX_TRASH_ENTRIES * TRASH_ENTRY_BYTES; // 3600B

static mut TRASH_STATE: TrashRegistry = TrashRegistry::new();
static mut TRASH_SER_BUF: [u8; TRASH_INDEX_BYTES] = [0; TRASH_INDEX_BYTES];
static mut TRASH_COPY_BUF: [u8; crate::core::MAX_VFS_IO_BYTES] = [0; crate::core::MAX_VFS_IO_BYTES];

#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub enum TrashItemKind {
    File = 0,
    Folder = 1,
    AepApp = 2,
}

impl TrashItemKind {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => TrashItemKind::Folder,
            2 => TrashItemKind::AepApp,
            _ => TrashItemKind::File,
        }
    }

    #[inline]
    pub fn label(self) -> &'static [u8] {
        match self {
            TrashItemKind::File => b"FILE",
            TrashItemKind::Folder => b"DIR",
            TrashItemKind::AepApp => b"AEP",
        }
    }
}

#[derive(Copy, Clone)]
pub struct TrashEntry {
    pub active: bool,
    pub kind: TrashItemKind,
    pub item_name: [u8; MAX_TRASH_NAME],
    pub item_name_len: u8,
    pub original_path: [u8; MAX_TRASH_PATH],
    pub original_path_len: u8,
    pub size_bytes: u32,
    pub deleted_epoch_sec: u64,
}

impl TrashEntry {
    pub const EMPTY: Self = Self {
        active: false,
        kind: TrashItemKind::File,
        item_name: [0; MAX_TRASH_NAME],
        item_name_len: 0,
        original_path: [0; MAX_TRASH_PATH],
        original_path_len: 0,
        size_bytes: 0,
        deleted_epoch_sec: 0,
    };

    #[inline]
    pub fn item_name_bytes(&self) -> &[u8] {
        &self.item_name[..(self.item_name_len as usize).min(MAX_TRASH_NAME)]
    }

    #[inline]
    pub fn original_path_bytes(&self) -> &[u8] {
        &self.original_path[..(self.original_path_len as usize).min(MAX_TRASH_PATH)]
    }

    #[inline]
    pub fn trash_item_uri(&self, out: &mut [u8; 96]) -> usize {
        out.fill(0);
        let p = b"abanto://trash/";
        let n = self.item_name_bytes();
        let mut pos = 0usize;
        out[..p.len()].copy_from_slice(p);
        pos += p.len();
        let nn = n.len().min(out.len().saturating_sub(pos));
        out[pos..pos + nn].copy_from_slice(&n[..nn]);
        pos + nn
    }

    #[inline]
    pub fn is_expired(&self, now_sec: u64, retention_days: u16) -> bool {
        if !self.active || retention_days == 0 {
            return false;
        }
        now_sec.saturating_sub(self.deleted_epoch_sec) >= u64::from(retention_days) * SECS_PER_DAY
    }

    /// Returns `None` when retention is `0` (NEVER auto-delete), else remaining whole days.
    #[inline]
    pub fn remaining_days(&self, now_sec: u64, retention_days: u16) -> Option<u32> {
        if retention_days == 0 {
            return None;
        }
        let limit = u64::from(retention_days) * SECS_PER_DAY;
        let elapsed = now_sec.saturating_sub(self.deleted_epoch_sec);
        if elapsed >= limit {
            return Some(0);
        }
        let rem_secs = limit - elapsed;
        let days = (rem_secs + SECS_PER_DAY - 1) / SECS_PER_DAY;
        Some(days.min(u32::MAX as u64) as u32)
    }

    pub fn zero_wipe(&mut self) {
        self.item_name.fill(0);
        self.original_path.fill(0);
        self.item_name_len = 0;
        self.original_path_len = 0;
        self.size_bytes = 0;
        self.deleted_epoch_sec = 0;
        self.kind = TrashItemKind::File;
        self.active = false;
    }
}

pub struct TrashRegistry {
    pub initialized: bool,
    pub retention_days: u16,
    pub last_seen_sec: u64,
    pub entries: [TrashEntry; MAX_TRASH_ENTRIES],
}

impl TrashRegistry {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            retention_days: DEFAULT_TRASH_RETENTION_DAYS,
            last_seen_sec: 0,
            entries: [TrashEntry::EMPTY; MAX_TRASH_ENTRIES],
        }
    }

    #[inline]
    pub fn active_count(&self) -> usize {
        let mut c = 0usize;
        for e in &self.entries {
            if e.active {
                c += 1;
            }
        }
        c
    }

    fn serialize_into(&self, out: &mut [u8; TRASH_INDEX_BYTES]) {
        out.fill(0);
        let active = self.active_count() as u32;
        out[0..4].copy_from_slice(&TRASH_MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&TRASH_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&self.retention_days.to_le_bytes());
        out[8..12].copy_from_slice(&active.to_le_bytes());
        let seen_lo = (self.last_seen_sec & 0xFFFF_FFFF) as u32;
        out[12..16].copy_from_slice(&seen_lo.to_le_bytes());

        for i in 0..MAX_TRASH_ENTRIES {
            let e = &self.entries[i];
            let base = TRASH_HDR_BYTES + i * TRASH_ENTRY_BYTES;
            out[base] = if e.active { 1 } else { 0 };
            out[base + 1] = e.kind as u8;
            out[base + 2] = e.item_name_len;
            out[base + 3] = e.original_path_len;
            out[base + 4..base + 8].copy_from_slice(&e.size_bytes.to_le_bytes());
            out[base + 8..base + 16].copy_from_slice(&e.deleted_epoch_sec.to_le_bytes());
            out[base + 16..base + 48].copy_from_slice(&e.item_name);
            out[base + 48..base + 112].copy_from_slice(&e.original_path);
        }
    }

    fn deserialize_from(&mut self, data: &[u8]) -> bool {
        if data.len() < TRASH_HDR_BYTES {
            return false;
        }
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let ver = u16::from_le_bytes([data[4], data[5]]);
        if magic != TRASH_MAGIC || ver != TRASH_VERSION {
            return false;
        }
        let ret = u16::from_le_bytes([data[6], data[7]]);
        self.retention_days = ret.min(365);
        let seen_lo = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as u64;
        if seen_lo > self.last_seen_sec {
            self.last_seen_sec = seen_lo;
        }

        for i in 0..MAX_TRASH_ENTRIES {
            let base = TRASH_HDR_BYTES + i * TRASH_ENTRY_BYTES;
            if base + TRASH_ENTRY_BYTES > data.len() {
                self.entries[i].zero_wipe();
                continue;
            }
            let active = data[base] != 0;
            if !active {
                self.entries[i].zero_wipe();
                continue;
            }
            let mut e = TrashEntry::EMPTY;
            e.active = true;
            e.kind = TrashItemKind::from_u8(data[base + 1]);
            e.item_name_len = data[base + 2].min(MAX_TRASH_NAME as u8);
            e.original_path_len = data[base + 3].min(MAX_TRASH_PATH as u8);
            e.size_bytes = u32::from_le_bytes([
                data[base + 4],
                data[base + 5],
                data[base + 6],
                data[base + 7],
            ]);
            e.deleted_epoch_sec = u64::from_le_bytes([
                data[base + 8],
                data[base + 9],
                data[base + 10],
                data[base + 11],
                data[base + 12],
                data[base + 13],
                data[base + 14],
                data[base + 15],
            ]);
            e.item_name.copy_from_slice(&data[base + 16..base + 48]);
            e.original_path.copy_from_slice(&data[base + 48..base + 112]);
            self.entries[i] = e;
        }
        true
    }
}

pub fn trash_ref() -> &'static TrashRegistry {
    unsafe { &*core::ptr::addr_of!(TRASH_STATE) }
}

pub fn trash_mut() -> &'static mut TrashRegistry {
    unsafe { &mut *core::ptr::addr_of_mut!(TRASH_STATE) }
}

#[inline]
pub fn now_epoch_sec() -> u64 {
    let raw = sys_query_clock() / 120;
    let tr = trash_mut();
    if raw > tr.last_seen_sec {
        tr.last_seen_sec = raw;
    }
    tr.last_seen_sec
}

pub fn ensure_parent_dirs(volume: &mut GuiVfsClient, uri: &[u8]) {
    let Ok(parsed) = AbantoUri::parse(uri) else {
        return;
    };
    let rel = parsed.rel_path;
    if rel.is_empty() {
        return;
    }
    let prefix = parsed.scheme.prefix();
    let mut step = [0u8; 96];
    let pl = prefix.len();
    step[..pl].copy_from_slice(prefix);

    // Stop at the last `/` so only parent directories are created
    let Some(last_slash) = rel.iter().rposition(|&b| b == b'/') else {
        return;
    };
    let dir_part = &rel[..last_slash];
    let mut i = 0usize;
    while i < dir_part.len() {
        while i < dir_part.len() && dir_part[i] == b'/' {
            i += 1;
        }
        if i >= dir_part.len() {
            break;
        }
        let mut end = i;
        while end < dir_part.len() && dir_part[end] != b'/' {
            end += 1;
        }
        let n = end.min(step.len().saturating_sub(pl));
        if n > 0 {
            step[pl..pl + n].copy_from_slice(&dir_part[..n]);
            let _ = volume.mkdir(&step[..pl + n]);
        }
        i = end;
    }
}

fn save_index(volume: &mut GuiVfsClient) {
    let _ = volume.mkdir(TRASH_DIR_URI);
    unsafe {
        let ser = &mut *core::ptr::addr_of_mut!(TRASH_SER_BUF);
        let scratch = &mut *core::ptr::addr_of_mut!(VFS_SCRATCH);
        trash_ref().serialize_into(ser);
        let _ = volume.write_file(TRASH_INDEX_URI, ser, scratch);
    }
}

fn load_index(volume: &mut GuiVfsClient) {
    unsafe {
        let scratch = &mut *core::ptr::addr_of_mut!(VFS_SCRATCH);
        if let Ok(n) = volume.cat(TRASH_INDEX_URI, scratch) {
            let _ = trash_mut().deserialize_from(&scratch[..n]);
        }
    }
}

/// Initializes `abanto://trash/`, loads `index.bin`, syncs retention days with Personalize,
/// and purges any expired items immediately.
pub fn init_and_auto_purge(volume: &mut GuiVfsClient) -> usize {
    let _ = volume.mkdir(TRASH_DIR_URI);
    let _ = volume.mkdir(b"abanto://downloads");
    let need_init = !trash_ref().initialized;
    if need_init {
        trash_mut().initialized = true;
        load_index(volume);
        let ret = trash_ref().retention_days;
        personalize_mut().trash_retention_days = ret;
        save_index(volume);
    }
    auto_purge_expired(volume)
}

/// Removes any trash entry whose elapsed seconds >= `retention_days * 86_400` (when `> 0`).
pub fn auto_purge_expired(volume: &mut GuiVfsClient) -> usize {
    let now = now_epoch_sec();
    let ret = trash_ref().retention_days;
    if ret == 0 {
        return 0;
    }
    let mut purged = 0usize;
    let mut uri_buf = [0u8; 96];
    {
        let tr = trash_mut();
        for i in 0..MAX_TRASH_ENTRIES {
            if tr.entries[i].is_expired(now, ret) {
                let ulen = tr.entries[i].trash_item_uri(&mut uri_buf);
                let _ = volume.rm(&uri_buf[..ulen]);
                tr.entries[i].zero_wipe();
                purged += 1;
            }
        }
    }
    if purged > 0 {
        save_index(volume);
    }
    purged
}

/// Updates `retention_days` (`0` = NEVER), persists `abanto://trash/index.bin`, and purges expired items.
pub fn set_retention_days(days: u16, volume: &mut GuiVfsClient) -> usize {
    let clamped = days.min(365);
    trash_mut().retention_days = clamped;
    personalize_mut().trash_retention_days = clamped;
    save_index(volume);
    auto_purge_expired(volume)
}

fn extract_item_name(uri: &[u8], out: &mut [u8; MAX_TRASH_NAME]) -> usize {
    out.fill(0);
    let mut trimmed = uri;
    while trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let tail = if let Some(pos) = trimmed.iter().rposition(|&b| b == b'/') {
        &trimmed[pos + 1..]
    } else {
        trimmed
    };
    let mut n = 0usize;
    for &b in tail.iter() {
        if n >= MAX_TRASH_NAME {
            break;
        }
        if (0x21..=0x7E).contains(&b) && b != b'/' && b != b'\\' {
            out[n] = b;
            n += 1;
        }
    }
    if n == 0 {
        let fb = b"item";
        out[..fb.len()].copy_from_slice(fb);
        return fb.len();
    }
    n
}

fn is_protected_trash_uri(uri: &[u8]) -> bool {
    uri == b"abanto://"
        || uri == b"usb0://"
        || uri == b"C://"
        || uri == b"D://"
        || uri == b"E://"
        || uri == b"F://"
        || uri == b"abanto://trash"
        || uri == b"abanto://trash/"
        || uri == TRASH_INDEX_URI
        || uri.starts_with(b"abanto://trash/")
}

/// Relocates a file, folder, or `.aep` app into `abanto://trash/` without permanent deletion.
pub fn move_to_trash(
    uri: &[u8],
    is_dir: bool,
    size_bytes: u64,
    volume: &mut GuiVfsClient,
) -> Result<(), &'static [u8]> {
    if is_protected_trash_uri(uri) {
        return Err(b"Cannot trash root or Recycle Bin");
    }
    let _ = volume.mkdir(TRASH_DIR_URI);
    let slot = (0..MAX_TRASH_ENTRIES)
        .find(|&i| !trash_ref().entries[i].active)
        .ok_or(b"Trash is full (32/32) - empty first".as_slice())?;

    let mut name = [0u8; MAX_TRASH_NAME];
    let nlen = extract_item_name(uri, &mut name);
    let kind = if is_dir {
        TrashItemKind::Folder
    } else if uri.ends_with(b".aep") {
        TrashItemKind::AepApp
    } else {
        TrashItemKind::File
    };

    let mut e = TrashEntry::EMPTY;
    e.active = true;
    e.kind = kind;
    e.item_name[..nlen].copy_from_slice(&name[..nlen]);
    e.item_name_len = nlen as u8;
    let plen = uri.len().min(MAX_TRASH_PATH);
    e.original_path[..plen].copy_from_slice(&uri[..plen]);
    e.original_path_len = plen as u8;
    e.size_bytes = size_bytes.min(u32::MAX as u64) as u32;
    e.deleted_epoch_sec = now_epoch_sec();

    let mut trash_uri = [0u8; 96];
    let tlen = e.trash_item_uri(&mut trash_uri);

    if is_dir {
        let _ = volume.mkdir(&trash_uri[..tlen]);
        let _ = volume.rm(uri);
    } else {
        unsafe {
            let copy = &mut *core::ptr::addr_of_mut!(TRASH_COPY_BUF);
            let scratch = &mut *core::ptr::addr_of_mut!(VFS_SCRATCH);
            if let Ok(n) = volume.cat(uri, copy) {
                e.size_bytes = n.min(u32::MAX as usize) as u32;
                let _ = volume.write_file(&trash_uri[..tlen], &copy[..n], scratch);
            }
        }
        let _ = volume.rm(uri);
    }

    trash_mut().entries[slot] = e;
    save_index(volume);
    Ok(())
}

/// Restores a trashed entry back to its `original_path`.
pub fn restore_entry(idx: usize, volume: &mut GuiVfsClient) -> Result<(), &'static [u8]> {
    if idx >= MAX_TRASH_ENTRIES || !trash_ref().entries[idx].active {
        return Err(b"Select a trashed item to restore");
    }
    let e = trash_ref().entries[idx];
    let orig = e.original_path_bytes();
    let mut trash_uri = [0u8; 96];
    let tlen = e.trash_item_uri(&mut trash_uri);

    ensure_parent_dirs(volume, orig);
    if e.kind == TrashItemKind::Folder {
        let _ = volume.mkdir(orig);
        let _ = volume.rm(&trash_uri[..tlen]);
    } else {
        unsafe {
            let copy = &mut *core::ptr::addr_of_mut!(TRASH_COPY_BUF);
            let scratch = &mut *core::ptr::addr_of_mut!(VFS_SCRATCH);
            if let Ok(n) = volume.cat(&trash_uri[..tlen], copy) {
                let _ = volume.write_file(orig, &copy[..n], scratch);
            }
        }
        let _ = volume.rm(&trash_uri[..tlen]);
    }

    trash_mut().entries[idx].zero_wipe();
    save_index(volume);
    Ok(())
}

/// Permanently deletes all items currently inside `abanto://trash/`.
pub fn empty_trash(volume: &mut GuiVfsClient) -> usize {
    let mut removed = 0usize;
    let mut uri_buf = [0u8; 96];
    let tr = trash_mut();
    for i in 0..MAX_TRASH_ENTRIES {
        if tr.entries[i].active {
            let ulen = tr.entries[i].trash_item_uri(&mut uri_buf);
            let _ = volume.rm(&uri_buf[..ulen]);
            tr.entries[i].zero_wipe();
            removed += 1;
        }
    }
    save_index(volume);
    removed
}

/// Formats remaining-days badge (`"29D LEFT"` or `"NEVER"`).
pub fn format_remaining_badge(entry: &TrashEntry, out: &mut LineFmt) {
    let now = now_epoch_sec();
    let ret = trash_ref().retention_days;
    match entry.remaining_days(now, ret) {
        None => out.push_str("NEVER"),
        Some(d) => {
            out.push_u64(d as u64);
            out.push_str("D LEFT");
        }
    }
}
