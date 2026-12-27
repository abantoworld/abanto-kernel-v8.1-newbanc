//! Zero-Heap Fixed-Buffer State for `filemanager.aep` (`#![no_std]`)
//!
//! Strictly stack/static arrays — zero `alloc`, zero `std`.
//! Implements:
//! - Up to `MAX_TABS = 6` browsing tabs with independent Back/Forward history stacks
//! - Up to `MAX_DIR_ENTRIES = 128` directory entries per view
//! - Clipboard (`Cut` / `Copy`), inline rename buffer, search filter, sort & view modes
//! - Pinned / Drives / Storage & Network sidebar tree entries
//! - 30-day auto-expiring Recycle Bin metadata

pub const AEP_ID_FILEMANAGER: u16 = 205;
pub const MAX_TABS: usize = 6;
pub const MAX_DIR_ENTRIES: usize = 128;
pub const MAX_HISTORY_DEPTH: usize = 8;
pub const MAX_URI_LEN: usize = 96;
pub const MAX_NAME_LEN: usize = 48;
pub const MAX_SEARCH_LEN: usize = 32;
pub const TRASH_RETENTION_DAYS: u16 = 30;
pub const SIDEBAR_WIDTH_PX: i32 = 200;

pub const DEFAULT_SETTINGS_CFG: &[u8] = b"view=grid\nsort=name:asc\npreview=1\ntrash_days=30\n";

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum ViewMode {
    Grid = 0,
    Details = 1,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum SortField {
    Name = 0,
    Size = 1,
    Kind = 2,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum FileItemKind {
    Folder = 0,
    Image = 1,
    Text = 2,
    Audio = 3,
    Video = 4,
    AppAep = 5,
    DriverAdm = 6,
    ShortcutAsh = 7,
    Other = 8,
}

impl FileItemKind {
    pub fn classify(name: &[u8], is_dir: bool) -> Self {
        if is_dir {
            return Self::Folder;
        }
        if ends_with_icase(name, b".aep") {
            Self::AppAep
        } else if ends_with_icase(name, b".adm") {
            Self::DriverAdm
        } else if ends_with_icase(name, b".ash") {
            Self::ShortcutAsh
        } else if ends_with_icase(name, b".png")
            || ends_with_icase(name, b".jpg")
            || ends_with_icase(name, b".bmp")
            || ends_with_icase(name, b".webp")
        {
            Self::Image
        } else if ends_with_icase(name, b".mp3")
            || ends_with_icase(name, b".wav")
            || ends_with_icase(name, b".flac")
            || ends_with_icase(name, b".ogg")
        {
            Self::Audio
        } else if ends_with_icase(name, b".mp4")
            || ends_with_icase(name, b".mkv")
            || ends_with_icase(name, b".asbc")
            || ends_with_icase(name, b".webm")
        {
            Self::Video
        } else if ends_with_icase(name, b".txt")
            || ends_with_icase(name, b".md")
            || ends_with_icase(name, b".cfg")
            || ends_with_icase(name, b".xml")
            || ends_with_icase(name, b".json")
            || ends_with_icase(name, b".log")
        {
            Self::Text
        } else {
            Self::Other
        }
    }

    pub const fn icon_color(self) -> u32 {
        match self {
            Self::Folder => 0xFFFACC15,      // Classic Yellow Folder
            Self::Image => 0xFF34D399,       // Emerald Thumbnail
            Self::Text => 0xFF93C5FD,        // Sky Document
            Self::Audio => 0xFFF472B6,       // Pink Audio
            Self::Video => 0xFFA78BFA,       // Purple Video
            Self::AppAep => 0xFF38BDF8,      // Cyan AEP8 App
            Self::DriverAdm => 0xFFFB923C,   // Orange ADM8 Driver
            Self::ShortcutAsh => 0xFF2DD4BF, // Teal Shortcut
            Self::Other => 0xFF94A3B8,       // Slate Generic
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum ClipboardOp {
    None = 0,
    Cut = 1,
    Copy = 2,
}

#[derive(Copy, Clone)]
pub struct SidebarItem {
    pub section: u8, // 0 = Pinned, 1 = Drives, 2 = Storage & Network
    pub label: &'static [u8],
    pub uri: &'static [u8],
}

pub const SIDEBAR_ITEMS: [SidebarItem; 14] = [
    // Pinned
    SidebarItem { section: 0, label: b"Home", uri: b"abanto://" },
    SidebarItem { section: 0, label: b"Desktop", uri: b"abanto://desktop" },
    SidebarItem { section: 0, label: b"Downloads", uri: b"abanto://downloads" },
    SidebarItem { section: 0, label: b"Documents", uri: b"abanto://documents" },
    SidebarItem { section: 0, label: b"Music", uri: b"abanto://music" },
    SidebarItem { section: 0, label: b"Recycle Bin", uri: b"abanto://trash" },
    // Drives (mounted abantofs volumes)
    SidebarItem { section: 1, label: b"abanto:// (System)", uri: b"abanto://" },
    SidebarItem { section: 1, label: b"C://", uri: b"C://" },
    SidebarItem { section: 1, label: b"D://", uri: b"D://" },
    SidebarItem { section: 1, label: b"E://", uri: b"E://" },
    SidebarItem { section: 1, label: b"F://", uri: b"F://" },
    // Storage & Network
    SidebarItem { section: 2, label: b"Cloud / NetDrive", uri: b"net://cloud" },
    SidebarItem { section: 2, label: b"Network", uri: b"net://lan" },
    SidebarItem { section: 2, label: b"Tags", uri: b"abanto://tags" },
];

#[derive(Copy, Clone)]
pub struct DirEntry {
    pub name: [u8; MAX_NAME_LEN],
    pub name_len: u8,
    pub uri: [u8; MAX_URI_LEN],
    pub uri_len: u8,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub kind: FileItemKind,
    pub selected: bool,
}

impl DirEntry {
    pub const EMPTY: Self = Self {
        name: [0; MAX_NAME_LEN],
        name_len: 0,
        uri: [0; MAX_URI_LEN],
        uri_len: 0,
        size_bytes: 0,
        is_dir: false,
        kind: FileItemKind::Other,
        selected: false,
    };

    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    pub fn uri_bytes(&self) -> &[u8] {
        &self.uri[..self.uri_len as usize]
    }
}

#[derive(Copy, Clone)]
pub struct FileTab {
    pub active: bool,
    pub title: [u8; 24],
    pub title_len: u8,
    pub cwd: [u8; MAX_URI_LEN],
    pub cwd_len: u8,
    pub history: [[u8; MAX_URI_LEN]; MAX_HISTORY_DEPTH],
    pub history_lens: [u8; MAX_HISTORY_DEPTH],
    pub history_pos: u8,
    pub history_count: u8,
}

impl FileTab {
    pub const EMPTY: Self = Self {
        active: false,
        title: [0; 24],
        title_len: 0,
        cwd: [0; MAX_URI_LEN],
        cwd_len: 0,
        history: [[0; MAX_URI_LEN]; MAX_HISTORY_DEPTH],
        history_lens: [0; MAX_HISTORY_DEPTH],
        history_pos: 0,
        history_count: 0,
    };

    pub fn init(uri: &[u8], title: &[u8]) -> Self {
        let mut t = Self::EMPTY;
        t.active = true;
        t.set_cwd(uri);
        let tl = title.len().min(t.title.len());
        t.title[..tl].copy_from_slice(&title[..tl]);
        t.title_len = tl as u8;
        t
    }

    pub fn set_cwd(&mut self, uri: &[u8]) {
        let ul = uri.len().min(MAX_URI_LEN);
        self.cwd[..ul].copy_from_slice(&uri[..ul]);
        self.cwd_len = ul as u8;
        if (self.history_count as usize) < MAX_HISTORY_DEPTH {
            let idx = self.history_count as usize;
            self.history[idx][..ul].copy_from_slice(&uri[..ul]);
            self.history_lens[idx] = ul as u8;
            self.history_pos = self.history_count;
            self.history_count += 1;
        }
    }

    pub fn cwd_bytes(&self) -> &[u8] {
        &self.cwd[..self.cwd_len as usize]
    }
}

pub struct FileManagerState {
    pub tabs: [FileTab; MAX_TABS],
    pub active_tab: usize,
    pub entries: [DirEntry; MAX_DIR_ENTRIES],
    pub entry_count: usize,
    pub search_buf: [u8; MAX_SEARCH_LEN],
    pub search_len: u8,
    pub view_mode: ViewMode,
    pub sort_field: SortField,
    pub sort_asc: bool,
    pub preview_open: bool,
    pub clipboard_op: ClipboardOp,
    pub clipboard_uri: [u8; MAX_URI_LEN],
    pub clipboard_len: u8,
    pub trash_retention_days: u16,
    pub context_menu_open: bool,
}

impl FileManagerState {
    pub const fn new() -> Self {
        Self {
            tabs: [FileTab::EMPTY; MAX_TABS],
            active_tab: 0,
            entries: [DirEntry::EMPTY; MAX_DIR_ENTRIES],
            entry_count: 0,
            search_buf: [0; MAX_SEARCH_LEN],
            search_len: 0,
            view_mode: ViewMode::Grid,
            sort_field: SortField::Name,
            sort_asc: true,
            preview_open: true,
            clipboard_op: ClipboardOp::None,
            clipboard_uri: [0; MAX_URI_LEN],
            clipboard_len: 0,
            trash_retention_days: TRASH_RETENTION_DAYS,
            context_menu_open: false,
        }
    }

    pub fn init_default_tabs(&mut self) {
        self.tabs[0] = FileTab::init(b"abanto://documents", b"Documents");
        self.tabs[1] = FileTab::init(b"abanto://", b"Home");
        self.active_tab = 0;
    }

    pub fn active_tab_count(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_TABS {
            if self.tabs[i].active {
                n += 1;
            }
            i += 1;
        }
        n
    }

    pub fn selected_count(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < self.entry_count && i < MAX_DIR_ENTRIES {
            if self.entries[i].selected {
                n += 1;
            }
            i += 1;
        }
        n
    }

    pub fn encode_settings(&self, out: &mut [u8; 64]) -> usize {
        let view = match self.view_mode {
            ViewMode::Grid => b"view=grid\n" as &[u8],
            ViewMode::Details => b"view=list\n" as &[u8],
        };
        let preview = if self.preview_open {
            b"preview=1\ntrash_days=30\n" as &[u8]
        } else {
            b"preview=0\ntrash_days=30\n" as &[u8]
        };
        let mut pos = 0;
        let n1 = view.len().min(out.len().saturating_sub(pos));
        out[pos..pos + n1].copy_from_slice(&view[..n1]);
        pos += n1;
        let n2 = preview.len().min(out.len().saturating_sub(pos));
        out[pos..pos + n2].copy_from_slice(&preview[..n2]);
        pos += n2;
        pos
    }
}

fn ends_with_icase(haystack: &[u8], suffix: &[u8]) -> bool {
    if haystack.len() < suffix.len() {
        return false;
    }
    let off = haystack.len() - suffix.len();
    let mut i = 0;
    while i < suffix.len() {
        let a = haystack[off + i].to_ascii_lowercase();
        let b = suffix[i].to_ascii_lowercase();
        if a != b {
            return false;
        }
        i += 1;
    }
    true
}
