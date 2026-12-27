//! Sandboxed File Manager Widget (`filemanager.aep`, `AEP8`, `#![no_std]`, Zero-Heap)
//!
//! Pixel-exact layout sections matching the `filemanager.aep` specification:
//! - [ক] Top Tab & Title Bar (`MAX_TABS = 6`, `[+]`, window controls handled by WM frame)
//! - [খ] Navigation, Breadcrumb & Inline Search Bar (`<-`, `->`, `^`, `R`, Breadcrumb, `Search...`)
//! - [গ] Action Command Ribbon (`+ New`, `Cut`, `Copy`, `Paste`, `Rename`, `Share`, `Delete` | `Filter`, `Sort`, `View`, `Preview`)
//! - [ঘ] Left Navigation Tree (~200px: Pinned, Drives, Storage & Network, Settings)
//! - [ঙ] Main File Canvas (Yellow folders, typed icons, light-blue selection) & Status Bar
//!
//! Right-click context menu: `Open`, `Cut`, `Copy`, `Rename`, `Delete`, and `Send to Desktop`
//! (for `.aep` apps, writes `abanto://desktop/<app>.ash`).

use abanto_abi::module_lifecycle::derive_module_name_from_path;

use crate::compositor::GpuCanvas;
use crate::core::{
    parse_u64_ascii, split_two_tokens, strip_ver_suffix, trim_ascii, GuiVfsClient, LineFmt,
};
use crate::layout::Rect;
use crate::trash::{auto_purge_expired, move_to_trash, restore_entry, trash_ref, MAX_TRASH_ENTRIES};
use crate::widgets::{launch_aep_by_name, VFS_SCRATCH};
use crate::window::{win_ref, Window, WindowManager};

pub const FM_MAX_TABS: usize = 6;
pub const FM_MAX_ENTRIES: usize = 128;
pub const FM_MAX_HISTORY: usize = 8;
pub const FM_MAX_URI: usize = 96;
pub const FM_SIDEBAR_W: i32 = 200;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum FmViewMode {
    Grid,
    Details,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum FmClipOp {
    None,
    Cut,
    Copy,
}

#[derive(Copy, Clone)]
pub struct FmEntry {
    pub uri: [u8; FM_MAX_URI],
    pub uri_len: u8,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub trash_slot: i8,
}

impl FmEntry {
    pub const EMPTY: Self = Self {
        uri: [0; FM_MAX_URI],
        uri_len: 0,
        size_bytes: 0,
        is_dir: false,
        trash_slot: -1,
    };

    pub fn uri_bytes(&self) -> &[u8] {
        &self.uri[..self.uri_len as usize]
    }

    pub fn name_bytes(&self) -> &[u8] {
        let u = self.uri_bytes();
        if let Some(p) = u.iter().rposition(|&b| b == b'/') {
            &u[p + 1..]
        } else {
            u
        }
    }
}

#[derive(Copy, Clone)]
pub struct FmTab {
    pub active: bool,
    pub cwd: [u8; FM_MAX_URI],
    pub cwd_len: u8,
    pub history: [[u8; FM_MAX_URI]; FM_MAX_HISTORY],
    pub history_lens: [u8; FM_MAX_HISTORY],
    pub history_pos: usize,
    pub history_len: usize,
}

impl FmTab {
    pub const EMPTY: Self = Self {
        active: false,
        cwd: [0; FM_MAX_URI],
        cwd_len: 0,
        history: [[0; FM_MAX_URI]; FM_MAX_HISTORY],
        history_lens: [0; FM_MAX_HISTORY],
        history_pos: 0,
        history_len: 0,
    };

    pub fn set_cwd(&mut self, uri: &[u8], push_hist: bool) {
        let n = uri.len().min(FM_MAX_URI);
        self.cwd[..n].copy_from_slice(&uri[..n]);
        self.cwd_len = n as u8;
        if push_hist && self.history_len < FM_MAX_HISTORY {
            let idx = (self.history_pos + 1).min(FM_MAX_HISTORY - 1);
            let slot = if self.history_len == 0 { 0 } else { idx };
            self.history[slot][..n].copy_from_slice(&uri[..n]);
            self.history_lens[slot] = n as u8;
            self.history_pos = slot;
            self.history_len = slot + 1;
        }
    }

    pub fn cwd_bytes(&self) -> &[u8] {
        &self.cwd[..self.cwd_len as usize]
    }
}

pub struct FileManagerWidgetState {
    pub initialized: bool,
    pub tabs: [FmTab; FM_MAX_TABS],
    pub active_tab: usize,
    pub entries: [FmEntry; FM_MAX_ENTRIES],
    pub entry_count: usize,
    pub selected: usize,
    pub view_mode: FmViewMode,
    pub sort_asc: bool,
    pub preview_open: bool,
    pub clip_op: FmClipOp,
    pub clip_uri: [u8; FM_MAX_URI],
    pub clip_len: u8,
    pub last_click_idx: usize,
    pub last_click_tick: u64,
    pub status: [u8; 80],
    pub status_len: u8,
}

impl FileManagerWidgetState {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            tabs: [FmTab::EMPTY; FM_MAX_TABS],
            active_tab: 0,
            entries: [FmEntry::EMPTY; FM_MAX_ENTRIES],
            entry_count: 0,
            selected: 0,
            view_mode: FmViewMode::Grid,
            sort_asc: true,
            preview_open: true,
            clip_op: FmClipOp::None,
            clip_uri: [0; FM_MAX_URI],
            clip_len: 0,
            last_click_idx: usize::MAX,
            last_click_tick: 0,
            status: [0; 80],
            status_len: 0,
        }
    }

    pub fn set_status(&mut self, msg: &[u8]) {
        let n = msg.len().min(self.status.len());
        self.status[..n].copy_from_slice(&msg[..n]);
        self.status_len = n as u8;
    }

    pub fn status_bytes(&self) -> &[u8] {
        &self.status[..self.status_len as usize]
    }
}

static mut FM_STATE: FileManagerWidgetState = FileManagerWidgetState::new();

pub fn fm_ref() -> &'static FileManagerWidgetState {
    unsafe { &*core::ptr::addr_of!(FM_STATE) }
}

pub fn fm_mut() -> &'static mut FileManagerWidgetState {
    unsafe { &mut *core::ptr::addr_of_mut!(FM_STATE) }
}

const FM_SIDEBAR_PINNED: [(&[u8], &[u8]); 6] = [
    (b"Home", b"abanto://"),
    (b"Desktop", b"abanto://desktop"),
    (b"Downloads", b"abanto://downloads"),
    (b"Documents", b"abanto://documents"),
    (b"Music", b"abanto://music"),
    (b"Recycle Bin", b"abanto://trash"),
];

const FM_SIDEBAR_DRIVES: [(&[u8], &[u8]); 5] = [
    (b"abanto:// (Sys)", b"abanto://"),
    (b"C://", b"C://"),
    (b"D://", b"D://"),
    (b"E://", b"E://"),
    (b"F://", b"F://"),
];

pub fn fm_ensure_init(initial_uri: &[u8], volume: &mut GuiVfsClient) {
    let st = fm_mut();
    if !st.initialized {
        st.initialized = true;
        st.tabs[0].active = true;
        st.tabs[0].set_cwd(initial_uri, true);
        st.tabs[1].active = true;
        st.tabs[1].set_cwd(b"abanto://", true);
        st.active_tab = 0;
        let _ = volume.mkdir(b"abanto://desktop");
        let _ = volume.mkdir(b"abanto://downloads");
        let _ = volume.mkdir(b"abanto://documents");
        let _ = volume.mkdir(b"abanto://music");
        let _ = volume.mkdir(b"abanto://trash");
    }
    fm_refresh(volume);
}

pub fn fm_refresh(volume: &mut GuiVfsClient) {
    let mut cwd_buf = [0u8; FM_MAX_URI];
    let cwd_len = {
        let st = fm_ref();
        let tab = &st.tabs[st.active_tab];
        let n = tab.cwd_len as usize;
        cwd_buf[..n].copy_from_slice(&tab.cwd[..n]);
        n
    };
    let cwd = &cwd_buf[..cwd_len];

    if cwd == b"abanto://trash" {
        let _ = auto_purge_expired(volume);
        let tr = trash_ref();
        let st = fm_mut();
        st.entry_count = 0;
        for i in 0..MAX_TRASH_ENTRIES {
            if !tr.entries[i].active || st.entry_count >= FM_MAX_ENTRIES {
                continue;
            }
            let idx = st.entry_count;
            let e = &mut st.entries[idx];
            *e = FmEntry::EMPTY;
            e.is_dir = tr.entries[i].kind == crate::trash::TrashItemKind::Folder;
            e.trash_slot = i as i8;
            e.size_bytes = tr.entries[i].size_bytes as u64;
            let nm = tr.entries[i].item_name_bytes();
            let nl = nm.len().min(FM_MAX_URI);
            e.uri[..nl].copy_from_slice(&nm[..nl]);
            e.uri_len = nl as u8;
            st.entry_count += 1;
        }
        st.set_status(b"Recycle Bin (30-day auto-expiry)");
        return;
    }

    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
    let st = fm_mut();
    st.entry_count = 0;
    match volume.ls(cwd, scratch) {
        Ok(n) => {
            let raw = &scratch[..n];
            let mut start = 0usize;
            for i in 0..=raw.len() {
                if i == raw.len() || raw[i] == b'\n' {
                    let line = trim_ascii(&raw[start..i]);
                    start = i + 1;
                    let (is_dir, rest) = if line.starts_with(b"[DIR]") {
                        (true, trim_ascii(&line[5..]))
                    } else if line.starts_with(b"[FILE]") {
                        (false, trim_ascii(&line[6..]))
                    } else {
                        continue;
                    };
                    let (uri_tok, size_val) = if let Some((u, tail)) = split_two_tokens(rest) {
                        let sz = if tail.starts_with(b"(") {
                            parse_u64_ascii(&tail[1..])
                        } else {
                            0
                        };
                        (u, sz)
                    } else {
                        (rest, 0)
                    };
                    if st.entry_count < FM_MAX_ENTRIES && uri_tok != cwd {
                        let idx = st.entry_count;
                        let e = &mut st.entries[idx];
                        *e = FmEntry::EMPTY;
                        e.is_dir = is_dir;
                        e.size_bytes = size_val;
                        let ul = uri_tok.len().min(FM_MAX_URI);
                        e.uri[..ul].copy_from_slice(&uri_tok[..ul]);
                        e.uri_len = ul as u8;
                        st.entry_count += 1;
                    }
                }
            }
            st.set_status(b"Ready | abantofs.adm v24");
        }
        Err(_) => {
            st.set_status(b"Directory empty or unmounted");
        }
    }
    if st.selected >= st.entry_count && st.entry_count > 0 {
        st.selected = st.entry_count - 1;
    }
}

pub fn fm_send_to_desktop(app_uri: &[u8], volume: &mut GuiVfsClient) -> bool {
    if !app_uri.ends_with(b".aep") {
        return false;
    }
    let stem = strip_ver_suffix(derive_module_name_from_path(app_uri));
    let mut ash_path = LineFmt::new();
    ash_path.push_str("abanto://desktop/");
    ash_path.push_bytes(stem);
    ash_path.push_str(".ash");

    let mut payload = LineFmt::new();
    payload.push_str("name=");
    payload.push_bytes(stem);
    payload.push_str("\ntarget=/apps/");
    payload.push_bytes(stem);
    payload.push_str(".aep\n");

    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
    let _ = volume.mkdir(b"abanto://desktop");
    volume.write_file(ash_path.as_bytes(), payload.as_bytes(), scratch).is_ok()
}

pub fn render_filemanager_body(canvas: &GpuCanvas, _win: &Window, body: Rect) {
    let st = fm_ref();

    // [ক] Top Tab Strip
    let tab_y = body.y + 2;
    canvas.panel(body.x + 2, tab_y, body.w - 4, 24, 0xFF0F_223D, 0xFF33_4155, 0, 4, 248);
    let mut tx = body.x + 6;
    for i in 0..FM_MAX_TABS {
        if !st.tabs[i].active {
            continue;
        }
        let is_act = i == st.active_tab;
        let tw = 96;
        if tx + tw > body.x + body.w - 34 {
            break;
        }
        canvas.panel(
            tx,
            tab_y + 2,
            tw,
            20,
            if is_act { 0xFF1D_4ED8 } else { 0xFF16_2844 },
            if is_act { 0xFF60_A5FA } else { 0xFF33_4155 },
            0,
            4,
            245,
        );
        let cwd = st.tabs[i].cwd_bytes();
        let lbl = if cwd == b"abanto://" {
            b"Home"
        } else if let Some(p) = cwd.iter().rposition(|&b| b == b'/') {
            &cwd[p + 1..]
        } else {
            cwd
        };
        canvas.text_fit(tx + 6, tab_y + 8, tw - 18, 0xFFF8_FAFC, 1, lbl);
        canvas.text(tx + tw - 12, tab_y + 8, 0xFF94_A3B8, 1, b"x");
        tx += tw + 4;
    }
    canvas.panel(tx, tab_y + 2, 22, 20, 0xFF16_2844, 0xFF47_5569, 0, 4, 240);
    canvas.text(tx + 7, tab_y + 8, 0xFFE2_E8F0, 1, b"+");

    // [খ] Navigation, Breadcrumb & Search Bar
    let nav_y = tab_y + 26;
    canvas.panel(body.x + 2, nav_y, body.w - 4, 26, 0xFF0D_1C33, 0xFF33_4155, 0, 4, 246);
    canvas.text(body.x + 10, nav_y + 9, 0xFF93_C5FD, 1, b"<  >  ^  R");
    let bc_x = body.x + 88;
    let bc_w = (body.w - 230).max(120);
    canvas.panel(bc_x, nav_y + 3, bc_w, 20, 0xFF07_1324, 0xFF3B_82F6, 0, 4, 245);
    canvas.text_fit(bc_x + 8, nav_y + 9, bc_w - 14, 0xFFBA_E6FD, 1, st.tabs[st.active_tab].cwd_bytes());
    let sx = bc_x + bc_w + 6;
    let sw = (body.x + body.w - sx - 8).max(80);
    canvas.panel(sx, nav_y + 3, sw, 20, 0xFF07_1324, 0xFF47_5569, 0, 4, 245);
    canvas.text_fit(sx + 6, nav_y + 9, sw - 12, 0xFF64_748B, 1, b"Search...");

    // [গ] Action Command Ribbon
    let rib_y = nav_y + 28;
    canvas.panel(body.x + 2, rib_y, body.w - 4, 26, 0xFF10_2442, 0xFF33_4155, 0, 4, 245);
    canvas.text_fit(
        body.x + 10,
        rib_y + 9,
        body.w - 160,
        0xFFE2_E8F0,
        1,
        b"[+ New] Cut Copy Paste Ren Share Del",
    );
    canvas.text(body.x + body.w - 146, rib_y + 9, 0xFF93_C5FD, 1, b"Sort View Prev");

    // [ঘ] Left Sidebar (~200px) & [ঙ] Main File Canvas
    let content_y = rib_y + 28;
    let content_h = (body.h - (content_y - body.y) - 24).max(80);
    let side_w = FM_SIDEBAR_W.min((body.w / 3).max(120));
    canvas.panel(body.x + 2, content_y, side_w, content_h, 0xFF0B_1A30, 0xFF1E_3A5F, 0, 4, 246);

    let active_cwd = st.tabs[st.active_tab].cwd_bytes();
    let mut sy = content_y + 8;
    canvas.text(body.x + 10, sy, 0xFF60_A5FA, 1, b"PINNED");
    sy += 14;
    for &(lbl, uri) in FM_SIDEBAR_PINNED.iter() {
        if sy + 18 > content_y + content_h - 60 {
            break;
        }
        let act = active_cwd == uri;
        if act {
            canvas.panel(body.x + 6, sy - 2, side_w - 8, 17, 0xFF1D_4ED8, 0xFF60_A5FA, 0, 3, 225);
        }
        canvas.text_fit(body.x + 14, sy + 2, side_w - 20, 0xFFE2_E8F0, 1, lbl);
        sy += 18;
    }
    sy += 6;
    canvas.text(body.x + 10, sy, 0xFF60_A5FA, 1, b"DRIVES");
    sy += 14;
    for &(lbl, uri) in FM_SIDEBAR_DRIVES.iter() {
        if sy + 18 > content_y + content_h - 24 {
            break;
        }
        let act = active_cwd == uri;
        if act {
            canvas.panel(body.x + 6, sy - 2, side_w - 8, 17, 0xFF1D_4ED8, 0xFF60_A5FA, 0, 3, 225);
        }
        canvas.text_fit(body.x + 14, sy + 2, side_w - 20, 0xFFBA_E6FD, 1, lbl);
        sy += 18;
    }
    canvas.text(body.x + 14, content_y + content_h - 18, 0xFF94_A3B8, 1, b"Settings");

    // Main Canvas
    let cx = body.x + side_w + 6;
    let cw = (body.w - side_w - 8).max(120);
    canvas.panel(cx, content_y, cw, content_h, 0xFF07_1324, 0xFF33_4155, 0, 4, 245);

    let max_rows = ((content_h - 12) / 22).max(1) as usize;
    for row in 0..max_rows.min(st.entry_count) {
        let e = &st.entries[row];
        let ry = content_y + 8 + (row as i32) * 22;
        let sel = row == st.selected;
        if sel {
            canvas.panel(cx + 4, ry - 2, cw - 8, 20, 0xFF1E_3A5F, 0xFF60_A5FA, 0, 3, 235);
        }
        let (badge, col) = if e.is_dir {
            (b"[DIR]" as &[u8], 0xFFFA_CC15)
        } else if e.uri_bytes().ends_with(b".aep") {
            (b"[AEP]", 0xFF38_BDF8)
        } else if e.uri_bytes().ends_with(b".adm") {
            (b"[ADM]", 0xFFFB_923C)
        } else {
            (b"[FIL]", 0xFF93_C5FD)
        };
        canvas.text(cx + 10, ry + 4, col, 1, badge);
        canvas.text_fit(cx + 56, ry + 4, cw - 70, 0xFFF8_FAFC, 1, e.name_bytes());
    }

    // Bottom Status Bar
    let st_y = body.y + body.h - 20;
    canvas.panel(body.x + 2, st_y, body.w - 4, 18, 0xFF0F_223D, 0xFF1E_3A5F, 0, 3, 248);
    let mut sf = LineFmt::new();
    sf.push_u64(st.entry_count as u64);
    sf.push_str(" items | ");
    sf.push_u64(if st.entry_count > 0 { 1 } else { 0 });
    sf.push_str(" selected | ");
    sf.push_bytes(st.status_bytes());
    canvas.text_fit(body.x + 10, st_y + 5, body.w - 100, 0xFF94_A3B8, 1, sf.as_bytes());
    canvas.text(
        body.x + body.w - 70,
        st_y + 5,
        0xFF60_A5FA,
        1,
        if st.view_mode == FmViewMode::Grid { b"Grid" } else { b"Details" },
    );
}

#[allow(clippy::too_many_arguments)]
pub fn handle_filemanager_click(
    win_slot: usize,
    cx: i32,
    cy: i32,
    clock_ticks: u64,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let body = {
        let r = win_ref(win_slot).rect;
        Rect { x: r.x + 2, y: r.y + crate::layout::TITLE_H, w: r.w - 4, h: r.h - crate::layout::TITLE_H - 2 }
    };
    let tab_y = body.y + 2;
    let nav_y = tab_y + 26;
    let rib_y = nav_y + 28;
    let content_y = rib_y + 28;
    let content_h = (body.h - (content_y - body.y) - 24).max(80);
    let side_w = FM_SIDEBAR_W.min((body.w / 3).max(120));

    // Tab strip clicks
    if cy >= tab_y && cy < tab_y + 24 {
        let mut tx = body.x + 6;
        let st = fm_mut();
        for i in 0..FM_MAX_TABS {
            if !st.tabs[i].active {
                continue;
            }
            let tw = 96;
            if cx >= tx && cx < tx + tw {
                if cx >= tx + tw - 16 {
                    st.tabs[i].active = false;
                } else {
                    st.active_tab = i;
                }
                fm_refresh(volume);
                return;
            }
            tx += tw + 4;
        }
        if cx >= tx && cx < tx + 22 {
            for i in 0..FM_MAX_TABS {
                if !st.tabs[i].active {
                    st.tabs[i].active = true;
                    st.tabs[i].set_cwd(b"abanto://", true);
                    st.active_tab = i;
                    fm_refresh(volume);
                    break;
                }
            }
        }
        return;
    }

    // Ribbon view/delete/new quick actions
    if cy >= rib_y && cy < rib_y + 26 {
        if cx >= body.x + body.w - 146 {
            let st = fm_mut();
            st.view_mode = if st.view_mode == FmViewMode::Grid {
                FmViewMode::Details
            } else {
                FmViewMode::Grid
            };
            return;
        }
        if cx >= body.x + 10 && cx < body.x + 70 {
            let mut path = LineFmt::new();
            path.push_bytes(fm_ref().tabs[fm_ref().active_tab].cwd_bytes());
            path.push_str("/new_folder");
            let _ = volume.mkdir(path.as_bytes());
            fm_refresh(volume);
            return;
        }
        let st_sel = fm_ref().selected;
        if cx >= body.x + 220 && cx < body.x + 260 && st_sel < fm_ref().entry_count {
            let e = fm_ref().entries[st_sel];
            let _ = move_to_trash(e.uri_bytes(), e.is_dir, e.size_bytes, volume);
            fm_refresh(volume);
            return;
        }
    }

    // Sidebar clicks
    if cx >= body.x + 2 && cx < body.x + 2 + side_w && cy >= content_y && cy < content_y + content_h {
        let mut sy = content_y + 22;
        for &(_, uri) in FM_SIDEBAR_PINNED.iter() {
            if cy >= sy - 2 && cy < sy + 16 {
                let st = fm_mut();
                st.tabs[st.active_tab].set_cwd(uri, true);
                fm_refresh(volume);
                return;
            }
            sy += 18;
        }
        sy += 20;
        for &(_, uri) in FM_SIDEBAR_DRIVES.iter() {
            if cy >= sy - 2 && cy < sy + 16 {
                let st = fm_mut();
                st.tabs[st.active_tab].set_cwd(uri, true);
                fm_refresh(volume);
                return;
            }
            sy += 18;
        }
        return;
    }

    // Main canvas selection & double-click launch
    let canvas_x = body.x + side_w + 6;
    if cx >= canvas_x && cy >= content_y + 8 && cy < content_y + content_h {
        let row = ((cy - (content_y + 8)) / 22) as usize;
        if row >= fm_ref().entry_count {
            return;
        }
        let is_dbl = fm_ref().last_click_idx == row && clock_ticks.saturating_sub(fm_ref().last_click_tick) <= 45;
        {
            let st = fm_mut();
            st.selected = row;
            st.last_click_idx = row;
            st.last_click_tick = clock_ticks;
        }
        if is_dbl {
            let e = fm_ref().entries[row];
            if e.trash_slot >= 0 {
                let _ = restore_entry(e.trash_slot as usize, volume);
                fm_refresh(volume);
            } else if e.is_dir {
                let st = fm_mut();
                st.tabs[st.active_tab].set_cwd(e.uri_bytes(), true);
                fm_refresh(volume);
            } else if e.uri_bytes().ends_with(b".aep") {
                let stem = strip_ver_suffix(derive_module_name_from_path(e.uri_bytes()));
                launch_aep_by_name(wm, stem, e.uri_bytes(), volume, mod_cap, net_sock_cap);
            } else if e.uri_bytes().ends_with(b".mp4")
                || e.uri_bytes().ends_with(b".asbc")
                || e.uri_bytes().ends_with(b".mp3")
                || e.uri_bytes().ends_with(b".wav")
            {
                launch_aep_by_name(wm, b"videoplayer", e.uri_bytes(), volume, mod_cap, net_sock_cap);
            }
        }
    }
}
