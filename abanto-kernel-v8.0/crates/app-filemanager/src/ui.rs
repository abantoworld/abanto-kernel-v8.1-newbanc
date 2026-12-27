//! Zero-Heap XML Layout Descriptor & GDI Ring Emitter for `filemanager.aep` (`#![no_std]`)
//!
//! Layout Sections:
//! - [ক] Top Tab & Title Bar (`MAX_TABS = 6`, `+`, `_`, `□`, `×`)
//! - [খ] Navigation, Breadcrumb & Inline Search Bar (`←`, `→`, `↑`, `↻`, Breadcrumb, `Search...`)
//! - [গ] Action Command Ribbon (`+ New`, `Cut`, `Copy`, `Paste`, `Rename`, `Share`, `Delete` | `Filter`, `Sort`, `View`, `Preview`)
//! - [ঘ] Left Navigation Tree (`SIDEBAR_WIDTH_PX = 200`: Pinned, Drives, Storage & Network, Settings)
//! - [ঙ] Main File Canvas (Yellow folders, typed icons, light-blue selection border) & Status Bar

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};

use crate::state::{FileManagerState, SIDEBAR_WIDTH_PX};

pub const FILEMANAGER_LAYOUT_XML: &[u8] = br##"<window id="filemanager" magic="AEP8" zero_heap="true" max_tabs="6">
  <topbar height="34">
    <tabs max="6" add_button="true" />
    <controls minimize="true" maximize="true" close="true" />
  </topbar>
  <navbar height="36">
    <nav back="true" forward="true" up="true" refresh="true" />
    <breadcrumb editable="true" />
    <search placeholder="Search..." />
    <preview_toggle />
  </navbar>
  <ribbon height="38">
    <left actions="new,cut,copy,paste,rename,share,delete_trash_30d" />
    <right actions="filter,sort,view_grid_details,preview_pane" />
  </ribbon>
  <body split="left">
    <sidebar width="200">
      <group name="Pinned" items="Home,Desktop,Downloads,Documents,Music,Recycle Bin" />
      <group name="Drives" items="abanto://,C://,D://,E://,F://" />
      <group name="Storage" items="Cloud / NetDrive,Network,Tags" />
      <footer action="Settings" />
    </sidebar>
    <canvas mode="grid" selection_border="#60A5FA" folder_color="#FACC15" />
    <preview width="220" collapsible="true" />
  </body>
  <statusbar height="24" left="count_selection" right="view_switch" />
</window>"##;

pub fn emit_initial_frame(
    ring: &AsutraCommandRing,
    state: &FileManagerState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) {
    // Window frame background
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        y,
        w,
        h,
        0xFF0A_1628,
        0xFF38_BDF8,
        0,
        10,
        248,
    ));

    // [ক] Top Tab & Title Bar (34px)
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 2,
        y + 2,
        w - 4,
        32,
        0xFF0F_223D,
        0xFF33_4155,
        0,
        8,
        250,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 12,
        y + 12,
        0xFFE2_E8F0,
        1,
        b"[Documents x] [Home x] [+]  filemanager.aep [AEP8]",
    ));

    // [খ] Navigation & Breadcrumb/Search Bar (36px)
    let nav_y = y + 36;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 4,
        nav_y,
        w - 8,
        32,
        0xFF0D_1C33,
        0xFF3B_82F6,
        0,
        6,
        246,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 12,
        nav_y + 10,
        0xFFBA_E6FD,
        1,
        b"<- -> ^ R | abanto:// > Documents | Search...",
    ));

    // [গ] Action Command Ribbon (36px)
    let rib_y = y + 70;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 4,
        rib_y,
        w - 8,
        32,
        0xFF10_2442,
        0xFF33_4155,
        0,
        6,
        245,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 12,
        rib_y + 10,
        0xFF93_C5FD,
        1,
        b"[+ New] Cut Copy Paste Rename Share Delete | Filter Sort View",
    ));

    // [ঘ] Left Navigation Tree (~200px)
    let body_y = y + 106;
    let body_h = (h - 134).max(80);
    let side_w = SIDEBAR_WIDTH_PX.min((w / 3).max(120));
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 4,
        body_y,
        side_w,
        body_h,
        0xFF0B_1A30,
        0xFF1E_3A5F,
        0,
        6,
        245,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 12,
        body_y + 10,
        0xFF60_A5FA,
        1,
        b"PINNED / DRIVES / NET",
    ));

    // [ঙ] Main File Canvas
    let canvas_x = x + side_w + 8;
    let canvas_w = (w - side_w - 12).max(120);
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        canvas_x,
        body_y,
        canvas_w,
        body_h,
        0xFF07_1324,
        0xFF33_4155,
        0,
        6,
        245,
    ));

    // Bottom Status Bar
    let st_y = y + h - 24;
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x + 4,
        st_y,
        w - 8,
        20,
        0xFF0F_223D,
        0xFF1E_3A5F,
        0,
        4,
        248,
    ));
    let label: &[u8] = if state.active_tab_count() > 0 {
        b"Ready | Zero-Heap AFS v24 | 30-day Trash"
    } else {
        b"0 tabs"
    };
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + 12,
        st_y + 6,
        0xFF94_A3B8,
        1,
        label,
    ));
}
