//! Abanto Graphical OS Installer & UEFI GPT Partition Manager (`#![no_std]`, Zero-Heap)
//!
//! Communicates via `abanto-abi` (`SETUP_SUBOP_*`) with `abantofs-v24` / `disk_setup.adm`
//! to scan/repair IEEE 802.3 CRC32 GPT tables, provision the 64 MiB FAT32 ESP,
//! create/format/delete `C://..F://` AFS24 partitions, deploy real kernel/OS/GUI/driver/app
//! artifacts, and finalize `EFI/BOOT/ABANTO.CFG`.

use abanto_abi::module_lifecycle::{
    PartitionTableSnapshot, FS_KIND_AFS24, FS_KIND_FAT32_ESP, FS_KIND_RAW, GPT_MAX_SLOTS,
    POWER_MODE_RESTART,
};

use crate::compositor::GpuCanvas;
use crate::core::{GuiVfsClient, LineFmt};
use crate::layout::Rect;
use crate::widgets::dispatch_power_action;
use crate::window::{win_mut, win_ref, Window, WindowKind, WindowManager, MAX_WINDOWS};

pub const SIZE_PRESETS: [(u64, &[u8]); 5] = [
    (512, b"512M"),
    (5120, b"5G"),
    (10240, b"10G"),
    (20480, b"20G"),
    (0, b"MAX"),
];

pub const INSTALL_STEPS: [&[u8]; 22] = [
    b"boot/abanto-kernel.akb",
    b"boot/abanto-os.aos",
    b"boot/asutra-gui.aui",
    b"boot/BOOTX64.EFI",
    b"samples/abantofs.adm",
    b"samples/ata_ahci.adm",
    b"samples/acpi_power.adm",
    b"samples/netstack.adm",
    b"samples/hybrid_input.adm",
    b"samples/asutra_gpu.adm",
    b"samples/disk_setup.adm",
    b"samples/firefox.aep",
    b"samples/chrome.aep",
    b"samples/videoplayer.aep",
    b"samples/keyboard.aep",
    b"samples/setup.aep",
    b"samples/filemanager.aep",
    b"system/drivers/abantofs.adm",
    b"system/drivers/disk_setup.adm",
    b"apps/setup.aep",
    b"updates/abantofs_v25.adm",
    b"EFI/BOOT/ABANTO.CFG",
];

pub struct SetupWindowState {
    pub initialized: bool,
    pub snap: PartitionTableSnapshot,
    pub selected_slot: usize,
    pub size_preset_idx: usize,
    pub installing: bool,
    pub install_step: usize,
    pub install_done: bool,
    pub install_failed: bool,
    pub bytes_deployed: u64,
    pub status_msg: [u8; 88],
    pub status_len: u8,
}

impl SetupWindowState {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            snap: PartitionTableSnapshot::EMPTY,
            selected_slot: 1,
            size_preset_idx: 4, // Default to MAX on sparse QEMU disk
            installing: false,
            install_step: 0,
            install_done: false,
            install_failed: false,
            bytes_deployed: 0,
            status_msg: [0; 88],
            status_len: 0,
        }
    }

    pub fn set_status(&mut self, msg: &[u8]) {
        let n = msg.len().min(self.status_msg.len());
        self.status_msg[..n].copy_from_slice(&msg[..n]);
        self.status_len = n as u8;
    }

    pub fn status_bytes(&self) -> &[u8] {
        &self.status_msg[..self.status_len as usize]
    }
}

static mut SETUP_STATE: SetupWindowState = SetupWindowState::new();

pub fn setup_ref() -> &'static SetupWindowState {
    unsafe { &*core::ptr::addr_of!(SETUP_STATE) }
}

pub fn setup_mut() -> &'static mut SetupWindowState {
    unsafe { &mut *core::ptr::addr_of_mut!(SETUP_STATE) }
}

#[inline]
pub fn setup_is_installing() -> bool {
    setup_ref().installing
}

pub fn setup_refresh(volume: &mut GuiVfsClient) {
    let st = setup_mut();
    st.initialized = true;
    match volume.scan_gpt() {
        Ok(snap) => {
            st.snap = snap;
            if snap.target_slot != 0xFF && (snap.target_slot as usize) < GPT_MAX_SLOTS {
                st.selected_slot = snap.target_slot as usize;
            } else if snap.slots[1].present != 0 {
                st.selected_slot = 1;
            } else {
                st.selected_slot = 0;
            }
            let mut lf = LineFmt::new();
            lf.push_str("GPT scanned: ");
            lf.push_u64(snap.disk_size_mib);
            lf.push_str(" MiB, ");
            lf.push_u64(snap.slot_count as u64);
            lf.push_str(" parts, ");
            lf.push_u64(snap.largest_free_mib);
            lf.push_str(" MiB free");
            st.set_status(lf.as_bytes());
        }
        Err(e) => {
            let mut lf = LineFmt::new();
            lf.push_str("GPT scan error ");
            lf.push_u64(e.unsigned_abs());
            lf.push_str(" (check ata_ahci.adm / abantofs.adm)");
            st.set_status(lf.as_bytes());
        }
    }
}

struct SetupLayout {
    hdr: Rect,
    btn_rescan: Rect,
    btn_esp: Rect,
    size_btns: [Rect; 5],
    btn_new_part: Rect,
    btn_format: Rect,
    btn_delete: Rect,
    btn_set_target: Rect,
    btn_install: Rect,
    btn_restart: Rect,
    table_y: i32,
    prog_bar: Rect,
}

fn compute_setup_layout(body: Rect) -> SetupLayout {
    let bx = body.x + 8;
    let bw = (body.w - 16).max(200);
    let hdr = Rect {
        x: bx,
        y: body.y + 6,
        w: bw,
        h: 42,
    };

    let row1_y = body.y + 54;
    let btn_rescan = Rect { x: bx, y: row1_y, w: 60, h: 22 };
    let btn_esp = Rect { x: bx + 64, y: row1_y, w: 84, h: 22 };
    let mut size_btns = [Rect::ZERO; 5];
    let mut sx = bx + 154;
    let sws = [42, 34, 38, 38, 38];
    for i in 0..5 {
        size_btns[i] = Rect {
            x: sx,
            y: row1_y,
            w: sws[i],
            h: 22,
        };
        sx += sws[i] + 4;
    }
    let btn_new_part = Rect {
        x: sx + 2,
        y: row1_y,
        w: 88,
        h: 22,
    };

    let row2_y = body.y + 82;
    let btn_format = Rect { x: bx, y: row2_y, w: 88, h: 24 };
    let btn_delete = Rect { x: bx + 92, y: row2_y, w: 60, h: 24 };
    let btn_set_target = Rect { x: bx + 156, y: row2_y, w: 88, h: 24 };
    let btn_install = Rect { x: bx + 250, y: row2_y, w: 146, h: 24 };
    let btn_restart = Rect { x: bx + 402, y: row2_y, w: 104, h: 24 };

    let prog_bar = Rect {
        x: bx,
        y: body.y + body.h - 42,
        w: bw,
        h: 18,
    };

    SetupLayout {
        hdr,
        btn_rescan,
        btn_esp,
        size_btns,
        btn_new_part,
        btn_format,
        btn_delete,
        btn_set_target,
        btn_install,
        btn_restart,
        table_y: body.y + 114,
        prog_bar,
    }
}

fn push_guid_short(f: &mut LineFmt, g: &[u8; 16]) {
    f.push_hex_u8(g[3]);
    f.push_hex_u8(g[2]);
    f.push_hex_u8(g[1]);
    f.push_hex_u8(g[0]);
    f.push_str("-");
    f.push_hex_u8(g[5]);
    f.push_hex_u8(g[4]);
    f.push_str("..");
    f.push_hex_u8(g[14]);
    f.push_hex_u8(g[15]);
}

pub fn render_setup_body(canvas: &GpuCanvas, _win: &Window, body: Rect) {
    let st = setup_ref();
    let snap = &st.snap;
    let lo = compute_setup_layout(body);

    // 1. Header telemetry box
    canvas.panel(lo.hdr.x, lo.hdr.y, lo.hdr.w, lo.hdr.h, 0xFF0A_152B, 0xFF33_4155, 0, 5, 240);
    let mut h1 = LineFmt::new();
    h1.push_str("DISK: ");
    h1.push_u64(snap.disk_size_mib);
    h1.push_str(" MiB | FREE: ");
    h1.push_u64(snap.largest_free_mib);
    h1.push_str(" MiB | GPT CRC32: ");
    h1.push_str(if snap.header_crc32_ok != 0 && snap.entries_crc32_ok != 0 { "OK" } else { "NONE" });
    h1.push_str(" | BACKUP: ");
    h1.push_str(if snap.backup_gpt_ok != 0 { "OK" } else { "NONE" });
    h1.push_str(" | ESP: ");
    h1.push_str(if snap.esp_ready != 0 { "READY" } else { "NO" });
    canvas.text_fit(
        lo.hdr.x + 8,
        lo.hdr.y + 7,
        lo.hdr.w - 16,
        if snap.gpt_valid != 0 { 0xFF38_BDF8 } else { 0xFFFB_BF24 },
        1,
        h1.as_bytes(),
    );

    let mut h2 = LineFmt::new();
    h2.push_str("TARGET OS: ");
    if snap.target_slot != 0xFF && (snap.target_slot as usize) < GPT_MAX_SLOTS {
        let ts = &snap.slots[snap.target_slot as usize];
        h2.push_str("P");
        h2.push_u64((snap.target_slot + 1) as u64);
        if ts.drive_letter != 0 {
            h2.push_str(" (");
            h2.push_byte(ts.drive_letter);
            h2.push_str("://) ");
        } else {
            h2.push_str(" ");
        }
        push_guid_short(&mut h2, &ts.part_guid);
    } else {
        h2.push_str("NONE SELECTED");
    }
    h2.push_str(" | CFG: EFI/BOOT/ABANTO.CFG");
    canvas.text_fit(lo.hdr.x + 8, lo.hdr.y + 24, lo.hdr.w - 16, 0xFF34_D399, 1, h2.as_bytes());

    // 2. Row 1: Rescan, Ensure ESP, Size Presets, + New Part
    canvas.panel(
        lo.btn_rescan.x,
        lo.btn_rescan.y,
        lo.btn_rescan.w,
        lo.btn_rescan.h,
        0xFF1E_3A5F,
        0xFF60_A5FA,
        0,
        4,
        240,
    );
    canvas.text(lo.btn_rescan.x + 6, lo.btn_rescan.y + 7, 0xFFF8_FAFC, 1, b"RESCAN");

    canvas.panel(
        lo.btn_esp.x,
        lo.btn_esp.y,
        lo.btn_esp.w,
        lo.btn_esp.h,
        if snap.esp_ready != 0 { 0xFF06_5F46 } else { 0xFF92_400E },
        if snap.esp_ready != 0 { 0xFF34_D399 } else { 0xFFFB_BF24 },
        0,
        4,
        240,
    );
    canvas.text(lo.btn_esp.x + 6, lo.btn_esp.y + 7, 0xFFF8_FAFC, 1, b"ENSURE ESP");

    for (i, &(_, lbl)) in SIZE_PRESETS.iter().enumerate() {
        let br = lo.size_btns[i];
        if br.x + br.w > body.x + body.w - 94 {
            continue;
        }
        let act = st.size_preset_idx == i;
        canvas.panel(
            br.x,
            br.y,
            br.w,
            br.h,
            if act { 0xFF1D_4ED8 } else { 0xFF13_233E },
            if act { 0xFF7D_D3FC } else { 0xFF47_5569 },
            0,
            4,
            235,
        );
        canvas.text_fit(br.x + 5, br.y + 7, br.w - 8, 0xFFF8_FAFC, 1, lbl);
    }

    if lo.btn_new_part.x + lo.btn_new_part.w <= body.x + body.w - 6 {
        canvas.panel(
            lo.btn_new_part.x,
            lo.btn_new_part.y,
            lo.btn_new_part.w,
            lo.btn_new_part.h,
            0xFF06_5F46,
            0xFF34_D399,
            0,
            4,
            240,
        );
        canvas.text(lo.btn_new_part.x + 6, lo.btn_new_part.y + 7, 0xFFF8_FAFC, 1, b"+ NEW PART");
    }

    // 3. Row 2: Format, Delete, Set Target, Install OS, Restart
    canvas.panel(
        lo.btn_format.x,
        lo.btn_format.y,
        lo.btn_format.w,
        lo.btn_format.h,
        0xFF1E_40AF,
        0xFF60_A5FA,
        0,
        4,
        240,
    );
    canvas.text(lo.btn_format.x + 6, lo.btn_format.y + 8, 0xFFF8_FAFC, 1, b"FORMAT AFS");

    canvas.panel(
        lo.btn_delete.x,
        lo.btn_delete.y,
        lo.btn_delete.w,
        lo.btn_delete.h,
        0xFF7F_1D1D,
        0xFFF8_7171,
        0,
        4,
        240,
    );
    canvas.text(lo.btn_delete.x + 6, lo.btn_delete.y + 8, 0xFFF8_FAFC, 1, b"DELETE");

    canvas.panel(
        lo.btn_set_target.x,
        lo.btn_set_target.y,
        lo.btn_set_target.w,
        lo.btn_set_target.h,
        0xFF5B_21B6,
        0xFFA7_8BFA,
        0,
        4,
        240,
    );
    canvas.text(lo.btn_set_target.x + 6, lo.btn_set_target.y + 8, 0xFFF8_FAFC, 1, b"SET TARGET");

    canvas.panel(
        lo.btn_install.x,
        lo.btn_install.y,
        lo.btn_install.w,
        lo.btn_install.h,
        if st.installing {
            0xFF92_400E
        } else if st.install_done {
            0xFF06_5F46
        } else {
            0xFF04_7857
        },
        if st.installing { 0xFFFB_BF24 } else { 0xFF34_D399 },
        0,
        5,
        248,
    );
    canvas.text(
        lo.btn_install.x + 8,
        lo.btn_install.y + 8,
        0xFFF8_FAFC,
        1,
        if st.installing {
            b"INSTALLING OS..."
        } else {
            b"INSTALL ABANTO OS"
        },
    );

    if st.install_done && lo.btn_restart.x + lo.btn_restart.w <= body.x + body.w - 6 {
        canvas.panel(
            lo.btn_restart.x,
            lo.btn_restart.y,
            lo.btn_restart.w,
            lo.btn_restart.h,
            0xFFB4_5309,
            0xFFFB_BF24,
            0,
            5,
            250,
        );
        canvas.text(lo.btn_restart.x + 8, lo.btn_restart.y + 8, 0xFFFE_F3C7, 1, b"RESTART NOW");
    }

    // 4. Partition table header + 8 GPT slots
    canvas.text_fit(
        lo.hdr.x + 6,
        lo.table_y,
        lo.hdr.w - 12,
        0xFF2D_D4BF,
        1,
        b"PART  DRV    FILESYSTEM     SIZE     LABEL            FLAGS",
    );

    let rows_y = lo.table_y + 16;
    let max_rows = ((lo.prog_bar.y - rows_y - 4) / 23).clamp(1, GPT_MAX_SLOTS as i32) as usize;
    for i in 0..max_rows {
        let s = &snap.slots[i];
        let ry = rows_y + (i as i32) * 23;
        let is_sel = st.selected_slot == i;
        let is_tgt = s.is_target_os != 0;
        let bg = if is_sel {
            0xFF1E_3A5F
        } else if s.present != 0 {
            0xFF0F_172A
        } else {
            0xFF08_0E1A
        };
        let bdr = if is_sel {
            0xFF38_BDF8
        } else if is_tgt {
            0xFF34_D399
        } else {
            0xFF33_4155
        };
        canvas.panel(lo.hdr.x, ry, lo.hdr.w, 21, bg, bdr, 0, 4, 232);

        let mut rf = LineFmt::new();
        rf.push_str("P");
        rf.push_u64((i + 1) as u64);
        rf.push_str("    ");
        if s.present == 0 {
            rf.push_str("--     FREE-SLOT      0 MiB    (unallocated)");
            canvas.text_fit(lo.hdr.x + 8, ry + 6, lo.hdr.w - 16, 0xFF64_748B, 1, rf.as_bytes());
            continue;
        }
        if s.is_esp != 0 {
            rf.push_str("ESP    ");
        } else if s.drive_letter != 0 {
            rf.push_byte(s.drive_letter);
            rf.push_str("://   ");
        } else {
            rf.push_str("---    ");
        }

        let fs_str: &[u8] = match s.fs_kind {
            FS_KIND_FAT32_ESP => b"FAT32-ESP     ",
            FS_KIND_AFS24 => b"ABANTO-AFS24  ",
            FS_KIND_RAW => b"RAW           ",
            _ => b"UNKNOWN       ",
        };
        rf.push_bytes(fs_str);
        rf.push_u64(s.size_mib);
        rf.push_str("M  ");
        rf.push_padded(s.label_bytes(), 14);
        if s.is_esp != 0 {
            rf.push_str(" [BOOT ESP]");
        } else if s.is_target_os != 0 {
            rf.push_str(" [TARGET OS]");
        } else if s.mounted != 0 {
            rf.push_str(" [MOUNTED]");
        }
        let col = if s.is_target_os != 0 {
            0xFF34_D399
        } else if s.is_esp != 0 {
            0xFFFB_BF24
        } else if s.fs_kind == FS_KIND_AFS24 {
            0xFF93_C5FD
        } else {
            0xFFE2_E8F0
        };
        canvas.text_fit(lo.hdr.x + 8, ry + 6, lo.hdr.w - 16, col, 1, rf.as_bytes());
    }

    // 5. Progress bar
    canvas.panel(lo.prog_bar.x, lo.prog_bar.y, lo.prog_bar.w, lo.prog_bar.h, 0xFF0A_152B, 0xFF33_4155, 0, 4, 240);
    let total_steps = INSTALL_STEPS.len();
    let pct = if st.install_done {
        100
    } else if total_steps > 0 {
        ((st.install_step * 100) / total_steps).min(100) as i32
    } else {
        0
    };
    if pct > 0 {
        let fill_w = (((lo.prog_bar.w - 4) * pct) / 100).max(6);
        let fill_col = if st.install_failed {
            0xFFDC_2626
        } else if st.install_done {
            0xFF10_B981
        } else {
            0xFF25_63EB
        };
        canvas.panel(lo.prog_bar.x + 2, lo.prog_bar.y + 2, fill_w, lo.prog_bar.h - 4, fill_col, fill_col, 0, 3, 245);
    }
    let mut pf = LineFmt::new();
    if st.installing {
        pf.push_str("DEPLOYING ");
        pf.push_u64(pct as u64);
        pf.push_str("% (");
        pf.push_u64(st.install_step as u64);
        pf.push_str("/");
        pf.push_u64(total_steps as u64);
        pf.push_str(") | ");
        pf.push_u64(st.bytes_deployed / 1024);
        pf.push_str(" KiB | ");
        if st.install_step < total_steps {
            pf.push_bytes(INSTALL_STEPS[st.install_step]);
        }
    } else if st.install_done {
        pf.push_str("INSTALL COMPLETE 100% | ");
        pf.push_u64(st.bytes_deployed / 1024);
        pf.push_str(" KiB | UEFI ABANTO.CFG READY");
    } else {
        pf.push_str("READY TO INSTALL TO SELECTED ABANTO-AFS24 TARGET PARTITION");
    }
    canvas.text_fit(lo.prog_bar.x + 8, lo.prog_bar.y + 5, lo.prog_bar.w - 16, 0xFFF8_FAFC, 1, pf.as_bytes());

    // 6. Status footer
    canvas.text_fit(
        body.x + 10,
        body.y + body.h - 18,
        body.w - 20,
        if st.install_failed { 0xFFF8_7171 } else { 0xFF38_BDF8 },
        1,
        st.status_bytes(),
    );
}

#[allow(clippy::too_many_arguments)]
pub fn handle_setup_click(
    win_slot: usize,
    cx: i32,
    cy: i32,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    power_cap: Option<u64>,
) {
    let w_rect = win_ref(win_slot).rect;
    let body = Rect {
        x: w_rect.x + 6,
        y: w_rect.y + crate::layout::TITLE_H,
        w: w_rect.w - 12,
        h: (w_rect.h - crate::layout::TITLE_H - 6).max(40),
    };
    let lo = compute_setup_layout(body);

    if lo.btn_rescan.contains(cx, cy) {
        let _ = volume.rescan_mounts();
        setup_refresh(volume);
        win_mut(win_slot).set_status(setup_ref().status_bytes());
        return;
    }

    if lo.btn_esp.contains(cx, cy) {
        match volume.ensure_esp() {
            Ok(snap) => {
                let st = setup_mut();
                st.snap = snap;
                st.set_status(b"64 MiB FAT32 ESP verified & formatted with IEEE CRC32 GPT");
            }
            Err(e) => {
                let mut f = LineFmt::new();
                f.push_str("ENSURE ESP error ");
                f.push_u64(e.unsigned_abs());
                setup_mut().set_status(f.as_bytes());
            }
        }
        win_mut(win_slot).set_status(setup_ref().status_bytes());
        return;
    }

    for i in 0..5 {
        if lo.size_btns[i].contains(cx, cy) {
            setup_mut().size_preset_idx = i;
            let mut f = LineFmt::new();
            f.push_str("New partition size preset: ");
            f.push_bytes(SIZE_PRESETS[i].1);
            setup_mut().set_status(f.as_bytes());
            win_mut(win_slot).set_status(setup_ref().status_bytes());
            return;
        }
    }

    if lo.btn_new_part.contains(cx, cy) {
        let size_mib = SIZE_PRESETS[setup_ref().size_preset_idx].0;
        match volume.create_partition_mib(size_mib, b"ABANTO-OS") {
            Ok(snap) => {
                let st = setup_mut();
                st.snap = snap;
                for i in (1..GPT_MAX_SLOTS).rev() {
                    if snap.slots[i].present != 0 {
                        st.selected_slot = i;
                        break;
                    }
                }
                let mut f = LineFmt::new();
                f.push_str("Created GPT partition P");
                f.push_u64((st.selected_slot + 1) as u64);
                f.push_str(" (click FORMAT AFS to mount)");
                st.set_status(f.as_bytes());
            }
            Err(e) => {
                let mut f = LineFmt::new();
                f.push_str("NEW PART failed (err ");
                f.push_u64(e.unsigned_abs());
                f.push_str(" - check free space)");
                setup_mut().set_status(f.as_bytes());
            }
        }
        win_mut(win_slot).set_status(setup_ref().status_bytes());
        return;
    }

    if lo.btn_format.contains(cx, cy) {
        let slot = setup_ref().selected_slot as u8;
        match volume.format_partition(slot) {
            Ok(snap) => {
                let _ = volume.rescan_mounts();
                let st = setup_mut();
                st.snap = snap;
                let mut f = LineFmt::new();
                f.push_str("Formatted P");
                f.push_u64((slot + 1) as u64);
                if snap.slots[slot as usize].drive_letter != 0 {
                    f.push_str(" -> mounted as ");
                    f.push_byte(snap.slots[slot as usize].drive_letter);
                    f.push_str(":// (AFS24)");
                } else {
                    f.push_str(" -> FAT32-ESP");
                }
                st.set_status(f.as_bytes());
            }
            Err(e) => {
                let mut f = LineFmt::new();
                f.push_str("FORMAT failed (err ");
                f.push_u64(e.unsigned_abs());
                f.push_str(")");
                setup_mut().set_status(f.as_bytes());
            }
        }
        win_mut(win_slot).set_status(setup_ref().status_bytes());
        return;
    }

    if lo.btn_delete.contains(cx, cy) {
        let slot = setup_ref().selected_slot as u8;
        if slot == 0 && setup_ref().snap.slots[0].is_esp != 0 {
            setup_mut().set_status(b"Cannot delete active FAT32 EFI System Partition (P1)");
            win_mut(win_slot).set_status(setup_ref().status_bytes());
            return;
        }
        match volume.delete_partition(slot) {
            Ok(snap) => {
                let _ = volume.rescan_mounts();
                let st = setup_mut();
                st.snap = snap;
                let mut f = LineFmt::new();
                f.push_str("Deleted GPT partition P");
                f.push_u64((slot + 1) as u64);
                st.set_status(f.as_bytes());
            }
            Err(e) => {
                let mut f = LineFmt::new();
                f.push_str("DELETE failed (err ");
                f.push_u64(e.unsigned_abs());
                f.push_str(")");
                setup_mut().set_status(f.as_bytes());
            }
        }
        win_mut(win_slot).set_status(setup_ref().status_bytes());
        return;
    }

    if lo.btn_set_target.contains(cx, cy) {
        let slot = setup_ref().selected_slot as u8;
        match volume.set_target_os_partition(slot) {
            Ok(snap) => {
                let _ = volume.rescan_mounts();
                let st = setup_mut();
                st.snap = snap;
                let mut f = LineFmt::new();
                f.push_str("Set P");
                f.push_u64((slot + 1) as u64);
                f.push_str(" as Target OS volume (abanto://)");
                st.set_status(f.as_bytes());
            }
            Err(e) => {
                let mut f = LineFmt::new();
                f.push_str("SET TARGET failed (err ");
                f.push_u64(e.unsigned_abs());
                f.push_str(" - format AFS24 first)");
                setup_mut().set_status(f.as_bytes());
            }
        }
        win_mut(win_slot).set_status(setup_ref().status_bytes());
        return;
    }

    if lo.btn_install.contains(cx, cy) && !setup_ref().installing {
        start_install(win_slot, volume);
        return;
    }

    if setup_ref().install_done && lo.btn_restart.contains(cx, cy) {
        dispatch_power_action(power_cap, volume, POWER_MODE_RESTART, wm);
        wm.damage.mark_full();
        return;
    }

    // Check partition slot row selection
    let rows_y = lo.table_y + 16;
    let max_rows = ((lo.prog_bar.y - rows_y - 4) / 23).clamp(1, GPT_MAX_SLOTS as i32) as usize;
    for i in 0..max_rows {
        let rr = Rect {
            x: lo.hdr.x,
            y: rows_y + (i as i32) * 23,
            w: lo.hdr.w,
            h: 21,
        };
        if rr.contains(cx, cy) {
            setup_mut().selected_slot = i;
            let s = setup_ref().snap.slots[i];
            let mut f = LineFmt::new();
            f.push_str("Selected P");
            f.push_u64((i + 1) as u64);
            if s.present == 0 {
                f.push_str(" (FREE SLOT - click + NEW PART)");
            } else if s.fs_kind == FS_KIND_RAW {
                f.push_str(" (RAW - click FORMAT AFS)");
            } else {
                f.push_str(" (");
                f.push_u64(s.size_mib);
                f.push_str(" MiB)");
            }
            setup_mut().set_status(f.as_bytes());
            win_mut(win_slot).set_status(setup_ref().status_bytes());
            return;
        }
    }
}

fn start_install(win_slot: usize, volume: &mut GuiVfsClient) {
    let st = setup_mut();
    let sel = st.selected_slot;
    if sel >= GPT_MAX_SLOTS || st.snap.slots[sel].present == 0 {
        st.set_status(b"Select an existing partition slot first!");
        win_mut(win_slot).set_status(st.status_bytes());
        return;
    }
    if st.snap.slots[sel].is_esp != 0 {
        st.set_status(b"Cannot install OS onto Partition 1 ESP - choose P2..P8");
        win_mut(win_slot).set_status(st.status_bytes());
        return;
    }
    if st.snap.esp_ready == 0 {
        if let Ok(snap) = volume.ensure_esp() {
            st.snap = snap;
        } else {
            st.set_status(b"Click ENSURE ESP before installing Abanto OS");
            win_mut(win_slot).set_status(st.status_bytes());
            return;
        }
    }
    if st.snap.slots[sel].fs_kind != FS_KIND_AFS24 {
        if let Ok(snap) = volume.format_partition(sel as u8) {
            st.snap = snap;
        } else {
            st.set_status(b"Format selected partition as AFS24 first!");
            win_mut(win_slot).set_status(st.status_bytes());
            return;
        }
    }
    st.installing = true;
    st.install_done = false;
    st.install_failed = false;
    st.install_step = 0;
    st.bytes_deployed = 0;
    st.set_status(b"Deploying kernel, OS, GUI, Ring-3 drivers & ABANTO.CFG...");
    win_mut(win_slot).set_status(st.status_bytes());
}

pub fn tick_setup_installer(wm: &mut WindowManager, volume: &mut GuiVfsClient) {
    if !setup_ref().installing {
        return;
    }
    let st = setup_mut();
    let step = st.install_step;
    if step >= INSTALL_STEPS.len() {
        st.installing = false;
        st.install_done = true;
        if let Ok(snap) = volume.rescan_mounts() {
            st.snap = snap;
        }
        let mut f = LineFmt::new();
        f.push_str("Install complete (");
        f.push_u64(st.bytes_deployed / 1024);
        f.push_str(" KiB) -> Ready to RESTART NOW!");
        st.set_status(f.as_bytes());
        mark_setup_windows_dirty(wm, st.status_bytes());
        return;
    }

    let target_slot = st.selected_slot as u8;
    let rel_path = INSTALL_STEPS[step];
    match volume.install_artifact_to_target(target_slot, rel_path) {
        Ok(bytes) => {
            st.bytes_deployed = st.bytes_deployed.saturating_add(bytes as u64);
            st.install_step += 1;
            let mut f = LineFmt::new();
            f.push_str("Installed ");
            f.push_bytes(rel_path);
            f.push_str(" (");
            f.push_u64(bytes as u64);
            f.push_str("B)");
            st.set_status(f.as_bytes());
            if st.install_step >= INSTALL_STEPS.len() {
                st.installing = false;
                st.install_done = true;
                if let Ok(snap) = volume.rescan_mounts() {
                    st.snap = snap;
                }
                st.set_status(b"Abanto OS installed + EFI/BOOT/ABANTO.CFG written! Click RESTART NOW");
            }
        }
        Err(e) => {
            // Skip missing optional artifacts cleanly unless it is critical ABANTO.CFG or kernel
            if step < 3 || rel_path == b"EFI/BOOT/ABANTO.CFG" {
                st.installing = false;
                st.install_failed = true;
                let mut f = LineFmt::new();
                f.push_str("Install error ");
                f.push_u64(e.unsigned_abs());
                f.push_str(" at ");
                f.push_bytes(rel_path);
                st.set_status(f.as_bytes());
            } else {
                st.install_step += 1;
            }
        }
    }
    mark_setup_windows_dirty(wm, st.status_bytes());
}

fn mark_setup_windows_dirty(wm: &mut WindowManager, status: &[u8]) {
    for slot in 0..MAX_WINDOWS {
        let w = win_ref(slot);
        if w.active && w.kind == WindowKind::Setup {
            let r = w.rect;
            win_mut(slot).set_status(status);
            wm.damage.mark_dirty(WindowManager::padded_shadow_rect(r));
        }
    }
}
