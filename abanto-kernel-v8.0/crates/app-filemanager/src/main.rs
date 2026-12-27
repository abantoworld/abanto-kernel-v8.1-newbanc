//! Abanto File Manager Sandboxed User Application (`filemanager.aep`, `AEP8`, `app_id = 205`)
//!
//! 100% `#![no_std]` Ring-3 `.aep` file manager with strictly ZERO hardware privileges
//! (no MMIO, no DMA, no IRQ, no raw block I/O) and ZERO heap allocation.
//! - Isolated AppData sandbox: `abanto://users/appdata/filemanager/settings.cfg`
//! - Pixel-exact tabbed workspace (`MAX_TABS = 6`), breadcrumb/search bar, command ribbon,
//!   sidebar tree (Pinned / Drives / Storage & Network), typed icon canvas, status bar
//! - `abantofs.adm` v24 VFS integration (`MAX_DIR_ENTRIES = 128`, 30-day Trash, `.aep` runner)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod state;
mod ui;

use abanto_abi::asutra_ring::AsutraCommandRing;
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::state::{FileManagerState, MAX_DIR_ENTRIES, MAX_TABS};
use crate::ui::{emit_initial_frame, FILEMANAGER_LAYOUT_XML};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

static mut FM_STATE: FileManagerState = FileManagerState::new();

#[no_mangle]
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    let state = unsafe { &mut *core::ptr::addr_of_mut!(FM_STATE) };
    *state = FileManagerState::new();
    state.init_default_tabs();

    let mut cfg_buf = [0u8; 64];
    let cfg_len = state.encode_settings(&mut cfg_buf);

    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 256 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            // Signature header: AEP8 | app_id=205 (0x00CD) | rev=1
            core::ptr::write_volatile(heap, 0x4145_5038_00CD_0001);
            core::ptr::write_volatile(heap.add(1), MAX_TABS as u64);
            core::ptr::write_volatile(heap.add(2), MAX_DIR_ENTRIES as u64);
            core::ptr::write_volatile(heap.add(3), FILEMANAGER_LAYOUT_XML.len() as u64);
            let dst = (a.user_heap_vaddr + 32) as *mut u8;
            core::ptr::copy_nonoverlapping(cfg_buf.as_ptr(), dst, cfg_len);
        }
    }

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"settings.cfg", true, &mut appdata_uri_buf) {
        let drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/netstack.adm", true)
            .is_err();
        let apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/filemanager.aep", false)
            .is_err();
        let cross_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/chrome/bookmarks.dat", true)
            .is_err();
        if drivers_blocked && apps_blocked && cross_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 256 {
                let dst = (a.user_heap_vaddr + 96) as *mut u8;
                let n = scoped_uri.len().min(96);
                unsafe {
                    core::ptr::copy_nonoverlapping(scoped_uri.as_ptr(), dst, n);
                }
            }
        }
    }

    if a.gpu_ring_cap.is_valid() && a.gpu_ring_cap.base_vaddr != 0 {
        let ring = unsafe { &*(a.gpu_ring_cap.base_vaddr as *const AsutraCommandRing) };
        if ring.magic == AsutraCommandRing::RING_MAGIC {
            emit_initial_frame(ring, state, a.window_x, a.window_y, a.window_w, a.window_h);
            let _ = sys_gpu_submit(a.gpu_ring_cap.handle);
            a.status_flags |= 0x2;
        }
    }

    a.status_flags |= 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);
    if appdata_ready {
        a.status_flags |= 0x4;
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:filemanager] Sandbox Cap: RW ONLY abanto://users/appdata/filemanager/ (MAX_TABS=6, MAX_DIR=128).\n",
        );
    } else {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:filemanager] app_main() running in Zero-HW Ring-3 sandbox.\n",
        );
    }
    0
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    a.status_flags = 0;
    let _ = sys_console_write(
        a.console_cap.handle,
        b"[AEP:filemanager] app_close() cleanly terminated File Manager sandbox.\n",
    );
    0
}
