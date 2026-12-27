//! Sample Sandboxed User Application: `firefox.aep` (`AEP8` — Madify-Inspired Privacy Browser)
//!
//! 100% `#![no_std]`, Zero-Heap, and Zero-POSIX Ring-3 `.aep` browser shell with strictly
//! ZERO hardware privileges (no MMIO, no DMA, no IRQ, no raw NVMe block I/O). Receives ONLY:
//! - Isolated user-space static arena (`ctx.user_heap_vaddr`)
//! - Scoped AFS v30 user file capability (`ctx.afs_file_cap`)
//! - `AsutraCommandRing` / `SurfaceGrant` window drawing capability (`ctx.gpu_ring_cap`)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod browser;
mod downloads;

use abanto_abi::asutra_ring::AsutraCommandRing;
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::browser::{autocomplete_ctrl_enter, MadifyBrowser, MAX_URL_LEN};

static mut BROWSER: MadifyBrowser = MadifyBrowser::new();

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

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

    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    browser.init_home();

    // Seed isolated DOM tab table signature inside user-space arena
    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 16 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            core::ptr::write_volatile(heap, 0x4145_5038_B200_0002);
        }
    }

    // Verify Ctrl+Enter URL autocomplete, static ROM blocklist, DoT & Download helpers without heap
    let mut ac_buf = [0u8; MAX_URL_LEN];
    let _ac_len = autocomplete_ctrl_enter(b"example", &mut ac_buf);
    let _ = crate::browser::is_blocked_url(b"https://doubleclick.net/ads.js");
    let _dot_req = browser.build_dot_config_request();
    let mut dl_name = [0u8; crate::downloads::MAX_FILE_NAME];
    let mut dl_dir = [0u8; crate::downloads::MAX_SAVE_DIR];
    let _ = crate::downloads::is_downloadable_url(b"https://example.com/release.txt");
    let _ = crate::downloads::extract_file_name(b"https://example.com/release.txt", &mut dl_name);
    let _ = crate::downloads::verify_dest_dir(a, crate::downloads::DEFAULT_SAVE_DIR, &mut dl_dir);
    browser.init_home();

    a.status_flags = 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"session.dat", true, &mut appdata_uri_buf) {
        let foreign_drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/abantofs.adm", true)
            .is_err();
        let foreign_apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/firefox.aep", false)
            .is_err();
        let cross_app_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/videoplayer/prefs.dat", true)
            .is_err();
        if foreign_drivers_blocked && foreign_apps_blocked && cross_app_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 128 {
                let path_dst = (a.user_heap_vaddr + 16) as *mut u8;
                let copy_len = scoped_uri.len().min(96);
                unsafe {
                    core::ptr::copy_nonoverlapping(scoped_uri.as_ptr(), path_dst, copy_len);
                }
            }
        }
    }

    if a.gpu_ring_cap.is_valid() && a.gpu_ring_cap.base_vaddr != 0 {
        let ring = unsafe { &*(a.gpu_ring_cap.base_vaddr as *const AsutraCommandRing) };
        if ring.magic == AsutraCommandRing::RING_MAGIC {
            browser.render_active_to_ring(
                ring,
                a.gpu_ring_cap.handle,
                a.window_x,
                a.window_y,
                a.window_w,
                a.window_h,
                appdata_ready,
            );
            a.status_flags |= 0x2;
        }
    }

    if appdata_ready {
        a.status_flags |= 0x4;
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:firefox] Madify zero-heap browser ready (Shield + DoT + Ember + Downloads + 12 themes).\n",
        );
    } else {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:firefox] app_main() running in Zero-HW Ring-3 sandbox (no AppData cap).\n",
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
    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    browser.wipe_all_ember_tabs();
    a.status_flags = 0;
    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 8 {
        unsafe { core::ptr::write_volatile(a.user_heap_vaddr as *mut u64, 0) };
    }
    let _ = sys_console_write(
        a.console_cap.handle,
        b"[AEP:firefox] app_close() zero-wiped Ember tabs and cleanly exited sandbox.\n",
    );
    0
}
