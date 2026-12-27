//! ABANTO OS Setup & Partition Manager Application (`setup.aep`, app_id = 0 Auto-ID)
//!
//! 100% `#![no_std]`, Zero-Heap, Zero-POSIX Ring-3 sandboxed `.aep` application providing:
//! - Name-based service registration (`"app.setup"`).
//! - Service resolution for `"disk.setup"`, `"fs.abantofs"`, and `"power.acpi"`.
//! - Partition scan & installer state bootstrap over `AppContext.afs_file_cap` + `SdkVfsClient`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_lifecycle::{AppContext, PartitionTableSnapshot};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_sdk::{
    register_service, resolve_service, sdk_reboot_via_service, SdkVfsClient, SVC_APP_SETUP,
    SVC_DISK_SETUP, SVC_FS_ABANTOFS, SVC_KIND_AEP, SVC_POWER_ACPI,
};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AepFn = extern "C" fn(*mut AppContext) -> i64;

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepFn; 2] = [app_main, app_close];

#[repr(C)]
#[derive(Copy, Clone)]
struct SetupAppState {
    initialized: bool,
    app_id: u16,
    console_cap: u64,
    power_cap: u64,
    fs_cap: u64,
    disk_cap: u64,
    install_progress: u8,
    partition_count: u16,
    esp_ready: bool,
    installed: bool,
    snapshot: PartitionTableSnapshot,
}

static mut APP_STATE: SetupAppState = SetupAppState {
    initialized: false,
    app_id: 0,
    console_cap: 0,
    power_cap: 0,
    fs_cap: 0,
    disk_cap: 0,
    install_progress: 0,
    partition_count: 0,
    esp_ready: false,
    installed: false,
    snapshot: PartitionTableSnapshot::EMPTY,
};

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

#[no_mangle]
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -4;
    }
    let c = unsafe { &mut *ctx };
    if c.abi_magic != ABANTO_ABI_MAGIC {
        return -9;
    }

    let ccap = c.console_cap.handle;
    let st = unsafe { &mut *core::ptr::addr_of_mut!(APP_STATE) };
    st.console_cap = ccap;
    st.fs_cap = if let Some(fs) = resolve_service(SVC_FS_ABANTOFS) {
        fs.cap_handle
    } else {
        c.afs_file_cap.handle
    };

    if let Some(disk) = resolve_service(SVC_DISK_SETUP) {
        st.disk_cap = disk.cap_handle;
    }
    if let Some(pwr) = resolve_service(SVC_POWER_ACPI) {
        st.power_cap = pwr.cap_handle;
    }

    if st.fs_cap != 0 {
        let client = SdkVfsClient::new(st.fs_cap);
        if let Ok(snap) = client.scan_gpt() {
            st.snapshot = snap;
            st.partition_count = snap.slot_count;
            st.esp_ready = snap.esp_ready != 0;
        }
    }

    // Touch reboot helper linkage without triggering reboot
    let _reboot_ref: fn(u64) -> i64 = sdk_reboot_via_service;

    // Register "app.setup" service with Auto-ID (0 -> >= 1000)
    let reg_rc = register_service(
        SVC_APP_SETUP,
        0,
        SVC_KIND_AEP,
        0x0800,
        st.fs_cap,
        0,
    );

    match reg_rc {
        Ok(id) => {
            st.app_id = id;
            st.initialized = true;
            log(
                ccap,
                b"[APP-SETUP] setup.aep online (Abanto OS Installer, svc='app.setup').\n",
            );
            0
        }
        Err(e) => {
            log(ccap, b"[APP-SETUP] Failed to register 'app.setup' service.\n");
            e as i64
        }
    }
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(APP_STATE) };
    st.initialized = false;
    log(st.console_cap, b"[APP-SETUP] setup.aep closed.\n");
    let _ = ctx;
    0
}
