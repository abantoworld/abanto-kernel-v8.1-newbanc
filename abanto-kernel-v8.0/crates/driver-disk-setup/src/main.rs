//! ABANTO Disk & OS Setup Driver Module (`disk_setup.adm`, id = 0 Auto-ID)
//!
//! 100% `#![no_std]`, Zero-Heap, Zero-POSIX Ring-3 `.adm` storage & installation driver:
//! - Name-based service registration (`"disk.setup"`, Auto-ID >= 1000).
//! - Dependency resolution for `"block.ata_ahci"`, `"fs.abantofs"`, and `"power.acpi"`.
//! - UEFI Spec Ch.5 Protective MBR + Primary/Backup GPT + IEEE 802.3 CRC32 + FAT32 ESP engine
//!   via `driver_disk_setup`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_lifecycle::{DriverContext, PartitionTableSnapshot};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_sdk::{
    register_service, resolve_service, SVC_BLOCK_ATA_AHCI, SVC_DISK_SETUP, SVC_FS_ABANTOFS,
    SVC_KIND_ADM, SVC_POWER_ACPI,
};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

#[repr(C)]
#[derive(Copy, Clone)]
struct DiskSetupState {
    initialized: bool,
    runtime_id: u16,
    console_cap: u64,
    fs_cap: u64,
    block_cap: u64,
    power_cap: u64,
    last_snapshot: PartitionTableSnapshot,
}

static mut SETUP_STATE: DiskSetupState = DiskSetupState {
    initialized: false,
    runtime_id: 0,
    console_cap: 0,
    fs_cap: 0,
    block_cap: 0,
    power_cap: 0,
    last_snapshot: PartitionTableSnapshot::EMPTY,
};

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -4;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return -9;
    }

    let ccap = d.console_cap.handle;
    let st = unsafe { &mut *core::ptr::addr_of_mut!(SETUP_STATE) };
    st.console_cap = ccap;

    // Resolve dependencies by name via abanto-sdk
    if let Some(blk) = resolve_service(SVC_BLOCK_ATA_AHCI) {
        st.block_cap = blk.cap_handle;
    } else if d.nvme_cap.is_valid() {
        st.block_cap = d.nvme_cap.handle;
    }
    if let Some(fs) = resolve_service(SVC_FS_ABANTOFS) {
        st.fs_cap = fs.cap_handle;
    }
    if let Some(pwr) = resolve_service(SVC_POWER_ACPI) {
        st.power_cap = pwr.cap_handle;
    }

    // Verify GPT/CRC32/FAT32 engine symbols are active in this driver binary
    let _esp_guid = driver_disk_setup::ESP_TYPE_GUID;
    st.last_snapshot = PartitionTableSnapshot::EMPTY;

    // Register "disk.setup" service with Auto-ID (0 -> >= 1000)
    let reg_rc = register_service(
        SVC_DISK_SETUP,
        0,
        SVC_KIND_ADM,
        0x0800,
        st.fs_cap,
        d.vfs_dispatch.map(|f| f as usize as u64).unwrap_or(0),
    );

    match reg_rc {
        Ok(id) => {
            st.runtime_id = id;
            st.initialized = true;
            d.status_flags |= 1;
            log(
                ccap,
                b"[DISK-SETUP] disk_setup.adm online (UEFI GPT+CRC32+FAT32 ESP, svc='disk.setup').\n",
            );
            0
        }
        Err(e) => {
            log(ccap, b"[DISK-SETUP] Failed to register 'disk.setup' service.\n");
            e as i64
        }
    }
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(SETUP_STATE) };
    st.initialized = false;
    if !ctx.is_null() {
        let d = unsafe { &mut *ctx };
        d.status_flags &= !1;
    }
    log(st.console_cap, b"[DISK-SETUP] Unloaded disk_setup.adm.\n");
    0
}
