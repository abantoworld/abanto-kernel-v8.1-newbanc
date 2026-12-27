//! Standalone `#![no_std]` Zero-Heap Staticlib Build Target (`libabanto_sdk.a`)
//!
//! Compiles the `abanto-sdk` C/Driver ABI exports directly as a standalone
//! `staticlib` with its own `#[panic_handler]` so external C, C++, Zig, and Rust
//! projects can link `libabanto_sdk.a` without affecting the workspace `rlib`.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../../abanto-sdk/src/c_abi.rs"]
pub mod c_abi;
#[path = "../../abanto-sdk/src/drv_c_abi.rs"]
pub mod drv_c_abi;
#[path = "../../abanto-sdk/src/pqc_adm.rs"]
pub mod pqc_adm;
#[path = "../../abanto-sdk/src/pqc_aep.rs"]
pub mod pqc_aep;

include!("../../abanto-sdk/src/sdk_core.rs");

#[panic_handler]
fn staticlib_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    sys_exit(-1i64 as u64);
}
