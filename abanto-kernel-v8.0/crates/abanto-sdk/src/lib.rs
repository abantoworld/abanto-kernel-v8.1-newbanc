//! ABANTO-OS Public Developer SDK (`crates/abanto-sdk`, `#![no_std]`, Zero-Heap)
//!
//! Enables independent third-party developers to build standalone `.adm` (`ADM8`)
//! drivers and `.aep` (`AEP8`) sandboxed user applications without hardcoded numeric
//! module IDs or internal kernel knowledge.
//!
//! Key guarantees:
//! - 100% `#![no_std]` and strict zero-heap (fixed-size static arrays & stack buffers only).
//! - Dynamic Auto-ID (`id = 0` -> runtime ID `>= 1000` assigned by `abanto-os.aos`).
//! - Name-based Service Discovery (`[ServiceEntry; 64]`, fixed 32-byte ASCII names).
//! - Clean builders for 32-byte `ADM8` / `AEP8` binary headers with FNV-1a 64-bit checksums.
//! - Thin wrappers for GDI v1.0, VFS (`abanto://` / `usb0://`), IPC, and Power control.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod c_abi;
pub mod drv_c_abi;
pub mod pqc_adm;
pub mod pqc_aep;

include!("sdk_core.rs");
