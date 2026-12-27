//! ABANTO-FORGE Host Developer SDK CLI (`abanto-forge`)
//!
//! Standalone host CLI allowing third-party developers to scaffold, compile,
//! post-quantum seal, verify, and install `#![no_std]` / freestanding zero-heap
//! `.aep` (`AEP8` v2) apps and `.adm` (`ADM8` v2) drivers without the kernel tree.
//!
//! Commands:
//!   abanto-forge new <name> --lang <rust|c|zig> --kind <gui|cli|drv>
//!   abanto-forge build <project_dir> [--install-img <path/to/abanto.img>] [--seal|--no-seal] [--id <n>] [--vid <hex>] [--did <hex>] [--out <path>]
//!   abanto-forge verify <artifact.aep|artifact.adm>

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

const ABANTO_BIN_VERSION: u16 = 0x0800;
const MAGIC_ADM8: [u8; 4] = *b"ADM8";
const MAGIC_AEP8: [u8; 4] = *b"AEP8";
const ADM_MODULE_BASE_VA: u64 = 0x0000_0000_0200_0000;
const AEP_APP_BASE_VA: u64 = 0x0000_0000_0300_0000;

const AEP8_FLAG_PQC_ENCRYPTED: u16 = 0x0100;
const AEP_PQC_MAGIC: [u8; 4] = *b"PQC8";
const AEP_PQC_VERSION: u16 = 2;
const AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;
const AEP_ENV_FLAG_STRIPPED: u32 = 1 << 0;
const AEP_ENV_FLAG_NO_ARCHIVE: u32 = 1 << 1;
const AEP_PQC_ENVELOPE_SIZE: usize = 848;
const AEP_ENV_AUTH_PREFIX_LEN: usize = AEP_PQC_ENVELOPE_SIZE - 32; // 816

const ADM_PQC_MAGIC: [u8; 4] = *b"ADMS";
const ADM_PQC_VERSION: u16 = 2;
const ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;
const ADM_SEC_FLAG_SIGNED: u16 = 1 << 0;
const ADM_SEC_FLAG_SEALED: u16 = 1 << 1;
const ADM_SEC_FLAG_STRIPPED: u16 = 1 << 2;
const ADM_SEC_FLAG_NO_ARCHIVE: u16 = 1 << 3;
const ADM_PQC_ENVELOPE_SIZE: usize = 864;
const ADM_ENV_POLY_PREFIX_LEN: usize = 800;
const ADM_ENV_AUTH_PREFIX_LEN: usize = ADM_PQC_ENVELOPE_SIZE - 32; // 832

const MLKEM_N: usize = 256;
const MLKEM_Q: u16 = 3329;
const MLKEM_CT_BYTES: usize = 768;

const SYSTEM_MLKEM_SEED_A: [u8; 32] = [
    0x41, 0x42, 0x41, 0x4E, 0x54, 0x4F, 0x38, 0x2D,
    0x4D, 0x4C, 0x4B, 0x45, 0x4D, 0x35, 0x31, 0x32,
    0x50, 0x51, 0x43, 0x2D, 0x41, 0x45, 0x50, 0x38,
    0x53, 0x45, 0x45, 0x44, 0x32, 0x34, 0x32, 0x36,
];

const SYSTEM_MLKEM_SECRET_SEED: [u8; 32] = [
    0x9B, 0x37, 0xD1, 0x5E, 0x0A, 0x74, 0xC8, 0x21,
    0x6F, 0xE2, 0x4D, 0x89, 0xB3, 0x16, 0x5C, 0xA0,
    0x77, 0x2E, 0x91, 0xD4, 0x38, 0x62, 0xF5, 0x0C,
    0x85, 0x1A, 0xCE, 0x47, 0x23, 0xB8, 0x69, 0xE0,
];

// ABANTO-AFS24 GPT Partition 2 layout (matches xtask/src/main.rs)
const SECTOR_SIZE: usize = 512;
const AFS24_PART_START_LBA: usize = 133_120;
const AFS_V24_DATA_START_LBA: u64 = 32_768;
const SUPERBLOCK_MIRROR_LBAS: [u64; 3] = [0, 16_384, 32_766];
const DESCRIPTOR_MIRROR_LBAS: [u64; 3] = [32_000, 32_001, 32_767];
const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
const AFS_V24_ETERNITY_HORIZON: u32 = 2426;
const VFS_ROOT_MAGIC: u32 = 0x5646_5324; // "VFS$"
const VFS_DIR_PAGE_MAGIC: u32 = 0x5644_5031; // "VDP1"
const QSE_KEY: [u8; 32] = [0x42u8; 32];

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x000000000000008B, 0x0000000000008089, 0x0000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum Lang {
    Rust,
    C,
    Cpp,
    Zig,
}

impl Lang {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" | "cc" => Some(Self::Cpp),
            "zig" => Some(Self::Zig),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Zig => "zig",
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum PkgKind {
    Gui,
    Cli,
    Drv,
}

impl PkgKind {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "gui" => Some(Self::Gui),
            "cli" => Some(Self::Cli),
            "drv" | "driver" | "adm" => Some(Self::Drv),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Gui => "gui",
            Self::Cli => "cli",
            Self::Drv => "drv",
        }
    }

    fn is_driver(self) -> bool {
        self == Self::Drv
    }

    fn ext(self) -> &'static str {
        if self.is_driver() { "adm" } else { "aep" }
    }

    fn linker_script(self) -> &'static str {
        if self.is_driver() {
            "driver-adm.ld"
        } else {
            "app-aep.ld"
        }
    }
}

#[derive(Clone, Debug)]
struct ProjectMeta {
    name: String,
    lang: Lang,
    kind: PkgKind,
    id: u16,
    rev: u16,
    pci_vendor: u16,
    pci_device: u16,
    seal: bool,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        exit(1);
    }

    match args[0].as_str() {
        "new" => cmd_new(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "-h" | "--help" | "help" => print_usage(),
        other => {
            eprintln!("[abanto-forge] Unknown command: {other}");
            print_usage();
            exit(1);
        }
    }
}

fn print_usage() {
    println!(
        "abanto-forge 8.0 - ABANTO Standalone Developer SDK CLI\n\
         \n\
         Usage:\n\
           abanto-forge new <name> --lang <rust|c|zig> --kind <gui|cli|drv>\n\
           abanto-forge build <project_dir> [--install-img <path/to/abanto.img>] [--seal|--no-seal] [--id <n>] [--vid <hex>] [--did <hex>] [--out <path>]\n\
           abanto-forge verify <artifact.aep|artifact.adm>\n\
         \n\
         Environment:\n\
           ABANTO_SDK_HOME  Optional path to unpacked abanto-sdk-kit directory"
    );
}

fn die(msg: &str) -> ! {
    eprintln!("[abanto-forge] ERROR: {msg}");
    exit(1);
}

fn parse_hex_u16(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let s = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u16::from_str_radix(s, 16).ok()
}

fn validate_project_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 48 {
        return Err("Project name must be 1..=48 characters".into());
    }
    if name == "." || name == ".." {
        return Err("Invalid project name".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("Project name must use only ASCII letters, digits, '_' or '-'".into());
    }
    Ok(())
}

fn resolve_sdk_root() -> Option<PathBuf> {
    if let Ok(env_home) = env::var("ABANTO_SDK_HOME") {
        let p = PathBuf::from(env_home);
        if p.join("include").is_dir() || p.join("linker").is_dir() || p.join("lib").is_dir() {
            return Some(p);
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(bin_dir) = exe.parent() {
            if let Some(parent) = bin_dir.parent() {
                if parent.join("include").is_dir() || parent.join("linker").is_dir() {
                    return Some(parent.to_path_buf());
                }
            }
        }
    }
    // Fallback: running directly inside the abanto-kernel-v8.0 repo during development
    let cwd = env::current_dir().ok()?;
    let sdk_inc = cwd.join("crates/abanto-sdk/include");
    if sdk_inc.is_dir() {
        return Some(cwd);
    }
    None
}

fn copy_sdk_asset(dst: &Path, candidates: &[PathBuf]) -> bool {
    for src in candidates {
        if src.is_file() {
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::copy(src, dst).is_ok() {
                return true;
            }
        }
    }
    false
}

fn copy_sdk_files_into_project(proj: &Path, sdk_root: &Path) {
    let inc = proj.join("include");
    let lnk = proj.join("linker");
    let lib = proj.join("lib");
    let _ = fs::create_dir_all(&inc);
    let _ = fs::create_dir_all(&lnk);
    let _ = fs::create_dir_all(&lib);

    let ok_sdk_h = copy_sdk_asset(
        &inc.join("abanto_sdk.h"),
        &[
            sdk_root.join("include/abanto_sdk.h"),
            sdk_root.join("crates/abanto-sdk/include/abanto_sdk.h"),
        ],
    );
    let ok_drv_h = copy_sdk_asset(
        &inc.join("abanto_drv.h"),
        &[
            sdk_root.join("include/abanto_drv.h"),
            sdk_root.join("crates/abanto-sdk/include/abanto_drv.h"),
        ],
    );
    let ok_app_ld = copy_sdk_asset(
        &lnk.join("app-aep.ld"),
        &[
            sdk_root.join("linker/app-aep.ld"),
            sdk_root.join("crates/sample-videoplayer-app/app-aep.ld"),
        ],
    );
    let ok_drv_ld = copy_sdk_asset(
        &lnk.join("driver-adm.ld"),
        &[
            sdk_root.join("linker/driver-adm.ld"),
            sdk_root.join("crates/sample-audio-driver/driver-adm.ld"),
        ],
    );
    let ok_lib = copy_sdk_asset(
        &lib.join("libabanto_sdk.a"),
        &[
            sdk_root.join("lib/libabanto_sdk.a"),
            sdk_root.join("target/x86_64-unknown-none/release/libabanto_sdk.a"),
        ],
    );

    if ok_sdk_h && ok_drv_h && ok_app_ld && ok_drv_ld {
        println!("[abanto-forge] Copied headers and linker scripts from {}", sdk_root.display());
    } else {
        eprintln!(
            "[abanto-forge] WARN: Some SDK files were not found under {} (sdk.h={ok_sdk_h}, drv.h={ok_drv_h}, app.ld={ok_app_ld}, drv.ld={ok_drv_ld})",
            sdk_root.display()
        );
    }
    if ok_lib {
        println!("[abanto-forge] Copied lib/libabanto_sdk.a");
    } else {
        eprintln!("[abanto-forge] WARN: libabanto_sdk.a not found under {} (set ABANTO_SDK_HOME or run cargo xtask export-sdk).", sdk_root.display());
    }
}

fn cmd_new(args: &[String]) {
    let mut name: Option<String> = None;
    let mut lang: Option<Lang> = None;
    let mut kind: Option<PkgKind> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--lang" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --lang"));
            lang = Some(Lang::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --lang '{v}' (expected rust|c|zig)"))));
        } else if let Some(v) = a.strip_prefix("--lang=") {
            lang = Some(Lang::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --lang '{v}' (expected rust|c|zig)"))));
        } else if a == "--kind" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --kind"));
            kind = Some(PkgKind::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --kind '{v}' (expected gui|cli|drv)"))));
        } else if let Some(v) = a.strip_prefix("--kind=") {
            kind = Some(PkgKind::from_str(v).unwrap_or_else(|| die(&format!("Unsupported --kind '{v}' (expected gui|cli|drv)"))));
        } else if a.starts_with('-') {
            die(&format!("Unknown flag for 'new': {a}"));
        } else if name.is_none() {
            name = Some(a.to_string());
        } else {
            die(&format!("Unexpected positional argument: {a}"));
        }
        i += 1;
    }

    let proj_name = name.unwrap_or_else(|| die("Usage: abanto-forge new <name> --lang <rust|c|zig> --kind <gui|cli|drv>"));
    if let Err(e) = validate_project_name(&proj_name) {
        die(&e);
    }
    let lang = lang.unwrap_or(Lang::C);
    if lang == Lang::Cpp {
        die("Use --lang c for scaffolding C/C++ projects (you may rename src/main.c to src/main.cpp).");
    }
    let kind = kind.unwrap_or(PkgKind::Cli);

    let proj_dir = PathBuf::from(&proj_name);
    if proj_dir.exists() {
        die(&format!("Directory '{}' already exists", proj_dir.display()));
    }

    let src_dir = proj_dir.join("src");
    let cargo_cfg_dir = proj_dir.join(".cargo");
    fs::create_dir_all(&src_dir).unwrap_or_else(|e| die(&format!("Failed to create {}: {e}", src_dir.display())));
    fs::create_dir_all(&cargo_cfg_dir).unwrap_or_else(|e| die(&format!("Failed to create {}: {e}", cargo_cfg_dir.display())));

    // 1. Project manifest
    let manifest = format!(
        "# ABANTO-FORGE standalone zero-heap project manifest\n\
         name = \"{proj_name}\"\n\
         lang = \"{}\"\n\
         kind = \"{}\"\n\
         id = 0\n\
         rev = 1\n\
         pci_vendor = \"0x8086\"\n\
         pci_device = \"0x100E\"\n\
         seal = true\n",
        lang.as_str(),
        kind.as_str()
    );
    fs::write(proj_dir.join("abanto-forge.toml"), manifest)
        .unwrap_or_else(|e| die(&format!("Failed to write abanto-forge.toml: {e}")));

    // 2. IDE IntelliSense configs (.cargo/config.toml + compile_flags.txt)
    let linker_rel = format!("linker/{}", kind.linker_script());
    let cargo_config = format!(
        "[build]\n\
         target = \"x86_64-unknown-none\"\n\
         \n\
         [target.x86_64-unknown-none]\n\
         rustflags = [\"-C\", \"link-arg=-T{linker_rel}\", \"-C\", \"no-redzone=yes\", \"-C\", \"target-feature=-mmx,-sse,-sse2,+soft-float\"]\n"
    );
    fs::write(cargo_cfg_dir.join("config.toml"), cargo_config)
        .unwrap_or_else(|e| die(&format!("Failed to write .cargo/config.toml: {e}")));

    let compile_flags = "\
-target\n\
x86_64-unknown-none-elf\n\
-ffreestanding\n\
-fno-stack-protector\n\
-mno-red-zone\n\
-nostdlib\n\
-I./include\n";
    fs::write(proj_dir.join("compile_flags.txt"), compile_flags)
        .unwrap_or_else(|e| die(&format!("Failed to write compile_flags.txt: {e}")));

    // 3. Copy SDK headers, linker scripts, and staticlib if SDK root is located
    if let Some(sdk_root) = resolve_sdk_root() {
        copy_sdk_files_into_project(&proj_dir, &sdk_root);
    } else {
        eprintln!(
            "[abanto-forge] WARN: ABANTO_SDK_HOME not set; skipping copy of headers/linker/libabanto_sdk.a."
        );
    }

    // 4. Write starter source templates (100% #![no_std] / freestanding, strictly zero-heap)
    match lang {
        Lang::Rust => {
            let crate_ident = proj_name.replace('-', "_");
            let cargo_toml = format!(
                "[package]\n\
                 name = \"{proj_name}\"\n\
                 version = \"0.1.0\"\n\
                 edition = \"2021\"\n\
                 \n\
                 [lib]\n\
                 name = \"{crate_ident}\"\n\
                 path = \"src/main.rs\"\n\
                 crate-type = [\"staticlib\"]\n\
                 \n\
                 [profile.release]\n\
                 panic = \"abort\"\n\
                 opt-level = 2\n\
                 lto = false\n"
            );
            fs::write(proj_dir.join("Cargo.toml"), cargo_toml)
                .unwrap_or_else(|e| die(&format!("Failed to write Cargo.toml: {e}")));
            let rs_src = generate_rust_template(&proj_name, kind);
            fs::write(src_dir.join("main.rs"), rs_src)
                .unwrap_or_else(|e| die(&format!("Failed to write src/main.rs: {e}")));
        }
        Lang::C | Lang::Cpp => {
            let c_src = generate_c_template(&proj_name, kind);
            fs::write(src_dir.join("main.c"), c_src)
                .unwrap_or_else(|e| die(&format!("Failed to write src/main.c: {e}")));
        }
        Lang::Zig => {
            let zig_src = generate_zig_template(&proj_name, kind);
            fs::write(src_dir.join("main.zig"), zig_src)
                .unwrap_or_else(|e| die(&format!("Failed to write src/main.zig: {e}")));
        }
    }

    println!(
        "[abanto-forge] Created {} project '{}' (lang={}, kind={}, zero-heap)",
        if kind.is_driver() { ".adm driver" } else { ".aep app" },
        proj_name,
        lang.as_str(),
        kind.as_str()
    );
    println!("[abanto-forge] Next: abanto-forge build {proj_name}");
}

fn generate_rust_template(name: &str, kind: PkgKind) -> String {
    let svc_name = name.replace('-', "_");
    match kind {
        PkgKind::Cli => format!(
            "//! {name} - ABANTO Zero-Heap #![no_std] CLI Application (.aep / AEP8 v2)\n\
             \n\
             #![no_std]\n\
             #![no_main]\n\
             \n\
             use core::panic::PanicInfo;\n\
             \n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const VAULT_ACCESS_READ: u32 = 1 << 0;\n\
             const VAULT_ACCESS_WRITE: u32 = 1 << 1;\n\
             const VAULT_ACCESS_FORGE: u32 = 1 << 2;\n\
             \n\
             extern \"C\" {{\n\
                 fn abanto_sdk_bind_app_context(ctx: *const u8) -> i32;\n\
                 fn abanto_service_resolve(name_ptr: *const u8, name_len: usize) -> u32;\n\
                 fn abanto_fs_open(path_ptr: *const u8, path_len: usize, flags: u32) -> i32;\n\
                 fn abanto_fs_write(vault_handle: i32, buf: *const u8, len: usize) -> isize;\n\
                 fn abanto_fs_close(vault_handle: i32) -> i32;\n\
             }}\n\
             \n\
             #[panic_handler]\n\
             fn panic(_info: &PanicInfo) -> ! {{\n\
                 loop {{\n\
                     core::hint::spin_loop();\n\
                 }}\n\
             }}\n\
             \n\
             static STATE_URI: &[u8] = b\"abanto://users/appdata/{svc_name}/state.txt\";\n\
             static STATE_MSG: &[u8] = b\"{svc_name}=ok\\n\";\n\
             static SVC_FS: &[u8] = b\"fs.abantofs\";\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_main\"]\n\
             pub extern \"C\" fn app_main(ctx: *mut u8) -> i64 {{\n\
                 if ctx.is_null() {{\n\
                     return -4;\n\
                 }}\n\
                 let magic = unsafe {{ core::ptr::read_unaligned(ctx as *const u64) }};\n\
                 if magic != ABANTO_ABI_MAGIC {{\n\
                     return -4;\n\
                 }}\n\
                 let rc = unsafe {{ abanto_sdk_bind_app_context(ctx) }};\n\
                 if rc < 0 {{\n\
                     return rc as i64;\n\
                 }}\n\
                 let fs_id = unsafe {{ abanto_service_resolve(SVC_FS.as_ptr(), SVC_FS.len()) }};\n\
                 if fs_id != 0 {{\n\
                     let flags = VAULT_ACCESS_READ | VAULT_ACCESS_WRITE | VAULT_ACCESS_FORGE;\n\
                     let h = unsafe {{ abanto_fs_open(STATE_URI.as_ptr(), STATE_URI.len(), flags) }};\n\
                     if h >= 3 {{\n\
                         let _ = unsafe {{ abanto_fs_write(h, STATE_MSG.as_ptr(), STATE_MSG.len()) }};\n\
                         let _ = unsafe {{ abanto_fs_close(h) }};\n\
                     }}\n\
                 }}\n\
                 0\n\
             }}\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_close\"]\n\
             pub extern \"C\" fn app_close(_ctx: *mut u8) -> i64 {{\n\
                 0\n\
             }}\n"
        ),
        PkgKind::Gui => format!(
            "//! {name} - ABANTO Zero-Heap #![no_std] ASUTRA-GUI Application (.aep / AEP8 v2)\n\
             \n\
             #![no_std]\n\
             #![no_main]\n\
             \n\
             use core::panic::PanicInfo;\n\
             \n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             \n\
             #[repr(C, align(64))]\n\
             pub struct DoorbellDesc {{\n\
                 pub op: u32,\n\
                 pub flags: u32,\n\
                 pub conduit_slot: i32,\n\
                 pub status: i32,\n\
                 pub data_grant_id: u64,\n\
                 pub offset: u32,\n\
                 pub len: u32,\n\
                 pub bytes_done: u32,\n\
                 pub aux32: u32,\n\
                 pub tag: u64,\n\
                 pub aux0: u64,\n\
                 pub aux1: u64,\n\
             }}\n\
             \n\
             extern \"C\" {{\n\
                 fn abanto_sdk_bind_app_context(ctx: *const u8) -> i32;\n\
                 fn abanto_gui_create_window(title_ptr: *const u8, title_len: usize, w: u32, h: u32) -> i32;\n\
                 fn abanto_gui_draw_rect(win_id: i32, x: i32, y: i32, w: u32, h: u32, argb: u32) -> i32;\n\
                 fn abanto_gui_draw_text(win_id: i32, x: i32, y: i32, text_ptr: *const u8, text_len: usize, argb: u32) -> i32;\n\
                 fn abanto_gui_present(win_id: i32) -> i32;\n\
                 fn abanto_doorbell_push_fastpath(ring_ptr: *const u8, desc: *const DoorbellDesc) -> i32;\n\
             }}\n\
             \n\
             #[inline]\n\
             fn pulse_emit(ring_ptr: *const u8, tag: u64) {{\n\
                 if !ring_ptr.is_null() {{\n\
                     let desc = DoorbellDesc {{\n\
                         op: 0, flags: 0, conduit_slot: 0, status: 0, data_grant_id: 0,\n\
                         offset: 0, len: 0, bytes_done: 0, aux32: 0, tag, aux0: 0, aux1: 0,\n\
                     }};\n\
                     let _ = unsafe {{ abanto_doorbell_push_fastpath(ring_ptr, &desc) }};\n\
                 }}\n\
             }}\n\
             \n\
             #[panic_handler]\n\
             fn panic(_info: &PanicInfo) -> ! {{\n\
                 loop {{\n\
                     core::hint::spin_loop();\n\
                 }}\n\
             }}\n\
             \n\
             static TITLE: &[u8] = b\"{name}\";\n\
             static BANNER: &[u8] = b\"ASUTRA-GUI ZERO-HEAP READY\";\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_main\"]\n\
             pub extern \"C\" fn app_main(ctx: *mut u8) -> i64 {{\n\
                 if ctx.is_null() {{\n\
                     return -4;\n\
                 }}\n\
                 let magic = unsafe {{ core::ptr::read_unaligned(ctx as *const u64) }};\n\
                 if magic != ABANTO_ABI_MAGIC {{\n\
                     return -4;\n\
                 }}\n\
                 let rc = unsafe {{ abanto_sdk_bind_app_context(ctx) }};\n\
                 if rc < 0 {{\n\
                     return rc as i64;\n\
                 }}\n\
                 let win = unsafe {{ abanto_gui_create_window(TITLE.as_ptr(), TITLE.len(), 420, 220) }};\n\
                 if win > 0 {{\n\
                     unsafe {{\n\
                         let _ = abanto_gui_draw_rect(win, 0, 0, 420, 220, 0xFF0A_1628);\n\
                         let _ = abanto_gui_draw_rect(win, 16, 16, 388, 40, 0xFF13_4E8A);\n\
                         let _ = abanto_gui_draw_text(win, 28, 30, BANNER.as_ptr(), BANNER.len(), 0xFFE0_F2FE);\n\
                         let _ = abanto_gui_present(win);\n\
                     }}\n\
                     // AbPulseEmit bounded frame pump\n\
                     let mut frame: u64 = 0;\n\
                     while frame < 4 {{\n\
                         pulse_emit(core::ptr::null(), frame);\n\
                         core::hint::spin_loop();\n\
                         frame += 1;\n\
                     }}\n\
                 }}\n\
                 0\n\
             }}\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.app_close\"]\n\
             pub extern \"C\" fn app_close(_ctx: *mut u8) -> i64 {{\n\
                 0\n\
             }}\n"
        ),
        PkgKind::Drv => format!(
            "//! {name} - ABANTO Zero-Heap #![no_std] Ring-3 Driver (.adm / ADM8 v2)\n\
             \n\
             #![no_std]\n\
             #![no_main]\n\
             \n\
             use core::panic::PanicInfo;\n\
             \n\
             const ABANTO_DRV_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const ABANTO_DRV_AUTO_ID: u16 = 0;\n\
             const ABANTO_DRV_LOG_INFO: u32 = 0;\n\
             \n\
             extern \"C\" {{\n\
                 fn abanto_drv_bind_context(ctx: *const u8) -> i32;\n\
                 fn abanto_drv_register(name_ptr: *const u8, name_len: usize, requested_id: u16, version: u16, dispatch_fn: u64) -> i32;\n\
                 fn abanto_drv_map_mmio(bar_index: u32, size_bytes: usize, out_vaddr: *mut u64) -> i32;\n\
                 fn abanto_drv_alloc_static_dma(byte_len: usize, align: usize, out_vaddr: *mut u64, out_phys: *mut u64) -> i32;\n\
                 fn abanto_drv_log(level: u32, msg_ptr: *const u8, msg_len: usize) -> i32;\n\
             }}\n\
             \n\
             #[panic_handler]\n\
             fn panic(_info: &PanicInfo) -> ! {{\n\
                 loop {{\n\
                     core::hint::spin_loop();\n\
                 }}\n\
             }}\n\
             \n\
             static DRV_SVC: &[u8] = b\"drv.{svc_name}\";\n\
             static MSG_OK: &[u8] = b\"{name} initialized (ADM8 v2 zero-heap)\";\n\
             static MSG_UNLOAD: &[u8] = b\"{name} unloaded cleanly\";\n\
             \n\
             static mut G_MMIO_VA: u64 = 0;\n\
             static mut G_DMA_VA: u64 = 0;\n\
             static mut G_DMA_PA: u64 = 0;\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.module_init\"]\n\
             pub extern \"C\" fn module_init(ctx: *mut u8) -> i64 {{\n\
                 if ctx.is_null() {{\n\
                     return -4;\n\
                 }}\n\
                 let magic = unsafe {{ core::ptr::read_unaligned(ctx as *const u64) }};\n\
                 if magic != ABANTO_DRV_ABI_MAGIC {{\n\
                     return -4;\n\
                 }}\n\
                 let rc = unsafe {{ abanto_drv_bind_context(ctx) }};\n\
                 if rc < 0 {{\n\
                     return rc as i64;\n\
                 }}\n\
                 let id = unsafe {{ abanto_drv_register(DRV_SVC.as_ptr(), DRV_SVC.len(), ABANTO_DRV_AUTO_ID, 1, 0) }};\n\
                 if id < 0 {{\n\
                     return id as i64;\n\
                 }}\n\
                 let mut mmio_va: u64 = 0;\n\
                 let mut dma_va: u64 = 0;\n\
                 let mut dma_pa: u64 = 0;\n\
                 if unsafe {{ abanto_drv_map_mmio(0, 4096, &mut mmio_va) }} == 0 {{\n\
                     unsafe {{ G_MMIO_VA = mmio_va; }}\n\
                 }}\n\
                 if unsafe {{ abanto_drv_alloc_static_dma(4096, 4096, &mut dma_va, &mut dma_pa) }} == 0 {{\n\
                     unsafe {{\n\
                         G_DMA_VA = dma_va;\n\
                         G_DMA_PA = dma_pa;\n\
                     }}\n\
                 }}\n\
                 unsafe {{ let _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_OK.as_ptr(), MSG_OK.len()); }}\n\
                 0\n\
             }}\n\
             \n\
             #[no_mangle]\n\
             #[link_section = \".text.module_unload\"]\n\
             pub extern \"C\" fn module_unload(_ctx: *mut u8) -> i64 {{\n\
                 unsafe {{\n\
                     let _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD.as_ptr(), MSG_UNLOAD.len());\n\
                     G_MMIO_VA = 0;\n\
                     G_DMA_VA = 0;\n\
                     G_DMA_PA = 0;\n\
                 }}\n\
                 0\n\
             }}\n"
        ),
    }
}

fn generate_c_template(name: &str, kind: PkgKind) -> String {
    let svc_name = name.replace('-', "_");
    match kind {
        PkgKind::Cli => format!(
            "/* {name} - ABANTO Freestanding Zero-Heap CLI Application (.aep / AEP8 v2) */\n\
             #include \"abanto_sdk.h\"\n\
             \n\
             static const uint8_t SVC_FS[]    = \"fs.abantofs\";\n\
             static const uint8_t STATE_URI[] = \"abanto://users/appdata/{svc_name}/state.txt\";\n\
             static const uint8_t STATE_VAL[] = \"{svc_name}=ok\\n\";\n\
             static uint8_t g_io_buf[256];\n\
             \n\
             int64_t app_main(AbantoAppContext *ctx) {{\n\
                 if (ctx == NULL || ctx->abi_magic != ABANTO_ABI_MAGIC) {{\n\
                     return ABANTO_ERR_INVALID_HEADER;\n\
                 }}\n\
                 int32_t rc = abanto_sdk_bind_app_context(ctx);\n\
                 if (rc < 0) {{\n\
                     return rc;\n\
                 }}\n\
                 uint32_t fs_id = abanto_service_resolve(SVC_FS, sizeof(SVC_FS) - 1);\n\
                 if (fs_id != 0) {{\n\
                     int32_t h = abanto_fs_open(\n\
                         STATE_URI,\n\
                         sizeof(STATE_URI) - 1,\n\
                         VAULT_ACCESS_READ | VAULT_ACCESS_WRITE | VAULT_ACCESS_FORGE\n\
                     );\n\
                     if (h >= 3) {{\n\
                         abanto_fs_write(h, STATE_VAL, sizeof(STATE_VAL) - 1);\n\
                         (void)abanto_fs_read(h, g_io_buf, sizeof(g_io_buf));\n\
                         abanto_fs_close(h);\n\
                     }}\n\
                 }}\n\
                 return ABANTO_SDK_OK;\n\
             }}\n\
             \n\
             int64_t app_close(AbantoAppContext *ctx) {{\n\
                 (void)ctx;\n\
                 return ABANTO_SDK_OK;\n\
             }}\n"
        ),
        PkgKind::Gui => format!(
            "/* {name} - ABANTO Freestanding Zero-Heap ASUTRA-GUI App (.aep / AEP8 v2) */\n\
             #include \"abanto_sdk.h\"\n\
             \n\
             static const uint8_t WIN_TITLE[] = \"{name}\";\n\
             static const uint8_t BANNER[]    = \"ASUTRA-GUI ZERO-HEAP APP\";\n\
             \n\
             static void ab_pulse_emit(const AbantoDoorbellRingHeader *ring, uint64_t tag) {{\n\
                 if (ring == NULL) {{\n\
                     return;\n\
                 }}\n\
                 AbantoDoorbellDesc desc;\n\
                 for (size_t i = 0; i < sizeof(desc); ++i) {{\n\
                     ((uint8_t *)&desc)[i] = 0;\n\
                 }}\n\
                 desc.op  = ABANTO_DB_OP_NOP;\n\
                 desc.tag = tag;\n\
                 (void)abanto_doorbell_push_fastpath(ring, &desc);\n\
             }}\n\
             \n\
             int64_t app_main(AbantoAppContext *ctx) {{\n\
                 if (ctx == NULL || ctx->abi_magic != ABANTO_ABI_MAGIC) {{\n\
                     return ABANTO_ERR_INVALID_HEADER;\n\
                 }}\n\
                 int32_t rc = abanto_sdk_bind_app_context(ctx);\n\
                 if (rc < 0) {{\n\
                     return rc;\n\
                 }}\n\
                 int32_t win = abanto_gui_create_window(WIN_TITLE, sizeof(WIN_TITLE) - 1, 420, 220);\n\
                 if (win > 0) {{\n\
                     abanto_gui_draw_rect(win, 0, 0, 420, 220, 0xFF091D3Au);\n\
                     abanto_gui_draw_rect(win, 16, 16, 388, 40, 0xFF134E8Au);\n\
                     abanto_gui_draw_text(win, 28, 30, BANNER, sizeof(BANNER) - 1, 0xFFE0F2FEu);\n\
                     abanto_gui_present(win);\n\
                     for (uint64_t frame = 0; frame < 4; ++frame) {{\n\
                         ab_pulse_emit(NULL, frame);\n\
                     }}\n\
                 }}\n\
                 return ABANTO_SDK_OK;\n\
             }}\n\
             \n\
             int64_t app_close(AbantoAppContext *ctx) {{\n\
                 (void)ctx;\n\
                 return ABANTO_SDK_OK;\n\
             }}\n"
        ),
        PkgKind::Drv => format!(
            "/* {name} - ABANTO Freestanding Zero-Heap Driver (.adm / ADM8 v2) */\n\
             #include \"abanto_drv.h\"\n\
             \n\
             static const uint8_t DRV_SVC_NAME[] = \"drv.{svc_name}\";\n\
             static const uint8_t MSG_INIT[]     = \"{name} initialized (ADM8 v2 PQC)\";\n\
             static const uint8_t MSG_MMIO_OK[]  = \"PCIe BAR0 MMIO window claimed\";\n\
             static const uint8_t MSG_DMA_OK[]   = \"Static 4KiB zero-heap DMA pool ready\";\n\
             static const uint8_t MSG_UNLOAD[]   = \"{name} unloaded cleanly\";\n\
             \n\
             static uint64_t g_mmio_va = 0;\n\
             static uint64_t g_dma_va  = 0;\n\
             static uint64_t g_dma_pa  = 0;\n\
             static int32_t  g_drv_id  = 0;\n\
             \n\
             int64_t module_init(AbantoDriverContext *ctx) {{\n\
                 if (ctx == NULL || ctx->abi_magic != ABANTO_DRV_ABI_MAGIC) {{\n\
                     return ABANTO_DRV_ERR_INVALID_HDR;\n\
                 }}\n\
                 int32_t rc = abanto_drv_bind_context(ctx);\n\
                 if (rc < 0) {{\n\
                     return rc;\n\
                 }}\n\
                 g_drv_id = abanto_drv_register(\n\
                     DRV_SVC_NAME,\n\
                     sizeof(DRV_SVC_NAME) - 1,\n\
                     ABANTO_DRV_AUTO_ID,\n\
                     ctx->driver_rev,\n\
                     0\n\
                 );\n\
                 if (g_drv_id < 0) {{\n\
                     return g_drv_id;\n\
                 }}\n\
                 abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_INIT, sizeof(MSG_INIT) - 1);\n\
                 if (abanto_drv_map_mmio(0, 4096, &g_mmio_va) == ABANTO_DRV_OK) {{\n\
                     abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_MMIO_OK, sizeof(MSG_MMIO_OK) - 1);\n\
                 }}\n\
                 if (abanto_drv_alloc_static_dma(4096, 4096, &g_dma_va, &g_dma_pa) == ABANTO_DRV_OK) {{\n\
                     abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_DMA_OK, sizeof(MSG_DMA_OK) - 1);\n\
                 }}\n\
                 if (ctx->irq_line != 0xFF) {{\n\
                     (void)abanto_drv_ack_irq(ctx->irq_line);\n\
                 }}\n\
                 return ABANTO_DRV_OK;\n\
             }}\n\
             \n\
             int64_t module_unload(AbantoDriverContext *ctx) {{\n\
                 (void)ctx;\n\
                 abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD, sizeof(MSG_UNLOAD) - 1);\n\
                 g_mmio_va = 0;\n\
                 g_dma_va  = 0;\n\
                 g_dma_pa  = 0;\n\
                 return ABANTO_DRV_OK;\n\
             }}\n"
        ),
    }
}

fn generate_zig_template(name: &str, kind: PkgKind) -> String {
    let svc_name = name.replace('-', "_");
    match kind {
        PkgKind::Cli => format!(
            "// {name} - ABANTO Freestanding Zero-Heap Zig CLI App (.aep / AEP8 v2)\n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const VAULT_ACCESS_RW_FORGE: u32 = (1 << 0) | (1 << 1) | (1 << 2);\n\
             \n\
             extern fn abanto_sdk_bind_app_context(ctx: ?*const anyopaque) callconv(.C) i32;\n\
             extern fn abanto_service_resolve(name_ptr: [*]const u8, name_len: usize) callconv(.C) u32;\n\
             extern fn abanto_fs_open(path_ptr: [*]const u8, path_len: usize, flags: u32) callconv(.C) i32;\n\
             extern fn abanto_fs_write(vault_handle: i32, buf: [*]const u8, len: usize) callconv(.C) isize;\n\
             extern fn abanto_fs_close(vault_handle: i32) callconv(.C) i32;\n\
             \n\
             const SVC_FS = \"fs.abantofs\";\n\
             const STATE_URI = \"abanto://users/appdata/{svc_name}/state.txt\";\n\
             const STATE_VAL = \"{svc_name}=ok\\n\";\n\
             \n\
             export fn app_main(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 const ptr = ctx orelse return -4;\n\
                 const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                 if (magic.* != ABANTO_ABI_MAGIC) return -4;\n\
                 const rc = abanto_sdk_bind_app_context(ptr);\n\
                 if (rc < 0) return rc;\n\
                 if (abanto_service_resolve(SVC_FS.ptr, SVC_FS.len) != 0) {{\n\
                     const h = abanto_fs_open(STATE_URI.ptr, STATE_URI.len, VAULT_ACCESS_RW_FORGE);\n\
                     if (h >= 3) {{\n\
                         _ = abanto_fs_write(h, STATE_VAL.ptr, STATE_VAL.len);\n\
                         _ = abanto_fs_close(h);\n\
                     }}\n\
                 }}\n\
                 return 0;\n\
             }}\n\
             \n\
             export fn app_close(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 _ = ctx;\n\
                 return 0;\n\
             }}\n"
        ),
        PkgKind::Gui => format!(
            "// {name} - ABANTO Freestanding Zero-Heap Zig GUI App (.aep / AEP8 v2)\n\
             const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             \n\
             extern fn abanto_sdk_bind_app_context(ctx: ?*const anyopaque) callconv(.C) i32;\n\
             extern fn abanto_gui_create_window(title_ptr: [*]const u8, title_len: usize, w: u32, h: u32) callconv(.C) i32;\n\
             extern fn abanto_gui_draw_rect(win_id: i32, x: i32, y: i32, w: u32, h: u32, argb: u32) callconv(.C) i32;\n\
             extern fn abanto_gui_draw_text(win_id: i32, x: i32, y: i32, text_ptr: [*]const u8, text_len: usize, argb: u32) callconv(.C) i32;\n\
             extern fn abanto_gui_present(win_id: i32) callconv(.C) i32;\n\
             \n\
             const WIN_TITLE = \"{name}\";\n\
             const BANNER = \"ASUTRA-GUI ZIG ZERO-HEAP\";\n\
             \n\
             export fn app_main(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 const ptr = ctx orelse return -4;\n\
                 const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                 if (magic.* != ABANTO_ABI_MAGIC) return -4;\n\
                 const rc = abanto_sdk_bind_app_context(ptr);\n\
                 if (rc < 0) return rc;\n\
                 const win = abanto_gui_create_window(WIN_TITLE.ptr, WIN_TITLE.len, 420, 220);\n\
                 if (win > 0) {{\n\
                     _ = abanto_gui_draw_rect(win, 0, 0, 420, 220, 0xFF091D3A);\n\
                     _ = abanto_gui_draw_rect(win, 16, 16, 388, 40, 0xFF134E8A);\n\
                     _ = abanto_gui_draw_text(win, 28, 30, BANNER.ptr, BANNER.len, 0xFFE0F2FE);\n\
                     _ = abanto_gui_present(win);\n\
                 }}\n\
                 return 0;\n\
             }}\n\
             \n\
             export fn app_close(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 _ = ctx;\n\
                 return 0;\n\
             }}\n"
        ),
        PkgKind::Drv => format!(
            "// {name} - ABANTO Freestanding Zero-Heap Zig Driver (.adm / ADM8 v2)\n\
             const ABANTO_DRV_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;\n\
             const ABANTO_DRV_AUTO_ID: u16 = 0;\n\
             const ABANTO_DRV_LOG_INFO: u32 = 0;\n\
             \n\
             extern fn abanto_drv_bind_context(ctx: ?*const anyopaque) callconv(.C) i32;\n\
             extern fn abanto_drv_register(name_ptr: [*]const u8, name_len: usize, requested_id: u16, version: u16, dispatch_fn: u64) callconv(.C) i32;\n\
             extern fn abanto_drv_map_mmio(bar_index: u32, size_bytes: usize, out_vaddr: *u64) callconv(.C) i32;\n\
             extern fn abanto_drv_alloc_static_dma(byte_len: usize, align_val: usize, out_vaddr: *u64, out_phys: *u64) callconv(.C) i32;\n\
             extern fn abanto_drv_log(level: u32, msg_ptr: [*]const u8, msg_len: usize) callconv(.C) i32;\n\
             \n\
             const DRV_SVC = \"drv.{svc_name}\";\n\
             const MSG_INIT = \"{name} initialized (Zig ADM8 v2)\";\n\
             const MSG_UNLOAD = \"{name} unloaded cleanly\";\n\
             \n\
             var g_mmio_va: u64 = 0;\n\
             var g_dma_va: u64 = 0;\n\
             var g_dma_pa: u64 = 0;\n\
             \n\
             export fn module_init(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 const ptr = ctx orelse return -4;\n\
                 const magic: *const u64 = @ptrCast(@alignCast(ptr));\n\
                 if (magic.* != ABANTO_DRV_ABI_MAGIC) return -4;\n\
                 const rc = abanto_drv_bind_context(ptr);\n\
                 if (rc < 0) return rc;\n\
                 const id = abanto_drv_register(DRV_SVC.ptr, DRV_SVC.len, ABANTO_DRV_AUTO_ID, 1, 0);\n\
                 if (id < 0) return id;\n\
                 _ = abanto_drv_map_mmio(0, 4096, &g_mmio_va);\n\
                 _ = abanto_drv_alloc_static_dma(4096, 4096, &g_dma_va, &g_dma_pa);\n\
                 _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_INIT.ptr, MSG_INIT.len);\n\
                 return 0;\n\
             }}\n\
             \n\
             export fn module_unload(ctx: ?*anyopaque) callconv(.C) i64 {{\n\
                 _ = ctx;\n\
                 _ = abanto_drv_log(ABANTO_DRV_LOG_INFO, MSG_UNLOAD.ptr, MSG_UNLOAD.len);\n\
                 g_mmio_va = 0;\n\
                 g_dma_va = 0;\n\
                 g_dma_pa = 0;\n\
                 return 0;\n\
             }}\n"
        ),
    }
}

fn load_project_meta(proj_dir: &Path) -> ProjectMeta {
    let default_name = proj_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("abanto_pkg")
        .to_string();

    let mut meta = ProjectMeta {
        name: default_name,
        lang: Lang::C,
        kind: PkgKind::Cli,
        id: 0,
        rev: 1,
        pci_vendor: 0x8086,
        pci_device: 0x100E,
        seal: true,
    };

    let manifest_path = proj_dir.join("abanto-forge.toml");
    let mut lang_set = false;
    let mut kind_set = false;
    if let Ok(text) = fs::read_to_string(&manifest_path) {
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"').trim_matches('\'');
                match key {
                    "name" => meta.name = val.to_string(),
                    "lang" => {
                        if let Some(l) = Lang::from_str(val) {
                            meta.lang = l;
                            lang_set = true;
                        }
                    }
                    "kind" => {
                        if let Some(kd) = PkgKind::from_str(val) {
                            meta.kind = kd;
                            kind_set = true;
                        }
                    }
                    "id" => meta.id = val.parse::<u16>().unwrap_or(0),
                    "rev" => meta.rev = val.parse::<u16>().unwrap_or(1),
                    "pci_vendor" => {
                        if let Some(pv) = parse_hex_u16(val) {
                            meta.pci_vendor = pv;
                        }
                    }
                    "pci_device" => {
                        if let Some(pd) = parse_hex_u16(val) {
                            meta.pci_device = pd;
                        }
                    }
                    "seal" => meta.seal = val.eq_ignore_ascii_case("true") || val == "1",
                    _ => {}
                }
            }
        }
    }

    if !lang_set {
        if proj_dir.join("Cargo.toml").is_file() {
            meta.lang = Lang::Rust;
        } else if proj_dir.join("src/main.zig").is_file() || proj_dir.join("build.zig").is_file() {
            meta.lang = Lang::Zig;
        } else if proj_dir.join("src/main.cpp").is_file() || proj_dir.join("src/main.cc").is_file() {
            meta.lang = Lang::Cpp;
        } else if proj_dir.join("src/main.c").is_file() {
            meta.lang = Lang::C;
        }
    }

    if !kind_set {
        let src_cand = proj_dir.join("src/main.rs");
        let c_cand = proj_dir.join("src/main.c");
        let z_cand = proj_dir.join("src/main.zig");
        for cand in [src_cand, c_cand, z_cand] {
            if let Ok(src) = fs::read_to_string(&cand) {
                if src.contains("module_init") && src.contains("module_unload") {
                    meta.kind = PkgKind::Drv;
                    break;
                }
            }
        }
    }

    meta
}

fn find_asset(proj_dir: &Path, rel_in_proj: &str, rel_in_sdk: &str, repo_fallback: &str) -> PathBuf {
    let local = proj_dir.join(rel_in_proj);
    if local.is_file() {
        return local;
    }
    if let Some(sdk_root) = resolve_sdk_root() {
        let a = sdk_root.join(rel_in_sdk);
        if a.is_file() {
            return a;
        }
        let b = sdk_root.join(repo_fallback);
        if b.is_file() {
            return b;
        }
    }
    local
}

fn cmd_build(args: &[String]) {
    let mut project_dir: Option<PathBuf> = None;
    let mut install_img: Option<PathBuf> = None;
    let mut out_override: Option<PathBuf> = None;
    let mut seal_override: Option<bool> = None;
    let mut id_override: Option<u16> = None;
    let mut vid_override: Option<u16> = None;
    let mut did_override: Option<u16> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--install-img" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --install-img"));
            install_img = Some(PathBuf::from(v));
        } else if let Some(v) = a.strip_prefix("--install-img=") {
            install_img = Some(PathBuf::from(v));
        } else if a == "--out" || a == "-o" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing path for --out"));
            out_override = Some(PathBuf::from(v));
        } else if a == "--seal" {
            seal_override = Some(true);
        } else if a == "--no-seal" {
            seal_override = Some(false);
        } else if a == "--id" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --id"));
            id_override = Some(v.parse::<u16>().unwrap_or_else(|_| die("Invalid --id integer")));
        } else if a == "--vid" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --vid"));
            vid_override = Some(parse_hex_u16(v).unwrap_or_else(|| die("Invalid --vid hex value")));
        } else if a == "--did" {
            i += 1;
            let v = args.get(i).unwrap_or_else(|| die("Missing value for --did"));
            did_override = Some(parse_hex_u16(v).unwrap_or_else(|| die("Invalid --did hex value")));
        } else if a.starts_with('-') {
            die(&format!("Unknown flag for 'build': {a}"));
        } else if project_dir.is_none() {
            project_dir = Some(PathBuf::from(a));
        } else {
            die(&format!("Unexpected positional argument: {a}"));
        }
        i += 1;
    }

    let proj = project_dir.unwrap_or_else(|| die("Usage: abanto-forge build <project_dir> [--install-img <path/to/abanto.img>]"));
    if !proj.is_dir() {
        die(&format!("Project directory '{}' does not exist", proj.display()));
    }

    let mut meta = load_project_meta(&proj);
    if let Some(s) = seal_override {
        meta.seal = s;
    }
    if let Some(id) = id_override {
        meta.id = id;
    }
    if let Some(v) = vid_override {
        meta.pci_vendor = v;
    }
    if let Some(d) = did_override {
        meta.pci_device = d;
    }

    let build_dir = proj.join("build");
    fs::create_dir_all(&build_dir).unwrap_or_else(|e| die(&format!("Failed to create {}: {e}", build_dir.display())));

    let linker_script = find_asset(
        &proj,
        &format!("linker/{}", meta.kind.linker_script()),
        &format!("linker/{}", meta.kind.linker_script()),
        if meta.kind.is_driver() {
            "crates/sample-audio-driver/driver-adm.ld"
        } else {
            "crates/sample-videoplayer-app/app-aep.ld"
        },
    );
    if !linker_script.is_file() {
        die(&format!("Linker script '{}' not found. Set ABANTO_SDK_HOME.", linker_script.display()));
    }

    let sdk_lib = find_asset(
        &proj,
        "lib/libabanto_sdk.a",
        "lib/libabanto_sdk.a",
        "target/x86_64-unknown-none/release/libabanto_sdk.a",
    );
    let include_dir = if proj.join("include/abanto_sdk.h").is_file() {
        proj.join("include")
    } else if let Some(sdk_root) = resolve_sdk_root() {
        if sdk_root.join("include/abanto_sdk.h").is_file() {
            sdk_root.join("include")
        } else {
            sdk_root.join("crates/abanto-sdk/include")
        }
    } else {
        proj.join("include")
    };

    let elf_path = build_dir.join(format!("{}.elf", meta.name));
    let out_path = out_override.unwrap_or_else(|| build_dir.join(format!("{}.{}", meta.name, meta.kind.ext())));

    println!(
        "[abanto-forge] Building '{}' (lang={}, kind={}, zero-heap, linker={})",
        meta.name,
        meta.lang.as_str(),
        meta.kind.as_str(),
        linker_script.display()
    );

    match meta.lang {
        Lang::C | Lang::Cpp => {
            let src_file = if meta.lang == Lang::Cpp {
                if proj.join("src/main.cpp").is_file() {
                    proj.join("src/main.cpp")
                } else {
                    proj.join("src/main.cc")
                }
            } else {
                proj.join("src/main.c")
            };
            if !src_file.is_file() {
                die(&format!("Source file '{}' not found", src_file.display()));
            }
            let obj_path = build_dir.join(format!("{}.o", meta.name));
            let cc = if meta.lang == Lang::Cpp { "clang++" } else { "clang" };
            let mut c_cmd = Command::new(cc);
            c_cmd.args([
                "--target=x86_64-unknown-none-elf",
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-fno-pie",
                "-O2",
            ]);
            if meta.lang == Lang::Cpp {
                c_cmd.args(["-fno-exceptions", "-fno-rtti"]);
            }
            c_cmd
                .arg(format!("-I{}", include_dir.display()))
                .arg("-c")
                .arg(&src_file)
                .arg("-o")
                .arg(&obj_path);
            run_checked(&mut c_cmd, cc);

            let mut ld_cmd = Command::new("ld.lld");
            ld_cmd
                .arg("-T")
                .arg(&linker_script)
                .arg("--no-pie")
                .arg(&obj_path);
            if sdk_lib.is_file() {
                ld_cmd.arg(&sdk_lib);
            } else {
                eprintln!("[abanto-forge] WARN: libabanto_sdk.a not found; linking with --unresolved-symbols=ignore-all");
                ld_cmd.arg("--unresolved-symbols=ignore-all");
            }
            ld_cmd.arg("-o").arg(&elf_path);
            run_checked(&mut ld_cmd, "ld.lld");
        }
        Lang::Zig => {
            let src_file = proj.join("src/main.zig");
            if !src_file.is_file() {
                die(&format!("Source file '{}' not found", src_file.display()));
            }
            let obj_path = build_dir.join(format!("{}.o", meta.name));
            let mut z_cmd = Command::new("zig");
            z_cmd
                .args([
                    "build-obj",
                    "-target",
                    "x86_64-freestanding-none",
                    "-O",
                    "ReleaseSmall",
                    "-mno-red-zone",
                    "-fno-stack-protector",
                ])
                .arg(format!("-femit-bin={}", obj_path.display()))
                .arg(&src_file);
            run_checked(&mut z_cmd, "zig");

            let mut ld_cmd = Command::new("ld.lld");
            ld_cmd
                .arg("-T")
                .arg(&linker_script)
                .arg("--no-pie")
                .arg(&obj_path);
            if sdk_lib.is_file() {
                ld_cmd.arg(&sdk_lib);
            } else {
                eprintln!("[abanto-forge] WARN: libabanto_sdk.a not found; linking with --unresolved-symbols=ignore-all");
                ld_cmd.arg("--unresolved-symbols=ignore-all");
            }
            ld_cmd.arg("-o").arg(&elf_path);
            run_checked(&mut ld_cmd, "ld.lld");
        }
        Lang::Rust => {
            let mut r_cmd = Command::new("cargo");
            r_cmd
                .current_dir(&proj)
                .args([
                    "rustc",
                    "--lib",
                    "--release",
                    "--target",
                    "x86_64-unknown-none",
                    "-Z",
                    "build-std=core,compiler_builtins",
                    "-Z",
                    "build-std-features=compiler-builtins-mem",
                    "--",
                    "--crate-type=staticlib",
                ]);
            run_checked(&mut r_cmd, "cargo rustc");

            let crate_ident = meta.name.replace('-', "_");
            let user_archive = proj
                .join("target/x86_64-unknown-none/release")
                .join(format!("lib{crate_ident}.a"));
            if !user_archive.is_file() {
                die(&format!("Expected staticlib '{}' not found after cargo build", user_archive.display()));
            }
            let mut ld_cmd = Command::new("ld.lld");
            ld_cmd
                .arg("-T")
                .arg(&linker_script)
                .arg("--no-pie")
                .arg("--allow-multiple-definition")
                .arg("--whole-archive")
                .arg(&user_archive)
                .arg("--no-whole-archive");
            if sdk_lib.is_file() {
                ld_cmd.arg(&sdk_lib);
            } else {
                ld_cmd.arg("--unresolved-symbols=ignore-all");
            }
            ld_cmd.arg("-o").arg(&elf_path);
            run_checked(&mut ld_cmd, "ld.lld");
        }
    }

    if meta.kind.is_driver() {
        pack_adm_v2(
            &elf_path,
            &out_path,
            meta.id,
            meta.pci_vendor,
            meta.pci_device,
            meta.seal,
        );
    } else {
        pack_aep_v2(&elf_path, &out_path, meta.id, meta.rev, 1);
    }

    if let Some(img_path) = install_img {
        let pkg_bytes = fs::read(&out_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", out_path.display())));
        let vfs_path = if meta.kind.is_driver() {
            format!("/system/drivers/{}.adm", meta.name)
        } else {
            format!("/apps/{}.aep", meta.name)
        };
        inject_into_afs24_image(&img_path, &vfs_path, &pkg_bytes);
        if meta.kind.is_driver() {
            println!("[abanto-forge] Installed into {} as abanto://{}.adm", img_path.display(), vfs_path.trim_start_matches('/').trim_end_matches(".adm"));
            println!("[abanto-forge] In ABANTO-OS: amk driver verify abanto:/{vfs_path} && amk driver load abanto:/{vfs_path}");
        } else {
            println!("[abanto-forge] Installed into {} as abanto://{}.aep", img_path.display(), vfs_path.trim_start_matches('/').trim_end_matches(".aep"));
            println!("[abanto-forge] In ABANTO-OS: apm run abanto:/{vfs_path}");
        }
    }
}

fn run_checked(cmd: &mut Command, tool_name: &str) {
    let status = cmd
        .status()
        .unwrap_or_else(|e| die(&format!("Failed to spawn '{tool_name}': {e}")));
    if !status.success() {
        die(&format!("'{tool_name}' failed with status {status}"));
    }
}

// ============================================================================
// Binary Format & PQC v2 Crypto (Bit-for-bit identical to xtask/src/main.rs)
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
        buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
    ])
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01B3;
    let mut h = OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in KECCAK_RC.iter() {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] = b[y5 + x] ^ ((!b[y5 + ((x + 1) % 5)]) & b[y5 + ((x + 2) % 5)]);
            }
        }
        state[0] ^= rc;
    }
}

fn sha3_256(input: &[u8]) -> [u8; 32] {
    sha3_256_parts(&[input])
}

fn sha3_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut buf = [0u8; RATE];
    let mut buf_len = 0usize;
    for &part in parts {
        let mut off = 0usize;
        while off < part.len() {
            let take = (RATE - buf_len).min(part.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&part[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == RATE {
                for i in (0..RATE).step_by(8) {
                    state[i >> 3] ^= read_u64_le(&buf, i);
                }
                keccak_f1600(&mut state);
                buf_len = 0;
            }
        }
    }
    for b in buf[buf_len..].iter_mut() {
        *b = 0;
    }
    buf[buf_len] ^= 0x06;
    buf[RATE - 1] ^= 0x80;
    for i in (0..RATE).step_by(8) {
        state[i >> 3] ^= read_u64_le(&buf, i);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        *dst = ((state[idx >> 3] >> ((idx & 7) * 8)) & 0xFF) as u8;
    }
    out
}

fn shake256_xof(parts: &[&[u8]], out: &mut [u8]) {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut buf = [0u8; RATE];
    let mut buf_len = 0usize;
    for &part in parts {
        let mut off = 0usize;
        while off < part.len() {
            let take = (RATE - buf_len).min(part.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&part[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == RATE {
                for i in (0..RATE).step_by(8) {
                    state[i >> 3] ^= read_u64_le(&buf, i);
                }
                keccak_f1600(&mut state);
                buf_len = 0;
            }
        }
    }
    for b in buf[buf_len..].iter_mut() {
        *b = 0;
    }
    buf[buf_len] ^= 0x1F;
    buf[RATE - 1] ^= 0x80;
    for i in (0..RATE).step_by(8) {
        state[i >> 3] ^= read_u64_le(&buf, i);
    }
    keccak_f1600(&mut state);
    let mut squeeze_pos = 0usize;
    for dst in out.iter_mut() {
        if squeeze_pos == RATE {
            keccak_f1600(&mut state);
            squeeze_pos = 0;
        }
        *dst = ((state[squeeze_pos >> 3] >> ((squeeze_pos & 7) * 8)) & 0xFF) as u8;
        squeeze_pos += 1;
    }
}

fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let st = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        read_u32_le(key, 0), read_u32_le(key, 4), read_u32_le(key, 8), read_u32_le(key, 12),
        read_u32_le(key, 16), read_u32_le(key, 20), read_u32_le(key, 24), read_u32_le(key, 28),
        counter,
        read_u32_le(nonce, 0), read_u32_le(nonce, 4), read_u32_le(nonce, 8),
    ];
    let mut w = st;
    for _ in 0..10 {
        chacha_qr(&mut w, 0, 4, 8, 12); chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14); chacha_qr(&mut w, 3, 7, 11, 15);
        chacha_qr(&mut w, 0, 5, 10, 15); chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13); chacha_qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
    }
    out
}

fn poly1305_mac(key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let t0 = read_u32_le(key, 0) as u64;
    let t1 = read_u32_le(key, 4) as u64;
    let t2 = read_u32_le(key, 8) as u64;
    let t3 = read_u32_le(key, 12) as u64;
    let r = [
        t0 & 0x3FF_FFFF,
        ((t0 >> 26) | (t1 << 6)) & 0x3FF_FF03,
        ((t1 >> 20) | (t2 << 12)) & 0x3FF_C0FF,
        ((t2 >> 14) | (t3 << 18)) & 0x3F0_3FFF,
        (t3 >> 8) & 0x00F_FFFF,
    ];
    let s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
    let pad = [
        read_u32_le(key, 16) as u64,
        read_u32_le(key, 20) as u64,
        read_u32_le(key, 24) as u64,
        read_u32_le(key, 28) as u64,
    ];
    let mut h = [0u64; 5];
    let mut msg = Vec::with_capacity(aad.len() + data.len() + 48);
    msg.extend_from_slice(aad);
    while msg.len() % 16 != 0 { msg.push(0); }
    msg.extend_from_slice(data);
    while msg.len() % 16 != 0 { msg.push(0); }
    msg.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    msg.extend_from_slice(&(data.len() as u64).to_le_bytes());

    let mut idx = 0usize;
    while idx < msg.len() {
        let take = (msg.len() - idx).min(16);
        let mut padded = [0u8; 17];
        padded[..take].copy_from_slice(&msg[idx..idx + take]);
        padded[take] = 1;
        let w0 = read_u32_le(&padded, 0) as u64;
        let w1 = read_u32_le(&padded, 4) as u64;
        let w2 = read_u32_le(&padded, 8) as u64;
        let w3 = read_u32_le(&padded, 12) as u64;
        let hib = padded[16] as u64;
        h[0] += w0 & 0x3FF_FFFF;
        h[1] += ((w0 >> 26) | (w1 << 6)) & 0x3FF_FFFF;
        h[2] += ((w1 >> 20) | (w2 << 12)) & 0x3FF_FFFF;
        h[3] += ((w2 >> 14) | (w3 << 18)) & 0x3FF_FFFF;
        h[4] += (w3 >> 8) | (hib << 24);

        let d0 = h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1];
        let mut d1 = h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2];
        let mut d2 = h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3];
        let mut d3 = h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4];
        let mut d4 = h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0];
        let mut c = d0 >> 26; h[0] = d0 & 0x3FF_FFFF;
        d1 += c; c = d1 >> 26; h[1] = d1 & 0x3FF_FFFF;
        d2 += c; c = d2 >> 26; h[2] = d2 & 0x3FF_FFFF;
        d3 += c; c = d3 >> 26; h[3] = d3 & 0x3FF_FFFF;
        d4 += c; c = d4 >> 26; h[4] = d4 & 0x3FF_FFFF;
        h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3FF_FFFF; h[1] += c;
        idx += 16;
    }

    let mut c = h[1] >> 26; h[1] &= 0x3FF_FFFF; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3FF_FFFF; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3FF_FFFF; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3FF_FFFF; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3FF_FFFF; h[1] += c;

    let mut g0 = h[0] + 5; c = g0 >> 26; g0 &= 0x3FF_FFFF;
    let mut g1 = h[1] + c; c = g1 >> 26; g1 &= 0x3FF_FFFF;
    let mut g2 = h[2] + c; c = g2 >> 26; g2 &= 0x3FF_FFFF;
    let mut g3 = h[3] + c; c = g3 >> 26; g3 &= 0x3FF_FFFF;
    let g4 = (h[4] + c) as i64 - (1i64 << 26);
    if g4 >= 0 { h = [g0, g1, g2, g3, g4 as u64]; }

    let mut f0 = (h[0] | (h[1] << 26)) & 0xFFFF_FFFF;
    let mut f1 = ((h[1] >> 6) | (h[2] << 20)) & 0xFFFF_FFFF;
    let mut f2 = ((h[2] >> 12) | (h[3] << 14)) & 0xFFFF_FFFF;
    let mut f3 = ((h[3] >> 18) | (h[4] << 8)) & 0xFFFF_FFFF;
    f0 += pad[0];
    f1 += (f0 >> 32) + pad[1]; f0 &= 0xFFFF_FFFF;
    f2 += (f1 >> 32) + pad[2]; f1 &= 0xFFFF_FFFF;
    f3 += (f2 >> 32) + pad[3]; f2 &= 0xFFFF_FFFF;
    f3 &= 0xFFFF_FFFF;
    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn poly_mod_q(x: i32) -> u16 {
    let q = MLKEM_Q as i32;
    let mut r = x % q;
    if r < 0 {
        r += q;
    }
    r as u16
}

fn poly_mul_negacyclic(a: &[u16; MLKEM_N], b: &[u16; MLKEM_N], out: &mut [u16; MLKEM_N]) {
    let mut acc = [0i64; MLKEM_N];
    let q = MLKEM_Q as i64;
    for i in 0..MLKEM_N {
        let ai = a[i] as i64;
        for j in 0..MLKEM_N {
            let prod = ai * (b[j] as i64);
            let idx = i + j;
            if idx < MLKEM_N {
                acc[idx] += prod;
            } else {
                acc[idx - MLKEM_N] -= prod;
            }
        }
    }
    for k in 0..MLKEM_N {
        let mut v = acc[k] % q;
        if v < 0 {
            v += q;
        }
        out[k] = v as u16;
    }
}

fn sample_uniform_poly(seed: &[u8; 32], out: &mut [u16; MLKEM_N]) {
    let mut raw = [0u8; 1024];
    shake256_xof(&[b"ABANTO-MLKEM-A", seed], &mut raw);
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx < MLKEM_N && pos + 1 < raw.len() {
        let cand = u16::from_le_bytes([raw[pos], raw[pos + 1]]) & 0x0FFF;
        pos += 2;
        if cand < MLKEM_Q {
            out[idx] = cand;
            idx += 1;
        }
    }
    if idx != MLKEM_N {
        die("ML-KEM uniform sampling exhausted buffer");
    }
}

fn sample_small_poly(seed: &[u8; 32], label: &[u8], out: &mut [u16; MLKEM_N]) {
    let mut raw = [0u8; 64];
    shake256_xof(&[label, seed], &mut raw);
    for i in 0..MLKEM_N {
        let byte = raw[i >> 2];
        let shift = (i & 3) * 2;
        let b0 = ((byte >> shift) & 1) as i32;
        let b1 = ((byte >> (shift + 1)) & 1) as i32;
        out[i] = poly_mod_q(b0 - b1);
    }
}

fn pack_poly12(poly: &[u16; MLKEM_N], out: &mut [u8; 384]) {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < MLKEM_N {
        let c0 = poly[i] & 0x0FFF;
        let c1 = poly[i + 1] & 0x0FFF;
        out[o] = (c0 & 0xFF) as u8;
        out[o + 1] = (((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8;
        out[o + 2] = ((c1 >> 4) & 0xFF) as u8;
        i += 2;
        o += 3;
    }
}

fn unpack_poly12(inp: &[u8; 384], out: &mut [u16; MLKEM_N]) {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < MLKEM_N {
        let b0 = inp[o] as u16;
        let b1 = inp[o + 1] as u16;
        let b2 = inp[o + 2] as u16;
        out[i] = (b0 | ((b1 & 0x0F) << 8)) % MLKEM_Q;
        out[i + 1] = ((b1 >> 4) | (b2 << 4)) % MLKEM_Q;
        i += 2;
        o += 3;
    }
}

fn mlkem512_encapsulate_for_system(coins: &[u8; 32]) -> ([u8; MLKEM_CT_BYTES], [u8; 32]) {
    let mut a = [0u16; MLKEM_N];
    let mut s = [0u16; MLKEM_N];
    let mut e = [0u16; MLKEM_N];
    let mut pk_t = [0u16; MLKEM_N];
    sample_uniform_poly(&SYSTEM_MLKEM_SEED_A, &mut a);
    sample_small_poly(&SYSTEM_MLKEM_SECRET_SEED, b"ABANTO-MLKEM-S", &mut s);
    sample_small_poly(&SYSTEM_MLKEM_SECRET_SEED, b"ABANTO-MLKEM-E", &mut e);
    poly_mul_negacyclic(&a, &s, &mut pk_t);
    for i in 0..MLKEM_N {
        pk_t[i] = (pk_t[i] + e[i]) % MLKEM_Q;
    }

    let msg = sha3_256_parts(&[b"ABANTO-MLKEM-MSG", coins]);
    let mut r = [0u16; MLKEM_N];
    let mut e1 = [0u16; MLKEM_N];
    let mut e2 = [0u16; MLKEM_N];
    let mut u = [0u16; MLKEM_N];
    let mut v = [0u16; MLKEM_N];
    sample_small_poly(&msg, b"ABANTO-MLKEM-R", &mut r);
    sample_small_poly(&msg, b"ABANTO-MLKEM-E1", &mut e1);
    sample_small_poly(&msg, b"ABANTO-MLKEM-E2", &mut e2);
    poly_mul_negacyclic(&a, &r, &mut u);
    poly_mul_negacyclic(&pk_t, &r, &mut v);

    let half_q = (MLKEM_Q + 1) / 2;
    for i in 0..MLKEM_N {
        let bit = ((msg[i >> 3] >> (i & 7)) & 1) as u16;
        u[i] = (u[i] + e1[i]) % MLKEM_Q;
        v[i] = (v[i] + e2[i] + bit * half_q) % MLKEM_Q;
    }

    let mut u_bytes = [0u8; 384];
    let mut v_bytes = [0u8; 384];
    pack_poly12(&u, &mut u_bytes);
    pack_poly12(&v, &mut v_bytes);
    let mut ct = [0u8; MLKEM_CT_BYTES];
    ct[..384].copy_from_slice(&u_bytes);
    ct[384..768].copy_from_slice(&v_bytes);
    let ss = sha3_256_parts(&[b"ABANTO-MLKEM-SS", &msg, &ct]);
    (ct, ss)
}

fn mlkem512_decapsulate_for_system(ct: &[u8; MLKEM_CT_BYTES]) -> [u8; 32] {
    let mut s = [0u16; MLKEM_N];
    let mut u = [0u16; MLKEM_N];
    let mut v = [0u16; MLKEM_N];
    let mut su = [0u16; MLKEM_N];

    let mut u_bytes = [0u8; 384];
    let mut v_bytes = [0u8; 384];
    u_bytes.copy_from_slice(&ct[..384]);
    v_bytes.copy_from_slice(&ct[384..768]);
    unpack_poly12(&u_bytes, &mut u);
    unpack_poly12(&v_bytes, &mut v);

    sample_small_poly(&SYSTEM_MLKEM_SECRET_SEED, b"ABANTO-MLKEM-S", &mut s);
    poly_mul_negacyclic(&s, &u, &mut su);

    let q_i32 = MLKEM_Q as i32;
    let lo = (MLKEM_Q / 4) as i32; // 832
    let hi = q_i32 - lo;           // 2497
    let mut msg = [0u8; 32];
    for i in 0..MLKEM_N {
        let diff = poly_mod_q((v[i] as i32) - (su[i] as i32)) as i32;
        if diff > lo && diff < hi {
            msg[i >> 3] |= 1u8 << (i & 7);
        }
    }
    sha3_256_parts(&[b"ABANTO-MLKEM-SS", &msg, ct])
}

fn find_elf64_symbol_vaddr(elf: &[u8], sym_name: &str) -> Option<u64> {
    if elf.len() < 64 {
        return None;
    }
    let e_shoff = read_u64_le(elf, 40) as usize;
    let e_shentsize = read_u16_le(elf, 58) as usize;
    let e_shnum = read_u16_le(elf, 60) as usize;
    if e_shoff == 0 || e_shentsize < 64 {
        return None;
    }
    for s in 0..e_shnum {
        let sh_off = e_shoff + s * e_shentsize;
        if sh_off + e_shentsize > elf.len() {
            break;
        }
        if read_u32_le(elf, sh_off + 4) != 2 {
            continue;
        }
        let sym_off = read_u64_le(elf, sh_off + 24) as usize;
        let sym_size = read_u64_le(elf, sh_off + 32) as usize;
        let str_sh_idx = read_u32_le(elf, sh_off + 40) as usize;
        let sym_entsize = (read_u64_le(elf, sh_off + 56) as usize).max(24);
        if str_sh_idx >= e_shnum {
            continue;
        }
        let str_sh_off = e_shoff + str_sh_idx * e_shentsize;
        if str_sh_off + e_shentsize > elf.len() {
            continue;
        }
        let str_off = read_u64_le(elf, str_sh_off + 24) as usize;
        let str_size = read_u64_le(elf, str_sh_off + 32) as usize;
        let strtab = &elf[str_off.min(elf.len())..(str_off + str_size).min(elf.len())];
        let count = sym_size / sym_entsize;
        for i in 0..count {
            let ent = sym_off + i * sym_entsize;
            if ent + 24 > elf.len() {
                break;
            }
            let st_name = read_u32_le(elf, ent) as usize;
            let st_value = read_u64_le(elf, ent + 8);
            if st_name < strtab.len() {
                let tail = &strtab[st_name..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                if &tail[..end] == sym_name.as_bytes() && st_value != 0 {
                    return Some(st_value);
                }
            }
        }
    }
    None
}

fn strip_and_extract_flat(
    elf: &[u8],
    elf_path: &Path,
    base_va: u64,
    entry_sym: &str,
    exit_sym: &str,
) -> (Vec<u8>, u32, u32, u32) {
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" {
        die(&format!("{} is not a valid ELF64 binary", elf_path.display()));
    }
    let e_entry = read_u64_le(elf, 24);
    let entry_va = find_elf64_symbol_vaddr(elf, entry_sym).unwrap_or(e_entry);
    let exit_va = find_elf64_symbol_vaddr(elf, exit_sym)
        .unwrap_or_else(|| die(&format!("Missing exported {exit_sym}(ctx) symbol in {}", elf_path.display())));
    if entry_va < base_va || exit_va < base_va {
        die(&format!(
            "Entry/exit VA ({entry_va:#x}/{exit_va:#x}) below base VA {base_va:#x}"
        ));
    }

    let tmp_stripped = env::temp_dir().join(format!("abanto_forge_strip_{}.elf", std::process::id()));
    let mut working_elf = elf.to_vec();
    if fs::write(&tmp_stripped, elf).is_ok() {
        let stripped_ok = ["llvm-strip", "strip"].iter().any(|tool| {
            Command::new(tool)
                .arg("--strip-all")
                .arg(&tmp_stripped)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
        if stripped_ok {
            if let Ok(cleaned) = fs::read(&tmp_stripped) {
                if cleaned.len() >= 64 && &cleaned[0..4] == b"\x7FELF" {
                    working_elf = cleaned;
                }
            }
        }
        let _ = fs::remove_file(&tmp_stripped);
    }

    let e_phoff = read_u64_le(&working_elf, 32) as usize;
    let e_phentsize = read_u16_le(&working_elf, 54) as usize;
    let e_phnum = read_u16_le(&working_elf, 56) as usize;

    let mut init_end = base_va;
    let mut mem_end = base_va;
    let mut segments: Vec<(usize, u64, usize)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 48 > working_elf.len() {
            break;
        }
        if read_u32_le(&working_elf, off) != 1 {
            continue;
        }
        let p_offset = read_u64_le(&working_elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&working_elf, off + 16);
        let p_filesz = read_u64_le(&working_elf, off + 32) as usize;
        let p_memsz = read_u64_le(&working_elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        if p_vaddr < base_va {
            die(&format!("Segment VA {p_vaddr:#x} below base VA {base_va:#x}"));
        }
        if p_filesz > 0 {
            if p_offset.checked_add(p_filesz).map_or(true, |end| end > working_elf.len()) {
                die(&format!("Segment offset/filesz out of bounds in {}", elf_path.display()));
            }
            init_end = init_end.max(p_vaddr + p_filesz as u64);
        }
        mem_end = mem_end.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz));
    }

    let init_size = (init_end - base_va) as usize;
    if init_size == 0 {
        die(&format!("Empty initialized PT_LOAD payload in {}", elf_path.display()));
    }
    let bss_len = u32::try_from(mem_end.saturating_sub(init_end))
        .unwrap_or_else(|_| die(&format!(".bss span exceeds u32 in {}", elf_path.display())));
    let mut payload = vec![0u8; init_size];
    for (p_offset, p_vaddr, p_filesz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - base_va) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&working_elf[p_offset..p_offset + p_filesz]);
        }
    }

    (payload, bss_len, (entry_va - base_va) as u32, (exit_va - base_va) as u32)
}

fn pack_aep_v2(elf_path: &Path, out_path: &Path, app_id: u16, app_rev: u16, window_flags: u16) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", elf_path.display())));
    let (payload, bss_len, entry_offset, exit_offset) =
        strip_and_extract_flat(&elf, elf_path, AEP_APP_BASE_VA, "app_main", "app_close");
    let body_len = AEP_PQC_ENVELOPE_SIZE + payload.len();
    let flagged = window_flags | AEP8_FLAG_PQC_ENCRYPTED;

    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[0..4].copy_from_slice(&MAGIC_AEP8);
    hdr_bytes[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    hdr_bytes[6..8].copy_from_slice(&app_id.to_le_bytes());
    hdr_bytes[8..10].copy_from_slice(&app_rev.to_le_bytes());
    hdr_bytes[10..12].copy_from_slice(&flagged.to_le_bytes());
    hdr_bytes[12..16].copy_from_slice(&entry_offset.to_le_bytes());
    hdr_bytes[16..20].copy_from_slice(&exit_offset.to_le_bytes());
    hdr_bytes[20..24].copy_from_slice(&(body_len as u32).to_le_bytes());

    let coins = sha3_256_parts(&[b"ABANTO-AEP8-V2-COINS", &hdr_bytes[..24], &payload]);
    let (kem_ct, ss) = mlkem512_encapsulate_for_system(&coins);

    let mut key_mat = [0u8; 76];
    shake256_xof(&[b"ABANTO-AEP8-V2-AEAD", &ss, &hdr_bytes], &mut key_mat);
    let mut aead_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut shake_seed = [0u8; 32];
    aead_key.copy_from_slice(&key_mat[0..32]);
    nonce.copy_from_slice(&key_mat[32..44]);
    shake_seed.copy_from_slice(&key_mat[44..76]);

    let mut ct = payload.clone();
    let mut off = 0usize;
    let mut ctr = 1u32;
    while off < ct.len() {
        let block = chacha20_block(&aead_key, ctr, &nonce);
        let take = (ct.len() - off).min(64);
        for j in 0..take {
            ct[off + j] ^= block[j];
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
    let mut xof = vec![0u8; ct.len()];
    shake256_xof(&[b"ABANTO-AEP8-V2-XOF", &shake_seed], &mut xof);
    for (b, k) in ct.iter_mut().zip(xof.iter()) {
        *b ^= *k;
    }

    let mut env = [0u8; AEP_PQC_ENVELOPE_SIZE];
    env[0..4].copy_from_slice(&AEP_PQC_MAGIC);
    env[4..6].copy_from_slice(&AEP_PQC_VERSION.to_le_bytes());
    env[6..8].copy_from_slice(&AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA.to_le_bytes());
    env[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    env[12..16].copy_from_slice(&(AEP_ENV_FLAG_STRIPPED | AEP_ENV_FLAG_NO_ARCHIVE).to_le_bytes());
    env[16..16 + MLKEM_CT_BYTES].copy_from_slice(&kem_ct);
    env[784..796].copy_from_slice(&nonce);

    let otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mut aad = Vec::with_capacity(32 + 784);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&env[..784]);
    let poly_tag = poly1305_mac(&otk, &aad, &ct);
    env[796..812].copy_from_slice(&poly_tag);
    env[812..816].copy_from_slice(&bss_len.to_le_bytes());

    let auth_tag = sha3_256_parts(&[
        b"SLHDSA8-AEP8-V2-TAG!",
        &ss,
        &hdr_bytes,
        &env[..AEP_ENV_AUTH_PREFIX_LEN],
        &ct,
    ]);
    env[816..848].copy_from_slice(&auth_tag);

    let mut body = Vec::with_capacity(body_len);
    body.extend_from_slice(&env);
    body.extend_from_slice(&ct);
    let checksum = fnv1a_64(&body);
    hdr_bytes[24..32].copy_from_slice(&checksum.to_le_bytes());

    let mut out = Vec::with_capacity(32 + body_len);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&body);

    if out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
        die("Refusing to emit unstripped container signature inside AEP8 v2 binary");
    }

    fs::write(out_path, &out).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_path.display())));
    println!(
        "[abanto-forge] Sealed AEP8 v2 (PQC8 ML-KEM-512+SHAKE-256+ChaCha20-Poly1305+SLH-DSA): {} (id={}, rev={}, main=+{entry_offset:#x}, close=+{exit_offset:#x}, pt={}B, bss={}B, total={}B)",
        out_path.display(),
        app_id,
        app_rev,
        payload.len(),
        bss_len,
        out.len()
    );
}

fn pack_adm_v2(
    elf_path: &Path,
    out_path: &Path,
    module_id: u16,
    pci_vendor_id: u16,
    pci_device_id: u16,
    seal_payload: bool,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", elf_path.display())));
    let (payload, bss_len, entry_offset, unload_offset) =
        strip_and_extract_flat(&elf, elf_path, ADM_MODULE_BASE_VA, "module_init", "module_unload");
    let body_len = ADM_PQC_ENVELOPE_SIZE + payload.len();

    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[0..4].copy_from_slice(&MAGIC_ADM8);
    hdr_bytes[4..6].copy_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    hdr_bytes[6..8].copy_from_slice(&module_id.to_le_bytes());
    hdr_bytes[8..10].copy_from_slice(&pci_vendor_id.to_le_bytes());
    hdr_bytes[10..12].copy_from_slice(&pci_device_id.to_le_bytes());
    hdr_bytes[12..16].copy_from_slice(&entry_offset.to_le_bytes());
    hdr_bytes[16..20].copy_from_slice(&unload_offset.to_le_bytes());
    hdr_bytes[20..24].copy_from_slice(&(body_len as u32).to_le_bytes());

    let coins = sha3_256_parts(&[b"ABANTO-ADM8-V2-COINS", &hdr_bytes[..24], &payload]);
    let (kem_ct, ss) = mlkem512_encapsulate_for_system(&coins);

    let mut key_mat = [0u8; 76];
    shake256_xof(&[b"ABANTO-ADM8-V2-AEAD", &ss, &hdr_bytes], &mut key_mat);
    let mut aead_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut shake_seed = [0u8; 32];
    aead_key.copy_from_slice(&key_mat[0..32]);
    nonce.copy_from_slice(&key_mat[32..44]);
    shake_seed.copy_from_slice(&key_mat[44..76]);

    let mut drv_body = payload.clone();
    let mut sec_flags = ADM_SEC_FLAG_SIGNED | ADM_SEC_FLAG_STRIPPED | ADM_SEC_FLAG_NO_ARCHIVE;
    if seal_payload {
        sec_flags |= ADM_SEC_FLAG_SEALED;
        let mut off = 0usize;
        let mut ctr = 1u32;
        while off < drv_body.len() {
            let block = chacha20_block(&aead_key, ctr, &nonce);
            let take = (drv_body.len() - off).min(64);
            for j in 0..take {
                drv_body[off + j] ^= block[j];
            }
            off += take;
            ctr = ctr.wrapping_add(1);
        }
        let mut xof = vec![0u8; drv_body.len()];
        shake256_xof(&[b"ABANTO-ADM8-V2-XOF", &shake_seed], &mut xof);
        for (b, k) in drv_body.iter_mut().zip(xof.iter()) {
            *b ^= *k;
        }
    }

    let mut env = [0u8; ADM_PQC_ENVELOPE_SIZE];
    env[0..4].copy_from_slice(&ADM_PQC_MAGIC);
    env[4..6].copy_from_slice(&ADM_PQC_VERSION.to_le_bytes());
    env[6..8].copy_from_slice(&sec_flags.to_le_bytes());
    env[8..10].copy_from_slice(&ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA.to_le_bytes());
    env[10..12].copy_from_slice(&0u16.to_le_bytes());
    env[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    env[16..20].copy_from_slice(&entry_offset.to_le_bytes());
    env[20..24].copy_from_slice(&unload_offset.to_le_bytes());
    env[24..26].copy_from_slice(&pci_vendor_id.to_le_bytes());
    env[26..28].copy_from_slice(&pci_device_id.to_le_bytes());
    env[28..30].copy_from_slice(&module_id.to_le_bytes());
    env[30..32].copy_from_slice(&0u16.to_le_bytes());
    env[32..32 + MLKEM_CT_BYTES].copy_from_slice(&kem_ct);
    env[800..812].copy_from_slice(&nonce);

    let otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mut aad = Vec::with_capacity(32 + ADM_ENV_POLY_PREFIX_LEN);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&env[..ADM_ENV_POLY_PREFIX_LEN]);
    let poly_tag = poly1305_mac(&otk, &aad, &drv_body);
    env[812..828].copy_from_slice(&poly_tag);
    env[828..832].copy_from_slice(&bss_len.to_le_bytes());

    let auth_tag = sha3_256_parts(&[
        b"SLHDSA8-ADM8-V2-TAG!",
        &ss,
        &hdr_bytes,
        &env[..ADM_ENV_AUTH_PREFIX_LEN],
        &drv_body,
    ]);
    env[832..864].copy_from_slice(&auth_tag);

    let mut body = Vec::with_capacity(body_len);
    body.extend_from_slice(&env);
    body.extend_from_slice(&drv_body);
    let checksum = fnv1a_64(&body);
    hdr_bytes[24..32].copy_from_slice(&checksum.to_le_bytes());

    let mut out = Vec::with_capacity(32 + body_len);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&body);

    if out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
        die("Refusing to emit unstripped container signature inside ADM8 v2 binary");
    }

    fs::write(out_path, &out).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", out_path.display())));
    println!(
        "[abanto-forge] Sealed ADM8 v2 ({}): {} (id={}, vid:did={pci_vendor_id:04x}:{pci_device_id:04x}, init=+{entry_offset:#x}, unload=+{unload_offset:#x}, drv={}B, bss={}B, total={}B)",
        if seal_payload { "ADMS signed+sealed" } else { "ADMS signed" },
        out_path.display(),
        module_id,
        payload.len(),
        bss_len,
        out.len()
    );
}

// ============================================================================
// Artifact Verification (`abanto-forge verify <file.aep|file.adm>`)
// ============================================================================

fn cmd_verify(args: &[String]) {
    if args.len() != 1 {
        die("Usage: abanto-forge verify <artifact.aep|artifact.adm>");
    }
    let path = Path::new(&args[0]);
    let data = fs::read(path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", path.display())));
    if data.len() < 32 {
        die("Artifact smaller than 32-byte ABANTO header");
    }

    let magic: [u8; 4] = [data[0], data[1], data[2], data[3]];
    let version = read_u16_le(&data, 4);
    if version != ABANTO_BIN_VERSION {
        die(&format!("Unsupported binary version {version:#06x} (expected {ABANTO_BIN_VERSION:#06x})"));
    }

    let entry_off = read_u32_le(&data, 12);
    let exit_off = read_u32_le(&data, 16);
    let body_len = read_u32_le(&data, 20) as usize;
    let stored_fnv = read_u64_le(&data, 24);
    let body = &data[32..];
    if body.len() != body_len {
        die(&format!("Body length mismatch (header={body_len}, actual={})", body.len()));
    }
    let actual_fnv = fnv1a_64(body);
    if actual_fnv != stored_fnv {
        die(&format!("FNV-1a 64 checksum mismatch (header={stored_fnv:#018x}, actual={actual_fnv:#018x})"));
    }

    if magic == MAGIC_AEP8 {
        let app_id = read_u16_le(&data, 6);
        let app_rev = read_u16_le(&data, 8);
        let win_flags = read_u16_le(&data, 10);
        let is_pqc = (win_flags & AEP8_FLAG_PQC_ENCRYPTED) != 0;
        if is_pqc {
            if body.len() < AEP_PQC_ENVELOPE_SIZE {
                die("Truncated PQC8 envelope");
            }
            let env = &body[..AEP_PQC_ENVELOPE_SIZE];
            let ct = &body[AEP_PQC_ENVELOPE_SIZE..];
            if &env[0..4] != &AEP_PQC_MAGIC {
                die("Missing PQC8 envelope magic");
            }
            let pqc_ver = read_u16_le(env, 4);
            let cipher = read_u16_le(env, 6);
            let pt_len = read_u32_le(env, 8) as usize;
            let env_flags = read_u32_le(env, 12);
            if pqc_ver != AEP_PQC_VERSION || cipher != AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA {
                die(&format!("Invalid PQC8 version/cipher (ver={pqc_ver}, cipher={cipher})"));
            }
            if pt_len == 0 || pt_len != ct.len() {
                die(&format!("PQC8 payload length mismatch (pt_len={pt_len}, ct_len={})", ct.len()));
            }
            if (entry_off as usize) >= pt_len || (exit_off as usize) >= pt_len {
                die("app_main/app_close offset out of payload bounds");
            }
            if data.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
                die("Container signature leak detected in PQC8 binary");
            }

            let mut kem_ct = [0u8; MLKEM_CT_BYTES];
            kem_ct.copy_from_slice(&env[16..16 + MLKEM_CT_BYTES]);
            let ss = mlkem512_decapsulate_for_system(&kem_ct);

            let mut hdr_zero = [0u8; 32];
            hdr_zero.copy_from_slice(&data[0..32]);
            hdr_zero[24..32].copy_from_slice(&[0u8; 8]);
            let mut key_mat = [0u8; 76];
            shake256_xof(&[b"ABANTO-AEP8-V2-AEAD", &ss, &hdr_zero], &mut key_mat);
            let mut aead_key = [0u8; 32];
            let mut nonce = [0u8; 12];
            aead_key.copy_from_slice(&key_mat[0..32]);
            nonce.copy_from_slice(&key_mat[32..44]);
            if !ct_eq(&nonce, &env[784..796]) {
                die("PQC8 nonce verification failed (ML-KEM-512 decapsulation mismatch)");
            }

            let otk_block = chacha20_block(&aead_key, 0, &nonce);
            let mut otk = [0u8; 32];
            otk.copy_from_slice(&otk_block[..32]);
            let mut aad = Vec::with_capacity(32 + 784);
            aad.extend_from_slice(&hdr_zero);
            aad.extend_from_slice(&env[..784]);
            let poly_tag = poly1305_mac(&otk, &aad, ct);
            if !ct_eq(&poly_tag, &env[796..812]) {
                die("PQC8 Poly1305 AEAD tag verification failed");
            }

            let auth_tag = sha3_256_parts(&[
                b"SLHDSA8-AEP8-V2-TAG!",
                &ss,
                &hdr_zero,
                &env[..AEP_ENV_AUTH_PREFIX_LEN],
                ct,
            ]);
            if !ct_eq(&auth_tag, &env[816..848]) {
                die("PQC8 SLH-DSA/SHA3-256 auth tag verification failed");
            }

            let bss_len = read_u32_le(env, 812);
            if pt_len.checked_add(bss_len as usize).is_none() {
                die("PQC8 pt_len + bss_len overflows usize");
            }
            println!(
                "[abanto-forge] OK AEP8 v2 (PQC8 sealed): {} | base={AEP_APP_BASE_VA:#010x} id={app_id} rev={app_rev} flags={env_flags:#x} main=+{entry_off:#x} close=+{exit_off:#x} pt={pt_len}B bss={bss_len}B total={}B fnv64={actual_fnv:#018x} | ML-KEM-512=OK Poly1305=OK SLH-DSA/SHA3-256=OK",
                path.display(),
                data.len()
            );
        } else {
            if (entry_off as usize) >= body.len() || (exit_off as usize) >= body.len() {
                die("Legacy AEP8 entry/close offset out of bounds");
            }
            println!(
                "[abanto-forge] OK AEP8 v1 (legacy flat): {} | base={AEP_APP_BASE_VA:#010x} id={app_id} rev={app_rev} main=+{entry_off:#x} close=+{exit_off:#x} body={}B fnv64={actual_fnv:#018x}",
                path.display(),
                body.len()
            );
        }
    } else if magic == MAGIC_ADM8 {
        let mod_id = read_u16_le(&data, 6);
        let vid = read_u16_le(&data, 8);
        let did = read_u16_le(&data, 10);
        if body.len() >= ADM_PQC_ENVELOPE_SIZE && &body[0..4] == &ADM_PQC_MAGIC {
            let env = &body[..ADM_PQC_ENVELOPE_SIZE];
            let drv_body = &body[ADM_PQC_ENVELOPE_SIZE..];
            let pqc_ver = read_u16_le(env, 4);
            let sec_flags = read_u16_le(env, 6);
            let cipher = read_u16_le(env, 8);
            let pt_len = read_u32_le(env, 12) as usize;
            if pqc_ver != ADM_PQC_VERSION || cipher != ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA {
                die(&format!("Invalid ADMS version/cipher (ver={pqc_ver}, cipher={cipher})"));
            }
            if pt_len == 0 || pt_len != drv_body.len() {
                die(&format!("ADMS payload length mismatch (pt_len={pt_len}, actual={})", drv_body.len()));
            }
            if (entry_off as usize) >= pt_len || (exit_off as usize) >= pt_len {
                die("module_init/module_unload offset out of payload bounds");
            }
            if data.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04") {
                die("Container signature leak detected in ADMS binary");
            }

            let mut kem_ct = [0u8; MLKEM_CT_BYTES];
            kem_ct.copy_from_slice(&env[32..32 + MLKEM_CT_BYTES]);
            let ss = mlkem512_decapsulate_for_system(&kem_ct);

            let mut hdr_zero = [0u8; 32];
            hdr_zero.copy_from_slice(&data[0..32]);
            hdr_zero[24..32].copy_from_slice(&[0u8; 8]);
            let mut key_mat = [0u8; 76];
            shake256_xof(&[b"ABANTO-ADM8-V2-AEAD", &ss, &hdr_zero], &mut key_mat);
            let mut aead_key = [0u8; 32];
            let mut nonce = [0u8; 12];
            aead_key.copy_from_slice(&key_mat[0..32]);
            nonce.copy_from_slice(&key_mat[32..44]);
            if !ct_eq(&nonce, &env[800..812]) {
                die("ADMS nonce verification failed (ML-KEM-512 decapsulation mismatch)");
            }

            let otk_block = chacha20_block(&aead_key, 0, &nonce);
            let mut otk = [0u8; 32];
            otk.copy_from_slice(&otk_block[..32]);
            let mut aad = Vec::with_capacity(32 + ADM_ENV_POLY_PREFIX_LEN);
            aad.extend_from_slice(&hdr_zero);
            aad.extend_from_slice(&env[..ADM_ENV_POLY_PREFIX_LEN]);
            let poly_tag = poly1305_mac(&otk, &aad, drv_body);
            if !ct_eq(&poly_tag, &env[812..828]) {
                die("ADMS Poly1305 AEAD tag verification failed");
            }

            let auth_tag = sha3_256_parts(&[
                b"SLHDSA8-ADM8-V2-TAG!",
                &ss,
                &hdr_zero,
                &env[..ADM_ENV_AUTH_PREFIX_LEN],
                drv_body,
            ]);
            if !ct_eq(&auth_tag, &env[832..864]) {
                die("ADMS SLH-DSA/SHA3-256 auth tag verification failed");
            }

            let bss_len = read_u32_le(env, 828);
            if pt_len.checked_add(bss_len as usize).is_none() {
                die("ADMS pt_len + bss_len overflows usize");
            }
            let sealed = (sec_flags & ADM_SEC_FLAG_SEALED) != 0;
            println!(
                "[abanto-forge] OK ADM8 v2 (ADMS {}): {} | base={ADM_MODULE_BASE_VA:#010x} id={mod_id} vid:did={vid:04x}:{did:04x} init=+{entry_off:#x} unload=+{exit_off:#x} drv={pt_len}B bss={bss_len}B total={}B fnv64={actual_fnv:#018x} | ML-KEM-512=OK Poly1305=OK SLH-DSA/SHA3-256=OK",
                if sealed { "signed+sealed" } else { "signed" },
                path.display(),
                data.len()
            );
        } else {
            if (entry_off as usize) >= body.len() || (exit_off as usize) >= body.len() {
                die("Legacy ADM8 init/unload offset out of bounds");
            }
            println!(
                "[abanto-forge] OK ADM8 v1 (legacy unsigned flat): {} | base={ADM_MODULE_BASE_VA:#010x} id={mod_id} vid:did={vid:04x}:{did:04x} init=+{entry_off:#x} unload=+{exit_off:#x} body={}B fnv64={actual_fnv:#018x}",
                path.display(),
                body.len()
            );
        }
    } else {
        die(&format!(
            "Unrecognized magic {:02x}{:02x}{:02x}{:02x} (expected AEP8 or ADM8)",
            magic[0], magic[1], magic[2], magic[3]
        ));
    }
}

// ============================================================================
// ABANTO-AFS24 GPT Partition 2 Injector (`--install-img <abanto.img>`)
// ============================================================================

fn seal_sector_aead(key: &[u8; 32], rel_lba: u64, payload_496: &[u8; 496]) -> [u8; 512] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&rel_lba.to_le_bytes());
    let otk_block = chacha20_block(key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    let mut sector = [0u8; 512];
    sector[..496].copy_from_slice(payload_496);
    let mut off = 0usize;
    let mut ctr = 1u32;
    while off < 496 {
        let stream = chacha20_block(key, ctr, &nonce);
        let take = (496 - off).min(64);
        for j in 0..take {
            sector[off + j] ^= stream[j];
        }
        off += take;
        ctr += 1;
    }
    let tag = poly1305_mac(&otk, &rel_lba.to_le_bytes(), &sector[..496]);
    sector[496..512].copy_from_slice(&tag);
    sector
}

struct RawInode {
    kind: u8,
    path: [u8; 64],
    start_lba: u64,
    size_bytes: u32,
    sha3: [u8; 32],
}

fn inject_into_afs24_image(img_path: &Path, vfs_path: &str, data: &[u8]) {
    if vfs_path.len() > 64 {
        die("VFS path exceeds 64-byte RawInode limit");
    }
    let mut disk = fs::read(img_path).unwrap_or_else(|e| die(&format!("Failed to read {}: {e}", img_path.display())));
    let part_start = AFS24_PART_START_LBA;
    let part_start_bytes = part_start * SECTOR_SIZE;
    if disk.len() < part_start_bytes + (AFS_V24_DATA_START_LBA as usize + 64) * SECTOR_SIZE {
        die("Disk image too small to contain ABANTO-AFS24 GPT Partition 2");
    }
    let part_sectors = (disk.len() / SECTOR_SIZE).saturating_sub(part_start + 33);

    let read_rel = |buf: &[u8], rel_lba: u64| -> [u8; 512] {
        let off = (part_start + rel_lba as usize) * SECTOR_SIZE;
        let mut s = [0u8; 512];
        s.copy_from_slice(&buf[off..off + 512]);
        s
    };
    let write_rel = |buf: &mut [u8], rel_lba: u64, sec: &[u8; 512]| {
        let off = (part_start + rel_lba as usize) * SECTOR_SIZE;
        buf[off..off + 512].copy_from_slice(sec);
    };

    // Select highest valid ping-pong VfsRootHeader slot (32768 or 32769)
    let mut best_root: Option<[u8; 512]> = None;
    let mut best_epoch = 0u64;
    for slot in 0..2u64 {
        let sec = read_rel(&disk, AFS_V24_DATA_START_LBA + slot);
        let magic = read_u32_le(&sec, 0);
        let stored_crc = read_u32_le(&sec, 508);
        if magic == VFS_ROOT_MAGIC && crc32(&sec[0..508]) == stored_crc {
            let epoch = read_u64_le(&sec, 4);
            if best_root.is_none() || epoch > best_epoch {
                best_epoch = epoch;
                best_root = Some(sec);
            }
        }
    }
    let cur_root = best_root.unwrap_or_else(|| die("No valid VfsRootHeader (VFS$) found in ABANTO-AFS24 partition"));
    let vfs_dir_lba = read_u64_le(&cur_root, 12);
    let vfs_snap_lba = read_u64_le(&cur_root, 20);
    let mut cursor = read_u64_le(&cur_root, 28);
    let snap_count = read_u32_le(&cur_root, 40);

    // Read existing VfsDirPage and all leaf inodes
    let dir_sec = read_rel(&disk, vfs_dir_lba);
    if read_u32_le(&dir_sec, 0) != VFS_DIR_PAGE_MAGIC || crc32(&dir_sec[0..508]) != read_u32_le(&dir_sec, 508) {
        die("Corrupt VfsDirPage (VDP1) in ABANTO-AFS24 partition");
    }
    let leaf_count = read_u32_le(&dir_sec, 4) as usize;
    let mut inodes: Vec<RawInode> = Vec::new();
    for i in 0..leaf_count.min(60) {
        let ll = read_u64_le(&dir_sec, 16 + i * 8);
        let leaf = read_rel(&disk, ll);
        for slot in 0..4 {
            let off = slot * 128;
            let kind = leaf[off];
            if kind == 0 {
                continue;
            }
            let mut path = [0u8; 64];
            path.copy_from_slice(&leaf[off + 1..off + 65]);
            let start_lba = read_u64_le(&leaf, off + 65);
            let size_bytes = read_u32_le(&leaf, off + 73);
            let mut sha3 = [0u8; 32];
            sha3.copy_from_slice(&leaf[off + 77..off + 109]);
            inodes.push(RawInode {
                kind,
                path,
                start_lba,
                size_bytes,
                sha3,
            });
        }
    }

    // Write AEAD-sealed file sectors at cursor
    let sectors_needed = ((data.len() + 495) / 496).max(1) as u64;
    let file_start_lba = cursor;
    cursor += sectors_needed;
    if cursor + 16 >= part_sectors as u64 {
        die("ABANTO-AFS24 partition full");
    }
    for s in 0..sectors_needed as usize {
        let mut raw = [0u8; 496];
        let begin = s * 496;
        if begin < data.len() {
            let take = (data.len() - begin).min(496);
            raw[..take].copy_from_slice(&data[begin..begin + take]);
        }
        let sealed = seal_sector_aead(&QSE_KEY, file_start_lba + s as u64, &raw);
        write_rel(&mut disk, file_start_lba + s as u64, &sealed);
    }

    let mut path_buf = [0u8; 64];
    path_buf[..vfs_path.len()].copy_from_slice(vfs_path.as_bytes());
    let new_node = RawInode {
        kind: 1,
        path: path_buf,
        start_lba: file_start_lba,
        size_bytes: data.len() as u32,
        sha3: sha3_256(data),
    };
    if let Some(existing) = inodes.iter_mut().find(|n| n.path == path_buf) {
        *existing = new_node;
    } else {
        inodes.push(new_node);
    }

    // Rewrite leaf pages & recompute streaming SHA3-256 Merkle root
    let mut leaf_lbas: Vec<u64> = Vec::new();
    let mut merkle_acc = [0u8; 32];
    for chunk in inodes.chunks(4) {
        let mut leaf = [0u8; 512];
        for (slot, node) in chunk.iter().enumerate() {
            let off = slot * 128;
            leaf[off] = node.kind;
            leaf[off + 1..off + 65].copy_from_slice(&node.path);
            leaf[off + 65..off + 73].copy_from_slice(&node.start_lba.to_le_bytes());
            leaf[off + 73..off + 77].copy_from_slice(&node.size_bytes.to_le_bytes());
            leaf[off + 77..off + 109].copy_from_slice(&node.sha3);

            let mut h_in = [0u8; 128];
            h_in[0..32].copy_from_slice(&merkle_acc);
            h_in[32..96].copy_from_slice(&node.path);
            h_in[96..128].copy_from_slice(&node.sha3);
            merkle_acc = sha3_256(&h_in);
        }
        let lba = cursor;
        cursor += 1;
        write_rel(&mut disk, lba, &leaf);
        leaf_lbas.push(lba);
    }
    if leaf_lbas.len() > 60 {
        die("Too many VFS leaf pages for single DirPage");
    }

    // New VfsDirPage
    let mut new_dir = [0u8; 512];
    new_dir[0..4].copy_from_slice(&VFS_DIR_PAGE_MAGIC.to_le_bytes());
    new_dir[4..8].copy_from_slice(&(leaf_lbas.len() as u32).to_le_bytes());
    for (i, &ll) in leaf_lbas.iter().enumerate() {
        new_dir[16 + i * 8..24 + i * 8].copy_from_slice(&ll.to_le_bytes());
    }
    let dir_crc = crc32(&new_dir[0..508]);
    new_dir[508..512].copy_from_slice(&dir_crc.to_le_bytes());
    let new_dir_lba = cursor;
    cursor += 1;
    write_rel(&mut disk, new_dir_lba, &new_dir);

    // Ping-pong VfsRootHeader update (epoch + 1)
    let next_epoch = best_epoch + 1;
    let next_slot = AFS_V24_DATA_START_LBA + (next_epoch & 1);
    let mut new_root = [0u8; 512];
    new_root[0..4].copy_from_slice(&VFS_ROOT_MAGIC.to_le_bytes());
    new_root[4..12].copy_from_slice(&next_epoch.to_le_bytes());
    new_root[12..20].copy_from_slice(&new_dir_lba.to_le_bytes());
    new_root[20..28].copy_from_slice(&vfs_snap_lba.to_le_bytes());
    new_root[28..36].copy_from_slice(&cursor.to_le_bytes());
    new_root[36..40].copy_from_slice(&(inodes.len() as u32).to_le_bytes());
    new_root[40..44].copy_from_slice(&snap_count.to_le_bytes());
    new_root[44..76].copy_from_slice(&merkle_acc);
    let root_crc = crc32(&new_root[0..508]);
    new_root[508..512].copy_from_slice(&root_crc.to_le_bytes());
    write_rel(&mut disk, next_slot, &new_root);

    // Update triple-mirrored SuperBlocks free sector count
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        let mut sb = read_rel(&disk, lba);
        if read_u32_le(&sb, 0) == AFS_V24_MAGIC_SUPERBLOCK {
            sb[16..24].copy_from_slice(&((part_sectors as u64).saturating_sub(cursor)).to_le_bytes());
            sb[112..116].copy_from_slice(&0u32.to_le_bytes());
            let c = crc32(&sb);
            sb[112..116].copy_from_slice(&c.to_le_bytes());
            write_rel(&mut disk, lba, &sb);
        }
    }

    // Update triple-mirrored UltimaDescriptors with updated Merkle root
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        let mut desc = read_rel(&disk, lba);
        if read_u32_le(&desc, 0) == AFS_V24_MAGIC_ULTIMA
            && read_u32_le(&desc, 6) == AFS_V24_ETERNITY_HORIZON
        {
            desc[20..52].copy_from_slice(&merkle_acc);
            let c = crc32(&desc[0..508]);
            desc[508..512].copy_from_slice(&c.to_le_bytes());
            write_rel(&mut disk, lba, &desc);
        }
    }

    fs::write(img_path, &disk).unwrap_or_else(|e| die(&format!("Failed to write {}: {e}", img_path.display())));
    println!(
        "[abanto-forge] ABANTO-AFS24 updated: {vfs_path} ({}B, epoch={next_epoch}, inodes={}, slot_lba={next_slot})",
        data.len(),
        inodes.len()
    );
}
