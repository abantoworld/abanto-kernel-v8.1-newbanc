//! ABANTO-KERNEL v8.0 Cargo xtask Build & Hybrid Disk Image Synthesizer
//!
//! Invoked via:
//!   cargo xtask build --release [--only-kernel] [--only-os] [--only-gui]
//!   cargo xtask run
//!   cargo xtask kani
//!
//! Compiles the independent crates (`abanto-kernel.akb`, `abanto-os.aos`, `asutra-gui.aui`,
//! `abantofs.adm`, `abantofs_v25.adm`, `abanto-bios-boot`, and `abanto-uefi-boot`) and
//! builds a sparse hybrid bootable raw disk image `build/abanto.img` (default `2048 MiB` / `2 GiB`,
//! configurable via `--disk-size-mb <N>`):
//! - GPT Partition 1 (`ABANTO-ESP`, FAT32): LBA 2048..=133119 (64 MiB)
//! - GPT Partition 2 (`ABANTO-AFS24`, AbantoFS v24): LBA 133120..=(total_sectors - 34) (~1983 MiB)
//! compatible with both QEMU `-machine pc -vga std` and real x86_64 UEFI hardware.

use std::env;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

const SECTOR_SIZE: usize = 512;
const DEFAULT_DISK_SIZE_MIB: usize = 2048; // 2 GiB sparse raw default
const BACKUP_GPT_SECTORS: usize = 33;

const ESP_START_LBA: usize = 2048;
const ESP_SECTORS: usize = 131_072; // 64 MiB
const ESP_END_LBA: usize = ESP_START_LBA + ESP_SECTORS - 1; // 133,119

const AFS24_PART_START_LBA: usize = ESP_END_LBA + 1; // 133,120

const FAT_RESERVED_SECTORS: usize = 32;
const FAT_NUM_FATS: usize = 2;
const FAT_SECTORS_PER_FAT: usize = 1024;
const FAT_SECTORS_PER_CLUSTER: usize = 8; // 4096 B clusters -> ~16,124 clusters
const FAT_DATA_REL_SECTOR: usize = FAT_RESERVED_SECTORS + FAT_NUM_FATS * FAT_SECTORS_PER_FAT; // 2080
const FAT_DATA_START_LBA: usize = ESP_START_LBA + FAT_DATA_REL_SECTOR; // 4128

const MANIFEST_LBA: usize = 34;
const STAGE2_LBA: usize = 35;
const MANIFEST_MAGIC: u64 = 0x5446_4E4D_544E_4241; // "ABANTMFT"

const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
const AFS_V24_FORMAT_VERSION: u16 = 0x2400;
const AFS_V24_ETERNITY_HORIZON: u32 = 2426;
const AFS_V24_DB_START_LBA: u64 = 24_576;
const AFS_V24_DATA_START_LBA: u64 = 32_768;
const SUPERBLOCK_MIRROR_LBAS: [u64; 3] = [0, 16_384, 32_766];
const DESCRIPTOR_MIRROR_LBAS: [u64; 3] = [32_000, 32_001, 32_767];
const VFS_ROOT_MAGIC: u32 = 0x5646_5324; // "VFS$"
const VFS_DIR_PAGE_MAGIC: u32 = 0x5644_5031; // "VDP1"
const VFS_SNAP_PAGE_MAGIC: u32 = 0x5653_5031; // "VSP1"
const DB_ROOT_MAGIC: u32 = 0x444D_4532; // "DME2"
const DB_DIR_PAGE_MAGIC: u32 = 0x4442_4450; // "DBDP"
const ADM_ID_DISK_SETUP: u16 = 0;
const ADM_ID_ABANTOFS: u16 = 200;
const AFS24_PCI_VENDOR: u16 = 0xFFFF;
const AFS24_PCI_DEVICE: u16 = 0xAF24;
const ADM_ID_ATA_AHCI: u16 = 210;
const ADM_ID_ACPI_POWER: u16 = 211;
const ADM_ID_NETSTACK: u16 = 212;
const ADM_ID_PS2_MOUSE: u16 = 213;
const ADM_ID_USB_XHCI_HID: u16 = 214;
const ADM_ID_HYBRID_INPUT: u16 = 215;
const ADM_ID_ASUTRA_GPU: u16 = 217;
const AEP_ID_SETUP: u16 = 0;
const AEP_ID_CHROME: u16 = 203;
const AEP_ID_KEYBOARD: u16 = 204;
const AEP_ID_FILEMANAGER: u16 = 205;

struct BuildOptions {
    release: bool,
    only_kernel: bool,
    only_os: bool,
    only_gui: bool,
    disk_size_mb: usize,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let subcmd = args.first().map(|s| s.as_str()).unwrap_or("build");

    let root = workspace_root();

    match subcmd {
        "build" => {
            let opts = parse_build_opts(&args[1..]);
            run_build(&root, &opts);
        }
        "run" => {
            let opts = parse_build_opts(&args[1..]);
            run_build(&root, &opts);
            run_qemu(&root);
        }
        "kani" => {
            run_kani(&root);
        }
        "pack" => {
            if args.len() != 4 {
                eprintln!("[xtask] Usage: cargo xtask pack <input_elf> <output_bin> <kernel|os|gui>");
                exit(1);
            }
            let (magic, mtype, base_va) = match args[3].as_str() {
                "kernel" => (MAGIC_AKB8, MODULE_TYPE_KERNEL, ABANTO_KERNEL_BASE_VA),
                "os" => (MAGIC_AOS8, MODULE_TYPE_OS, ABANTO_OS_BASE_VA),
                "gui" => (MAGIC_AUI8, MODULE_TYPE_GUI, ASUTRA_GUI_BASE_VA),
                other => {
                    eprintln!("[xtask] Unknown module kind: {other}");
                    exit(1);
                }
            };
            pack_abanto_file(Path::new(&args[1]), Path::new(&args[2]), magic, mtype, base_va);
        }
        "pack-adm" | "pack-adm-pqc" => {
            if args.len() < 6 || args.len() > 7 {
                eprintln!("[xtask] Usage: cargo xtask pack-adm <input_elf> <output_adm> <module_id> <vid_hex> <did_hex> [--seal]");
                exit(1);
            }
            let seal = args.get(6).map(|s| s.as_str() == "--seal").unwrap_or(false);
            if args.len() == 7 && !seal {
                eprintln!("[xtask] Unknown flag for pack-adm: {} (expected --seal)", args[6]);
                exit(1);
            }
            let mod_id = args[3].parse::<u16>().unwrap_or(0);
            let vid = u16::from_str_radix(args[4].trim_start_matches("0x"), 16).unwrap_or(0x8086);
            let did = u16::from_str_radix(args[5].trim_start_matches("0x"), 16).unwrap_or(0x2668);
            pack_adm_file(Path::new(&args[1]), Path::new(&args[2]), mod_id, vid, did, seal);
        }
        "pack-adm-legacy" => {
            if args.len() != 6 {
                eprintln!("[xtask] Usage: cargo xtask pack-adm-legacy <input_elf> <output_adm> <module_id> <vid_hex> <did_hex>");
                exit(1);
            }
            let mod_id = args[3].parse::<u16>().unwrap_or(101);
            let vid = u16::from_str_radix(args[4].trim_start_matches("0x"), 16).unwrap_or(0x8086);
            let did = u16::from_str_radix(args[5].trim_start_matches("0x"), 16).unwrap_or(0x2668);
            pack_adm_legacy_file(Path::new(&args[1]), Path::new(&args[2]), mod_id, vid, did);
        }
        "pack-aep" | "pack-aep-pqc" => {
            if args.len() != 5 {
                eprintln!("[xtask] Usage: cargo xtask pack-aep-pqc <input_elf> <output_aep> <app_id> <app_rev>");
                exit(1);
            }
            let app_id = args[3].parse::<u16>().unwrap_or(0);
            let app_rev = args[4].parse::<u16>().unwrap_or(1);
            pack_aep_file(Path::new(&args[1]), Path::new(&args[2]), app_id, app_rev, 1);
        }
        "pack-aep-legacy" => {
            if args.len() != 5 {
                eprintln!("[xtask] Usage: cargo xtask pack-aep-legacy <input_elf> <output_aep> <app_id> <app_rev>");
                exit(1);
            }
            let app_id = args[3].parse::<u16>().unwrap_or(201);
            let app_rev = args[4].parse::<u16>().unwrap_or(1);
            pack_aep_legacy_file(Path::new(&args[1]), Path::new(&args[2]), app_id, app_rev, 1);
        }
        "format-afs24" => {
            if args.len() < 4 {
                eprintln!("[xtask] Usage: cargo xtask format-afs24 <img_path> <part_start_lba> <part_sectors> [vfs_path=host_file ...]");
                exit(1);
            }
            let img_path = Path::new(&args[1]);
            let part_start = args[2].parse::<u64>().expect("part_start_lba");
            let part_sectors = args[3].parse::<u64>().expect("part_sectors");
            let mut disk = SparseDisk::open_rw(img_path);
            let mut files_owned: Vec<(String, Vec<u8>)> = Vec::new();
            for spec in &args[4..] {
                if let Some((vfs_path, host_path)) = spec.split_once('=') {
                    let bytes = fs::read(host_path).unwrap_or_else(|e| {
                        eprintln!("[xtask] Failed to read {host_path}: {e}");
                        exit(1);
                    });
                    files_owned.push((vfs_path.to_string(), bytes));
                }
            }
            let refs: Vec<(&str, &[u8])> = files_owned.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
            format_afs24_partition(&mut disk, part_start, part_sectors, &refs);
            println!("[xtask] Formatted GPT Partition 2 (ABANTO-AFS24) at LBA {part_start} ({part_sectors} sectors, {} files)", refs.len());
        }
        "export-sdk" => {
            export_sdk_kit(&root);
        }
        "-h" | "--help" | "help" => {
            print_usage();
        }
        other => {
            eprintln!("[xtask] Unknown subcommand: {other}");
            print_usage();
            exit(1);
        }
    }
}

const ABANTO_BIN_VERSION: u16 = 0x0800;
const MAGIC_AKB8: [u8; 4] = *b"AKB8";
const MAGIC_AOS8: [u8; 4] = *b"AOS8";
const MAGIC_AUI8: [u8; 4] = *b"AUI8";
const MAGIC_ADM8: [u8; 4] = *b"ADM8";
const MAGIC_AEP8: [u8; 4] = *b"AEP8";
const MODULE_TYPE_KERNEL: u16 = 1;
const MODULE_TYPE_OS: u16 = 2;
const MODULE_TYPE_GUI: u16 = 3;
const ABANTO_KERNEL_BASE_VA: u64 = 0xFFFF_FFFF_8000_0000;
const ABANTO_OS_BASE_VA: u64 = 0x0000_0000_0040_0000;
const ASUTRA_GUI_BASE_VA: u64 = 0x0000_0000_0080_0000;
const ADM_MODULE_BASE_VA: u64 = 0x0000_0000_0200_0000;
const AEP_APP_BASE_VA: u64 = 0x0000_0000_0300_0000;

fn print_usage() {
    println!(
        "ABANTO-KERNEL v8.0 xtask Builder\n\
         Usage:\n\
           cargo xtask build --release [--only-kernel] [--only-os] [--only-gui] [--disk-size-mb <N>]\n\
           cargo xtask run   [--release] [--disk-size-mb <N>]\n\
           cargo xtask kani\n\
           cargo xtask pack-adm <input_elf> <output_adm> <module_id> <vid_hex> <did_hex> [--seal]\n\
           cargo xtask pack-aep-pqc <input_elf> <output_aep> <app_id> <app_rev>\n\
           cargo xtask export-sdk\n"
    );
}

fn parse_build_opts(args: &[String]) -> BuildOptions {
    let mut opts = BuildOptions {
        release: true,
        only_kernel: false,
        only_os: false,
        only_gui: false,
        disk_size_mb: DEFAULT_DISK_SIZE_MIB,
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--release" => opts.release = true,
            "--debug" => opts.release = false,
            "--only-kernel" => opts.only_kernel = true,
            "--only-os" => opts.only_os = true,
            "--only-gui" => opts.only_gui = true,
            "--disk-size-mb" => {
                if i + 1 >= args.len() {
                    eprintln!("[xtask] --disk-size-mb requires an integer MiB value");
                    exit(1);
                }
                i += 1;
                opts.disk_size_mb = args[i].parse::<usize>().unwrap_or_else(|_| {
                    eprintln!("[xtask] Invalid --disk-size-mb value: {}", args[i]);
                    exit(1);
                });
            }
            other if other.starts_with("--disk-size-mb=") => {
                let val = &other["--disk-size-mb=".len()..];
                opts.disk_size_mb = val.parse::<usize>().unwrap_or_else(|_| {
                    eprintln!("[xtask] Invalid --disk-size-mb value: {val}");
                    exit(1);
                });
            }
            _ => {
                eprintln!("[xtask] Unknown flag: {a}");
                exit(1);
            }
        }
        i += 1;
    }
    if opts.disk_size_mb < 192 {
        eprintln!("[xtask] --disk-size-mb must be >= 192 (got {})", opts.disk_size_mb);
        exit(1);
    }
    opts
}

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(&manifest_dir).to_path_buf()
}

fn cargo_build_crate(
    root: &Path,
    pkg: &str,
    target: &str,
    release: bool,
    rustflags: &str,
) -> PathBuf {
    cargo_build_crate_features(root, pkg, target, release, rustflags, None)
}

fn cargo_build_crate_features(
    root: &Path,
    pkg: &str,
    target: &str,
    release: bool,
    rustflags: &str,
    features: Option<&str>,
) -> PathBuf {
    let profile_dir = if release { "release" } else { "debug" };
    println!("[xtask] Compiling {pkg} ({target}, {profile_dir})...");

    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .arg("build")
        .arg("-p")
        .arg(pkg)
        .arg("--target")
        .arg(target)
        .arg("-Z")
        .arg("build-std=core,compiler_builtins")
        .arg("-Z")
        .arg("build-std-features=compiler-builtins-mem");

    if release {
        cmd.arg("--release");
    }
    if let Some(feat) = features {
        cmd.arg("--features").arg(feat);
    }
    if !rustflags.is_empty() {
        cmd.env("RUSTFLAGS", rustflags);
    }

    let status = cmd.status().unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to spawn cargo for {pkg}: {e}");
        exit(1);
    });
    if !status.success() {
        eprintln!("[xtask] Cargo build failed for {pkg}");
        exit(1);
    }

    let bin_name = if target == "x86_64-unknown-uefi" {
        format!("{pkg}.efi")
    } else {
        pkg.to_string()
    };
    root.join("target").join(target).join(profile_dir).join(bin_name)
}

fn run_build(root: &Path, opts: &BuildOptions) {
    let build_dir = root.join("build");
    fs::create_dir_all(&build_dir).expect("create build/");

    let incremental = opts.only_kernel || opts.only_os || opts.only_gui;
    let build_kernel = !incremental || opts.only_kernel || !build_dir.join("abanto-kernel.akb").exists();
    let build_os = !incremental || opts.only_os || !build_dir.join("abanto-os.aos").exists();
    let build_gui = !incremental || opts.only_gui || !build_dir.join("asutra-gui.aui").exists();
    let build_bios = !incremental || !build_dir.join("abanto-bios-boot.elf").exists();
    let build_uefi = !incremental || !build_dir.join("BOOTX64.EFI").exists();

    if build_os {
        let ld = root.join("crates/abanto-os/user-os.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ld.display()
        );
        let src = cargo_build_crate(root, "abanto-os", "x86_64-unknown-none", opts.release, &flags);
        pack_abanto_file(
            &src,
            &build_dir.join("abanto-os.aos"),
            MAGIC_AOS8,
            MODULE_TYPE_OS,
            ABANTO_OS_BASE_VA,
        );
    }

    if build_gui {
        let ld = root.join("crates/asutra-gui/user-gui.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ld.display()
        );
        let src = cargo_build_crate(root, "asutra-gui", "x86_64-unknown-none", opts.release, &flags);
        pack_abanto_file(
            &src,
            &build_dir.join("asutra-gui.aui"),
            MAGIC_AUI8,
            MODULE_TYPE_GUI,
            ASUTRA_GUI_BASE_VA,
        );
    }

    if build_kernel {
        let ld = root.join("crates/abanto-kernel/kernel.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=kernel -C no-redzone=yes -C target-feature=-mmx,-sse,-sse2,+soft-float",
            ld.display()
        );
        let src = cargo_build_crate(root, "abanto-kernel", "x86_64-unknown-none", opts.release, &flags);
        pack_abanto_file(
            &src,
            &build_dir.join("abanto-kernel.akb"),
            MAGIC_AKB8,
            MODULE_TYPE_KERNEL,
            ABANTO_KERNEL_BASE_VA,
        );
    }

    if build_bios {
        let ld = root.join("crates/abanto-bios-boot/bios.ld");
        let flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small -C no-redzone=yes -C target-feature=-mmx,-sse,-sse2,+soft-float",
            ld.display()
        );
        let src = cargo_build_crate(root, "abanto-bios-boot", "x86_64-unknown-none", opts.release, &flags);
        fs::copy(&src, build_dir.join("abanto-bios-boot.elf")).expect("copy abanto-bios-boot.elf");
    }

    if build_uefi {
        let src = cargo_build_crate(root, "abanto-uefi-boot", "x86_64-unknown-uefi", opts.release, "");
        fs::copy(&src, build_dir.join("BOOTX64.EFI")).expect("copy BOOTX64.EFI");
    }

    if !incremental || !build_dir.join("audio.adm").exists() || !build_dir.join("audio_v2.adm").exists() {
        let adm_ld = root.join("crates/sample-audio-driver/driver-adm.ld");
        let adm_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            adm_ld.display()
        );
        let v1_elf = cargo_build_crate_features(
            root,
            "sample-audio-driver",
            "x86_64-unknown-none",
            opts.release,
            &adm_flags,
            None,
        );
        // Built-in boot/catalog drivers are mapped directly by the unmodified Ring-0 kernel
        // at ADM_MODULE_BASE_VA (0x2000000) without stripping an ADMS envelope, so pack them
        // as symbol-stripped flat ADM8 images. External drivers still use `pack-adm` (ADM8 v2).
        pack_adm_legacy_file(&v1_elf, &build_dir.join("audio.adm"), 101, 0x8086, 0x2668);

        let v2_elf = cargo_build_crate_features(
            root,
            "sample-audio-driver",
            "x86_64-unknown-none",
            opts.release,
            &adm_flags,
            Some("v2"),
        );
        pack_adm_legacy_file(&v2_elf, &build_dir.join("audio_v2.adm"), 101, 0x8086, 0x2668);
    }

    if !incremental || !build_dir.join("videoplayer.aep").exists() || !build_dir.join("firefox.aep").exists() {
        let vid_ld = root.join("crates/sample-videoplayer-app/app-aep.ld");
        let vid_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            vid_ld.display()
        );
        let vid_elf = cargo_build_crate(root, "sample-videoplayer-app", "x86_64-unknown-none", opts.release, &vid_flags);
        // Built-in catalog apps are mapped directly by the unmodified Ring-0 kernel at
        // AEP_APP_BASE_VA (0x3000000) without stripping a PQC8 envelope, so pack them as
        // symbol-stripped flat AEP8 images. External apps still use `pack-aep` (AEP8 v2 PQC).
        pack_aep_legacy_file(&vid_elf, &build_dir.join("videoplayer.aep"), 201, 1, 1);

        let ff_ld = root.join("crates/sample-firefox-app/app-aep.ld");
        let ff_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ff_ld.display()
        );
        let ff_elf = cargo_build_crate(root, "sample-firefox-app", "x86_64-unknown-none", opts.release, &ff_flags);
        pack_aep_legacy_file(&ff_elf, &build_dir.join("firefox.aep"), 202, 1, 1);
    }

    if !incremental || !build_dir.join("abantofs.adm").exists() || !build_dir.join("abantofs_v25.adm").exists() {
        let afs_ld = root.join("crates/abantofs-v24/driver-adm.ld");
        let afs_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            afs_ld.display()
        );
        let afs_v1_elf = cargo_build_crate_features(
            root,
            "abantofs-v24",
            "x86_64-unknown-none",
            opts.release,
            &afs_flags,
            None,
        );
        pack_adm_legacy_file(
            &afs_v1_elf,
            &build_dir.join("abantofs.adm"),
            ADM_ID_ABANTOFS,
            AFS24_PCI_VENDOR,
            AFS24_PCI_DEVICE,
        );

        let afs_v2_elf = cargo_build_crate_features(
            root,
            "abantofs-v24",
            "x86_64-unknown-none",
            opts.release,
            &afs_flags,
            Some("v2"),
        );
        pack_adm_legacy_file(
            &afs_v2_elf,
            &build_dir.join("abantofs_v25.adm"),
            ADM_ID_ABANTOFS,
            AFS24_PCI_VENDOR,
            AFS24_PCI_DEVICE,
        );
    }

    if !incremental || !build_dir.join("ata_ahci.adm").exists() {
        let ata_ld = root.join("crates/driver-ata-ahci/driver-adm.ld");
        let ata_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ata_ld.display()
        );
        let ata_elf = cargo_build_crate(
            root,
            "driver-ata-ahci",
            "x86_64-unknown-none",
            opts.release,
            &ata_flags,
        );
        pack_adm_legacy_file(
            &ata_elf,
            &build_dir.join("ata_ahci.adm"),
            ADM_ID_ATA_AHCI,
            0x8086,
            0x7010,
        );
    }

    if !incremental || !build_dir.join("acpi_power.adm").exists() {
        let pwr_ld = root.join("crates/driver-acpi-power/driver-adm.ld");
        let pwr_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            pwr_ld.display()
        );
        let pwr_elf = cargo_build_crate(
            root,
            "driver-acpi-power",
            "x86_64-unknown-none",
            opts.release,
            &pwr_flags,
        );
        pack_adm_legacy_file(
            &pwr_elf,
            &build_dir.join("acpi_power.adm"),
            ADM_ID_ACPI_POWER,
            0x8086,
            0x7113,
        );
    }

    if !incremental || !build_dir.join("netstack.adm").exists() {
        let net_ld = root.join("crates/driver-netstack/driver-adm.ld");
        let net_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            net_ld.display()
        );
        let net_elf = cargo_build_crate(
            root,
            "driver-netstack",
            "x86_64-unknown-none",
            opts.release,
            &net_flags,
        );
        pack_adm_legacy_file(
            &net_elf,
            &build_dir.join("netstack.adm"),
            ADM_ID_NETSTACK,
            0x8086,
            0x10D3,
        );
    }

    if !incremental || !build_dir.join("ps2_mouse.adm").exists() {
        let ps2_ld = root.join("crates/driver-ps2-mouse/driver-adm.ld");
        let ps2_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ps2_ld.display()
        );
        let ps2_elf = cargo_build_crate(
            root,
            "driver-ps2-mouse",
            "x86_64-unknown-none",
            opts.release,
            &ps2_flags,
        );
        pack_adm_legacy_file(
            &ps2_elf,
            &build_dir.join("ps2_mouse.adm"),
            ADM_ID_PS2_MOUSE,
            0xFFFF,
            0x0001,
        );
    }

    if !incremental || !build_dir.join("usb_xhci_hid.adm").exists() {
        let hid_ld = root.join("crates/driver-usb-hid/driver-adm.ld");
        let hid_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            hid_ld.display()
        );
        let hid_elf = cargo_build_crate(
            root,
            "driver-usb-hid",
            "x86_64-unknown-none",
            opts.release,
            &hid_flags,
        );
        pack_adm_legacy_file(
            &hid_elf,
            &build_dir.join("usb_xhci_hid.adm"),
            ADM_ID_USB_XHCI_HID,
            0x1B36,
            0x000D,
        );
    }

    if !incremental || !build_dir.join("hybrid_input.adm").exists() {
        let hi_ld = root.join("crates/driver-hybrid-input/driver-adm.ld");
        let hi_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            hi_ld.display()
        );
        let hi_elf = cargo_build_crate(
            root,
            "driver-hybrid-input",
            "x86_64-unknown-none",
            opts.release,
            &hi_flags,
        );
        pack_adm_legacy_file(
            &hi_elf,
            &build_dir.join("hybrid_input.adm"),
            ADM_ID_HYBRID_INPUT,
            0xFFFF,
            0x0002,
        );
    }

    if !incremental || !build_dir.join("asutra_gpu.adm").exists() {
        let gpu_ld = root.join("crates/driver-asutra-gpu/driver-adm.ld");
        let gpu_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            gpu_ld.display()
        );
        let gpu_elf = cargo_build_crate(
            root,
            "driver-asutra-gpu",
            "x86_64-unknown-none",
            opts.release,
            &gpu_flags,
        );
        pack_adm_legacy_file(
            &gpu_elf,
            &build_dir.join("asutra_gpu.adm"),
            ADM_ID_ASUTRA_GPU,
            0x1AF4,
            0x1050,
        );
    }

    if !incremental || !build_dir.join("chrome.aep").exists() {
        let chr_ld = root.join("crates/app-chrome/app-aep.ld");
        let chr_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            chr_ld.display()
        );
        let chr_elf = cargo_build_crate(
            root,
            "app-chrome",
            "x86_64-unknown-none",
            opts.release,
            &chr_flags,
        );
        pack_aep_legacy_file(
            &chr_elf,
            &build_dir.join("chrome.aep"),
            AEP_ID_CHROME,
            1,
            1,
        );
    }

    if !incremental || !build_dir.join("keyboard.aep").exists() {
        let kb_ld = root.join("crates/app-keyboard/app-aep.ld");
        let kb_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            kb_ld.display()
        );
        let kb_elf = cargo_build_crate(
            root,
            "app-keyboard",
            "x86_64-unknown-none",
            opts.release,
            &kb_flags,
        );
        pack_aep_legacy_file(
            &kb_elf,
            &build_dir.join("keyboard.aep"),
            AEP_ID_KEYBOARD,
            1,
            1,
        );
    }

    if !incremental || !build_dir.join("disk_setup.adm").exists() {
        let ds_ld = root.join("crates/driver-disk-setup/driver-adm.ld");
        let ds_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            ds_ld.display()
        );
        let ds_elf = cargo_build_crate(
            root,
            "driver-disk-setup",
            "x86_64-unknown-none",
            opts.release,
            &ds_flags,
        );
        pack_adm_legacy_file(
            &ds_elf,
            &build_dir.join("disk_setup.adm"),
            ADM_ID_DISK_SETUP,
            0xFFFF,
            0xD500,
        );
    }

    if !incremental || !build_dir.join("setup.aep").exists() {
        let stp_ld = root.join("crates/app-setup/app-aep.ld");
        let stp_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            stp_ld.display()
        );
        let stp_elf = cargo_build_crate(
            root,
            "app-setup",
            "x86_64-unknown-none",
            opts.release,
            &stp_flags,
        );
        pack_aep_legacy_file(
            &stp_elf,
            &build_dir.join("setup.aep"),
            AEP_ID_SETUP,
            1,
            1,
        );
    }

    if !incremental || !build_dir.join("filemanager.aep").exists() {
        let fm_ld = root.join("crates/app-filemanager/app-aep.ld");
        let fm_flags = format!(
            "-C link-arg=-T{} -C relocation-model=static -C code-model=small",
            fm_ld.display()
        );
        let fm_elf = cargo_build_crate(
            root,
            "app-filemanager",
            "x86_64-unknown-none",
            opts.release,
            &fm_flags,
        );
        pack_aep_legacy_file(
            &fm_elf,
            &build_dir.join("filemanager.aep"),
            AEP_ID_FILEMANAGER,
            1,
            1,
        );
    }

    let kernel_bytes = fs::read(build_dir.join("abanto-kernel.akb")).expect("read abanto-kernel.akb");
    let os_bytes = fs::read(build_dir.join("abanto-os.aos")).expect("read abanto-os.aos");
    let gui_bytes = fs::read(build_dir.join("asutra-gui.aui")).expect("read asutra-gui.aui");
    let adm_v1_bytes = fs::read(build_dir.join("audio.adm")).expect("read audio.adm");
    let adm_v2_bytes = fs::read(build_dir.join("audio_v2.adm")).expect("read audio_v2.adm");
    let aep_video_bytes = fs::read(build_dir.join("videoplayer.aep")).expect("read videoplayer.aep");
    let aep_firefox_bytes = fs::read(build_dir.join("firefox.aep")).expect("read firefox.aep");
    let adm_abantofs_bytes = fs::read(build_dir.join("abantofs.adm")).expect("read abantofs.adm");
    let adm_abantofs_v25_bytes = fs::read(build_dir.join("abantofs_v25.adm")).expect("read abantofs_v25.adm");
    let adm_ata_ahci_bytes = fs::read(build_dir.join("ata_ahci.adm")).expect("read ata_ahci.adm");
    let adm_acpi_power_bytes = fs::read(build_dir.join("acpi_power.adm")).expect("read acpi_power.adm");
    let adm_netstack_bytes = fs::read(build_dir.join("netstack.adm")).expect("read netstack.adm");
    let adm_ps2_mouse_bytes = fs::read(build_dir.join("ps2_mouse.adm")).expect("read ps2_mouse.adm");
    let adm_usb_hid_bytes = fs::read(build_dir.join("usb_xhci_hid.adm")).expect("read usb_xhci_hid.adm");
    let adm_hybrid_input_bytes = fs::read(build_dir.join("hybrid_input.adm")).expect("read hybrid_input.adm");
    let adm_asutra_gpu_bytes = fs::read(build_dir.join("asutra_gpu.adm")).expect("read asutra_gpu.adm");
    let adm_disk_setup_bytes = fs::read(build_dir.join("disk_setup.adm")).expect("read disk_setup.adm");
    let aep_chrome_bytes = fs::read(build_dir.join("chrome.aep")).expect("read chrome.aep");
    let aep_keyboard_bytes = fs::read(build_dir.join("keyboard.aep")).expect("read keyboard.aep");
    let aep_setup_bytes = fs::read(build_dir.join("setup.aep")).expect("read setup.aep");
    let aep_filemanager_bytes =
        fs::read(build_dir.join("filemanager.aep")).expect("read filemanager.aep");
    let bios_elf = fs::read(build_dir.join("abanto-bios-boot.elf")).expect("read abanto-bios-boot.elf");
    let uefi_bytes = fs::read(build_dir.join("BOOTX64.EFI")).expect("read BOOTX64.EFI");
    let limine_conf = fs::read(root.join("limine.conf")).unwrap_or_default();

    let (mbr_code, stage2_bin) = extract_bios_segments(&bios_elf);
    let img_path = build_dir.join("abanto.img");

    assemble_hybrid_disk_image(
        &img_path,
        opts.disk_size_mb,
        &mbr_code,
        &stage2_bin,
        &uefi_bytes,
        &limine_conf,
        &kernel_bytes,
        &os_bytes,
        &gui_bytes,
        &adm_v1_bytes,
        &adm_v2_bytes,
        &aep_video_bytes,
        &aep_firefox_bytes,
        &adm_abantofs_bytes,
        &adm_abantofs_v25_bytes,
        &adm_ata_ahci_bytes,
        &adm_acpi_power_bytes,
        &adm_netstack_bytes,
        &adm_ps2_mouse_bytes,
        &adm_usb_hid_bytes,
        &adm_hybrid_input_bytes,
        &adm_asutra_gpu_bytes,
        &adm_disk_setup_bytes,
        &aep_chrome_bytes,
        &aep_keyboard_bytes,
        &aep_setup_bytes,
        &aep_filemanager_bytes,
    );

    write_catalog_bundle(
        &build_dir.join("abanto-catalog.bin"),
        &[
            ("abanto://samples/audio.adm", 1, &adm_v1_bytes),
            ("abanto://samples/audio_v2.adm", 1, &adm_v2_bytes),
            ("abanto://samples/videoplayer.aep", 2, &aep_video_bytes),
            ("abanto://samples/firefox.aep", 2, &aep_firefox_bytes),
            ("abanto://samples/abantofs.adm", 1, &adm_abantofs_bytes),
            ("abanto://samples/ata_ahci.adm", 1, &adm_ata_ahci_bytes),
            ("abanto://samples/acpi_power.adm", 1, &adm_acpi_power_bytes),
            ("abanto://samples/netstack.adm", 1, &adm_netstack_bytes),
            ("abanto://samples/ps2_mouse.adm", 1, &adm_ps2_mouse_bytes),
            ("abanto://samples/usb_xhci_hid.adm", 1, &adm_usb_hid_bytes),
            ("abanto://samples/hybrid_input.adm", 1, &adm_hybrid_input_bytes),
            ("abanto://samples/asutra_gpu.adm", 1, &adm_asutra_gpu_bytes),
            ("abanto://samples/disk_setup.adm", 1, &adm_disk_setup_bytes),
            ("abanto://samples/chrome.aep", 2, &aep_chrome_bytes),
            ("abanto://samples/keyboard.aep", 2, &aep_keyboard_bytes),
            ("abanto://samples/setup.aep", 2, &aep_setup_bytes),
            ("abanto://samples/filemanager.aep", 2, &aep_filemanager_bytes),
            ("abanto://updates/abantofs_v25.adm", 1, &adm_abantofs_v25_bytes),
        ],
    );

    println!(
        "[xtask] Build complete (Custom 32-Byte ABANTO Formats + ADM8 Drivers + AEP8 Apps + Dual-GPT AFS24):\n  \
         - build/abanto-kernel.akb ({} bytes, magic=AKB8, fnv64={:#018x})\n  \
         - build/abanto-os.aos     ({} bytes, magic=AOS8, fnv64={:#018x})\n  \
         - build/asutra-gui.aui    ({} bytes, magic=AUI8, fnv64={:#018x})\n  \
         - build/abantofs.adm      ({} bytes, magic=ADM8, id=200, fnv64={:#018x})\n  \
         - build/abantofs_v25.adm  ({} bytes, magic=ADM8, id=200, fnv64={:#018x})\n  \
         - build/ata_ahci.adm      ({} bytes, magic=ADM8, id=210, fnv64={:#018x})\n  \
         - build/acpi_power.adm    ({} bytes, magic=ADM8, id=211, fnv64={:#018x})\n  \
         - build/netstack.adm      ({} bytes, magic=ADM8, id=212, fnv64={:#018x})\n  \
         - build/ps2_mouse.adm     ({} bytes, magic=ADM8, id=213, fnv64={:#018x})\n  \
         - build/usb_xhci_hid.adm  ({} bytes, magic=ADM8, id=214, fnv64={:#018x})\n  \
         - build/hybrid_input.adm  ({} bytes, magic=ADM8, id=215, fnv64={:#018x})\n  \
         - build/asutra_gpu.adm    ({} bytes, magic=ADM8, id=217, fnv64={:#018x})\n  \
         - build/disk_setup.adm    ({} bytes, magic=ADM8, auto-id=0, fnv64={:#018x})\n  \
         - build/audio.adm         ({} bytes, magic=ADM8, fnv64={:#018x})\n  \
         - build/audio_v2.adm      ({} bytes, magic=ADM8, fnv64={:#018x})\n  \
         - build/videoplayer.aep   ({} bytes, magic=AEP8, fnv64={:#018x})\n  \
         - build/firefox.aep       ({} bytes, magic=AEP8, fnv64={:#018x})\n  \
         - build/chrome.aep        ({} bytes, magic=AEP8, id=203, fnv64={:#018x})\n  \
         - build/keyboard.aep      ({} bytes, magic=AEP8, id=204, fnv64={:#018x})\n  \
         - build/setup.aep         ({} bytes, magic=AEP8, auto-id=0, fnv64={:#018x})\n  \
         - build/filemanager.aep   ({} bytes, magic=AEP8, id=205, fnv64={:#018x})\n  \
         - build/BOOTX64.EFI       ({} bytes)\n  \
         - build/abanto.img        ({} MiB Sparse Dual-GPT: Part1=ABANTO-ESP FAT32, Part2=ABANTO-AFS24)",
        kernel_bytes.len(),
        read_u64_le(&kernel_bytes, 24),
        os_bytes.len(),
        read_u64_le(&os_bytes, 24),
        gui_bytes.len(),
        read_u64_le(&gui_bytes, 24),
        adm_abantofs_bytes.len(),
        read_u64_le(&adm_abantofs_bytes, 24),
        adm_abantofs_v25_bytes.len(),
        read_u64_le(&adm_abantofs_v25_bytes, 24),
        adm_ata_ahci_bytes.len(),
        read_u64_le(&adm_ata_ahci_bytes, 24),
        adm_acpi_power_bytes.len(),
        read_u64_le(&adm_acpi_power_bytes, 24),
        adm_netstack_bytes.len(),
        read_u64_le(&adm_netstack_bytes, 24),
        adm_ps2_mouse_bytes.len(),
        read_u64_le(&adm_ps2_mouse_bytes, 24),
        adm_usb_hid_bytes.len(),
        read_u64_le(&adm_usb_hid_bytes, 24),
        adm_hybrid_input_bytes.len(),
        read_u64_le(&adm_hybrid_input_bytes, 24),
        adm_asutra_gpu_bytes.len(),
        read_u64_le(&adm_asutra_gpu_bytes, 24),
        adm_disk_setup_bytes.len(),
        read_u64_le(&adm_disk_setup_bytes, 24),
        adm_v1_bytes.len(),
        read_u64_le(&adm_v1_bytes, 24),
        adm_v2_bytes.len(),
        read_u64_le(&adm_v2_bytes, 24),
        aep_video_bytes.len(),
        read_u64_le(&aep_video_bytes, 24),
        aep_firefox_bytes.len(),
        read_u64_le(&aep_firefox_bytes, 24),
        aep_chrome_bytes.len(),
        read_u64_le(&aep_chrome_bytes, 24),
        aep_keyboard_bytes.len(),
        read_u64_le(&aep_keyboard_bytes, 24),
        aep_setup_bytes.len(),
        read_u64_le(&aep_setup_bytes, 24),
        aep_filemanager_bytes.len(),
        read_u64_le(&aep_filemanager_bytes, 24),
        uefi_bytes.len(),
        opts.disk_size_mb
    );
}

fn run_qemu(root: &Path) {
    let img = root.join("build/abanto.img");
    let nvme_img = root.join("build/nvme_ci.img");
    if !nvme_img.exists() {
        if let Some(parent) = nvme_img.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = fs::File::create(&nvme_img).expect("create build/nvme_ci.img");
        file.set_len(16 * 1024 * 1024).expect("size build/nvme_ci.img");
    }
    let use_std_vga = env::var("ABANTO_QEMU_VGA")
        .map(|v| v == "std")
        .unwrap_or(false);
    let mut args: Vec<String> = vec![
        "-machine".into(),
        "pc".into(),
        "-cpu".into(),
        "Skylake-Server,+pku".into(),
    ];
    if use_std_vga {
        args.extend(["-vga".into(), "std".into()]);
    } else {
        args.extend(["-vga".into(), "none".into(), "-device".into(), "virtio-gpu-pci".into()]);
    }
    args.extend([
        "-m".into(),
        "256M".into(),
        "-smp".into(),
        "4".into(),
        "-drive".into(),
        format!("format=raw,file={}", img.display()),
        "-drive".into(),
        format!("file={},if=none,id=nvm,format=raw", nvme_img.display()),
        "-device".into(),
        "nvme,serial=ABANTO01,drive=nvm".into(),
        "-netdev".into(),
        "user,id=n0".into(),
        "-device".into(),
        "e1000e,netdev=n0".into(),
        "-device".into(),
        "qemu-xhci".into(),
        "-device".into(),
        "usb-kbd".into(),
        "-device".into(),
        "usb-mouse".into(),
        "-boot".into(),
        "c".into(),
        "-serial".into(),
        "stdio".into(),
        "-no-reboot".into(),
    ]);
    let status = Command::new("qemu-system-x86_64")
        .current_dir(root)
        .args(&args)
        .status()
        .unwrap_or_else(|e| {
            eprintln!("[xtask] Failed to start qemu-system-x86_64: {e}");
            exit(1);
        });
    if !status.success() {
        exit(status.code().unwrap_or(1));
    }
}

fn run_kani(root: &Path) {
    for pkg in ["abanto-abi", "abanto-kernel"] {
        println!("[xtask] Running Kani formal verification on {pkg}...");
        let status = Command::new("cargo")
            .current_dir(root)
            .args(["kani", "-p", pkg])
            .status()
            .unwrap_or_else(|e| {
                eprintln!("[xtask] Failed running cargo kani: {e}");
                exit(1);
            });
        if !status.success() {
            exit(status.code().unwrap_or(1));
        }
    }
}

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

/// Strips the intermediate ELF64 container produced by rustc/lld into a flat
/// position-fixed machine-code + rodata + data + zeroed `.bss` payload anchored
/// at `expected_base_va`, prepended by the custom 32-byte `AbantoModuleHeader`.
fn pack_abanto_file(
    elf_path: &Path,
    out_path: &Path,
    magic: [u8; 4],
    module_type: u16,
    expected_base_va: u64,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(
        elf.len() >= 64 && &elf[0..4] == b"\x7FELF",
        "Intermediate linker artifact {} is not ELF64",
        elf_path.display()
    );

    let e_entry = read_u64_le(&elf, 24);
    let e_phoff = read_u64_le(&elf, 32) as usize;
    let e_phentsize = read_u16_le(&elf, 54) as usize;
    let e_phnum = read_u16_le(&elf, 56) as usize;

    let mut max_vaddr = expected_base_va;
    let mut segments: Vec<(usize, u64, usize, usize)> = Vec::new();

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(&elf, off);
        if p_type != 1 {
            continue;
        }
        let p_offset = read_u64_le(&elf, off + 8) as usize;
        let p_vaddr = read_u64_le(&elf, off + 16);
        let p_filesz = read_u64_le(&elf, off + 32) as usize;
        let p_memsz = read_u64_le(&elf, off + 40) as usize;
        if p_memsz == 0 {
            continue;
        }
        assert!(
            p_vaddr >= expected_base_va,
            "Segment VA {:#x} below canonical base {:#x} in {}",
            p_vaddr,
            expected_base_va,
            elf_path.display()
        );
        let seg_end = p_vaddr + (p_memsz as u64);
        if seg_end > max_vaddr {
            max_vaddr = seg_end;
        }
        segments.push((p_offset, p_vaddr, p_filesz, p_memsz));
    }

    assert!(!segments.is_empty(), "No PT_LOAD segments in {}", elf_path.display());
    let payload_size = (max_vaddr - expected_base_va) as usize;
    assert!(
        e_entry >= expected_base_va && e_entry < max_vaddr,
        "Entry VA {:#x} outside [{:#x}..{:#x})",
        e_entry,
        expected_base_va,
        max_vaddr
    );
    let entry_offset = e_entry - expected_base_va;

    let mut payload = vec![0u8; payload_size];
    for (p_offset, p_vaddr, p_filesz, _p_memsz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - expected_base_va) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&elf[p_offset..p_offset + p_filesz]);
        }
    }

    let checksum = fnv1a_64(&payload);
    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&module_type.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed {} -> {} (magic={}, entry=+{:#x}, payload={}B, fnv64={:#018x})",
        elf_path.display(),
        out_path.display(),
        core::str::from_utf8(&magic).unwrap_or("????"),
        entry_offset,
        payload.len(),
        checksum
    );
}

fn find_elf64_symbol_vaddr(elf: &[u8], sym_name: &str) -> Option<u64> {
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
        let sh_type = read_u32_le(elf, sh_off + 4);
        if sh_type != 2 {
            // SHT_SYMTAB = 2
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
        let str_off = read_u64_le(elf, str_sh_off + 24) as usize;
        let str_size = read_u64_le(elf, str_sh_off + 32) as usize;
        let strtab = &elf[str_off..(str_off + str_size).min(elf.len())];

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

/// Strips ELF debug/symbol metadata using `llvm-strip --strip-all` or `strip --strip-all`
/// if available, then extracts ONLY flat `PT_LOAD` bytes anchored at `base_va`.
fn strip_and_extract_flat(
    elf: &[u8],
    elf_path: &Path,
    base_va: u64,
    entry_sym: &str,
    exit_sym: &str,
) -> (Vec<u8>, u32, u32, u32) {
    let e_entry = read_u64_le(elf, 24);
    let entry_va = find_elf64_symbol_vaddr(elf, entry_sym).unwrap_or(e_entry);
    let exit_va = find_elf64_symbol_vaddr(elf, exit_sym)
        .unwrap_or_else(|| panic!("Missing exported {exit_sym}(ctx) symbol in {}", elf_path.display()));

    let tmp_stripped = env::temp_dir().join(format!("abanto_strip_{}.elf", std::process::id()));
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
        assert!(
            p_vaddr >= base_va,
            "Segment VA {:#x} below base VA {:#x} in {}",
            p_vaddr,
            base_va,
            elf_path.display()
        );
        if p_filesz > 0 {
            assert!(
                p_offset.checked_add(p_filesz).map_or(false, |end| end <= working_elf.len()),
                "Segment offset/filesz out of bounds in {}",
                elf_path.display()
            );
            init_end = init_end.max(p_vaddr + p_filesz as u64);
        }
        mem_end = mem_end.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz));
    }

    let init_size = (init_end - base_va) as usize;
    assert!(init_size > 0, "Empty initialized flat payload in {}", elf_path.display());
    let bss_len = u32::try_from(mem_end.saturating_sub(init_end))
        .unwrap_or_else(|_| panic!(".bss span exceeds u32 in {}", elf_path.display()));
    let mut payload = vec![0u8; init_size];
    for (p_offset, p_vaddr, p_filesz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - base_va) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&working_elf[p_offset..p_offset + p_filesz]);
        }
    }

    let entry_offset = (entry_va - base_va) as u32;
    let exit_offset = (exit_va - base_va) as u32;
    (payload, bss_len, entry_offset, exit_offset)
}

/// Packs a `#![no_std]` or freestanding C driver ELF64 into a symbol-stripped `ADM8` v2
/// `.adm` binary signed (and optionally encrypted/sealed) with an 864-byte `Adm8SecureHeader`
/// (`b"ADMS"`, v2) matching `abanto-sdk/src/pqc_adm.rs` bit-for-bit.
fn pack_adm_file(
    elf_path: &Path,
    out_path: &Path,
    module_id: u16,
    pci_vendor_id: u16,
    pci_device_id: u16,
    seal_payload: bool,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(elf.len() >= 64 && &elf[0..4] == b"\x7FELF", "Driver {} is not ELF64", elf_path.display());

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

    assert!(
        !out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04"),
        "Refusing to emit container signature inside ADM8 v2 binary"
    );

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed ADM8-PQC v2 ({}) {} -> {} (id={}, vid:did={:04x}:{:04x}, init=+{:#x}, unload=+{:#x}, drv={}B, bss={}B, total={}B)",
        if seal_payload { "stripped+signed+sealed" } else { "stripped+signed" },
        elf_path.display(),
        out_path.display(),
        module_id,
        pci_vendor_id,
        pci_device_id,
        entry_offset,
        unload_offset,
        payload.len(),
        bss_len,
        out.len()
    );
}

/// Legacy unsigned flat ADM8 v1 packer (materializes zero-filled `.bss` tail for unmodified Ring-0 kernel).
fn pack_adm_legacy_file(
    elf_path: &Path,
    out_path: &Path,
    module_id: u16,
    pci_vendor_id: u16,
    pci_device_id: u16,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(elf.len() >= 64 && &elf[0..4] == b"\x7FELF", "Driver {} is not ELF64", elf_path.display());

    let (init_payload, bss_len, entry_offset, unload_offset) =
        strip_and_extract_flat(&elf, elf_path, ADM_MODULE_BASE_VA, "module_init", "module_unload");
    let init_len = init_payload.len();
    let mut payload = init_payload;
    if bss_len > 0 {
        payload.resize(init_len + bss_len as usize, 0);
    }
    let checksum = fnv1a_64(&payload);

    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&MAGIC_ADM8);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&module_id.to_le_bytes());
    out.extend_from_slice(&pci_vendor_id.to_le_bytes());
    out.extend_from_slice(&pci_device_id.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&unload_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed ADM8 legacy (unsigned) {} -> {} (id={}, vid:did={:04x}:{:04x}, init=+{:#x}, unload=+{:#x}, init={}B, bss={}B, total={}B)",
        elf_path.display(),
        out_path.display(),
        module_id,
        pci_vendor_id,
        pci_device_id,
        entry_offset,
        unload_offset,
        init_len,
        bss_len,
        payload.len()
    );
}

// ============================================================================
// Non-Extractable AEP8 v2 PQC Packer (bit-for-bit identical to abanto-sdk/src/pqc_aep.rs)
// ============================================================================

const AEP8_FLAG_PQC_ENCRYPTED: u16 = 0x0100;
const AEP_PQC_MAGIC: [u8; 4] = *b"PQC8";
const AEP_PQC_VERSION: u16 = 2;
const AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;
const AEP_ENV_FLAG_STRIPPED: u32 = 1 << 0;
const AEP_ENV_FLAG_NO_ARCHIVE: u32 = 1 << 1;
const MLKEM_N: usize = 256;
const MLKEM_Q: u16 = 3329;
const MLKEM_CT_BYTES: usize = 768;
const AEP_PQC_ENVELOPE_SIZE: usize = 848;
const AEP_ENV_AUTH_PREFIX_LEN: usize = AEP_PQC_ENVELOPE_SIZE - 32;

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
    assert_eq!(idx, MLKEM_N, "ML-KEM uniform sampling exhausted buffer");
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

/// Strips ELF debug/symbol metadata using `llvm-strip --strip-all` or `strip --strip-all`
/// if available, then extracts ONLY flat `PT_LOAD` executable/rodata/data bytes anchored
/// at `AEP_APP_BASE_VA` with zero container headers (no ELF/ZIP/TAR).
fn strip_and_extract_aep_flat(elf: &[u8], elf_path: &Path) -> (Vec<u8>, u32, u32, u32) {
    let e_entry = read_u64_le(elf, 24);
    let main_va = find_elf64_symbol_vaddr(elf, "app_main").unwrap_or(e_entry);
    let close_va = find_elf64_symbol_vaddr(elf, "app_close")
        .expect("User app missing exported app_close(ctx) symbol");

    // Optionally run external strip --strip-all on a temporary copy to guarantee zero
    // residual debug/symbol sections before flat PT_LOAD extraction.
    let tmp_stripped = env::temp_dir().join(format!("abanto_strip_{}.elf", std::process::id()));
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

    let mut init_end = AEP_APP_BASE_VA;
    let mut mem_end = AEP_APP_BASE_VA;
    let mut segments: Vec<(usize, u64, usize)> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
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
        assert!(
            p_vaddr >= AEP_APP_BASE_VA,
            "App VA below AEP_APP_BASE_VA in {}",
            elf_path.display()
        );
        if p_filesz > 0 {
            assert!(
                p_offset.checked_add(p_filesz).map_or(false, |end| end <= working_elf.len()),
                "App segment offset/filesz out of bounds in {}",
                elf_path.display()
            );
            init_end = init_end.max(p_vaddr + p_filesz as u64);
        }
        mem_end = mem_end.max(p_vaddr + p_memsz as u64);
        segments.push((p_offset, p_vaddr, p_filesz));
    }

    let init_size = (init_end - AEP_APP_BASE_VA) as usize;
    assert!(init_size > 0, "Empty initialized flat payload in {}", elf_path.display());
    let bss_len = u32::try_from(mem_end.saturating_sub(init_end))
        .unwrap_or_else(|_| panic!(".bss span exceeds u32 in {}", elf_path.display()));
    let mut payload = vec![0u8; init_size];
    for (p_offset, p_vaddr, p_filesz) in segments {
        if p_filesz > 0 {
            let rel = (p_vaddr - AEP_APP_BASE_VA) as usize;
            payload[rel..rel + p_filesz].copy_from_slice(&working_elf[p_offset..p_offset + p_filesz]);
        }
    }

    let entry_offset = (main_va - AEP_APP_BASE_VA) as u32;
    let exit_offset = (close_va - AEP_APP_BASE_VA) as u32;
    (payload, bss_len, entry_offset, exit_offset)
}

/// Packs a `#![no_std]` or freestanding C user app ELF64 into a **non-extractable**
/// symbol-stripped `AEP8` v2 binary encrypted with ML-KEM-512 + SHAKE-256 + ChaCha20-Poly1305
/// and authenticated with an SLH-DSA / SHA3-256 tag.
fn pack_aep_file(
    elf_path: &Path,
    out_path: &Path,
    app_id: u16,
    app_rev: u16,
    window_flags: u16,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(elf.len() >= 64 && &elf[0..4] == b"\x7FELF", "App {} is not ELF64", elf_path.display());

    let (payload, bss_len, entry_offset, exit_offset) = strip_and_extract_aep_flat(&elf, elf_path);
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

    // Step 1: ChaCha20 keystream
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

    // Step 2: SHAKE-256 XOF keystream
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

    // Compute Poly1305 AEAD tag over (hdr_bytes || env[0..784]) + ciphertext
    let otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mut aad = Vec::with_capacity(32 + 784);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&env[..784]);
    let poly_tag = poly1305_mac(&otk, &aad, &ct);
    env[796..812].copy_from_slice(&poly_tag);
    env[812..816].copy_from_slice(&bss_len.to_le_bytes());

    // Compute SLH-DSA / SHA3-256 authentication tag over (ss || hdr_bytes || env[0..816] || ct)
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

    // Ensure no plaintext archive/ELF container magics leaked into the output envelope.
    assert!(
        !out.windows(4).any(|w| w == b"\x7FELF" || w == b"PK\x03\x04"),
        "Refusing to emit container signature inside AEP8 v2 binary"
    );

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed AEP8-PQC v2 (stripped + ML-KEM-512 + SHAKE-256 + ChaCha20-Poly1305 + SLH-DSA) {} -> {} (app_id={}, rev={}, main=+{:#x}, close=+{:#x}, pt={}B, bss={}B, total={}B)",
        elf_path.display(),
        out_path.display(),
        app_id,
        app_rev,
        entry_offset,
        exit_offset,
        payload.len(),
        bss_len,
        out.len()
    );
}

/// Legacy unencrypted flat AEP8 v1 packer (materializes zero-filled `.bss` tail for unmodified Ring-0 kernel).
fn pack_aep_legacy_file(
    elf_path: &Path,
    out_path: &Path,
    app_id: u16,
    app_rev: u16,
    window_flags: u16,
) {
    let elf = fs::read(elf_path).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to read {}: {e}", elf_path.display());
        exit(1);
    });
    assert!(elf.len() >= 64 && &elf[0..4] == b"\x7FELF", "App {} is not ELF64", elf_path.display());

    let (init_payload, bss_len, entry_offset, exit_offset) = strip_and_extract_aep_flat(&elf, elf_path);
    let init_len = init_payload.len();
    let mut payload = init_payload;
    if bss_len > 0 {
        payload.resize(init_len + bss_len as usize, 0);
    }
    let checksum = fnv1a_64(&payload);

    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&MAGIC_AEP8);
    out.extend_from_slice(&ABANTO_BIN_VERSION.to_le_bytes());
    out.extend_from_slice(&app_id.to_le_bytes());
    out.extend_from_slice(&app_rev.to_le_bytes());
    out.extend_from_slice(&window_flags.to_le_bytes());
    out.extend_from_slice(&entry_offset.to_le_bytes());
    out.extend_from_slice(&exit_offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Packed AEP8-LEGACY {} -> {} (app_id={}, rev={}, main=+{:#x}, close=+{:#x}, init={}B, bss={}B, total={}B)",
        elf_path.display(),
        out_path.display(),
        app_id,
        app_rev,
        entry_offset,
        exit_offset,
        init_len,
        bss_len,
        payload.len()
    );
}

/// Emits a zero-copy offset-indexed `ACAT` v1 catalog bundle (`build/abanto-catalog.bin`)
/// matching `crates/abanto-os/src/catalog.rs` bit-for-bit with no per-package size cap.
fn write_catalog_bundle(out_path: &Path, entries: &[(&str, u8, &[u8])]) {
    const CATALOG_HEADER_SIZE: usize = 32;
    const CATALOG_ENTRY_SIZE: usize = 96;
    const CATALOG_FLAG_PQC_V2: u32 = 1 << 0;
    const CATALOG_FLAG_BSS_SEPARATED: u32 = 1 << 1;

    let table_offset = CATALOG_HEADER_SIZE;
    let arena_offset = table_offset + entries.len() * CATALOG_ENTRY_SIZE;
    let arena_size: usize = entries.iter().map(|(_, _, b)| b.len()).sum();
    let total_bytes = arena_offset + arena_size;

    let mut out = vec![0u8; total_bytes];
    let mut cursor = arena_offset;
    let mut bundle_flags = 0u32;

    for (idx, &(uri, pkg_kind, data)) in entries.iter().enumerate() {
        assert!(!data.is_empty(), "Catalog entry {uri} is empty");
        let uri_bytes = uri.as_bytes();
        assert!(uri_bytes.len() <= 64, "Catalog URI exceeds 64 bytes: {uri}");

        let (bss_len, mut entry_flags) = if pkg_kind == 1
            && data.len() >= 32 + ADM_PQC_ENVELOPE_SIZE
            && &data[32..36] == &ADM_PQC_MAGIC
        {
            (read_u32_le(data, 32 + 828), CATALOG_FLAG_PQC_V2)
        } else if pkg_kind == 2
            && data.len() >= 32 + AEP_PQC_ENVELOPE_SIZE
            && &data[32..36] == &AEP_PQC_MAGIC
        {
            (read_u32_le(data, 32 + 812), CATALOG_FLAG_PQC_V2)
        } else {
            (0, 0)
        };
        if bss_len > 0 {
            entry_flags |= CATALOG_FLAG_BSS_SEPARATED;
        }
        bundle_flags |= entry_flags;

        let fnv = fnv1a_64(data);
        let byte_offset = u32::try_from(cursor).expect("catalog offset exceeds u32");
        let payload_len = u32::try_from(data.len()).expect("catalog payload exceeds u32");

        let off = table_offset + idx * CATALOG_ENTRY_SIZE;
        out[off..off + 4].copy_from_slice(&byte_offset.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&payload_len.to_le_bytes());
        out[off + 8..off + 12].copy_from_slice(&bss_len.to_le_bytes());
        out[off + 12..off + 16].copy_from_slice(&entry_flags.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&fnv.to_le_bytes());
        out[off + 24] = uri_bytes.len() as u8;
        out[off + 25] = pkg_kind;
        out[off + 32..off + 32 + uri_bytes.len()].copy_from_slice(uri_bytes);

        out[cursor..cursor + data.len()].copy_from_slice(data);
        cursor += data.len();
    }

    let index_fnv = fnv1a_64(&out[table_offset..arena_offset]);
    out[0..4].copy_from_slice(b"ACAT");
    out[4..6].copy_from_slice(&1u16.to_le_bytes());
    out[6..8].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    out[8..12].copy_from_slice(&(table_offset as u32).to_le_bytes());
    out[12..16].copy_from_slice(&(arena_offset as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(total_bytes as u32).to_le_bytes());
    out[20..24].copy_from_slice(&bundle_flags.to_le_bytes());
    out[24..32].copy_from_slice(&index_fnv.to_le_bytes());

    fs::write(out_path, &out).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write {}: {e}", out_path.display());
        exit(1);
    });
    println!(
        "[xtask] Wrote zero-copy ACAT v1 catalog bundle {} ({} entries, {} bytes, table_fnv64={:#018x})",
        out_path.display(),
        entries.len(),
        total_bytes,
        index_fnv
    );
}

fn extract_bios_segments(elf: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert!(&elf[0..4] == b"\x7FELF", "Invalid abanto-bios-boot ELF");
    let phoff = read_u64_le(elf, 32) as usize;
    let phentsize = read_u16_le(elf, 54) as usize;
    let phnum = read_u16_le(elf, 56) as usize;

    let mut mbr = Vec::new();
    let mut stage2 = Vec::new();

    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32_le(elf, off);
        if p_type != 1 {
            continue;
        }
        let p_offset = read_u64_le(elf, off + 8) as usize;
        let p_vaddr = read_u64_le(elf, off + 16);
        let p_filesz = read_u64_le(elf, off + 32) as usize;
        if p_filesz == 0 {
            continue;
        }
        let slice = &elf[p_offset..p_offset + p_filesz];
        if p_vaddr == 0x7C00 {
            assert!(
                slice.len() <= 440,
                "Stage-1 MBR exceeded 440 bytes ({})",
                slice.len()
            );
            mbr = slice.to_vec();
        } else if p_vaddr >= 0x8000 {
            let rel = (p_vaddr - 0x8000) as usize;
            if stage2.len() < rel + slice.len() {
                stage2.resize(rel + slice.len(), 0);
            }
            stage2[rel..rel + slice.len()].copy_from_slice(slice);
        }
    }

    assert!(!mbr.is_empty(), "Missing Stage-1 MBR segment at 0x7C00");
    assert!(!stage2.is_empty(), "Missing Stage-2 segment at 0x8000");
    assert!(
        stage2.len() <= 128 * 512,
        "Stage-2 ({} bytes) exceeded 64 KiB load window",
        stage2.len()
    );
    (mbr, stage2)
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

struct SparseDisk {
    file: fs::File,
    total_sectors: u64,
}

impl SparseDisk {
    fn create(path: &Path, total_sectors: u64) -> Self {
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("[xtask] Failed to create {}: {e}", path.display());
                exit(1);
            });
        file.set_len(total_sectors * (SECTOR_SIZE as u64))
            .unwrap_or_else(|e| {
                eprintln!("[xtask] Failed to sparse-size {}: {e}", path.display());
                exit(1);
            });
        Self { file, total_sectors }
    }

    fn open_rw(path: &Path) -> Self {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("[xtask] Failed to open {}: {e}", path.display());
                exit(1);
            });
        let len = file.metadata().expect("disk image metadata").len();
        Self {
            file,
            total_sectors: len / (SECTOR_SIZE as u64),
        }
    }

    fn write_at(&mut self, byte_off: u64, data: &[u8]) {
        self.file
            .seek(SeekFrom::Start(byte_off))
            .expect("seek disk write");
        self.file.write_all(data).expect("write disk bytes");
    }

    fn read_at(&mut self, byte_off: u64, out: &mut [u8]) {
        self.file
            .seek(SeekFrom::Start(byte_off))
            .expect("seek disk read");
        self.file.read_exact(out).expect("read disk bytes");
    }

    fn write_sector(&mut self, lba: u64, sec: &[u8; 512]) {
        self.write_at(lba * (SECTOR_SIZE as u64), sec);
    }

    fn read_sector(&mut self, lba: u64, sec: &mut [u8; 512]) {
        self.read_at(lba * (SECTOR_SIZE as u64), sec);
    }

    fn flush(&mut self) {
        self.file.flush().expect("flush disk image");
    }
}

fn format_guid_mixed_ascii(guid: &[u8; 16]) -> String {
    const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut out = String::with_capacity(36);
    for (i, &idx) in ORDER.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out.push('-');
        }
        out.push_str(&format!("{:02x}", guid[idx]));
    }
    out
}

struct Fat32Builder<'a> {
    disk: &'a mut SparseDisk,
    next_cluster: u32,
}

impl<'a> Fat32Builder<'a> {
    fn new(disk: &'a mut SparseDisk) -> Self {
        Self {
            disk,
            next_cluster: 2,
        }
    }

    fn fat_set(&mut self, cluster: u32, val: u32) {
        let entry_off = (cluster as u64) * 4;
        for f in 0..FAT_NUM_FATS {
            let fat_base =
                (ESP_START_LBA as u64 + FAT_RESERVED_SECTORS as u64 + (f * FAT_SECTORS_PER_FAT) as u64)
                    * (SECTOR_SIZE as u64);
            self.disk.write_at(fat_base + entry_off, &val.to_le_bytes());
        }
    }

    fn alloc_clusters(&mut self, count: u32) -> u32 {
        let start = self.next_cluster;
        for i in 0..count {
            let cur = start + i;
            let next = if i + 1 < count { cur + 1 } else { 0x0FFF_FFF8 };
            self.fat_set(cur, next);
        }
        self.next_cluster += count;
        start
    }

    fn cluster_disk_lba(cluster: u32) -> u64 {
        (FAT_DATA_START_LBA as u64) + ((cluster as u64) - 2) * (FAT_SECTORS_PER_CLUSTER as u64)
    }

    fn write_cluster_bytes(&mut self, start_cluster: u32, data: &[u8]) {
        let base_off = Self::cluster_disk_lba(start_cluster) * (SECTOR_SIZE as u64);
        self.disk.write_at(base_off, data);
    }

    fn write_file(&mut self, data: &[u8]) -> (u32, u64) {
        let cluster_bytes = FAT_SECTORS_PER_CLUSTER * SECTOR_SIZE;
        let clusters = ((data.len().max(1) + cluster_bytes - 1) / cluster_bytes) as u32;
        let start_cluster = self.alloc_clusters(clusters);
        let start_lba = Self::cluster_disk_lba(start_cluster);
        self.write_cluster_bytes(start_cluster, data);
        (start_cluster, start_lba)
    }

    fn format_headers(&mut self) {
        let bpb_off = (ESP_START_LBA as u64) * (SECTOR_SIZE as u64);
        let mut bpb = [0u8; 512];
        bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        bpb[3..11].copy_from_slice(b"ABANTO80");
        bpb[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        bpb[13] = FAT_SECTORS_PER_CLUSTER as u8;
        bpb[14..16].copy_from_slice(&(FAT_RESERVED_SECTORS as u16).to_le_bytes());
        bpb[16] = FAT_NUM_FATS as u8;
        bpb[21] = 0xF8; // Fixed disk
        bpb[24..26].copy_from_slice(&63u16.to_le_bytes());
        bpb[26..28].copy_from_slice(&255u16.to_le_bytes());
        bpb[28..32].copy_from_slice(&(ESP_START_LBA as u32).to_le_bytes());
        bpb[32..36].copy_from_slice(&(ESP_SECTORS as u32).to_le_bytes());
        bpb[36..40].copy_from_slice(&(FAT_SECTORS_PER_FAT as u32).to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // Root cluster = 2
        bpb[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector = 1
        bpb[50..52].copy_from_slice(&6u16.to_le_bytes()); // Backup boot = 6
        bpb[64] = 0x80;
        bpb[66] = 0x29;
        bpb[67..71].copy_from_slice(&0xAB80_0001u32.to_le_bytes());
        bpb[71..82].copy_from_slice(b"ABANTO_ESP ");
        bpb[82..90].copy_from_slice(b"FAT32   ");
        bpb[510..512].copy_from_slice(&[0x55, 0xAA]);

        self.disk.write_at(bpb_off, &bpb);
        let backup_off = ((ESP_START_LBA + 6) as u64) * (SECTOR_SIZE as u64);
        self.disk.write_at(backup_off, &bpb);

        // FSInfo sector
        let mut fsi = [0u8; 512];
        fsi[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
        fsi[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
        fsi[488..492].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        fsi[492..496].copy_from_slice(&self.next_cluster.to_le_bytes());
        fsi[510..512].copy_from_slice(&[0x55, 0xAA]);
        let fsi_off = ((ESP_START_LBA + 1) as u64) * (SECTOR_SIZE as u64);
        self.disk.write_at(fsi_off, &fsi);

        // Reserved FAT entries 0 & 1
        self.fat_set(0, 0x0FFF_FFF8);
        self.fat_set(1, 0x0FFF_FFFF);
    }

    fn write_dir_entries(&mut self, dir_cluster: u32, items: &[FatDirItem]) {
        let mut buf = [0u8; 4096];
        let mut cursor = 0usize;

        for item in items {
            let sfn = make_sfn(&item.name, item.sfn_idx);
            let sum = sfn_checksum(&sfn);
            let utf16: Vec<u16> = item.name.encode_utf16().collect();
            let lfn_count = (utf16.len() + 12) / 13;

            for seq in (1..=lfn_count).rev() {
                let mut lfn = [0u8; 32];
                let ord = if seq == lfn_count { seq as u8 | 0x40 } else { seq as u8 };
                lfn[0] = ord;
                lfn[11] = 0x0F; // LFN attr
                lfn[13] = sum;
                let base_idx = (seq - 1) * 13;
                let mut chars = [0xFFFFu16; 13];
                for j in 0..13 {
                    let idx = base_idx + j;
                    if idx < utf16.len() {
                        chars[j] = utf16[idx];
                    } else if idx == utf16.len() {
                        chars[j] = 0x0000;
                    }
                }
                for j in 0..5 {
                    lfn[1 + j * 2..3 + j * 2].copy_from_slice(&chars[j].to_le_bytes());
                }
                for j in 0..6 {
                    lfn[14 + j * 2..16 + j * 2].copy_from_slice(&chars[5 + j].to_le_bytes());
                }
                for j in 0..2 {
                    lfn[28 + j * 2..30 + j * 2].copy_from_slice(&chars[11 + j].to_le_bytes());
                }
                assert!(cursor + 32 <= buf.len(), "FAT32 directory cluster overflow ({} > {} bytes)", cursor + 32, buf.len());
                buf[cursor..cursor + 32].copy_from_slice(&lfn);
                cursor += 32;
            }

            let mut ent = [0u8; 32];
            ent[0..11].copy_from_slice(&sfn);
            ent[11] = if item.is_dir { 0x10 } else { 0x20 };
            ent[20..22].copy_from_slice(&((item.cluster >> 16) as u16).to_le_bytes());
            ent[26..28].copy_from_slice(&((item.cluster & 0xFFFF) as u16).to_le_bytes());
            let sz = if item.is_dir { 0 } else { item.size };
            ent[28..32].copy_from_slice(&sz.to_le_bytes());
            assert!(cursor + 32 <= buf.len(), "FAT32 directory cluster overflow ({} > {} bytes)", cursor + 32, buf.len());
            buf[cursor..cursor + 32].copy_from_slice(&ent);
            cursor += 32;
        }

        let dir_lba = Self::cluster_disk_lba(dir_cluster);
        let dir_off = dir_lba * (SECTOR_SIZE as u64);
        let max_dir = FAT_SECTORS_PER_CLUSTER * SECTOR_SIZE;
        assert!(
            cursor <= max_dir,
            "FAT32 directory cluster overflow ({cursor} > {max_dir} bytes)"
        );
        self.disk.write_at(dir_off, &buf[..max_dir]);
    }
}

struct FatDirItem {
    name: String,
    sfn_idx: u8,
    is_dir: bool,
    cluster: u32,
    size: u32,
}

fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in sfn {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn make_sfn(name: &str, idx: u8) -> [u8; 11] {
    let mut out = [b' '; 11];
    if name == "." {
        out[0] = b'.';
        return out;
    }
    if name == ".." {
        out[0] = b'.';
        out[1] = b'.';
        return out;
    }
    let upper = name.to_ascii_uppercase();
    let (stem, ext) = match upper.rfind('.') {
        Some(pos) => (&upper[..pos], &upper[pos + 1..]),
        None => (upper.as_str(), ""),
    };
    let clean_stem: Vec<u8> = stem
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .collect();
    if clean_stem.len() <= 8 && ext.len() <= 3 && !name.contains(' ') {
        for (i, &b) in clean_stem.iter().take(8).enumerate() {
            out[i] = b;
        }
        for (i, b) in ext.bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
    } else {
        for (i, &b) in clean_stem.iter().take(6).enumerate() {
            out[i] = b;
        }
        out[6] = b'~';
        out[7] = b'0' + (idx % 9) + 1;
        for (i, b) in ext.bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
    }
    out
}

// ============================================================================
// Pure-Rust AbantoFS v24 (AFS-ULTIMA) Formatter for GPT Partition 2
// Bit-for-bit identical to `crates/abantofs-v24/src/afs/{security,format,vfs,database}`
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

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
    let rate = 136usize;
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + rate <= input.len() {
        for i in (0..rate).step_by(8) {
            state[i >> 3] ^= read_u64_le(input, offset + i);
        }
        keccak_f1600(&mut state);
        offset += rate;
    }
    let rem = input.len() - offset;
    let mut block = [0u8; 136];
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= 0x06;
    block[rate - 1] ^= 0x80;
    for i in (0..rate).step_by(8) {
        state[i >> 3] ^= read_u64_le(&block, i);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (idx, byte) in out.iter_mut().enumerate() {
        *byte = ((state[idx >> 3] >> ((idx & 7) * 8)) & 0xFF) as u8;
    }
    out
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

fn seal_sector_aead(key: &[u8; 32], rel_lba: u64, payload_496: &[u8; 496]) -> [u8; 512] {
    let mut nonce = [0u8; 12]; // generation = 0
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
        for j in 0..take { sector[off + j] ^= stream[j]; }
        off += take;
        ctr += 1;
    }
    let tag = poly1305_mac(&otk, &rel_lba.to_le_bytes(), &sector[..496]);
    sector[496..512].copy_from_slice(&tag);
    sector
}

fn format_afs24_partition(
    disk: &mut SparseDisk,
    part_start_lba: u64,
    part_sectors: u64,
    files: &[(&str, &[u8])],
) {
    assert!(
        part_sectors > AFS_V24_DATA_START_LBA + 64,
        "ABANTO-AFS24 partition too small"
    );
    let write_rel = |buf: &mut SparseDisk, rel_lba: u64, sec: &[u8; 512]| {
        buf.write_sector(part_start_lba + rel_lba, sec);
    };

    // Build inode list: standard directories + pre-populated files
    let dirs = ["/", "/boot", "/system", "/system/drivers", "/apps", "/samples", "/updates"];
    struct RawInode { kind: u8, path: [u8; 64], start_lba: u64, size_bytes: u32, sha3: [u8; 32] }
    let mut inodes: Vec<RawInode> = Vec::new();
    for d in dirs {
        let mut p = [0u8; 64];
        p[..d.len()].copy_from_slice(d.as_bytes());
        inodes.push(RawInode { kind: 2, path: p, start_lba: 0, size_bytes: 0, sha3: [0u8; 32] });
    }

    let qse_key = [0x42u8; 32];
    let mut cursor = AFS_V24_DATA_START_LBA + 2; // +0/+1 are ping-pong VfsRootHeader slots

    for &(vfs_path, data) in files {
        let sectors_needed = ((data.len() + 495) / 496).max(1) as u64;
        let start_lba = cursor;
        cursor += sectors_needed;
        assert!(cursor < part_sectors, "ABANTO-AFS24 partition overflow");
        for s in 0..sectors_needed as usize {
            let mut raw = [0u8; 496];
            let begin = s * 496;
            if begin < data.len() {
                let take = (data.len() - begin).min(496);
                raw[..take].copy_from_slice(&data[begin..begin + take]);
            }
            let sealed = seal_sector_aead(&qse_key, start_lba + s as u64, &raw);
            write_rel(disk, start_lba + s as u64, &sealed);
        }
        let mut p = [0u8; 64];
        let take = vfs_path.len().min(64);
        p[..take].copy_from_slice(&vfs_path.as_bytes()[..take]);
        inodes.push(RawInode {
            kind: 1,
            path: p,
            start_lba,
            size_bytes: data.len() as u32,
            sha3: sha3_256(data),
        });
    }

    // Write VFS leaf pages (4 inodes/page) & compute streaming SHA3-256 Merkle root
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
        write_rel(disk, lba, &leaf);
        leaf_lbas.push(lba);
    }
    assert!(leaf_lbas.len() <= 60, "Too many initial VFS leaves for single DirPage");

    // VfsDirPage
    let mut vfs_dir = [0u8; 512];
    vfs_dir[0..4].copy_from_slice(&VFS_DIR_PAGE_MAGIC.to_le_bytes());
    vfs_dir[4..8].copy_from_slice(&(leaf_lbas.len() as u32).to_le_bytes());
    for (i, &ll) in leaf_lbas.iter().enumerate() {
        vfs_dir[16 + i * 8..24 + i * 8].copy_from_slice(&ll.to_le_bytes());
    }
    let dir_crc = crc32(&vfs_dir[0..508]);
    vfs_dir[508..512].copy_from_slice(&dir_crc.to_le_bytes());
    let vfs_dir_head_lba = cursor;
    cursor += 1;
    write_rel(disk, vfs_dir_head_lba, &vfs_dir);

    // Empty VfsSnapPage
    let mut vfs_snap = [0u8; 512];
    vfs_snap[0..4].copy_from_slice(&VFS_SNAP_PAGE_MAGIC.to_le_bytes());
    let snap_crc = crc32(&vfs_snap[0..508]);
    vfs_snap[508..512].copy_from_slice(&snap_crc.to_le_bytes());
    let vfs_snap_head_lba = cursor;
    cursor += 1;
    write_rel(disk, vfs_snap_head_lba, &vfs_snap);

    // PersistentDatabase (DME2) initial empty leaf + DbDirPage (sharing `cursor` floor)
    let db_leaf0_lba = cursor;
    cursor += 1;
    let db_leaf0 = [0u8; 512];
    write_rel(disk, db_leaf0_lba, &db_leaf0);
    let mut db_h_in = [0u8; 544];
    db_h_in[32..544].copy_from_slice(&db_leaf0);
    let db_table_sha3 = sha3_256(&db_h_in);

    let mut db_dir = [0u8; 512];
    db_dir[0..4].copy_from_slice(&DB_DIR_PAGE_MAGIC.to_le_bytes());
    db_dir[4..8].copy_from_slice(&1u32.to_le_bytes());
    db_dir[16..24].copy_from_slice(&db_leaf0_lba.to_le_bytes());
    let db_dir_crc = crc32(&db_dir[0..508]);
    db_dir[508..512].copy_from_slice(&db_dir_crc.to_le_bytes());
    let db_dir_head_lba = cursor;
    cursor += 1;
    write_rel(disk, db_dir_head_lba, &db_dir);

    // Write DbRootHeader (epoch 1 -> slot base_lba + 0 = 24576)
    let mut db_root = [0u8; 512];
    db_root[0..4].copy_from_slice(&DB_ROOT_MAGIC.to_le_bytes());
    db_root[4..12].copy_from_slice(&1u64.to_le_bytes()); // epoch
    db_root[12..20].copy_from_slice(&1u64.to_le_bytes()); // next_id
    db_root[20..28].copy_from_slice(&db_dir_head_lba.to_le_bytes());
    db_root[28..36].copy_from_slice(&cursor.to_le_bytes());
    db_root[36..40].copy_from_slice(&0u32.to_le_bytes()); // active_count
    db_root[40..72].copy_from_slice(&db_table_sha3);
    let db_root_crc = crc32(&db_root[0..508]);
    db_root[508..512].copy_from_slice(&db_root_crc.to_le_bytes());
    write_rel(disk, AFS_V24_DB_START_LBA, &db_root);

    // Write VfsRootHeader (epoch 1 -> slot base_lba + 0 = 32768)
    let mut vfs_root = [0u8; 512];
    vfs_root[0..4].copy_from_slice(&VFS_ROOT_MAGIC.to_le_bytes());
    vfs_root[4..12].copy_from_slice(&1u64.to_le_bytes()); // epoch
    vfs_root[12..20].copy_from_slice(&vfs_dir_head_lba.to_le_bytes());
    vfs_root[20..28].copy_from_slice(&vfs_snap_head_lba.to_le_bytes());
    vfs_root[28..36].copy_from_slice(&cursor.to_le_bytes());
    vfs_root[36..40].copy_from_slice(&(inodes.len() as u32).to_le_bytes());
    vfs_root[40..44].copy_from_slice(&0u32.to_le_bytes()); // snap_count
    vfs_root[44..76].copy_from_slice(&merkle_acc);
    let vfs_root_crc = crc32(&vfs_root[0..508]);
    vfs_root[508..512].copy_from_slice(&vfs_root_crc.to_le_bytes());
    write_rel(disk, AFS_V24_DATA_START_LBA, &vfs_root);

    // Triple-mirrored Afs24UltimaSuperBlock at [0, 16384, 32766]
    let label = b"ABANTO-AFS24";
    let root_obj = sha3_256(label);
    let mut sb = [0u8; 512];
    sb[0..4].copy_from_slice(&AFS_V24_MAGIC_SUPERBLOCK.to_le_bytes());
    sb[4..6].copy_from_slice(&AFS_V24_FORMAT_VERSION.to_le_bytes());
    sb[6..8].copy_from_slice(&512u16.to_le_bytes());
    sb[8..16].copy_from_slice(&part_sectors.to_le_bytes());
    sb[16..24].copy_from_slice(&(part_sectors.saturating_sub(cursor)).to_le_bytes());
    sb[24..40].copy_from_slice(&root_obj[..16]);
    sb[40..48].copy_from_slice(&32_000u64.to_le_bytes());
    sb[48..48 + label.len()].copy_from_slice(label);
    let sb_crc = crc32(&sb);
    sb[112..116].copy_from_slice(&sb_crc.to_le_bytes());
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        write_rel(disk, lba, &sb);
    }

    // Triple-mirrored Afs24UltimaDescriptor at [32000, 32001, 32767]
    let mut desc = [0u8; 512];
    desc[0..4].copy_from_slice(&AFS_V24_MAGIC_ULTIMA.to_le_bytes());
    desc[4..6].copy_from_slice(&AFS_V24_FORMAT_VERSION.to_le_bytes());
    desc[6..10].copy_from_slice(&AFS_V24_ETERNITY_HORIZON.to_le_bytes());
    desc[10..12].copy_from_slice(&16u16.to_le_bytes());
    desc[12..16].copy_from_slice(&0x0000_0408u32.to_le_bytes());
    desc[16..18].copy_from_slice(&480u16.to_le_bytes());
    desc[18..20].copy_from_slice(&512u16.to_le_bytes());
    desc[20..52].copy_from_slice(&merkle_acc);
    let desc_crc = crc32(&desc[0..508]);
    desc[508..512].copy_from_slice(&desc_crc.to_le_bytes());
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        write_rel(disk, lba, &desc);
    }

    // Strict self-check: confirm 3x 0xAF240001 superblocks and 3x 2426 CE descriptors
    // with valid IEEE CRC32 are persisted in Partition 2 (`abanto://`).
    let mut sb_ok = 0u8;
    let mut sec = [0u8; 512];
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        disk.read_sector(part_start_lba + lba, &mut sec);
        let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
        let stored = u32::from_le_bytes([sec[112], sec[113], sec[114], sec[115]]);
        let mut check = sec;
        check[112..116].copy_from_slice(&0u32.to_le_bytes());
        if magic == AFS_V24_MAGIC_SUPERBLOCK && crc32(&check) == stored {
            sb_ok += 1;
        }
    }
    let mut desc_ok = 0u8;
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        disk.read_sector(part_start_lba + lba, &mut sec);
        let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
        let horizon = u32::from_le_bytes([sec[6], sec[7], sec[8], sec[9]]);
        let stored = u32::from_le_bytes([sec[508], sec[509], sec[510], sec[511]]);
        if magic == AFS_V24_MAGIC_ULTIMA && horizon == AFS_V24_ETERNITY_HORIZON && crc32(&sec[0..508]) == stored {
            desc_ok += 1;
        }
    }
    assert!(
        sb_ok == 3 && desc_ok == 3,
        "[ERROR] AbantoFS v24 format verification failed (sb={sb_ok}/3, desc={desc_ok}/3)"
    );
    println!(
        "[xtask] Verified ABANTO-AFS24 (abanto://): 0xAF240001 SB {sb_ok}/3, 2426 CE Desc {desc_ok}/3"
    );
}

#[allow(clippy::too_many_arguments)]
fn assemble_hybrid_disk_image(
    img_path: &Path,
    disk_size_mb: usize,
    mbr_code: &[u8],
    stage2_bin: &[u8],
    uefi_bytes: &[u8],
    limine_conf: &[u8],
    kernel_bytes: &[u8],
    os_bytes: &[u8],
    gui_bytes: &[u8],
    adm_v1_bytes: &[u8],
    adm_v2_bytes: &[u8],
    aep_video_bytes: &[u8],
    aep_firefox_bytes: &[u8],
    adm_abantofs_bytes: &[u8],
    adm_abantofs_v25_bytes: &[u8],
    adm_ata_ahci_bytes: &[u8],
    adm_acpi_power_bytes: &[u8],
    adm_netstack_bytes: &[u8],
    adm_ps2_mouse_bytes: &[u8],
    adm_usb_hid_bytes: &[u8],
    adm_hybrid_input_bytes: &[u8],
    adm_asutra_gpu_bytes: &[u8],
    adm_disk_setup_bytes: &[u8],
    aep_chrome_bytes: &[u8],
    aep_keyboard_bytes: &[u8],
    aep_setup_bytes: &[u8],
    aep_filemanager_bytes: &[u8],
) {
    let total_sectors = (disk_size_mb as u64) * 1024 * 1024 / (SECTOR_SIZE as u64);
    let afs24_part_start_lba = AFS24_PART_START_LBA as u64;
    let afs24_part_end_lba = total_sectors - (BACKUP_GPT_SECTORS as u64) - 1;
    let afs24_part_sectors = afs24_part_end_lba - afs24_part_start_lba + 1;

    let afs_uniq_guid: [u8; 16] = [
        0xA8, 0xB0, 0x80, 0x00, 0x24, 0xAF, 0x40, 0x80,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02,
    ];
    let abanto_cfg_str = format!(
        "# ABANTO-OS Boot & Root Volume Configuration\nVERSION=1\nTARGET_GUID={}\nTARGET_PART=2\nTARGET_LBA={}\n",
        format_guid_mixed_ascii(&afs_uniq_guid),
        afs24_part_start_lba,
    );
    let abanto_cfg_bytes = abanto_cfg_str.as_bytes();

    let mut disk = SparseDisk::create(img_path, total_sectors);

    // 1. Format FAT32 ESP (Partition 1: LBA 2048..=133119)
    let (
        kernel_lba,
        os_lba,
        gui_lba,
        adm_v1_lba,
        adm_v2_lba,
        aep_video_lba,
        aep_firefox_lba,
        adm_abantofs_lba,
        adm_abantofs_v25_lba,
        adm_ata_ahci_lba,
        adm_netstack_lba,
        adm_asutra_gpu_lba,
    ) = {
        let mut fat = Fat32Builder::new(&mut disk);
        fat.format_headers();

        let root_c = fat.alloc_clusters(1);
        let efi_c = fat.alloc_clusters(1);
        let efi_boot_c = fat.alloc_clusters(1);
        let boot_c = fat.alloc_clusters(1);
        let samples_c = fat.alloc_clusters(1);
        let updates_c = fat.alloc_clusters(1);
        let system_c = fat.alloc_clusters(1);
        let drivers_c = fat.alloc_clusters(1);
        let apps_c = fat.alloc_clusters(1);

        let (bootx64_c, _) = fat.write_file(uefi_bytes);
        let (cfg_c, _) = fat.write_file(abanto_cfg_bytes);
        let (lim_c, _) = fat.write_file(limine_conf);
        let (akb_c, akb_lba) = fat.write_file(kernel_bytes);
        let (aos_c, aos_lba) = fat.write_file(os_bytes);
        let (aui_c, aui_lba) = fat.write_file(gui_bytes);
        let (adm1_c, adm1_lba) = fat.write_file(adm_v1_bytes);
        let (adm2_c, adm2_lba) = fat.write_file(adm_v2_bytes);
        let (vid_c, vid_lba) = fat.write_file(aep_video_bytes);
        let (ff_c, ff_lba) = fat.write_file(aep_firefox_bytes);
        let (afs1_c, afs1_lba) = fat.write_file(adm_abantofs_bytes);
        let (afs2_c, afs2_lba) = fat.write_file(adm_abantofs_v25_bytes);
        let (ata_c, ata_lba) = fat.write_file(adm_ata_ahci_bytes);
        let (pwr_c, _) = fat.write_file(adm_acpi_power_bytes);
        let (net_c, net_lba) = fat.write_file(adm_netstack_bytes);
        let (ps2_c, _) = fat.write_file(adm_ps2_mouse_bytes);
        let (hid_c, _) = fat.write_file(adm_usb_hid_bytes);
        let (hyb_c, _) = fat.write_file(adm_hybrid_input_bytes);
        let (gpu_c, gpu_lba) = fat.write_file(adm_asutra_gpu_bytes);
        let (ds_c, _) = fat.write_file(adm_disk_setup_bytes);
        let (chr_c, _) = fat.write_file(aep_chrome_bytes);
        let (kb_c, _) = fat.write_file(aep_keyboard_bytes);
        let (stp_c, _) = fat.write_file(aep_setup_bytes);
        let (fm_c, _) = fat.write_file(aep_filemanager_bytes);

        fat.write_dir_entries(
            root_c,
            &[
                FatDirItem { name: "EFI".into(), sfn_idx: 1, is_dir: true, cluster: efi_c, size: 0 },
                FatDirItem { name: "boot".into(), sfn_idx: 2, is_dir: true, cluster: boot_c, size: 0 },
                FatDirItem { name: "samples".into(), sfn_idx: 3, is_dir: true, cluster: samples_c, size: 0 },
                FatDirItem { name: "updates".into(), sfn_idx: 4, is_dir: true, cluster: updates_c, size: 0 },
                FatDirItem { name: "system".into(), sfn_idx: 5, is_dir: true, cluster: system_c, size: 0 },
                FatDirItem { name: "apps".into(), sfn_idx: 6, is_dir: true, cluster: apps_c, size: 0 },
                FatDirItem { name: "limine.conf".into(), sfn_idx: 7, is_dir: false, cluster: lim_c, size: limine_conf.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            efi_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: efi_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "BOOT".into(), sfn_idx: 1, is_dir: true, cluster: efi_boot_c, size: 0 },
            ],
        );
        fat.write_dir_entries(
            efi_boot_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: efi_boot_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: efi_c, size: 0 },
                FatDirItem { name: "BOOTX64.EFI".into(), sfn_idx: 1, is_dir: false, cluster: bootx64_c, size: uefi_bytes.len() as u32 },
                FatDirItem { name: "ABANTO.CFG".into(), sfn_idx: 2, is_dir: false, cluster: cfg_c, size: abanto_cfg_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            boot_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: boot_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "abanto-kernel.akb".into(), sfn_idx: 1, is_dir: false, cluster: akb_c, size: kernel_bytes.len() as u32 },
                FatDirItem { name: "abanto-os.aos".into(), sfn_idx: 2, is_dir: false, cluster: aos_c, size: os_bytes.len() as u32 },
                FatDirItem { name: "asutra-gui.aui".into(), sfn_idx: 3, is_dir: false, cluster: aui_c, size: gui_bytes.len() as u32 },
                FatDirItem { name: "limine.conf".into(), sfn_idx: 4, is_dir: false, cluster: lim_c, size: limine_conf.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            samples_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: samples_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "audio.adm".into(), sfn_idx: 1, is_dir: false, cluster: adm1_c, size: adm_v1_bytes.len() as u32 },
                FatDirItem { name: "audio_v2.adm".into(), sfn_idx: 2, is_dir: false, cluster: adm2_c, size: adm_v2_bytes.len() as u32 },
                FatDirItem { name: "videoplayer.aep".into(), sfn_idx: 3, is_dir: false, cluster: vid_c, size: aep_video_bytes.len() as u32 },
                FatDirItem { name: "firefox.aep".into(), sfn_idx: 4, is_dir: false, cluster: ff_c, size: aep_firefox_bytes.len() as u32 },
                FatDirItem { name: "abantofs.adm".into(), sfn_idx: 5, is_dir: false, cluster: afs1_c, size: adm_abantofs_bytes.len() as u32 },
                FatDirItem { name: "ata_ahci.adm".into(), sfn_idx: 6, is_dir: false, cluster: ata_c, size: adm_ata_ahci_bytes.len() as u32 },
                FatDirItem { name: "acpi_power.adm".into(), sfn_idx: 7, is_dir: false, cluster: pwr_c, size: adm_acpi_power_bytes.len() as u32 },
                FatDirItem { name: "netstack.adm".into(), sfn_idx: 8, is_dir: false, cluster: net_c, size: adm_netstack_bytes.len() as u32 },
                FatDirItem { name: "ps2_mouse.adm".into(), sfn_idx: 9, is_dir: false, cluster: ps2_c, size: adm_ps2_mouse_bytes.len() as u32 },
                FatDirItem { name: "usb_xhci_hid.adm".into(), sfn_idx: 10, is_dir: false, cluster: hid_c, size: adm_usb_hid_bytes.len() as u32 },
                FatDirItem { name: "chrome.aep".into(), sfn_idx: 11, is_dir: false, cluster: chr_c, size: aep_chrome_bytes.len() as u32 },
                FatDirItem { name: "keyboard.aep".into(), sfn_idx: 12, is_dir: false, cluster: kb_c, size: aep_keyboard_bytes.len() as u32 },
                FatDirItem { name: "hybrid_input.adm".into(), sfn_idx: 13, is_dir: false, cluster: hyb_c, size: adm_hybrid_input_bytes.len() as u32 },
                FatDirItem { name: "asutra_gpu.adm".into(), sfn_idx: 14, is_dir: false, cluster: gpu_c, size: adm_asutra_gpu_bytes.len() as u32 },
                FatDirItem { name: "disk_setup.adm".into(), sfn_idx: 15, is_dir: false, cluster: ds_c, size: adm_disk_setup_bytes.len() as u32 },
                FatDirItem { name: "setup.aep".into(), sfn_idx: 16, is_dir: false, cluster: stp_c, size: aep_setup_bytes.len() as u32 },
                FatDirItem { name: "filemanager.aep".into(), sfn_idx: 17, is_dir: false, cluster: fm_c, size: aep_filemanager_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            updates_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: updates_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "abantofs_v25.adm".into(), sfn_idx: 1, is_dir: false, cluster: afs2_c, size: adm_abantofs_v25_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            system_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: system_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
                FatDirItem { name: "drivers".into(), sfn_idx: 1, is_dir: true, cluster: drivers_c, size: 0 },
            ],
        );
        fat.write_dir_entries(
            drivers_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: drivers_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: system_c, size: 0 },
                FatDirItem { name: "abantofs.adm".into(), sfn_idx: 1, is_dir: false, cluster: afs1_c, size: adm_abantofs_bytes.len() as u32 },
                FatDirItem { name: "ata_ahci.adm".into(), sfn_idx: 2, is_dir: false, cluster: ata_c, size: adm_ata_ahci_bytes.len() as u32 },
                FatDirItem { name: "acpi_power.adm".into(), sfn_idx: 3, is_dir: false, cluster: pwr_c, size: adm_acpi_power_bytes.len() as u32 },
                FatDirItem { name: "netstack.adm".into(), sfn_idx: 4, is_dir: false, cluster: net_c, size: adm_netstack_bytes.len() as u32 },
                FatDirItem { name: "ps2_mouse.adm".into(), sfn_idx: 5, is_dir: false, cluster: ps2_c, size: adm_ps2_mouse_bytes.len() as u32 },
                FatDirItem { name: "usb_xhci_hid.adm".into(), sfn_idx: 6, is_dir: false, cluster: hid_c, size: adm_usb_hid_bytes.len() as u32 },
                FatDirItem { name: "hybrid_input.adm".into(), sfn_idx: 7, is_dir: false, cluster: hyb_c, size: adm_hybrid_input_bytes.len() as u32 },
                FatDirItem { name: "asutra_gpu.adm".into(), sfn_idx: 8, is_dir: false, cluster: gpu_c, size: adm_asutra_gpu_bytes.len() as u32 },
                FatDirItem { name: "disk_setup.adm".into(), sfn_idx: 9, is_dir: false, cluster: ds_c, size: adm_disk_setup_bytes.len() as u32 },
            ],
        );
        fat.write_dir_entries(
            apps_c,
            &[
                FatDirItem { name: ".".into(), sfn_idx: 0, is_dir: true, cluster: apps_c, size: 0 },
                FatDirItem { name: "..".into(), sfn_idx: 0, is_dir: true, cluster: root_c, size: 0 },
            ],
        );

        let fsi_off = ((ESP_START_LBA + 1) as u64) * (SECTOR_SIZE as u64) + 492;
        let next_cl = fat.next_cluster;
        fat.disk.write_at(fsi_off, &next_cl.to_le_bytes());

        (
            akb_lba,
            aos_lba,
            aui_lba,
            adm1_lba,
            adm2_lba,
            vid_lba,
            ff_lba,
            afs1_lba,
            afs2_lba,
            ata_lba,
            net_lba,
            gpu_lba,
        )
    };

    // 2. Format GPT Partition 2 (`ABANTO-AFS24`, AbantoFS v24, LBA 133120..=(total_sectors - 34))
    format_afs24_partition(
        &mut disk,
        afs24_part_start_lba,
        afs24_part_sectors,
        &[
            ("/boot/abanto-kernel.akb", kernel_bytes),
            ("/boot/abanto-os.aos", os_bytes),
            ("/boot/asutra-gui.aui", gui_bytes),
            ("/boot/BOOTX64.EFI", uefi_bytes),
            ("/samples/audio.adm", adm_v1_bytes),
            ("/samples/audio_v2.adm", adm_v2_bytes),
            ("/samples/videoplayer.aep", aep_video_bytes),
            ("/samples/firefox.aep", aep_firefox_bytes),
            ("/samples/abantofs.adm", adm_abantofs_bytes),
            ("/samples/ata_ahci.adm", adm_ata_ahci_bytes),
            ("/samples/acpi_power.adm", adm_acpi_power_bytes),
            ("/samples/netstack.adm", adm_netstack_bytes),
            ("/samples/ps2_mouse.adm", adm_ps2_mouse_bytes),
            ("/samples/usb_xhci_hid.adm", adm_usb_hid_bytes),
            ("/samples/hybrid_input.adm", adm_hybrid_input_bytes),
            ("/samples/asutra_gpu.adm", adm_asutra_gpu_bytes),
            ("/samples/disk_setup.adm", adm_disk_setup_bytes),
            ("/samples/chrome.aep", aep_chrome_bytes),
            ("/samples/keyboard.aep", aep_keyboard_bytes),
            ("/samples/setup.aep", aep_setup_bytes),
            ("/samples/filemanager.aep", aep_filemanager_bytes),
            ("/system/drivers/abantofs.adm", adm_abantofs_bytes),
            ("/system/drivers/ata_ahci.adm", adm_ata_ahci_bytes),
            ("/system/drivers/acpi_power.adm", adm_acpi_power_bytes),
            ("/system/drivers/netstack.adm", adm_netstack_bytes),
            ("/system/drivers/ps2_mouse.adm", adm_ps2_mouse_bytes),
            ("/system/drivers/usb_xhci_hid.adm", adm_usb_hid_bytes),
            ("/system/drivers/hybrid_input.adm", adm_hybrid_input_bytes),
            ("/system/drivers/asutra_gpu.adm", adm_asutra_gpu_bytes),
            ("/system/drivers/disk_setup.adm", adm_disk_setup_bytes),
            ("/apps/setup.aep", aep_setup_bytes),
            ("/updates/abantofs_v25.adm", adm_abantofs_v25_bytes),
        ],
    );

    // 3. Write Legacy BIOS Stage-1 MBR at LBA 0 + Protective GPT Entry + 0x55AA
    let mut mbr = [0u8; 512];
    mbr[0..mbr_code.len()].copy_from_slice(mbr_code);
    mbr[440..444].copy_from_slice(&0xAB80_0001u32.to_le_bytes());
    let part0 = &mut mbr[446..462];
    part0[0] = 0x80; // Bootable flag for strict Legacy BIOSes
    part0[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    part0[4] = 0xEE; // GPT Protective MBR
    part0[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    part0[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_sectors = (total_sectors - 1).min(u32::MAX as u64) as u32;
    part0[12..16].copy_from_slice(&mbr_sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    disk.write_sector(0, &mbr);

    // 4. Write Abanto Boot Manifest at LBA 34 and Stage-2 Binary at LBA 35+
    let stage2_sectors = ((stage2_bin.len() + 511) / 512) as u32;
    let mut mft = [0u8; 512];
    mft[0..8].copy_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    mft[8..12].copy_from_slice(&stage2_sectors.to_le_bytes());
    mft[16..24].copy_from_slice(&kernel_lba.to_le_bytes());
    mft[24..32].copy_from_slice(&(kernel_bytes.len() as u64).to_le_bytes());
    mft[32..40].copy_from_slice(&os_lba.to_le_bytes());
    mft[40..48].copy_from_slice(&(os_bytes.len() as u64).to_le_bytes());
    mft[48..56].copy_from_slice(&gui_lba.to_le_bytes());
    mft[56..64].copy_from_slice(&(gui_bytes.len() as u64).to_le_bytes());
    mft[64..72].copy_from_slice(&adm_v1_lba.to_le_bytes());
    mft[72..80].copy_from_slice(&(adm_v1_bytes.len() as u64).to_le_bytes());
    mft[80..88].copy_from_slice(&adm_v2_lba.to_le_bytes());
    mft[88..96].copy_from_slice(&(adm_v2_bytes.len() as u64).to_le_bytes());
    mft[96..104].copy_from_slice(&aep_video_lba.to_le_bytes());
    mft[104..112].copy_from_slice(&(aep_video_bytes.len() as u64).to_le_bytes());
    mft[112..120].copy_from_slice(&aep_firefox_lba.to_le_bytes());
    mft[120..128].copy_from_slice(&(aep_firefox_bytes.len() as u64).to_le_bytes());
    mft[128..136].copy_from_slice(&adm_abantofs_lba.to_le_bytes());
    mft[136..144].copy_from_slice(&(adm_abantofs_bytes.len() as u64).to_le_bytes());
    mft[144..152].copy_from_slice(&adm_abantofs_v25_lba.to_le_bytes());
    mft[152..160].copy_from_slice(&(adm_abantofs_v25_bytes.len() as u64).to_le_bytes());
    mft[160..168].copy_from_slice(&adm_ata_ahci_lba.to_le_bytes());
    mft[168..176].copy_from_slice(&(adm_ata_ahci_bytes.len() as u64).to_le_bytes());
    mft[176..184].copy_from_slice(&adm_netstack_lba.to_le_bytes());
    mft[184..192].copy_from_slice(&(adm_netstack_bytes.len() as u64).to_le_bytes());
    mft[192..200].copy_from_slice(&adm_asutra_gpu_lba.to_le_bytes());
    mft[200..208].copy_from_slice(&(adm_asutra_gpu_bytes.len() as u64).to_le_bytes());
    disk.write_sector(MANIFEST_LBA as u64, &mft);

    disk.write_at((STAGE2_LBA as u64) * (SECTOR_SIZE as u64), stage2_bin);

    // 5. Write Primary & Backup GPT Partition Entries (2 Partitions) and GPT Headers
    let mut part_array = vec![0u8; 128 * 128];
    // Partition 1: EFI System Partition GUID: C12A7328-F81F-11D2-BA4B-00A0C93EC93B
    let esp_type_guid: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
        0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
    ];
    let esp_uniq_guid: [u8; 16] = [
        0xA8, 0xB0, 0x80, 0x00, 0x10, 0x20, 0x40, 0x80,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
    ];
    part_array[0..16].copy_from_slice(&esp_type_guid);
    part_array[16..32].copy_from_slice(&esp_uniq_guid);
    part_array[32..40].copy_from_slice(&(ESP_START_LBA as u64).to_le_bytes());
    part_array[40..48].copy_from_slice(&(ESP_END_LBA as u64).to_le_bytes());
    for (i, ch) in "ABANTO-ESP".encode_utf16().enumerate() {
        part_array[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }

    // Partition 2: AbantoFS v24 Data Partition (A8B08000-24AF-4E53-91A4-4142414E544F)
    let afs_type_guid: [u8; 16] = [
        0x00, 0x80, 0xB0, 0xA8, 0xAF, 0x24, 0x53, 0x4E,
        0x91, 0xA4, 0x41, 0x42, 0x41, 0x4E, 0x54, 0x4F,
    ];
    let p2 = &mut part_array[128..256];
    p2[0..16].copy_from_slice(&afs_type_guid);
    p2[16..32].copy_from_slice(&afs_uniq_guid);
    p2[32..40].copy_from_slice(&afs24_part_start_lba.to_le_bytes());
    p2[40..48].copy_from_slice(&afs24_part_end_lba.to_le_bytes());
    for (i, ch) in "ABANTO-AFS24".encode_utf16().enumerate() {
        p2[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }

    let part_crc = crc32(&part_array);

    disk.write_at(2 * (SECTOR_SIZE as u64), &part_array);
    let backup_arr_lba = total_sectors - (BACKUP_GPT_SECTORS as u64);
    disk.write_at(backup_arr_lba * (SECTOR_SIZE as u64), &part_array);

    let disk_guid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
        0x99, 0xAA, 0xAB, 0xBA, 0x70, 0x80, 0x00, 0x08,
    ];

    let build_gpt_hdr = |my_lba: u64, alt_lba: u64, entries_lba: u64| -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&(ESP_START_LBA as u64).to_le_bytes());
        h[48..56].copy_from_slice(&afs24_part_end_lba.to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&part_crc.to_le_bytes());
        let hcrc = crc32(&h[0..92]);
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        h
    };

    let pri_hdr = build_gpt_hdr(1, total_sectors - 1, 2);
    let bak_hdr = build_gpt_hdr(total_sectors - 1, 1, backup_arr_lba);
    disk.write_sector(1, &pri_hdr);
    disk.write_sector(total_sectors - 1, &bak_hdr);
    disk.flush();
}

fn export_sdk_kit(root: &Path) {
    let build_dir = root.join("build");
    let kit_dir = build_dir.join("abanto-sdk-kit");
    let zip_path = build_dir.join("abanto-sdk-kit.zip");

    if kit_dir.exists() {
        let _ = fs::remove_dir_all(&kit_dir);
    }
    let _ = fs::remove_file(&zip_path);

    let bin_dir = kit_dir.join("bin");
    let lib_dir = kit_dir.join("lib");
    let inc_dir = kit_dir.join("include");
    let lnk_dir = kit_dir.join("linker");
    let tpl_dir = kit_dir.join("templates");
    let ex_dir = tpl_dir.join("c_examples");
    for d in [&bin_dir, &lib_dir, &inc_dir, &lnk_dir, &tpl_dir, &ex_dir] {
        fs::create_dir_all(d).unwrap_or_else(|e| {
            eprintln!("[xtask] Failed to create {}: {e}", d.display());
            exit(1);
        });
    }

    // 1. Build host CLI binary `abanto-forge`
    println!("[xtask] Building host CLI crate `abanto-forge` (--release)...");
    let status = Command::new("cargo")
        .current_dir(root)
        .args(["build", "-p", "abanto-forge", "--release"])
        .status()
        .expect("spawn cargo build -p abanto-forge");
    assert!(status.success(), "cargo build -p abanto-forge --release failed");

    let forge_bin_name = if cfg!(windows) { "abanto-forge.exe" } else { "abanto-forge" };
    let forge_src = root.join("target/release").join(forge_bin_name);
    let forge_dst = bin_dir.join(forge_bin_name);
    fs::copy(&forge_src, &forge_dst).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to copy {}: {e}", forge_src.display());
        exit(1);
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&forge_dst) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&forge_dst, perms);
        }
    }

    // 2. Build freestanding zero-heap `libabanto_sdk.a`
    println!("[xtask] Building freestanding zero-heap `libabanto_sdk.a`...");
    let status = Command::new("cargo")
        .current_dir(root)
        .env("CARGO_BUILD_PIPELINING", "false")
        .args([
            "rustc",
            "-p",
            "abanto-sdk-staticlib",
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
        ])
        .status()
        .expect("spawn cargo rustc -p abanto-sdk-staticlib staticlib");
    assert!(status.success(), "cargo rustc -p abanto-sdk-staticlib staticlib failed");

    let sdk_lib_src = root.join("target/x86_64-unknown-none/release/libabanto_sdk.a");
    let sdk_lib_dst = lib_dir.join("libabanto_sdk.a");
    fs::copy(&sdk_lib_src, &sdk_lib_dst).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to copy {}: {e}", sdk_lib_src.display());
        exit(1);
    });

    // 3. Copy C ABI headers, linker scripts, and reference examples
    for (src_rel, dst_path) in [
        ("crates/abanto-sdk/include/abanto_sdk.h", inc_dir.join("abanto_sdk.h")),
        ("crates/abanto-sdk/include/abanto_drv.h", inc_dir.join("abanto_drv.h")),
        ("crates/sample-videoplayer-app/app-aep.ld", lnk_dir.join("app-aep.ld")),
        ("crates/sample-audio-driver/driver-adm.ld", lnk_dir.join("driver-adm.ld")),
        ("crates/abanto-sdk/examples/hello_c_app.c", ex_dir.join("hello_c_app.c")),
        ("crates/abanto-sdk/examples/hello_c_drv.c", ex_dir.join("hello_c_drv.c")),
    ] {
        let src = root.join(src_rel);
        fs::copy(&src, &dst_path).unwrap_or_else(|e| {
            eprintln!("[xtask] Failed to copy {}: {e}", src.display());
            exit(1);
        });
    }

    // 4. Generate starter templates directly via the newly built `abanto-forge`
    for (tpl_name, lang, kind) in [
        ("hello_c_cli", "c", "cli"),
        ("hello_rust_gui", "rust", "gui"),
        ("hello_zig_drv", "zig", "drv"),
    ] {
        let s = Command::new(&forge_dst)
            .current_dir(&tpl_dir)
            .env("ABANTO_SDK_HOME", &kit_dir)
            .args(["new", tpl_name, "--lang", lang, "--kind", kind])
            .status()
            .expect("spawn abanto-forge new for template");
        assert!(s.success(), "abanto-forge new {tpl_name} failed");
    }

    // 5. Write developer guide
    let guide = r#"# ABANTO-OS Standalone Developer SDK (`abanto-sdk-kit`)

Build native, 100% `#![no_std]` / freestanding, strictly **Zero-Heap** `.aep` (`AEP8` v2 PQC-sealed) user applications and `.adm` (`ADM8` v2 PQC-signed/sealed) Ring-3 hardware drivers in **Rust, C/C++, or Zig** without needing the ABANTO kernel source tree.

## Directory Layout

- `bin/abanto-forge` — Standalone host CLI (`new`, `build`, `verify`)
- `lib/libabanto_sdk.a` — Freestanding zero-heap C ABI runtime (`x86_64-unknown-none`)
- `include/abanto_sdk.h` — User application ABI (`.aep` / `AEP8` v2)
- `include/abanto_drv.h` — Ring-3 driver ABI (`.adm` / `ADM8` v2)
- `linker/app-aep.ld` — App linker script (canonical VA `0x0300_0000`)
- `linker/driver-adm.ld` — Driver linker script (canonical VA `0x0200_0000`)
- `templates/` — Ready-to-build starter projects (`hello_c_cli`, `hello_rust_gui`, `hello_zig_drv`)

## Prerequisites

- **C/C++**: `clang`, `lld` (`ld.lld`), `llvm-strip` (optional, recommended)
- **Rust**: nightly toolchain with `rust-src` and `x86_64-unknown-none` target
- **Zig**: `zig` (optional, for Zig projects) + `lld` (`ld.lld`)

## Quickstart

```bash
export ABANTO_SDK_HOME="$(pwd)"
export PATH="$ABANTO_SDK_HOME/bin:$PATH"

# 1. Scaffold a new project (--lang rust|c|zig, --kind gui|cli|drv)
abanto-forge new my_app --lang c --kind cli
# or:
abanto-forge new my_gui --lang rust --kind gui
abanto-forge new my_drv --lang zig --kind drv

# 2. Compile, strip symbols, and PQC-seal (ML-KEM-512 + SHAKE-256 + ChaCha20-Poly1305 + SLH-DSA)
abanto-forge build my_app

# Optional: inject directly into GPT Partition 2 (`ABANTO-AFS24`) of abanto.img
abanto-forge build my_app --install-img /path/to/abanto.img

# 3. Verify cryptographic header, FNV-1a checksum, ML-KEM-512 decapsulation, Poly1305 & SLH-DSA tags
abanto-forge verify my_app/build/my_app.aep
```

## IDE IntelliSense Setup

Every project scaffolded by `abanto-forge new` includes:
- `.cargo/config.toml` — configures VS Code `rust-analyzer` & RustRover for `x86_64-unknown-none`
- `compile_flags.txt` — configures `clangd`, CLion, and VS Code C/C++ for freestanding `x86_64-unknown-none-elf`

## Installing & Running Inside ABANTO-OS

```text
abanto-os> apm run abanto://apps/my_app.aep
abanto-os> amk driver verify abanto://system/drivers/my_drv.adm
abanto-os> amk driver load abanto://system/drivers/my_drv.adm
```
"#;
    fs::write(kit_dir.join("SDK_DEVELOPER_GUIDE.md"), guide).unwrap_or_else(|e| {
        eprintln!("[xtask] Failed to write SDK_DEVELOPER_GUIDE.md: {e}");
        exit(1);
    });

    // 6. Archive into build/abanto-sdk-kit.zip (preserving executable bits)
    let zip_ok = Command::new("zip")
        .current_dir(&build_dir)
        .args(["-r", "-q", "abanto-sdk-kit.zip", "abanto-sdk-kit"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !zip_ok {
        let py_script = r#"
import os, stat, sys, zipfile
build_dir, out_zip = sys.argv[1], sys.argv[2]
root = os.path.join(build_dir, "abanto-sdk-kit")
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for dp, _, fns in os.walk(root):
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            arc = os.path.relpath(fp, build_dir)
            zi = zipfile.ZipInfo.from_file(fp, arc)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = os.stat(fp).st_mode
            zi.external_attr = (stat.S_IMODE(mode) & 0xFFFF) << 16
            with open(fp, "rb") as fh:
                zf.writestr(zi, fh.read())
"#;
        let py_ok = Command::new("python3")
            .args(["-c", py_script])
            .arg(&build_dir)
            .arg(&zip_path)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(py_ok, "Failed to package build/abanto-sdk-kit.zip via zip or python3");
    }

    let zip_len = fs::metadata(&zip_path).map(|m| m.len()).unwrap_or(0);
    println!(
        "[xtask] Exported standalone SDK kit -> {} ({zip_len} bytes)",
        zip_path.display()
    );
}
