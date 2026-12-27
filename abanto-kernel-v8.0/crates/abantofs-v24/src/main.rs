//! AbantoFS v24 (`abantofs.adm` / `abantofs_v25.adm`) Hot-Swappable Multi-Volume Driver
//!
//! Standalone 100% `#![no_std]` Zero-Heap Ring-3 `.adm` filesystem engine supporting:
//! - Hardware-compliant UEFI GPT scanning, Partition 1 (`64 MiB`) FAT32 ESP, and `ABANTO.CFG`
//! - Multi-volume simultaneous mounting (`abanto://` Target OS + `C://`, `D://`, `E://`, `F://`)
//! - Triple-mirrored Superblock (`[0, 16384, 32766]`) & UltimaDescriptor (`[32000, 32001, 32767]`)
//! - Copy-on-Write (`CowVfs`) directory/inode tree with streaming SHA3-256 Merkle root & `1 GB+` `u64` files
//! - ChaCha20-Poly1305 AEAD sector sealing (496-byte payload stride)
//! - Multi-Model `PersistentDatabase` (`DME2` at LBA `24576`)
//! - Zero-copy chunked `VFS_FLAG_CHUNK_IO` transfers and `VFS_FLAG_SETUP_SUBOP` disk/ESP management.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "drivers/block_device.rs"]
pub mod drivers;

#[path = "drivers/virtio_blk.rs"]
pub mod virtio_blk;

pub mod afs;

use abanto_abi::module_lifecycle::{
    format_abanto_uri, AbantoUri, AbantoUriScheme, AdmModuleFn, BlockIoOps, DriverContext,
    DrivePartitionSlot, PartitionTableSnapshot, VfsOpKind, VfsOpRequest, ABANTO_CFG_ESP_PATH,
    ADM_VFS_DATA_MAX, ADM_VFS_DATA_VA, AFS_ONLY_REQUIRED_ERR_MSG, FS_KIND_AFS24,
    FS_KIND_FAT32_ESP, GPT_MAX_SLOTS, SETUP_SUBOP_DELETE_PART,
    SETUP_SUBOP_ENSURE_ESP, SETUP_SUBOP_ESP_WRITE_CHUNK, SETUP_SUBOP_FORMAT_PART,
    SETUP_SUBOP_INSTALL_BOOT_TO_TARGET, SETUP_SUBOP_LIST_VOLUMES, SETUP_SUBOP_NEW_PART,
    SETUP_SUBOP_RESCAN_MOUNTS, SETUP_SUBOP_SCAN_GPT, SETUP_SUBOP_SET_TARGET_OS,
    URI_SCHEME_ABANTO, URI_SCHEME_USB0, VFS_CHUNK_FLAG_FINAL, VFS_CHUNK_FLAG_FIRST,
    VFS_FLAG_CHUNK_IO, VFS_FLAG_SETUP_SUBOP,
};
use abanto_abi::syscall::{
    sys_console_write, sys_exit, sys_nvme_read_blocks, sys_nvme_write_blocks,
};
use abanto_abi::ABANTO_ABI_MAGIC;
use afs::database::{ModelRecordKind, PersistentDatabase};
use afs::format::{mount_and_heal_mirrors, Afs24UltimaDescriptor, Afs24UltimaSuperBlock};
use afs::security::{
    AbantoFsV30Driver, AfsV30Superblock, QuantumSecurityEngine, SecurityEpochMode, Sha3Stream,
    AFS_V30_MAGIC,
};
use afs::vfs::{CowVfs, InodeKind};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use driver_disk_setup::{
    create_gpt_partition, delete_gpt_partition, ensure_gpt_and_esp, esp_read_file,
    esp_write_file_chunk, format_fat32_esp, scan_gpt_snapshot, BootCfg, RawBlockIo,
    GPT_SIGNATURE,
};
use drivers::{BlockDevice, BlockError};

pub const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
pub const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
pub const AFS_V24_FORMAT_VERSION: u16 = 0x2400;
pub const AFS_V24_DATA_START_LBA: u64 = 32_768;
pub const AFS_V24_DB_START_LBA: u64 = 24_576;
pub const AFS_V24_ETERNITY_HORIZON: u32 = 2426;
pub const AFS_V24_RAM_BUDGET_KIB: u32 = 32_768;
pub const SUPERBLOCK_MIRROR_LBAS: [u64; 3] = [0, 16_384, 32_766];
pub const DESCRIPTOR_MIRROR_LBAS: [u64; 3] = [32_000, 32_001, 32_767];

const MAX_MOUNTED_VOLS: usize = 6;

#[cfg(feature = "v2")]
const DRIVER_LABEL: &[u8] = b"abantofs-v25";
#[cfg(not(feature = "v2"))]
const DRIVER_LABEL: &[u8] = b"abantofs-v24";

#[cfg(feature = "v2")]
const DRIVER_REV: u16 = 25;
#[cfg(not(feature = "v2"))]
const DRIVER_REV: u16 = 24;

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmModuleFn; 2] = [module_init, module_unload];

/// Error codes returned by `vfs_dispatch`.
const ERR_INVALID_ARG: i64 = -1;
const ERR_BAD_MAGIC: i64 = -2;
const ERR_NO_DISK: i64 = -10;
const ERR_IO: i64 = -11;
const ERR_NOT_FOUND: i64 = -12;
const ERR_CORRUPT: i64 = -13;
const ERR_INVALID_PATH: i64 = -14;
const ERR_FULL: i64 = -15;
const ERR_UNSUPPORTED_OP: i64 = -16;
const ERR_USB_NOT_ATTACHED: i64 = -17;
const ERR_INVALID_URI_SCHEME: i64 = -18;

fn block_err_code(err: BlockError) -> i64 {
    match err {
        BlockError::NotFound => ERR_NOT_FOUND,
        BlockError::ChecksumMismatch
        | BlockError::AuthenticationFailed
        | BlockError::ParityMismatch
        | BlockError::NoValidEpoch => ERR_CORRUPT,
        BlockError::InvalidPath => ERR_INVALID_PATH,
        BlockError::TableFull | BlockError::OutOfBounds | BlockError::BudgetExceeded => ERR_FULL,
        _ => ERR_IO,
    }
}

#[inline]
fn is_valid_user_ptr<T>(ptr: *const T) -> bool {
    let addr = ptr as usize;
    let align = core::mem::align_of::<T>();
    !ptr.is_null()
        && addr >= 0x1000
        && addr < 0x0000_8000_0000_0000
        && (addr & (align - 1)) == 0
}

/// Ring-3 block callback bridging `BlockIoOps.read_sector` to `sys_nvme_read_blocks`.
extern "C" fn abanto_block_read_sector(ctx_ptr: *mut u8, lba: u64, out_buf: *mut u8) -> i32 {
    if !is_valid_user_ptr(ctx_ptr as *const DriverContext) || !is_valid_user_ptr(out_buf) {
        return -1;
    }
    let ctx = unsafe { &*(ctx_ptr as *const DriverContext) };
    if ctx.abi_magic != ABANTO_ABI_MAGIC
        || !ctx.nvme_cap.is_valid()
        || lba >= ctx.block_ops.total_sectors
    {
        return -2;
    }
    let abs_lba = match ctx.block_ops.part_base_lba.checked_add(lba) {
        Some(v) => v,
        None => return -3,
    };
    let slice = unsafe { core::slice::from_raw_parts_mut(out_buf, 512) };
    let rc = sys_nvme_read_blocks(ctx.nvme_cap.handle, abs_lba, slice, 1);
    if rc >= 0 { 0 } else { rc as i32 }
}

/// Ring-3 block callback bridging `BlockIoOps.write_sector` to `sys_nvme_write_blocks`.
extern "C" fn abanto_block_write_sector(ctx_ptr: *mut u8, lba: u64, in_buf: *const u8) -> i32 {
    if !is_valid_user_ptr(ctx_ptr as *const DriverContext) || !is_valid_user_ptr(in_buf) {
        return -1;
    }
    let ctx = unsafe { &*(ctx_ptr as *const DriverContext) };
    if ctx.abi_magic != ABANTO_ABI_MAGIC
        || !ctx.nvme_cap.is_valid()
        || lba >= ctx.block_ops.total_sectors
    {
        return -2;
    }
    let abs_lba = match ctx.block_ops.part_base_lba.checked_add(lba) {
        Some(v) => v,
        None => return -3,
    };
    let slice = unsafe { core::slice::from_raw_parts(in_buf, 512) };
    let rc = sys_nvme_write_blocks(ctx.nvme_cap.handle, abs_lba, slice, 1);
    if rc >= 0 { 0 } else { rc as i32 }
}

/// Synchronous write-through flush callback.
extern "C" fn abanto_block_flush_epoch(_ctx_ptr: *mut u8) -> i32 {
    0
}

/// Raw physical disk LBA I/O (`LBA 0..disk_total_sectors`) via `sys_nvme_read_blocks`/`write_blocks`.
struct RawNvmeBlockIo {
    nvme_handle: u64,
    disk_total_sectors: u64,
}

impl RawNvmeBlockIo {
    fn from_ctx(ctx: *const DriverContext) -> Option<Self> {
        if !is_valid_user_ptr(ctx) {
            return None;
        }
        let d = unsafe { &*ctx };
        if d.abi_magic != ABANTO_ABI_MAGIC || !d.nvme_cap.is_valid() {
            return None;
        }
        let mut min_sectors = d
            .block_ops
            .part_base_lba
            .saturating_add(d.block_ops.total_sectors);
        // Probe Primary GPT header at LBA 1 to discover full physical disk capacity (`alt_lba + 1`),
        // since the untouched kernel sets `d.block_ops.total_sectors` to Partition 2's size only.
        let mut sec1 = [0u8; 512];
        if sys_nvme_read_blocks(d.nvme_cap.handle, 1, &mut sec1, 1) >= 0 {
            let sig = u64::from_le_bytes([
                sec1[0], sec1[1], sec1[2], sec1[3], sec1[4], sec1[5], sec1[6], sec1[7],
            ]);
            if sig == GPT_SIGNATURE {
                let alt_lba = u64::from_le_bytes([
                    sec1[32], sec1[33], sec1[34], sec1[35], sec1[36], sec1[37], sec1[38], sec1[39],
                ]);
                let last_usable = u64::from_le_bytes([
                    sec1[48], sec1[49], sec1[50], sec1[51], sec1[52], sec1[53], sec1[54], sec1[55],
                ]);
                let gpt_secs = alt_lba
                    .saturating_add(1)
                    .max(last_usable.saturating_add(34));
                if gpt_secs > min_sectors {
                    min_sectors = gpt_secs;
                }
            }
        }
        if min_sectors == 0 {
            return None;
        }
        Some(Self {
            nvme_handle: d.nvme_cap.handle,
            disk_total_sectors: min_sectors,
        })
    }
}

impl RawBlockIo for RawNvmeBlockIo {
    fn total_sectors(&self) -> u64 {
        self.disk_total_sectors
    }

    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), ()> {
        if lba >= self.disk_total_sectors {
            return Err(());
        }
        if sys_nvme_read_blocks(self.nvme_handle, lba, out, 1) >= 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), ()> {
        if lba >= self.disk_total_sectors {
            return Err(());
        }
        if sys_nvme_write_blocks(self.nvme_handle, lba, data, 1) >= 0 {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// Partition-scoped `BlockDevice` adapter operating on any GPT partition `[part_base_lba..+part_sectors)`.
struct PartitionBlockDevice {
    nvme_handle: u64,
    part_base_lba: u64,
    part_sectors: u64,
    fallback_ops: Option<BlockIoOps>,
}

impl PartitionBlockDevice {
    fn from_ctx_part(ctx: *const DriverContext, base_lba: u64, sectors: u64) -> Option<Self> {
        if !is_valid_user_ptr(ctx) || sectors == 0 {
            return None;
        }
        let c = unsafe { &*ctx };
        if c.abi_magic != ABANTO_ABI_MAGIC {
            return None;
        }
        if c.nvme_cap.is_valid() {
            return Some(Self {
                nvme_handle: c.nvme_cap.handle,
                part_base_lba: base_lba,
                part_sectors: sectors,
                fallback_ops: None,
            });
        }
        if c.block_ops.total_sectors > 0
            && c.block_ops.read_sector.is_some()
            && is_valid_user_ptr(c.block_ops.ctx_ptr as *const DriverContext)
            && c.block_ops.part_base_lba == base_lba
        {
            return Some(Self {
                nvme_handle: 0,
                part_base_lba: base_lba,
                part_sectors: c.block_ops.total_sectors,
                fallback_ops: Some(c.block_ops),
            });
        }
        None
    }

    fn from_ctx_default(ctx: *const DriverContext) -> Option<Self> {
        if !is_valid_user_ptr(ctx) {
            return None;
        }
        let c = unsafe { &*ctx };
        if c.block_ops.total_sectors == 0 {
            return None;
        }
        Self::from_ctx_part(ctx, c.block_ops.part_base_lba, c.block_ops.total_sectors)
    }
}

impl BlockDevice for PartitionBlockDevice {
    fn total_sectors(&self) -> u64 {
        self.part_sectors
    }

    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), BlockError> {
        if lba >= self.part_sectors {
            return Err(BlockError::OutOfBounds);
        }
        if self.nvme_handle != 0 {
            let abs = self
                .part_base_lba
                .checked_add(lba)
                .ok_or(BlockError::OutOfBounds)?;
            if sys_nvme_read_blocks(self.nvme_handle, abs, out, 1) >= 0 {
                return Ok(());
            }
            return Err(BlockError::IoFailure);
        }
        if let Some(ops) = self.fallback_ops {
            let f = ops.read_sector.ok_or(BlockError::IoFailure)?;
            if f(ops.ctx_ptr, lba, out.as_mut_ptr()) == 0 {
                return Ok(());
            }
        }
        Err(BlockError::IoFailure)
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), BlockError> {
        if lba >= self.part_sectors {
            return Err(BlockError::OutOfBounds);
        }
        if self.nvme_handle != 0 {
            let abs = self
                .part_base_lba
                .checked_add(lba)
                .ok_or(BlockError::OutOfBounds)?;
            if sys_nvme_write_blocks(self.nvme_handle, abs, data, 1) >= 0 {
                return Ok(());
            }
            return Err(BlockError::IoFailure);
        }
        if let Some(ops) = self.fallback_ops {
            let f = ops.write_sector.ok_or(BlockError::IoFailure)?;
            if f(ops.ctx_ptr, lba, data.as_ptr()) == 0 {
                return Ok(());
            }
        }
        Err(BlockError::IoFailure)
    }

    fn flush_epoch(&mut self) -> Result<(), BlockError> {
        if let Some(ops) = self.fallback_ops {
            if let Some(f) = ops.flush_epoch {
                if f(ops.ctx_ptr) != 0 {
                    return Err(BlockError::IoFailure);
                }
            }
        }
        Ok(())
    }
}

#[repr(C, align(4096))]
struct Aligned4Kn([u8; 4096]);

struct StreamWriteState {
    active: bool,
    vol_idx: usize,
    path: [u8; 64],
    path_len: usize,
    start_lba: u64,
    total_size: u64,
    sha3: Sha3Stream,
}

impl StreamWriteState {
    const EMPTY: Self = Self {
        active: false,
        vol_idx: 0,
        path: [0u8; 64],
        path_len: 0,
        start_lba: 0,
        total_size: 0,
        sha3: Sha3Stream::EMPTY,
    };
}

// Large 4Kn sector, AFS v30, chunk copy scratch, and chunk stream state live in `.bss`,
// never on the 64 KiB Ring-3 stack.
static mut V30_SECTOR_BSS: Aligned4Kn = Aligned4Kn([0u8; 4096]);
static mut V30_DRIVER_BSS: AbantoFsV30Driver = AbantoFsV30Driver::ZEROED;
static mut COPY_SCRATCH_BSS: [u8; ADM_VFS_DATA_MAX] = [0u8; ADM_VFS_DATA_MAX];
static mut STREAM_WRITE_BSS: StreamWriteState = StreamWriteState::EMPTY;

struct MountedVolume {
    active: bool,
    mounted: bool,
    has_v30_sb: bool,
    gpt_slot: u8,
    drive_letter: u8,
    is_target_os: bool,
    part_base_lba: u64,
    part_sectors: u64,
    healed_total: u32,
    sb: Option<Afs24UltimaSuperBlock>,
    desc: Option<Afs24UltimaDescriptor>,
    qse: Option<QuantumSecurityEngine>,
    vfs: Option<CowVfs>,
    db: Option<PersistentDatabase>,
}

impl MountedVolume {
    const fn empty() -> Self {
        Self {
            active: false,
            mounted: false,
            has_v30_sb: false,
            gpt_slot: 0,
            drive_letter: 0,
            is_target_os: false,
            part_base_lba: 0,
            part_sectors: 0,
            healed_total: 0,
            sb: None,
            desc: None,
            qse: None,
            vfs: None,
            db: None,
        }
    }

    #[inline(never)]
    fn reset_in_place(&mut self) {
        self.active = false;
        self.mounted = false;
        self.has_v30_sb = false;
        self.gpt_slot = 0;
        self.drive_letter = 0;
        self.is_target_os = false;
        self.part_base_lba = 0;
        self.part_sectors = 0;
        self.healed_total = 0;
        self.sb = None;
        self.desc = None;
        self.qse = None;
        self.vfs = None;
        self.db = None;
    }
}

struct FsRuntimeState {
    volumes: [MountedVolume; MAX_MOUNTED_VOLS],
    gpt_snap: PartitionTableSnapshot,
    healed_total: u32,
}

impl FsRuntimeState {
    const fn empty() -> Self {
        Self {
            volumes: [
                MountedVolume::empty(),
                MountedVolume::empty(),
                MountedVolume::empty(),
                MountedVolume::empty(),
                MountedVolume::empty(),
                MountedVolume::empty(),
            ],
            gpt_snap: PartitionTableSnapshot::EMPTY,
            healed_total: 0,
        }
    }

    #[inline(never)]
    fn reset_in_place(&mut self) {
        let mut i = 0usize;
        while i < MAX_MOUNTED_VOLS {
            self.volumes[i].reset_in_place();
            i += 1;
        }
        self.gpt_snap = PartitionTableSnapshot::EMPTY;
        self.healed_total = 0;
    }
}

struct FsStateCell(UnsafeCell<FsRuntimeState>);
// SAFETY: `.adm` driver CR3 executes single-threaded under kernel dispatch lock.
unsafe impl Sync for FsStateCell {}

static FS_STATE: FsStateCell = FsStateCell(UnsafeCell::new(FsRuntimeState::empty()));

struct ByteWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> ByteWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn push_bytes(&mut self, src: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = src.len().min(avail);
        if n > 0 {
            self.buf[self.pos..self.pos + n].copy_from_slice(&src[..n]);
            self.pos += n;
        }
    }

    fn push_u64_dec(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        if v == 0 {
            self.push_bytes(b"0");
            return;
        }
        let mut i = tmp.len();
        while v > 0 {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.push_bytes(&tmp[i..]);
    }

    fn push_hex8(&mut self, v: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let out = [HEX[(v >> 4) as usize], HEX[(v & 0x0F) as usize]];
        self.push_bytes(&out);
    }

    fn len(&self) -> usize {
        self.pos
    }
}

fn parse_u64_dec(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

fn sync_alloc_floors(vfs: &mut CowVfs, db: &mut PersistentDatabase) {
    let top = vfs.next_free_lba().max(db.next_free_lba());
    vfs.ensure_alloc_floor(top);
    db.ensure_alloc_floor(top);
}

fn find_target_vol_index(st: &FsRuntimeState) -> Option<usize> {
    let mut i = 0usize;
    while i < MAX_MOUNTED_VOLS {
        if st.volumes[i].mounted && st.volumes[i].is_target_os {
            return Some(i);
        }
        i += 1;
    }
    let mut j = 0usize;
    while j < MAX_MOUNTED_VOLS {
        if st.volumes[j].mounted {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn find_vol_index_for_scheme(st: &FsRuntimeState, scheme: AbantoUriScheme) -> Option<usize> {
    match scheme {
        AbantoUriScheme::Abanto => find_target_vol_index(st),
        AbantoUriScheme::DriveC
        | AbantoUriScheme::DriveD
        | AbantoUriScheme::DriveE
        | AbantoUriScheme::DriveF => {
            let want = scheme.drive_letter()?;
            let mut i = 0usize;
            while i < MAX_MOUNTED_VOLS {
                if st.volumes[i].mounted && st.volumes[i].drive_letter == want {
                    return Some(i);
                }
                i += 1;
            }
            None
        }
        AbantoUriScheme::Usb0 => None,
    }
}

fn find_vol_index_by_gpt_slot(st: &FsRuntimeState, slot_idx: u8) -> Option<usize> {
    let mut i = 0usize;
    while i < MAX_MOUNTED_VOLS {
        if st.volumes[i].active && st.volumes[i].gpt_slot == slot_idx {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn alloc_free_vol_slot(st: &FsRuntimeState) -> Option<usize> {
    let mut i = 0usize;
    while i < MAX_MOUNTED_VOLS {
        if !st.volumes[i].active {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn fill_status(st: &FsRuntimeState, req: &mut VfsOpRequest) {
    req.driver_label = [0u8; 32];
    let n = DRIVER_LABEL.len().min(32);
    req.driver_label[..n].copy_from_slice(&DRIVER_LABEL[..n]);
    req.healed_count = st.healed_total;

    let Some(idx) = find_target_vol_index(st) else {
        req.disk_backed = 0;
        return;
    };
    let vol = &st.volumes[idx];
    req.disk_backed = if vol.mounted { 1 } else { 0 };
    if let Some(sb) = vol.sb {
        req.magic = sb.magic;
        req.format_version = sb.fs_version;
        req.total_sectors = sb.total_sectors;
        req.free_sectors = sb.free_sectors;
    } else if vol.has_v30_sb {
        let v30 = unsafe { &(*core::ptr::addr_of!(V30_DRIVER_BSS)).superblock };
        req.magic = AFS_V24_MAGIC_SUPERBLOCK;
        req.format_version = v30.format_version as u16;
        req.total_sectors = v30.total_sectors;
        req.horizon_year = v30.eternity_horizon_year;
    }
    if let Some(desc) = vol.desc {
        req.horizon_year = desc.eternity_horizon_year;
        req.active_engines = desc.active_engines;
    }
    if let Some(ref vfs) = vol.vfs {
        req.epoch = vfs.epoch();
        req.inode_count = vfs.inode_count();
        req.snap_count = vfs.snap_count();
        req.merkle_root = vfs.merkle_root;
    }
}

fn detect_foreign_fs<D: BlockDevice>(dev: &D) -> Option<&'static [u8]> {
    let mut sec0 = [0u8; 512];
    if dev.read_sector(0, &mut sec0).is_ok() {
        if &sec0[3..11] == b"NTFS    " {
            return Some(b"NTFS");
        }
        if sec0[510] == 0x55 && sec0[511] == 0xAA {
            if &sec0[82..87] == b"FAT32" || &sec0[54..57] == b"FAT" {
                return Some(b"FAT32");
            }
        }
    }
    let mut sec2 = [0u8; 512];
    if dev.read_sector(2, &mut sec2).is_ok() {
        if u16::from_le_bytes([sec2[0x38], sec2[0x39]]) == 0xEF53 {
            return Some(b"ext4");
        }
    }
    None
}

fn verify_afs24_strict<D: BlockDevice>(dev: &D) -> Result<(u8, u8), &'static [u8]> {
    if dev.total_sectors() <= AFS_V24_DATA_START_LBA {
        return Err(AFS_ONLY_REQUIRED_ERR_MSG.as_bytes());
    }
    let mut good_sb = 0u8;
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        let mut buf = [0u8; 512];
        if dev.read_sector(lba, &mut buf).is_ok() {
            if Afs24UltimaSuperBlock::unpack(&buf).is_ok() {
                good_sb += 1;
            }
        }
    }
    let mut good_desc = 0u8;
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        let mut buf = [0u8; 512];
        if dev.read_sector(lba, &mut buf).is_ok() {
            if let Ok(desc) = Afs24UltimaDescriptor::unpack(&buf) {
                if desc.eternity_horizon_year == AFS_V24_ETERNITY_HORIZON {
                    good_desc += 1;
                }
            }
        }
    }
    if good_sb == 0 || good_desc == 0 {
        return Err(AFS_ONLY_REQUIRED_ERR_MSG.as_bytes());
    }
    Ok((good_sb, good_desc))
}

#[inline(never)]
fn format_partition_dev_into_vol(
    dev: &mut PartitionBlockDevice,
    vol: &mut MountedVolume,
    gpt_slot: u8,
    drive_letter: u8,
    is_target_os: bool,
    part_base_lba: u64,
    part_sectors: u64,
    label: &[u8],
) -> i64 {
    if dev.total_sectors() <= AFS_V24_DATA_START_LBA + 64 {
        return ERR_FULL;
    }

    let mut vfs = match CowVfs::format(dev, AFS_V24_DATA_START_LBA) {
        Ok(v) => v,
        Err(e) => return block_err_code(e),
    };
    for dir in [
        b"/system".as_slice(),
        b"/system/drivers",
        b"/apps",
        b"/samples",
        b"/updates",
        b"/users",
        b"/users/appdata",
        b"/downloads",
        b"/docs",
        b"/trash",
    ] {
        if let Err(e) = vfs.create_dir(dev, dir) {
            return block_err_code(e);
        }
    }
    let mut db = match PersistentDatabase::format_at(dev, AFS_V24_DB_START_LBA, vfs.next_free_lba())
    {
        Ok(d) => d,
        Err(e) => return block_err_code(e),
    };
    sync_alloc_floors(&mut vfs, &mut db);

    let vol_lbl = if label.is_empty() {
        b"ABANTO-AFS24".as_slice()
    } else {
        label
    };
    let mut sb = Afs24UltimaSuperBlock::new(dev.total_sectors(), vfs.next_free_lba(), vol_lbl);
    let sb_raw = sb.pack();
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        if let Err(e) = dev.write_sector(lba, &sb_raw) {
            return block_err_code(e);
        }
    }
    let desc = Afs24UltimaDescriptor::new(vfs.merkle_root);
    let desc_raw = desc.pack();
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        if let Err(e) = dev.write_sector(lba, &desc_raw) {
            return block_err_code(e);
        }
    }
    let _ = dev.flush_epoch();

    let qse = QuantumSecurityEngine::new_with_epoch(
        [0x42u8; 32],
        vfs.epoch().max(1),
        SecurityEpochMode::PostQuantumMlKem512,
    );
    if is_target_os {
        unsafe {
            let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
            drv.init_volume_in_place(dev.total_sectors(), [0x42u8; 32]);
            drv.superblock.pqc_epoch = qse.pqc_epoch();
            drv.superblock.pqc_pk_digest = qse.pk_digest();
            drv.superblock.merkle_root_hash = vfs.merkle_root;
            drv.superblock.header_crc32 = drv.superblock.compute_checksum();
        }
    }

    vol.active = true;
    vol.mounted = true;
    vol.has_v30_sb = is_target_os;
    vol.gpt_slot = gpt_slot;
    vol.drive_letter = drive_letter;
    vol.is_target_os = is_target_os;
    vol.part_base_lba = part_base_lba;
    vol.part_sectors = part_sectors;
    vol.sb = Some(sb);
    vol.desc = Some(desc);
    vol.qse = Some(qse);
    vol.vfs = Some(vfs);
    vol.db = Some(db);
    0
}

#[inline(never)]
fn try_read_v30_superblock_into_bss<D: BlockDevice>(dev: &D) -> bool {
    if dev.total_sectors() < 8 {
        return false;
    }
    unsafe {
        let scratch = &mut *core::ptr::addr_of_mut!(V30_SECTOR_BSS);
        let base_ptr = scratch.0.as_mut_ptr();
        let sec0: &mut [u8; 512] = &mut *(base_ptr as *mut [u8; 512]);
        if dev.read_sector(0, sec0).is_err() {
            return false;
        }
        let magic = u64::from_le_bytes([
            scratch.0[0],
            scratch.0[1],
            scratch.0[2],
            scratch.0[3],
            scratch.0[4],
            scratch.0[5],
            scratch.0[6],
            scratch.0[7],
        ]);
        if magic != AFS_V30_MAGIC {
            return false;
        }
        for s in 1..8usize {
            let slice: &mut [u8; 512] = &mut *(base_ptr.add(s * 512) as *mut [u8; 512]);
            if dev.read_sector(s as u64, slice).is_err() {
                return false;
            }
        }
        let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
        core::ptr::copy_nonoverlapping(
            scratch.0.as_ptr(),
            (&mut drv.superblock as *mut AfsV30Superblock) as *mut u8,
            core::mem::size_of::<AfsV30Superblock>(),
        );
        drv.superblock.validate() == Ok(30)
    }
}

#[inline(never)]
fn mount_v30_into_vol(dev: &mut PartitionBlockDevice, vol: &mut MountedVolume, update_v30_bss: bool) -> i64 {
    let mut vfs = match CowVfs::mount(dev, AFS_V24_DATA_START_LBA) {
        Ok(v) => v,
        Err(e) => {
            vol.mounted = false;
            return block_err_code(e);
        }
    };
    let mut db = match PersistentDatabase::mount(dev, AFS_V24_DB_START_LBA) {
        Ok(d) => d,
        Err(_) => match PersistentDatabase::format_at(dev, AFS_V24_DB_START_LBA, vfs.next_free_lba()) {
            Ok(d) => d,
            Err(e) => {
                vol.mounted = false;
                return block_err_code(e);
            }
        },
    };
    sync_alloc_floors(&mut vfs, &mut db);
    let pqc_epoch = unsafe { (*core::ptr::addr_of!(V30_DRIVER_BSS)).superblock.pqc_epoch.max(1) };
    let qse = QuantumSecurityEngine::new_with_epoch(
        [0x42u8; 32],
        pqc_epoch,
        SecurityEpochMode::PostQuantumMlKem512,
    );
    if update_v30_bss {
        unsafe {
            let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
            drv.security.init_in_place([0x42u8; 32], pqc_epoch);
            drv.snapshots.reset_in_place();
            drv.mounted_mode = SecurityEpochMode::PostQuantumMlKem512;
        }
    }
    vol.sb = None;
    vol.desc = None;
    vol.has_v30_sb = true;
    vol.qse = Some(qse);
    vol.vfs = Some(vfs);
    vol.db = Some(db);
    vol.mounted = true;
    0
}

#[inline(never)]
fn mount_v24_into_vol(
    dev: &mut PartitionBlockDevice,
    vol: &mut MountedVolume,
    update_v30_bss: bool,
) -> i64 {
    if verify_afs24_strict(dev).is_err() {
        vol.mounted = false;
        return ERR_NO_DISK;
    }
    let (sb, desc, healed) = match mount_and_heal_mirrors(dev) {
        Ok(res) => res,
        Err(_) => {
            vol.mounted = false;
            return ERR_NO_DISK;
        }
    };
    if sb.magic != AFS_V24_MAGIC_SUPERBLOCK
        || desc.magic != AFS_V24_MAGIC_ULTIMA
        || desc.eternity_horizon_year != AFS_V24_ETERNITY_HORIZON
    {
        vol.mounted = false;
        return ERR_NO_DISK;
    }
    let mut vfs = match CowVfs::mount(dev, AFS_V24_DATA_START_LBA) {
        Ok(v) => v,
        Err(e) => {
            vol.mounted = false;
            return block_err_code(e);
        }
    };
    let mut db = match PersistentDatabase::mount(dev, AFS_V24_DB_START_LBA) {
        Ok(d) => d,
        Err(_) => match PersistentDatabase::format_at(dev, AFS_V24_DB_START_LBA, vfs.next_free_lba()) {
            Ok(d) => d,
            Err(e) => {
                vol.mounted = false;
                return block_err_code(e);
            }
        },
    };
    sync_alloc_floors(&mut vfs, &mut db);

    let qse = QuantumSecurityEngine::new_with_epoch(
        [0x42u8; 32],
        vfs.epoch().max(1),
        SecurityEpochMode::PostQuantumMlKem512,
    );
    if update_v30_bss {
        unsafe {
            let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
            drv.init_volume_in_place(sb.total_sectors, [0x42u8; 32]);
            drv.superblock.pqc_epoch = qse.pqc_epoch();
            drv.superblock.pqc_pk_digest = qse.pk_digest();
            drv.superblock.merkle_root_hash = vfs.merkle_root;
            drv.superblock.header_crc32 = drv.superblock.compute_checksum();
            let _ = drv.superblock.validate();
        }
    }

    vol.healed_total = vol.healed_total.saturating_add(healed as u32);
    vol.sb = Some(sb);
    vol.desc = Some(desc);
    vol.has_v30_sb = update_v30_bss;
    vol.qse = Some(qse);
    vol.vfs = Some(vfs);
    vol.db = Some(db);
    vol.mounted = true;
    0
}

#[inline(never)]
fn mount_single_dev_into_vol(
    dev: &mut PartitionBlockDevice,
    vol: &mut MountedVolume,
    update_v30_bss: bool,
) -> i64 {
    if try_read_v30_superblock_into_bss(dev) {
        return mount_v30_into_vol(dev, vol, update_v30_bss);
    }
    mount_v24_into_vol(dev, vol, update_v30_bss)
}

#[inline(never)]
fn refresh_snap_mount_flags(st: &mut FsRuntimeState) {
    let mut s = 0usize;
    while s < GPT_MAX_SLOTS {
        if st.gpt_snap.slots[s].present != 0 {
            let mounted = find_vol_index_by_gpt_slot(st, s as u8)
                .map(|vi| st.volumes[vi].mounted)
                .unwrap_or(false);
            st.gpt_snap.slots[s].mounted = if mounted { 1 } else { 0 };
        }
        s += 1;
    }
}

#[inline(never)]
fn mount_all_volumes(ctx: *const DriverContext, st_ptr: *mut FsRuntimeState) -> i64 {
    if !is_valid_user_ptr(ctx) || !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let st = unsafe { &mut *st_ptr };
    st.reset_in_place();

    if let Some(raw_io) = RawNvmeBlockIo::from_ctx(ctx) {
        st.gpt_snap = scan_gpt_snapshot(&raw_io);
        if st.gpt_snap.gpt_valid != 0 {
            let mut v_idx = 0usize;
            let mut slot = 0usize;
            while slot < GPT_MAX_SLOTS && v_idx < MAX_MOUNTED_VOLS {
                let s = st.gpt_snap.slots[slot];
                if s.present != 0 && s.is_esp == 0 && s.fs_kind == FS_KIND_AFS24 {
                    if let Some(mut dev) =
                        PartitionBlockDevice::from_ctx_part(ctx, s.start_lba, s.sector_count)
                    {
                        let vol = &mut st.volumes[v_idx];
                        vol.active = true;
                        vol.gpt_slot = s.slot_index;
                        vol.drive_letter = s.drive_letter;
                        vol.is_target_os = s.is_target_os != 0;
                        vol.part_base_lba = s.start_lba;
                        vol.part_sectors = s.sector_count;
                        let rc = mount_single_dev_into_vol(&mut dev, vol, vol.is_target_os);
                        if rc == 0 {
                            st.healed_total = st.healed_total.saturating_add(vol.healed_total);
                            st.gpt_snap.slots[slot].mounted = 1;
                            v_idx += 1;
                        } else {
                            vol.reset_in_place();
                        }
                    }
                }
                slot += 1;
            }
            if find_target_vol_index(st).is_some() {
                return 0;
            }
        }
    }

    // Legacy / fallback: mount kernel-supplied `block_ops` partition as `abanto://` (`C://`)
    let mut dev = match PartitionBlockDevice::from_ctx_default(ctx) {
        Some(d) => d,
        None => return ERR_NO_DISK,
    };
    let vol = &mut st.volumes[0];
    vol.active = true;
    vol.gpt_slot = 1;
    vol.drive_letter = b'C';
    vol.is_target_os = true;
    vol.part_base_lba = dev.part_base_lba;
    vol.part_sectors = dev.part_sectors;
    let rc = mount_single_dev_into_vol(&mut dev, vol, true);
    if rc == 0 {
        st.healed_total = st.healed_total.saturating_add(vol.healed_total);
        0
    } else {
        vol.reset_in_place();
        rc
    }
}

#[inline(never)]
fn format_afs24_by_arg(
    ctx: *const DriverContext,
    st_ptr: *mut FsRuntimeState,
    arg: &[u8],
    out_buf: &mut [u8],
) -> (i64, usize) {
    if !is_valid_user_ptr(ctx) || !is_valid_user_ptr(st_ptr) {
        return (ERR_INVALID_ARG, 0);
    }
    let st = unsafe { &mut *st_ptr };

    // Optional target drive letter in arg: "C:", "D:", "E:", "F:", or "D://"
    let want_letter: Option<u8> = if arg.len() >= 2 && arg[1] == b':' {
        AbantoUriScheme::from_drive_letter(arg[0]).and_then(|s| s.drive_letter())
    } else {
        None
    };

    if let Some(letter) = want_letter {
        let raw_io = match RawNvmeBlockIo::from_ctx(ctx) {
            Some(r) => r,
            None => return (ERR_NO_DISK, 0),
        };
        let snap = scan_gpt_snapshot(&raw_io);
        st.gpt_snap = snap;
        let mut found_slot: Option<DrivePartitionSlot> = None;
        let mut k = 0usize;
        while k < GPT_MAX_SLOTS {
            let sl = snap.slots[k];
            if sl.present != 0 && sl.is_esp == 0 && sl.drive_letter == letter {
                found_slot = Some(sl);
                break;
            }
            k += 1;
        }
        let Some(sl) = found_slot else {
            return (ERR_NOT_FOUND, 0);
        };
        let Some(mut dev) = PartitionBlockDevice::from_ctx_part(ctx, sl.start_lba, sl.sector_count)
        else {
            return (ERR_NO_DISK, 0);
        };
        let v_idx = find_vol_index_by_gpt_slot(st, sl.slot_index)
            .or_else(|| alloc_free_vol_slot(st))
            .unwrap_or(0);
        let is_target = snap.target_slot == sl.slot_index || find_target_vol_index(st).is_none();
        let rc = format_partition_dev_into_vol(
            &mut dev,
            &mut st.volumes[v_idx],
            sl.slot_index,
            sl.drive_letter,
            is_target,
            sl.start_lba,
            sl.sector_count,
            sl.label_bytes(),
        );
        if rc != 0 {
            return (rc, 0);
        }
        st.gpt_snap = scan_gpt_snapshot(&raw_io);
        refresh_snap_mount_flags(st);

        let mut w = ByteWriter::new(out_buf);
        w.push_bytes(b"[AFS-FORMAT] Formatted drive ");
        w.push_bytes(&[letter]);
        w.push_bytes(b":// as ABANTO-AFS24 (0xAF240001).\n");
        return (0, w.len());
    }

    // Default `afs format <disk>` -> format target `block_ops` partition (Partition 2)
    let mut dev = match PartitionBlockDevice::from_ctx_default(ctx) {
        Some(d) => d,
        None => return (ERR_NO_DISK, 0),
    };
    let d = unsafe { &*ctx };
    let v_idx = find_target_vol_index(st).unwrap_or(0);
    let rc = format_partition_dev_into_vol(
        &mut dev,
        &mut st.volumes[v_idx],
        1,
        b'C',
        true,
        d.block_ops.part_base_lba,
        d.block_ops.total_sectors,
        b"ABANTO-AFS24",
    );
    if rc != 0 {
        return (rc, 0);
    }
    if let Some(raw_io) = RawNvmeBlockIo::from_ctx(ctx) {
        st.gpt_snap = scan_gpt_snapshot(&raw_io);
        refresh_snap_mount_flags(st);
    }

    let mut w = ByteWriter::new(out_buf);
    w.push_bytes(b"[AFS-FORMAT] Formatted AbantoFS v24 (0xAF240001 3x SB + 2426 CE 3x Desc).\n");
    w.push_bytes(
        b"[AFS-FORMAT] Created official root: abanto:// (system/drivers, apps, samples, updates)\n",
    );
    w.push_bytes(b"[AFS-FORMAT] Ready for OS installation and boot.\n");
    (0, w.len())
}

#[inline(never)]
fn handle_setup_subop(
    ctx: *const DriverContext,
    st_ptr: *mut FsRuntimeState,
    r: &mut VfsOpRequest,
    data_buf: &mut [u8],
) -> i64 {
    let subop = ((r.flags >> 8) & 0xFF) as u8;
    let st = unsafe { &mut *st_ptr };

    match subop {
        SETUP_SUBOP_SCAN_GPT => {
            let Some(raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            st.gpt_snap = scan_gpt_snapshot(&raw_io);
            refresh_snap_mount_flags(st);
            write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
        }
        SETUP_SUBOP_ENSURE_ESP => {
            let Some(mut raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            match ensure_gpt_and_esp(&mut raw_io) {
                Ok(snap) => {
                    st.gpt_snap = snap;
                    refresh_snap_mount_flags(st);
                    write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
                }
                Err(_) => ERR_IO,
            }
        }
        SETUP_SUBOP_NEW_PART => {
            let Some(mut raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            let arg = r.arg_bytes();
            let size_mib = if arg.len() >= 8 {
                u64::from_le_bytes([
                    arg[0], arg[1], arg[2], arg[3], arg[4], arg[5], arg[6], arg[7],
                ])
            } else {
                0
            };
            let raw_lbl = if arg.len() > 8 { &arg[8..] } else { b"" };
            let lbl_end = raw_lbl.iter().position(|&b| b == 0).unwrap_or(raw_lbl.len());
            let label = &raw_lbl[..lbl_end];
            match create_gpt_partition(&mut raw_io, size_mib, label) {
                Ok((_slot_idx, snap)) => {
                    st.gpt_snap = snap;
                    refresh_snap_mount_flags(st);
                    write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
                }
                Err(_) => ERR_FULL,
            }
        }
        SETUP_SUBOP_FORMAT_PART => {
            let Some(mut raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            let slot_idx = if r.arg_len >= 1 { r.arg[0] } else { 1 };
            let snap = scan_gpt_snapshot(&raw_io);
            st.gpt_snap = snap;
            let idx = slot_idx as usize;
            if idx >= GPT_MAX_SLOTS || snap.slots[idx].present == 0 {
                return ERR_NOT_FOUND;
            }
            let slot = snap.slots[idx];
            if slot.is_esp != 0 {
                if format_fat32_esp(&mut raw_io, slot.start_lba, slot.sector_count).is_err() {
                    return ERR_IO;
                }
            } else {
                let Some(mut pdev) =
                    PartitionBlockDevice::from_ctx_part(ctx, slot.start_lba, slot.sector_count)
                else {
                    return ERR_NO_DISK;
                };
                let v_idx = find_vol_index_by_gpt_slot(st, slot.slot_index)
                    .or_else(|| alloc_free_vol_slot(st))
                    .unwrap_or(0);
                let is_target =
                    snap.target_slot == slot.slot_index || find_target_vol_index(st).is_none();
                let rc = format_partition_dev_into_vol(
                    &mut pdev,
                    &mut st.volumes[v_idx],
                    slot.slot_index,
                    slot.drive_letter,
                    is_target,
                    slot.start_lba,
                    slot.sector_count,
                    slot.label_bytes(),
                );
                if rc != 0 {
                    return rc;
                }
            }
            st.gpt_snap = scan_gpt_snapshot(&raw_io);
            refresh_snap_mount_flags(st);
            write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
        }
        SETUP_SUBOP_DELETE_PART => {
            let Some(mut raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            let slot_idx = if r.arg_len >= 1 { r.arg[0] } else { return ERR_INVALID_ARG };
            let allow_esp = r.arg_len >= 2 && r.arg[1] != 0;
            if let Some(vi) = find_vol_index_by_gpt_slot(st, slot_idx) {
                st.volumes[vi].reset_in_place();
            }
            match delete_gpt_partition(&mut raw_io, slot_idx, allow_esp) {
                Ok(snap) => {
                    st.gpt_snap = snap;
                    refresh_snap_mount_flags(st);
                    write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
                }
                Err(_) => ERR_INVALID_ARG,
            }
        }
        SETUP_SUBOP_SET_TARGET_OS => {
            let Some(mut raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            let slot_idx = if r.arg_len >= 1 { r.arg[0] } else { return ERR_INVALID_ARG };
            let snap = match ensure_gpt_and_esp(&mut raw_io) {
                Ok(s) => s,
                Err(_) => return ERR_IO,
            };
            let idx = slot_idx as usize;
            if idx >= GPT_MAX_SLOTS || snap.slots[idx].present == 0 || snap.slots[idx].is_esp != 0 {
                return ERR_INVALID_ARG;
            }
            let target = snap.slots[idx];
            if target.fs_kind != FS_KIND_AFS24 {
                return ERR_CORRUPT;
            }
            let esp_slot = snap.slots[0];
            if esp_slot.present == 0 || esp_slot.fs_kind != FS_KIND_FAT32_ESP {
                return ERR_NOT_FOUND;
            }
            let cfg = BootCfg {
                has_guid: true,
                target_guid: target.part_guid,
                target_part: slot_idx + 1,
                target_lba: target.start_lba,
            };
            let mut cfg_txt = [0u8; 256];
            let cfg_len = cfg.format_text(&mut cfg_txt);
            if esp_write_file_chunk(
                &mut raw_io,
                esp_slot.start_lba,
                ABANTO_CFG_ESP_PATH,
                0,
                cfg_len as u64,
                VFS_CHUNK_FLAG_FIRST | VFS_CHUNK_FLAG_FINAL,
                &cfg_txt[..cfg_len],
            )
            .is_err()
            {
                return ERR_IO;
            }

            // Switch live mounted `is_target_os` volume binding immediately
            let mut vi = 0usize;
            while vi < MAX_MOUNTED_VOLS {
                if st.volumes[vi].active {
                    st.volumes[vi].is_target_os = st.volumes[vi].gpt_slot == slot_idx;
                }
                vi += 1;
            }

            st.gpt_snap = scan_gpt_snapshot(&raw_io);
            refresh_snap_mount_flags(st);
            write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
        }
        SETUP_SUBOP_ESP_WRITE_CHUNK => {
            let Some(mut raw_io) = RawNvmeBlockIo::from_ctx(ctx) else {
                return ERR_NO_DISK;
            };
            let snap = match ensure_gpt_and_esp(&mut raw_io) {
                Ok(s) => s,
                Err(_) => return ERR_IO,
            };
            st.gpt_snap = snap;
            let esp_slot = snap.slots[0];
            if esp_slot.present == 0 {
                return ERR_NOT_FOUND;
            }
            let esp_path = r.path_bytes();
            let offset = u64::from_le_bytes([
                r.arg[0], r.arg[1], r.arg[2], r.arg[3], r.arg[4], r.arg[5], r.arg[6], r.arg[7],
            ]);
            let total_size = u64::from_le_bytes([
                r.arg[8], r.arg[9], r.arg[10], r.arg[11], r.arg[12], r.arg[13], r.arg[14],
                r.arg[15],
            ]);
            let chunk_flags = r.arg[16];
            let take = (r.data_len as usize).min(data_buf.len());
            match esp_write_file_chunk(
                &mut raw_io,
                esp_slot.start_lba,
                esp_path,
                offset,
                total_size,
                chunk_flags,
                &data_buf[..take],
            ) {
                Ok(written) => {
                    r.bytes_transferred = written as u32;
                    0
                }
                Err(_) => ERR_IO,
            }
        }
        SETUP_SUBOP_LIST_VOLUMES => {
            if let Some(raw_io) = RawNvmeBlockIo::from_ctx(ctx) {
                st.gpt_snap = scan_gpt_snapshot(&raw_io);
                refresh_snap_mount_flags(st);
            }
            let mut w = ByteWriter::new(data_buf);
            w.push_bytes(b"Disk: ");
            w.push_u64_dec(st.gpt_snap.disk_size_mib);
            w.push_bytes(b" MiB (");
            w.push_u64_dec(st.gpt_snap.disk_total_sectors);
            w.push_bytes(b" LBA) | GPT: ");
            w.push_bytes(if st.gpt_snap.gpt_valid != 0 {
                b"VALID"
            } else {
                b"NONE"
            });
            w.push_bytes(b" | Backup: ");
            w.push_bytes(if st.gpt_snap.backup_gpt_ok != 0 {
                b"OK"
            } else {
                b"MISS"
            });
            w.push_bytes(b" | Free: ");
            w.push_u64_dec(st.gpt_snap.largest_free_mib);
            w.push_bytes(b" MiB\n");

            let mut k = 0usize;
            while k < GPT_MAX_SLOTS {
                let s = st.gpt_snap.slots[k];
                if s.present != 0 {
                    w.push_bytes(b"  P");
                    w.push_u64_dec((k + 1) as u64);
                    w.push_bytes(b" ");
                    if s.is_esp != 0 {
                        w.push_bytes(b"ESP  ");
                    } else if s.drive_letter != 0 {
                        w.push_bytes(&[s.drive_letter, b':', b'/', b'/', b' ']);
                    } else {
                        w.push_bytes(b"--   ");
                    }
                    let fs_tag: &[u8] = match s.fs_kind {
                        FS_KIND_FAT32_ESP => b"FAT32-ESP ",
                        FS_KIND_AFS24 => b"ABANTO-AFS24 ",
                        _ => b"RAW ",
                    };
                    w.push_bytes(fs_tag);
                    w.push_u64_dec(s.size_mib);
                    w.push_bytes(b" MiB LBA=");
                    w.push_u64_dec(s.start_lba);
                    if s.is_target_os != 0 {
                        w.push_bytes(b" [TARGET OS -> abanto://]");
                    }
                    if s.mounted != 0 {
                        w.push_bytes(b" [MOUNTED]");
                    }
                    w.push_bytes(b"\n");
                }
                k += 1;
            }
            r.bytes_transferred = w.len() as u32;
            0
        }
        SETUP_SUBOP_RESCAN_MOUNTS => {
            let rc = mount_all_volumes(ctx, st_ptr);
            if rc != 0 && st.gpt_snap.gpt_valid == 0 {
                return rc;
            }
            if data_buf.len() >= core::mem::size_of::<PartitionTableSnapshot>() {
                write_snapshot_out(&st.gpt_snap, data_buf, &mut r.bytes_transferred)
            } else {
                0
            }
        }
        SETUP_SUBOP_INSTALL_BOOT_TO_TARGET => {
            install_single_artifact_to_target(ctx, st, r)
        }
        _ => ERR_UNSUPPORTED_OP,
    }
}

fn write_snapshot_out(
    snap: &PartitionTableSnapshot,
    data_buf: &mut [u8],
    bytes_transferred: &mut u32,
) -> i64 {
    let sz = core::mem::size_of::<PartitionTableSnapshot>();
    if data_buf.len() < sz {
        return ERR_FULL;
    }
    let src = unsafe { core::slice::from_raw_parts((snap as *const PartitionTableSnapshot) as *const u8, sz) };
    data_buf[..sz].copy_from_slice(src);
    *bytes_transferred = sz as u32;
    0
}

#[inline(never)]
fn install_single_artifact_to_target(
    ctx: *const DriverContext,
    st: &mut FsRuntimeState,
    r: &mut VfsOpRequest,
) -> i64 {
    let target_slot = if r.arg_len >= 1 && r.arg[0] != 0xFF {
        r.arg[0]
    } else {
        st.gpt_snap.target_slot
    };
    let mut raw_io = match RawNvmeBlockIo::from_ctx(ctx) {
        Some(r) => r,
        None => return ERR_NO_DISK,
    };
    let snap = scan_gpt_snapshot(&raw_io);
    st.gpt_snap = snap;
    let idx = target_slot as usize;
    if idx >= GPT_MAX_SLOTS || snap.slots[idx].present == 0 || snap.slots[idx].is_esp != 0 {
        return ERR_INVALID_ARG;
    }
    let slot = snap.slots[idx];
    if slot.fs_kind != FS_KIND_AFS24 {
        return ERR_CORRUPT;
    }

    let path_raw = r.path_bytes();
    if path_raw.is_empty() {
        return ERR_INVALID_ARG;
    }

    // Special case: finalizing ABANTO.CFG points UEFI bootloader & kernel mount to target partition
    if path_raw == ABANTO_CFG_ESP_PATH || path_raw == b"ABANTO.CFG" {
        let esp_slot = snap.slots[0];
        if esp_slot.present == 0 || esp_slot.fs_kind != FS_KIND_FAT32_ESP {
            return ERR_NOT_FOUND;
        }
        let cfg = BootCfg {
            has_guid: true,
            target_guid: slot.part_guid,
            target_part: target_slot + 1,
            target_lba: slot.start_lba,
        };
        let mut cfg_txt = [0u8; 256];
        let cfg_len = cfg.format_text(&mut cfg_txt);
        if esp_write_file_chunk(
            &mut raw_io,
            esp_slot.start_lba,
            ABANTO_CFG_ESP_PATH,
            0,
            cfg_len as u64,
            VFS_CHUNK_FLAG_FIRST | VFS_CHUNK_FLAG_FINAL,
            &cfg_txt[..cfg_len],
        )
        .is_err()
        {
            return ERR_IO;
        }
        let mut vi = 0usize;
        while vi < MAX_MOUNTED_VOLS {
            if st.volumes[vi].active {
                st.volumes[vi].is_target_os = st.volumes[vi].gpt_slot == target_slot;
            }
            vi += 1;
        }
        st.gpt_snap = scan_gpt_snapshot(&raw_io);
        refresh_snap_mount_flags(st);
        r.bytes_transferred = cfg_len as u32;
        return 0;
    }

    // Ensure target volume is mounted in `st.volumes`
    let target_vol_idx = if let Some(vi) = find_vol_index_by_gpt_slot(st, target_slot) {
        vi
    } else {
        let Some(vi) = alloc_free_vol_slot(st) else {
            return ERR_FULL;
        };
        let Some(mut pdev) = PartitionBlockDevice::from_ctx_part(ctx, slot.start_lba, slot.sector_count)
        else {
            return ERR_NO_DISK;
        };
        st.volumes[vi].active = true;
        st.volumes[vi].gpt_slot = target_slot;
        st.volumes[vi].drive_letter = slot.drive_letter;
        st.volumes[vi].is_target_os = snap.target_slot == target_slot;
        st.volumes[vi].part_base_lba = slot.start_lba;
        st.volumes[vi].part_sectors = slot.sector_count;
        if mount_single_dev_into_vol(&mut pdev, &mut st.volumes[vi], false) != 0 {
            st.volumes[vi].reset_in_place();
            return ERR_CORRUPT;
        }
        vi
    };

    // Normalize relative path to `/...` for CowVfs and `...` for ESP
    let mut vfs_path = [0u8; 64];
    let vfs_path_len = {
        let trimmed = if path_raw.starts_with(b"/") {
            &path_raw[1..]
        } else {
            path_raw
        };
        let take = trimmed.len().min(62);
        vfs_path[0] = b'/';
        vfs_path[1..1 + take].copy_from_slice(&trimmed[..take]);
        1 + take
    };
    let rel_path = &vfs_path[1..vfs_path_len];
    let dst_path = &vfs_path[..vfs_path_len];

    // If source volume is the same as target volume, verify file exists and skip rewrite
    let src_vol_idx = find_target_vol_index(st);
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(COPY_SCRATCH_BSS) };

    if let Some(svi) = src_vol_idx {
        if svi != target_vol_idx {
            let (src_vol, dst_vol) = if svi < target_vol_idx {
                let (a, b) = st.volumes.split_at_mut(target_vol_idx);
                (&a[svi], &mut b[0])
            } else {
                let (a, b) = st.volumes.split_at_mut(svi);
                (&b[0], &mut a[target_vol_idx])
            };
            if let (Some(sdev), Some(mut ddev)) = (
                PartitionBlockDevice::from_ctx_part(ctx, src_vol.part_base_lba, src_vol.part_sectors),
                PartitionBlockDevice::from_ctx_part(ctx, slot.start_lba, slot.sector_count),
            ) {
                if let (Some(ref src_vfs), Some(ref mut dvfs), Some(ref mut ddb)) = (
                    src_vol.vfs.as_ref(),
                    dst_vol.vfs.as_mut(),
                    dst_vol.db.as_mut(),
                ) {
                    if let Ok((first_n, total_sz)) = src_vfs.read_file_chunk(&sdev, dst_path, 0, scratch) {
                        if total_sz > 0 {
                            ensure_parent_dirs_for_file(&mut ddev, Some(dvfs), dst_path);
                            let Ok(dst_lba) = dvfs.alloc_file_extent(&ddev, total_sz) else {
                                return ERR_FULL;
                            };
                            let mut hasher = Sha3Stream::EMPTY;
                            hasher.update(&scratch[..first_n]);
                            if dvfs
                                .write_extent_range(&mut ddev, dst_lba, 0, &scratch[..first_n])
                                .is_err()
                            {
                                return ERR_IO;
                            }
                            let mut pos = first_n as u64;
                            while pos < total_sz {
                                let Ok((n, _)) = src_vfs.read_file_chunk(&sdev, dst_path, pos, scratch) else {
                                    return ERR_IO;
                                };
                                if n == 0 {
                                    break;
                                }
                                hasher.update(&scratch[..n]);
                                if dvfs
                                    .write_extent_range(&mut ddev, dst_lba, pos, &scratch[..n])
                                    .is_err()
                                {
                                    return ERR_IO;
                                }
                                pos += n as u64;
                            }
                            let sha3 = hasher.finalize();
                            if let Err(e) =
                                dvfs.commit_file_extent(&mut ddev, dst_path, dst_lba, total_sz, sha3)
                            {
                                return block_err_code(e);
                            }
                            sync_alloc_floors(dvfs, ddb);
                            r.bytes_transferred = total_sz.min(u32::MAX as u64) as u32;
                            return 0;
                        }
                    }
                }
            }
        }
    }

    // Fallback: try reading artifact from ESP FAT32 (e.g. samples/, apps/, system/drivers/)
    // or verify ESP boot artifact exists cleanly.
    if snap.esp_ready != 0 {
        let esp_base = snap.slots[0].start_lba;
        // For files up to 32 KiB in scratch, check ESP first
        if let Ok(n) = esp_read_file(&raw_io, esp_base, rel_path, scratch) {
            if let Some(mut ddev) =
                PartitionBlockDevice::from_ctx_part(ctx, slot.start_lba, slot.sector_count)
            {
                ensure_parent_dirs_for_file(
                    &mut ddev,
                    st.volumes[target_vol_idx].vfs.as_mut(),
                    dst_path,
                );
                if let (Some(ref mut dvfs), Some(ref mut ddb)) = (
                    st.volumes[target_vol_idx].vfs.as_mut(),
                    st.volumes[target_vol_idx].db.as_mut(),
                ) {
                    if dvfs.write_file(&mut ddev, dst_path, &scratch[..n]).is_ok() {
                        sync_alloc_floors(dvfs, ddb);
                        r.bytes_transferred = n as u32;
                        return 0;
                    }
                }
            }
        }
    }

    // If same-volume install is running, check if already present on target volume -> OK
    if let Some(mut ddev) =
        PartitionBlockDevice::from_ctx_part(ctx, slot.start_lba, slot.sector_count)
    {
        if let Some(ref dvfs) = st.volumes[target_vol_idx].vfs {
            if let Ok((n, _tot)) = dvfs.read_file_chunk(&ddev, dst_path, 0, scratch) {
                if n > 0 {
                    r.bytes_transferred = n as u32;
                    return 0;
                }
            }
        }
        let _ = ddev.flush_epoch();
    }

    ERR_NOT_FOUND
}

fn ensure_parent_dirs_for_file(
    dev: &mut PartitionBlockDevice,
    vfs_opt: Option<&mut CowVfs>,
    abs_path: &[u8],
) {
    let Some(vfs) = vfs_opt else {
        return;
    };
    let mut i = 1usize;
    while i < abs_path.len() {
        if abs_path[i] == b'/' {
            let _ = vfs.create_dir(dev, &abs_path[..i]);
        }
        i += 1;
    }
}

fn log_msg(ctx: &DriverContext, msg: &[u8]) {
    if ctx.console_cap.is_valid() {
        let _ = sys_console_write(ctx.console_cap.handle, msg);
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if !is_valid_user_ptr(ctx) {
        return ERR_INVALID_ARG;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return ERR_BAD_MAGIC;
    }

    d.driver_rev = DRIVER_REV;
    d.driver_name = [0u8; 32];
    let n = DRIVER_LABEL.len().min(32);
    d.driver_name[..n].copy_from_slice(&DRIVER_LABEL[..n]);

    if d.nvme_cap.is_valid() && d.block_ops.total_sectors > 0 {
        if d.block_ops.read_sector.is_none() {
            d.block_ops.read_sector = Some(abanto_block_read_sector);
            d.block_ops.write_sector = Some(abanto_block_write_sector);
            d.block_ops.flush_epoch = Some(abanto_block_flush_epoch);
        }
        if !is_valid_user_ptr(d.block_ops.ctx_ptr as *const DriverContext) {
            d.block_ops.ctx_ptr = ctx as *mut u8;
        }
    }

    d.vfs_dispatch = Some(vfs_dispatch);
    d.fs_state_ptr = FS_STATE.0.get() as u64;
    d.status_flags = 0x1;

    let st_ptr = FS_STATE.0.get();
    if !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let mount_rc = mount_all_volumes(ctx as *const DriverContext, st_ptr);
    if mount_rc == 0 {
        d.status_flags |= 0x2;
        if cfg!(feature = "v2") {
            log_msg(
                d,
                b"[ADM:abantofs] v25 multi-volume GPT + ABANTO-AFS24 mounted (abanto://, C://..F://).\n",
            );
        } else {
            log_msg(
                d,
                b"[ADM:abantofs] v30 PQC + v24 AFS-ULTIMA multi-volume GPT mounted (abanto://, C://..F://, 1GB+).\n",
            );
        }
    } else {
        log_msg(
            d,
            b"[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.\n",
        );
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    if !is_valid_user_ptr(ctx) {
        return ERR_INVALID_ARG;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return ERR_BAD_MAGIC;
    }
    if let Some(mut dev) = PartitionBlockDevice::from_ctx_default(ctx as *const DriverContext) {
        let _ = dev.flush_epoch();
    }
    let st_ptr = FS_STATE.0.get();
    if !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let st = unsafe { &mut *st_ptr };
    st.reset_in_place();
    unsafe {
        (*core::ptr::addr_of_mut!(STREAM_WRITE_BSS)).active = false;
        (*core::ptr::addr_of_mut!(V30_DRIVER_BSS)).superblock.magic = 0;
    }
    d.vfs_dispatch = None;
    d.status_flags = 0;
    log_msg(d, b"[ADM:abantofs] flushed all volumes & unmounted cleanly for hot-swap.\n");
    0
}

#[no_mangle]
#[link_section = ".text.vfs_dispatch"]
pub extern "C" fn vfs_dispatch(ctx: *mut DriverContext, req: *mut VfsOpRequest) -> i64 {
    if !is_valid_user_ptr(ctx) || !is_valid_user_ptr(req) {
        return ERR_INVALID_ARG;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return ERR_BAD_MAGIC;
    }
    let r = unsafe { &mut *req };
    if d.nvme_cap.is_valid()
        && d.block_ops.total_sectors > 0
        && !is_valid_user_ptr(d.block_ops.ctx_ptr as *const DriverContext)
    {
        d.block_ops.ctx_ptr = ctx as *mut u8;
    }
    let st_ptr = FS_STATE.0.get();
    if !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let st = unsafe { &mut *st_ptr };

    let op = match r.op {
        1 => VfsOpKind::Mount,
        2 => VfsOpKind::Unmount,
        3 => VfsOpKind::Status,
        4 => VfsOpKind::Ls,
        5 => VfsOpKind::Mkdir,
        6 => VfsOpKind::Write,
        7 => VfsOpKind::Cat,
        8 => VfsOpKind::Rm,
        9 => VfsOpKind::Snapshot,
        10 => VfsOpKind::Rollback,
        11 => VfsOpKind::Scrub,
        12 => VfsOpKind::DbPut,
        13 => VfsOpKind::DbQuery,
        14 => VfsOpKind::Gc,
        15 => VfsOpKind::ListSnaps,
        16 => VfsOpKind::Format,
        17 => VfsOpKind::VerifyDisk,
        _ => {
            r.status_code = ERR_UNSUPPORTED_OP as i32;
            return ERR_UNSUPPORTED_OP;
        }
    };

    let data_cap = (r.data_cap as usize).min(ADM_VFS_DATA_MAX);
    let data_buf: &mut [u8] = if data_cap > 0 {
        unsafe { core::slice::from_raw_parts_mut(ADM_VFS_DATA_VA as *mut u8, data_cap) }
    } else {
        &mut []
    };

    if matches!(op, VfsOpKind::Status) {
        if (r.flags & VFS_FLAG_SETUP_SUBOP) != 0 {
            let rc = handle_setup_subop(ctx as *const DriverContext, st_ptr, r, data_buf);
            r.status_code = rc as i32;
            return rc;
        }
        fill_status(st, r);
        r.status_code = 0;
        return 0;
    }

    if matches!(op, VfsOpKind::Format) {
        let arg_copy = r.arg;
        let arg_len = (r.arg_len as usize).min(64);
        let (rc, written) =
            format_afs24_by_arg(ctx as *const DriverContext, st_ptr, &arg_copy[..arg_len], data_buf);
        r.bytes_transferred = written as u32;
        fill_status(st, r);
        r.status_code = rc as i32;
        return rc;
    }

    if matches!(op, VfsOpKind::VerifyDisk) {
        let dev = match PartitionBlockDevice::from_ctx_default(ctx as *const DriverContext) {
            Some(dev) => dev,
            None => {
                let mut w = ByteWriter::new(data_buf);
                w.push_bytes(AFS_ONLY_REQUIRED_ERR_MSG.as_bytes());
                w.push_bytes(b"\n");
                r.bytes_transferred = w.len() as u32;
                fill_status(st, r);
                r.status_code = ERR_NO_DISK as i32;
                return ERR_NO_DISK;
            }
        };
        let mut w = ByteWriter::new(data_buf);
        match verify_afs24_strict(&dev) {
            Ok((sb_cnt, desc_cnt)) => {
                w.push_bytes(b"[AFS-VERIFY] OK: 0xAF240001 SB ");
                w.push_u64_dec(sb_cnt as u64);
                w.push_bytes(b"/3 | 2426 CE Desc ");
                w.push_u64_dec(desc_cnt as u64);
                w.push_bytes(b"/3 | root=abanto://\n");
                r.bytes_transferred = w.len() as u32;
                fill_status(st, r);
                r.status_code = 0;
                return 0;
            }
            Err(msg) => {
                if let Some(foreign) = detect_foreign_fs(&dev) {
                    w.push_bytes(b"[AFS-VERIFY] Detected unsupported filesystem: ");
                    w.push_bytes(foreign);
                    w.push_bytes(b"\n");
                }
                w.push_bytes(msg);
                w.push_bytes(b"\n");
                r.bytes_transferred = w.len() as u32;
                fill_status(st, r);
                r.status_code = ERR_NO_DISK as i32;
                return ERR_NO_DISK;
            }
        }
    }

    if matches!(op, VfsOpKind::Mount) {
        let rc = mount_all_volumes(ctx as *const DriverContext, st_ptr);
        fill_status(st, r);
        r.status_code = rc as i32;
        return rc;
    }

    if matches!(op, VfsOpKind::Unmount) {
        let mut vi = 0usize;
        while vi < MAX_MOUNTED_VOLS {
            if st.volumes[vi].mounted {
                if let Some(mut dev) = PartitionBlockDevice::from_ctx_part(
                    ctx as *const DriverContext,
                    st.volumes[vi].part_base_lba,
                    st.volumes[vi].part_sectors,
                ) {
                    let _ = dev.flush_epoch();
                }
                st.volumes[vi].mounted = false;
            }
            vi += 1;
        }
        fill_status(st, r);
        r.status_code = 0;
        return 0;
    }

    if r.uri_scheme != URI_SCHEME_ABANTO && r.uri_scheme != URI_SCHEME_USB0 {
        r.status_code = ERR_INVALID_URI_SCHEME as i32;
        return ERR_INVALID_URI_SCHEME;
    }

    if r.uri_scheme == URI_SCHEME_USB0 {
        r.status_code = ERR_USB_NOT_ATTACHED as i32;
        return ERR_USB_NOT_ATTACHED;
    }

    if find_target_vol_index(st).is_none() {
        let rc = mount_all_volumes(ctx as *const DriverContext, st_ptr);
        if rc != 0 {
            fill_status(st, r);
            r.status_code = rc as i32;
            return rc;
        }
    }

    let mut abs_path_buf = [0u8; 64];
    let (parsed_scheme, abs_path): (AbantoUriScheme, &[u8]) =
        if matches!(op, VfsOpKind::DbPut | VfsOpKind::DbQuery) {
            (AbantoUriScheme::Abanto, b"/")
        } else {
            match AbantoUri::parse(r.path_bytes()) {
                Ok(parsed) => {
                    if parsed.scheme == AbantoUriScheme::Usb0 {
                        r.status_code = ERR_USB_NOT_ATTACHED as i32;
                        return ERR_USB_NOT_ATTACHED;
                    }
                    let sch = parsed.scheme;
                    let p = parsed.to_vfs_abs_path(&mut abs_path_buf);
                    (sch, p)
                }
                Err(_) => {
                    r.status_code = ERR_INVALID_URI_SCHEME as i32;
                    return ERR_INVALID_URI_SCHEME;
                }
            }
        };

    let Some(vol_idx) = find_vol_index_for_scheme(st, parsed_scheme) else {
        fill_status(st, r);
        r.status_code = ERR_NO_DISK as i32;
        return ERR_NO_DISK;
    };

    let vol = &mut st.volumes[vol_idx];
    let mut dev = match PartitionBlockDevice::from_ctx_part(
        ctx as *const DriverContext,
        vol.part_base_lba,
        vol.part_sectors,
    ) {
        Some(dev) => dev,
        None => {
            r.status_code = ERR_NO_DISK as i32;
            return ERR_NO_DISK;
        }
    };

    let rc: i64 = match op {
        VfsOpKind::Ls => {
            let Some(ref vfs) = vol.vfs else {
                r.status_code = ERR_NO_DISK as i32;
                return ERR_NO_DISK;
            };
            let mut w = ByteWriter::new(data_buf);
            let mut uri_fmt = [0u8; 96];
            let scheme_id = parsed_scheme.wire_scheme_id();
            let res = vfs.for_each_inode(&dev, |node| {
                let p = node.path_bytes();
                let show = abs_path == b"/"
                    || p == abs_path
                    || (p.len() > abs_path.len()
                        && &p[..abs_path.len()] == abs_path
                        && p[abs_path.len()] == b'/');
                if show {
                    let kind_tag: &[u8] = match node.kind {
                        InodeKind::Dir => b"[DIR]  ",
                        InodeKind::File => b"[FILE] ",
                        InodeKind::Empty => return,
                    };
                    w.push_bytes(kind_tag);
                    let display = format_abanto_uri(scheme_id, p, &mut uri_fmt);
                    w.push_bytes(display);
                    if node.kind == InodeKind::File {
                        w.push_bytes(b"  (");
                        w.push_u64_dec(node.total_size());
                        w.push_bytes(b" B)");
                    }
                    w.push_bytes(b"\n");
                }
            });
            match res {
                Ok(()) => {
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Mkdir => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            match vfs.create_dir(&mut dev, abs_path) {
                Ok(()) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Write => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let take = (r.data_len as usize).min(data_buf.len());
            if (r.flags & VFS_FLAG_CHUNK_IO) != 0 {
                let offset = u64::from_le_bytes([
                    r.arg[0], r.arg[1], r.arg[2], r.arg[3], r.arg[4], r.arg[5], r.arg[6], r.arg[7],
                ]);
                let total_size = u64::from_le_bytes([
                    r.arg[8], r.arg[9], r.arg[10], r.arg[11], r.arg[12], r.arg[13], r.arg[14],
                    r.arg[15],
                ]);
                let chunk_flags = r.arg[16];
                let is_first = (chunk_flags & VFS_CHUNK_FLAG_FIRST) != 0 || offset == 0;
                let is_final = (chunk_flags & VFS_CHUNK_FLAG_FINAL) != 0;

                let stream = unsafe { &mut *core::ptr::addr_of_mut!(STREAM_WRITE_BSS) };
                if is_first {
                    let start_lba = match vfs.alloc_file_extent(&dev, total_size) {
                        Ok(lba) => lba,
                        Err(e) => return block_err_code(e),
                    };
                    stream.active = true;
                    stream.vol_idx = vol_idx;
                    stream.path = [0u8; 64];
                    let plen = abs_path.len().min(64);
                    stream.path[..plen].copy_from_slice(&abs_path[..plen]);
                    stream.path_len = plen;
                    stream.start_lba = start_lba;
                    stream.total_size = total_size;
                    stream.sha3.reset();
                } else if !stream.active
                    || stream.vol_idx != vol_idx
                    || &stream.path[..stream.path_len] != abs_path
                {
                    return ERR_INVALID_ARG;
                }

                if take > 0 {
                    if let Err(e) =
                        vfs.write_extent_range(&mut dev, stream.start_lba, offset, &data_buf[..take])
                    {
                        return block_err_code(e);
                    }
                    stream.sha3.update(&data_buf[..take]);
                }

                if is_final {
                    let final_sha3 = stream.sha3.finalize();
                    let final_sz = stream.total_size;
                    let start_lba = stream.start_lba;
                    stream.active = false;
                    if let Err(e) =
                        vfs.commit_file_extent(&mut dev, abs_path, start_lba, final_sz, final_sha3)
                    {
                        return block_err_code(e);
                    }
                    sync_alloc_floors(vfs, db);
                }
                r.bytes_transferred = take as u32;
                0
            } else {
                match vfs.write_file(&mut dev, abs_path, &data_buf[..take]) {
                    Ok(_epoch) => {
                        sync_alloc_floors(vfs, db);
                        r.bytes_transferred = take as u32;
                        0
                    }
                    Err(e) => block_err_code(e),
                }
            }
        }
        VfsOpKind::Cat => {
            let Some(ref vfs) = vol.vfs else {
                return ERR_NO_DISK;
            };
            if (r.flags & VFS_FLAG_CHUNK_IO) != 0 {
                let offset = u64::from_le_bytes([
                    r.arg[0], r.arg[1], r.arg[2], r.arg[3], r.arg[4], r.arg[5], r.arg[6], r.arg[7],
                ]);
                let req_len = u64::from_le_bytes([
                    r.arg[8], r.arg[9], r.arg[10], r.arg[11], r.arg[12], r.arg[13], r.arg[14],
                    r.arg[15],
                ]);
                let want = (req_len as usize).min(data_buf.len());
                match vfs.read_file_chunk(&dev, abs_path, offset, &mut data_buf[..want]) {
                    Ok((copied, total_sz)) => {
                        r.arg[8..16].copy_from_slice(&total_sz.to_le_bytes());
                        r.bytes_transferred = copied as u32;
                        0
                    }
                    Err(e) => block_err_code(e),
                }
            } else {
                match vfs.read_file(&dev, abs_path, data_buf) {
                    Ok(n) => {
                        r.bytes_transferred = n as u32;
                        0
                    }
                    Err(e) => block_err_code(e),
                }
            }
        }
        VfsOpKind::Rm => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            match vfs.rm(&mut dev, abs_path) {
                Ok(_epoch) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Snapshot => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let raw_name = if !r.arg_bytes().is_empty() {
                r.arg_bytes()
            } else {
                r.path_bytes()
            };
            let snap_name = if raw_name.is_empty() { b"snap".as_slice() } else { raw_name };
            match vfs.take_snapshot(&mut dev, snap_name) {
                Ok(_ep) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Rollback => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let target_raw = if !r.arg_bytes().is_empty() {
                r.arg_bytes()
            } else {
                r.path_bytes()
            };
            let mut resolved_name = [0u8; 16];
            let mut resolved_len = 0usize;
            if let Some(target_epoch) = parse_u64_dec(target_raw) {
                let _ = vfs.for_each_snapshot(&dev, |snap| {
                    if snap.epoch == target_epoch {
                        let nb = snap.name_bytes();
                        let cp = nb.len().min(16);
                        resolved_name[..cp].copy_from_slice(&nb[..cp]);
                        resolved_len = cp;
                    }
                });
            }
            let target_name = if resolved_len > 0 {
                &resolved_name[..resolved_len]
            } else {
                target_raw
            };
            match vfs.rollback_snapshot(&mut dev, target_name) {
                Ok(_ep) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Scrub => match mount_and_heal_mirrors(&mut dev) {
            Ok((sb, desc, healed)) => {
                vol.sb = Some(sb);
                vol.desc = Some(desc);
                vol.healed_total = vol.healed_total.saturating_add(healed as u32);
                st.healed_total = st.healed_total.saturating_add(healed as u32);
                match CowVfs::mount(&dev, AFS_V24_DATA_START_LBA) {
                    Ok(v) => {
                        let mut w = ByteWriter::new(data_buf);
                        w.push_bytes(b"Scrub OK | healed=");
                        w.push_u64_dec(healed as u64);
                        w.push_bytes(b" | epoch=");
                        w.push_u64_dec(v.epoch());
                        w.push_bytes(b" | merkle=");
                        for &b in &v.merkle_root[..8] {
                            w.push_hex8(b);
                        }
                        w.push_bytes(b"\n");
                        r.bytes_transferred = w.len() as u32;
                        vol.vfs = Some(v);
                        0
                    }
                    Err(e) => block_err_code(e),
                }
            }
            Err(e) => block_err_code(e),
        },
        VfsOpKind::DbPut => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let table = r.path_bytes();
            let key = r.arg_bytes();
            let take = (r.data_len as usize).min(data_buf.len()).min(128);
            match db.put(
                &mut dev,
                ModelRecordKind::RelationalRow,
                table,
                key,
                &data_buf[..take],
                [0, 0, 0, 0],
                1,
            ) {
                Ok((rec_id, ep)) => {
                    sync_alloc_floors(vfs, db);
                    let mut w = ByteWriter::new(data_buf);
                    w.push_bytes(b"DB PUT id=");
                    w.push_u64_dec(rec_id);
                    w.push_bytes(b" epoch=");
                    w.push_u64_dec(ep);
                    w.push_bytes(b"\n");
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::DbQuery => {
            let Some(ref db) = vol.db else {
                return ERR_NO_DISK;
            };
            let filter_table = r.path_bytes();
            let mut w = ByteWriter::new(data_buf);
            let res = db.for_each_record(&dev, |rec| {
                if filter_table.is_empty() || filter_table == b"*" || rec.table_bytes() == filter_table {
                    w.push_bytes(b"[");
                    w.push_bytes(rec.table_bytes());
                    w.push_bytes(b"] ");
                    w.push_bytes(rec.key_bytes());
                    w.push_bytes(b" = ");
                    w.push_bytes(rec.value_bytes());
                    w.push_bytes(b"\n");
                }
            });
            match res {
                Ok(()) => {
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Gc => {
            let (Some(ref mut vfs), Some(ref mut db)) = (vol.vfs.as_mut(), vol.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            match vfs.gc(&mut dev) {
                Ok((live, bytes)) => {
                    sync_alloc_floors(vfs, db);
                    let mut w = ByteWriter::new(data_buf);
                    w.push_bytes(b"GC OK | live_inodes=");
                    w.push_u64_dec(live as u64);
                    w.push_bytes(b" | active_bytes=");
                    w.push_u64_dec(bytes);
                    w.push_bytes(b"\n");
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::ListSnaps => {
            let Some(ref vfs) = vol.vfs else {
                return ERR_NO_DISK;
            };
            let mut w = ByteWriter::new(data_buf);
            let res = vfs.for_each_snapshot(&dev, |snap| {
                w.push_bytes(b"epoch=");
                w.push_u64_dec(snap.epoch);
                w.push_bytes(b" name=");
                w.push_bytes(snap.name_bytes());
                w.push_bytes(b" inodes=");
                w.push_u64_dec(snap.inode_count as u64);
                w.push_bytes(b"\n");
            });
            match res {
                Ok(()) => {
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Mount
        | VfsOpKind::Unmount
        | VfsOpKind::Status
        | VfsOpKind::Format
        | VfsOpKind::VerifyDisk => 0,
    };

    fill_status(st, r);
    r.status_code = rc as i32;
    rc
}
