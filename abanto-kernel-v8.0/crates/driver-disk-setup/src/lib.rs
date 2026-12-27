//! Shared `#![no_std]`, Zero-Heap UEFI GPT Partitioner, IEEE CRC32 Verifier,
//! and FAT32 EFI System Partition (ESP) Formatter / File I/O Engine.
//!
//! Shared between `disk_setup.adm` (`driver-disk-setup`) and `abantofs.adm` (`abantofs-v24`).
//! Zero heap allocation, zero POSIX, zero `alloc`.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_lifecycle::{
    DrivePartitionSlot, PartitionTableSnapshot, DEFAULT_GPT_ESP_BASE_LBA,
    DEFAULT_GPT_ESP_SECTORS, FS_KIND_AFS24, FS_KIND_FAT32_ESP, FS_KIND_NONE, FS_KIND_RAW,
    GPT_MAX_SLOTS, GPT_SNAPSHOT_MAGIC, VFS_CHUNK_FLAG_FINAL, VFS_CHUNK_FLAG_FIRST,
};

pub const SECTOR_SIZE: usize = 512;
pub const GPT_SIGNATURE: u64 = 0x5452_4150_2049_4645; // "EFI PART"
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;
pub const GPT_HEADER_SIZE: u32 = 92;
pub const GPT_NUM_ENTRIES: u32 = 128;
pub const GPT_ENTRY_SIZE: u32 = 128;
pub const GPT_ENTRY_SECTORS: u64 = 32; // 128 * 128 / 512

pub const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
pub const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
pub const AFS_V30_MAGIC: u64 = 0x3033_5346_414E_4241; // "ABANAFS3" / v30

/// UEFI EFI System Partition Type GUID: C12A7328-F81F-11D2-BA4B-00A0C93EC93B (mixed-endian).
pub const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
    0x3B,
];

/// AbantoFS Partition Type GUID: A8B08000-24AF-4E53-91A4-4142414E544F (mixed-endian).
pub const ABANTO_AFS_TYPE_GUID: [u8; 16] = [
    0x00, 0x80, 0xB0, 0xA8, 0xAF, 0x24, 0x53, 0x4E, 0x91, 0xA4, 0x41, 0x42, 0x41, 0x4E, 0x54,
    0x4F,
];

/// Default Disk GUID used when creating a fresh GPT layout.
pub const DEFAULT_DISK_GUID: [u8; 16] = [
    0xA8, 0xB0, 0x08, 0x00, 0xD1, 0x5C, 0x40, 0x80, 0x8A, 0xB0, 0x41, 0x42, 0x41, 0x4E, 0x54,
    0x4F,
];

/// Abstract raw physical disk LBA trait (LBA 0 = Protective MBR).
pub trait RawBlockIo {
    fn total_sectors(&self) -> u64;
    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), ()>;
    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), ()>;
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`).
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

#[inline]
pub fn crc32_ieee_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= byte as u32;
        let mut b = 0;
        while b < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            b += 1;
        }
    }
    crc
}

/// Generates a deterministic RFC-4122 v4 mixed-endian UEFI partition GUID.
pub fn make_part_guid(slot_1based: u32, start_lba: u64, sectors: u64) -> [u8; 16] {
    let mut mix = 0xA8B0_8024_91A4_4E53u64
        ^ start_lba.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ sectors.rotate_left(19)
        ^ ((slot_1based as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    mix ^= mix >> 30;
    mix = mix.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mix ^= mix >> 27;
    let mix2 = mix.wrapping_mul(0x94D0_49BB_1331_11EB) ^ ((slot_1based as u64) << 40);

    let mut guid = [0u8; 16];
    guid[0..8].copy_from_slice(&mix.to_le_bytes());
    guid[8..16].copy_from_slice(&mix2.to_le_bytes());
    // Force RFC4122 version 4 & variant bits (preserving UEFI mixed-endian byte layout)
    guid[7] = (guid[7] & 0x0F) | 0x40;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

/// Formats a 16-byte UEFI mixed-endian GUID into lowercase ASCII `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
pub fn format_guid_ascii(guid: &[u8; 16], out: &mut [u8; 36]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    const BYTE_ORDER: [usize; 16] = [
        3, 2, 1, 0, // Data1 (u32 LE)
        5, 4, // Data2 (u16 LE)
        7, 6, // Data3 (u16 LE)
        8, 9, // Data4[0..2]
        10, 11, 12, 13, 14, 15, // Data4[2..8]
    ];
    let mut o = 0usize;
    let mut i = 0usize;
    while i < 16 {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out[o] = b'-';
            o += 1;
        }
        let b = guid[BYTE_ORDER[i]];
        out[o] = HEX[(b >> 4) as usize];
        out[o + 1] = HEX[(b & 0x0F) as usize];
        o += 2;
        i += 1;
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

/// Parses `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` into 16-byte UEFI mixed-endian GUID.
pub fn parse_guid_ascii(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() < 36 {
        return None;
    }
    const BYTE_ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut out = [0u8; 16];
    let mut p = 0usize;
    let mut i = 0usize;
    while i < 16 {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            if s[p] != b'-' {
                return None;
            }
            p += 1;
        }
        let hi = hex_val(s[p])?;
        let lo = hex_val(s[p + 1])?;
        out[BYTE_ORDER[i]] = (hi << 4) | lo;
        p += 2;
        i += 1;
    }
    Some(out)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BootCfg {
    pub has_guid: bool,
    pub target_guid: [u8; 16],
    pub target_part: u8,
    pub target_lba: u64,
}

impl BootCfg {
    pub const EMPTY: Self = Self {
        has_guid: false,
        target_guid: [0; 16],
        target_part: 0,
        target_lba: 0,
    };

    pub fn format_text(&self, out: &mut [u8; 256]) -> usize {
        let mut pos = 0usize;
        let mut push = |s: &[u8], out: &mut [u8], pos: &mut usize| {
            let take = s.len().min(out.len().saturating_sub(*pos));
            out[*pos..*pos + take].copy_from_slice(&s[..take]);
            *pos += take;
        };
        push(b"# ABANTO-OS Boot & Root Volume Configuration\nVERSION=1\nTARGET_GUID=", out, &mut pos);
        if self.has_guid {
            let mut gbuf = [0u8; 36];
            format_guid_ascii(&self.target_guid, &mut gbuf);
            push(&gbuf, out, &mut pos);
        } else {
            push(b"00000000-0000-0000-0000-000000000000", out, &mut pos);
        }
        push(b"\nTARGET_PART=", out, &mut pos);
        push_u64_into(self.target_part as u64, out, &mut pos);
        push(b"\nTARGET_LBA=", out, &mut pos);
        push_u64_into(self.target_lba, out, &mut pos);
        push(b"\n", out, &mut pos);
        pos
    }

    pub fn parse_text(raw: &[u8]) -> Option<Self> {
        let mut cfg = Self::EMPTY;
        let mut pos = 0usize;
        while pos < raw.len() {
            let line_start = pos;
            while pos < raw.len() && raw[pos] != b'\n' && raw[pos] != b'\r' {
                pos += 1;
            }
            let line = trim_ascii(&raw[line_start..pos]);
            while pos < raw.len() && (raw[pos] == b'\n' || raw[pos] == b'\r') {
                pos += 1;
            }
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            if line.starts_with(b"TARGET_GUID=") {
                if let Some(g) = parse_guid_ascii(trim_ascii(&line[12..])) {
                    if g != [0u8; 16] {
                        cfg.target_guid = g;
                        cfg.has_guid = true;
                    }
                }
            } else if line.starts_with(b"TARGET_PART=") {
                if let Some(v) = parse_u64_ascii(trim_ascii(&line[12..])) {
                    cfg.target_part = v as u8;
                }
            } else if line.starts_with(b"TARGET_LBA=") {
                if let Some(v) = parse_u64_ascii(trim_ascii(&line[11..])) {
                    cfg.target_lba = v;
                }
            }
        }
        if cfg.has_guid || cfg.target_lba != 0 {
            Some(cfg)
        } else {
            None
        }
    }
}

fn push_u64_into(mut v: u64, out: &mut [u8], pos: &mut usize) {
    let mut tmp = [0u8; 20];
    if v == 0 {
        if *pos < out.len() {
            out[*pos] = b'0';
            *pos += 1;
        }
        return;
    }
    let mut i = tmp.len();
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let slice = &tmp[i..];
    let take = slice.len().min(out.len().saturating_sub(*pos));
    out[*pos..*pos + take].copy_from_slice(&slice[..take]);
    *pos += take;
}

#[inline]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
fn pack_utf16_name(ascii: &[u8], out72: &mut [u8]) {
    out72[..72].fill(0);
    let max_chars = ascii.len().min(35);
    let mut i = 0usize;
    while i < max_chars {
        let ch = ascii[i] as u16;
        out72[i * 2..i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        i += 1;
    }
}

#[inline]
fn unpack_utf16_name(src72: &[u8], out: &mut [u8; 32]) {
    out.fill(0);
    let mut i = 0usize;
    while i < 32 {
        let ch = u16::from_le_bytes([src72[i * 2], src72[i * 2 + 1]]);
        if ch == 0 {
            break;
        }
        out[i] = if (0x20..=0x7E).contains(&ch) {
            ch as u8
        } else {
            b'?'
        };
        i += 1;
    }
}

#[derive(Copy, Clone)]
struct GptHeader {
    my_lba: u64,
    alt_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    part_entry_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_crc32: u32,
    header_crc32_ok: bool,
}

impl GptHeader {
    fn parse(sec: &[u8; 512]) -> Option<Self> {
        if read_u64_le(sec, 0) != GPT_SIGNATURE {
            return None;
        }
        let hdr_sz = read_u32_le(sec, 12);
        if hdr_sz < 92 || hdr_sz as usize > 512 {
            return None;
        }
        let stored_crc = read_u32_le(sec, 16);
        let mut copy = [0u8; 512];
        copy[..hdr_sz as usize].copy_from_slice(&sec[..hdr_sz as usize]);
        copy[16..20].fill(0);
        let computed = crc32_ieee(&copy[..hdr_sz as usize]);
        let mut disk_guid = [0u8; 16];
        disk_guid.copy_from_slice(&sec[56..72]);
        Some(Self {
            my_lba: read_u64_le(sec, 24),
            alt_lba: read_u64_le(sec, 32),
            first_usable_lba: read_u64_le(sec, 40),
            last_usable_lba: read_u64_le(sec, 48),
            disk_guid,
            part_entry_lba: read_u64_le(sec, 72),
            num_entries: read_u32_le(sec, 80),
            entry_size: read_u32_le(sec, 84),
            entries_crc32: read_u32_le(sec, 88),
            header_crc32_ok: computed == stored_crc,
        })
    }

    fn write_sector_bytes(
        my_lba: u64,
        alt_lba: u64,
        first_usable_lba: u64,
        last_usable_lba: u64,
        disk_guid: &[u8; 16],
        part_entry_lba: u64,
        entries_crc32: u32,
    ) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());
        hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
        hdr[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());
        hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
        hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
        hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        hdr[56..72].copy_from_slice(disk_guid);
        hdr[72..80].copy_from_slice(&part_entry_lba.to_le_bytes());
        hdr[80..84].copy_from_slice(&GPT_NUM_ENTRIES.to_le_bytes());
        hdr[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
        hdr[88..92].copy_from_slice(&entries_crc32.to_le_bytes());
        let h_crc = crc32_ieee(&hdr[0..92]);
        hdr[16..20].copy_from_slice(&h_crc.to_le_bytes());
        hdr
    }
}

/// Probes whether a partition `[start_lba .. start_lba + sectors)` holds FAT32 ESP or ABANTO-AFS24.
pub fn probe_partition_fs<I: RawBlockIo>(
    io: &I,
    type_guid: &[u8; 16],
    start_lba: u64,
    sectors: u64,
) -> u8 {
    let mut sec = [0u8; 512];
    if sectors == 0 || io.read_sector(start_lba, &mut sec).is_err() {
        return FS_KIND_RAW;
    }
    if *type_guid == ESP_TYPE_GUID
        || (sec[510] == 0x55 && sec[511] == 0xAA && (&sec[82..87] == b"FAT32" || &sec[54..57] == b"FAT"))
    {
        return FS_KIND_FAT32_ESP;
    }
    let magic32 = read_u32_le(&sec, 0);
    let magic64 = read_u64_le(&sec, 0);
    if magic32 == AFS_V24_MAGIC_SUPERBLOCK || magic64 == AFS_V30_MAGIC {
        return FS_KIND_AFS24;
    }
    if sectors > 32_767 && io.read_sector(start_lba + 32_000, &mut sec).is_ok() {
        if read_u32_le(&sec, 0) == AFS_V24_MAGIC_ULTIMA {
            return FS_KIND_AFS24;
        }
    }
    FS_KIND_RAW
}

/// Computes largest aligned contiguous free gap (`align = 2048` sectors = 1 MiB) inside `[first..=last]`.
fn compute_largest_free_gap(
    slots: &[DrivePartitionSlot; GPT_MAX_SLOTS],
    first_usable: u64,
    last_usable: u64,
) -> (u64, u64) {
    if last_usable <= first_usable {
        return (0, 0);
    }
    let align_up = |x: u64| -> u64 { ((x + 2047) / 2048) * 2048 };

    // Sort active partition ranges by start_lba (max 8 entries -> insertion sort, zero heap).
    let mut ranges = [(0u64, 0u64); GPT_MAX_SLOTS];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < GPT_MAX_SLOTS {
        if slots[i].present != 0 && slots[i].sector_count > 0 {
            let s = slots[i].start_lba;
            let e = s.saturating_add(slots[i].sector_count).saturating_sub(1);
            ranges[count] = (s, e);
            count += 1;
        }
        i += 1;
    }
    let mut a = 0usize;
    while a < count {
        let mut b = a + 1;
        while b < count {
            if ranges[b].0 < ranges[a].0 {
                ranges.swap(a, b);
            }
            b += 1;
        }
        a += 1;
    }

    let mut cursor = align_up(first_usable.max(2048));
    let mut best_start = 0u64;
    let mut best_sectors = 0u64;

    let mut r = 0usize;
    while r < count {
        let (p_start, p_end) = ranges[r];
        if p_start > cursor {
            let gap_end = p_start.saturating_sub(1).min(last_usable);
            if gap_end >= cursor {
                let raw_secs = gap_end - cursor + 1;
                let aligned_secs = (raw_secs / 2048) * 2048;
                if aligned_secs > best_sectors {
                    best_sectors = aligned_secs;
                    best_start = cursor;
                }
            }
        }
        let next_c = align_up(p_end.saturating_add(1));
        if next_c > cursor {
            cursor = next_c;
        }
        r += 1;
    }
    if cursor <= last_usable {
        let raw_secs = last_usable - cursor + 1;
        let aligned_secs = (raw_secs / 2048) * 2048;
        if aligned_secs > best_sectors {
            best_sectors = aligned_secs;
            best_start = cursor;
        }
    }
    (best_start, best_sectors)
}

/// Reads GPT Primary Header + Entries (and verifies Backup GPT + ESP + ABANTO.CFG) into a `PartitionTableSnapshot`.
pub fn scan_gpt_snapshot<I: RawBlockIo>(io: &I) -> PartitionTableSnapshot {
    let mut snap = PartitionTableSnapshot::EMPTY;
    let total = io.total_sectors();
    snap.disk_total_sectors = total;
    snap.disk_size_mib = total / 2048;

    if total < 2048 {
        return snap;
    }

    let mut sec = [0u8; 512];
    if io.read_sector(1, &mut sec).is_err() {
        return snap;
    }
    let Some(hdr) = GptHeader::parse(&sec) else {
        return snap;
    };

    snap.header_crc32_ok = if hdr.header_crc32_ok { 1 } else { 0 };
    snap.first_usable_lba = hdr.first_usable_lba;
    snap.last_usable_lba = hdr.last_usable_lba;
    snap.disk_guid = hdr.disk_guid;

    let entry_lba = hdr.part_entry_lba;
    let num_entries = hdr.num_entries.min(GPT_NUM_ENTRIES) as usize;
    let entry_size = hdr.entry_size.max(128) as usize;
    let mut entries_crc = 0xFFFF_FFFFu32;
    let entry_sectors = ((num_entries * entry_size) + 511) / 512;

    let mut active_count = 0u16;
    let mut s_idx = 0usize;
    while s_idx < entry_sectors {
        let mut esec = [0u8; 512];
        if io.read_sector(entry_lba + s_idx as u64, &mut esec).is_err() {
            return snap;
        }
        entries_crc = crc32_ieee_update(entries_crc, &esec);

        let entries_here = 512 / entry_size;
        let mut e_off = 0usize;
        while e_off < entries_here {
            let abs_slot = s_idx * entries_here + e_off;
            if abs_slot >= GPT_MAX_SLOTS {
                break;
            }
            let raw = &esec[e_off * entry_size..(e_off + 1) * entry_size];
            let mut type_guid = [0u8; 16];
            type_guid.copy_from_slice(&raw[0..16]);
            if type_guid != [0u8; 16] {
                let first_lba = read_u64_le(raw, 32);
                let last_lba = read_u64_le(raw, 40);
                let sec_cnt = last_lba.saturating_sub(first_lba).saturating_add(1);
                let mut part_guid = [0u8; 16];
                part_guid.copy_from_slice(&raw[16..32]);
                let mut label = [0u8; 32];
                unpack_utf16_name(&raw[56..128], &mut label);

                let fs_kind = probe_partition_fs(io, &type_guid, first_lba, sec_cnt);
                let is_esp = if type_guid == ESP_TYPE_GUID || (abs_slot == 0 && fs_kind == FS_KIND_FAT32_ESP) {
                    1
                } else {
                    0
                };
                if is_esp != 0 && fs_kind == FS_KIND_FAT32_ESP {
                    snap.esp_ready = 1;
                }

                let mut slot = DrivePartitionSlot::EMPTY;
                slot.slot_index = abs_slot as u8;
                slot.present = 1;
                slot.fs_kind = fs_kind;
                slot.is_esp = is_esp;
                slot.start_lba = first_lba;
                slot.sector_count = sec_cnt;
                slot.size_mib = sec_cnt / 2048;
                slot.type_guid = type_guid;
                slot.part_guid = part_guid;
                slot.label = label;
                snap.slots[abs_slot] = slot;
                active_count += 1;
            }
            e_off += 1;
        }
        s_idx += 1;
    }

    entries_crc ^= 0xFFFF_FFFF;
    snap.entries_crc32_ok = if entries_crc == hdr.entries_crc32 { 1 } else { 0 };
    snap.slot_count = active_count;

    // Verify Backup GPT header at alt_lba
    if hdr.alt_lba > hdr.last_usable_lba && hdr.alt_lba < total {
        let mut bsec = [0u8; 512];
        if io.read_sector(hdr.alt_lba, &mut bsec).is_ok() {
            if let Some(bhdr) = GptHeader::parse(&bsec) {
                if bhdr.header_crc32_ok && bhdr.entries_crc32 == entries_crc {
                    snap.backup_gpt_ok = 1;
                }
            }
        }
    }
    snap.gpt_valid = if snap.header_crc32_ok != 0 && snap.entries_crc32_ok != 0 {
        1
    } else {
        0
    };

    // Assign drive letters C:, D:, E:, ... sequentially to non-ESP partitions.
    let mut next_letter = b'C';
    let mut idx = 0usize;
    while idx < GPT_MAX_SLOTS {
        if snap.slots[idx].present != 0 && snap.slots[idx].is_esp == 0 {
            if next_letter <= b'Z' {
                snap.slots[idx].drive_letter = next_letter;
                next_letter += 1;
            }
        }
        idx += 1;
    }

    // Check ABANTO.CFG on ESP to mark active Target OS Partition
    if snap.esp_ready != 0 {
        let esp_slot = &snap.slots[0];
        if esp_slot.present != 0 {
            let mut cfg_buf = [0u8; 512];
            if let Ok(n) = esp_read_file(
                io,
                esp_slot.start_lba,
                b"EFI/BOOT/ABANTO.CFG",
                &mut cfg_buf,
            ) {
                if let Some(cfg) = BootCfg::parse_text(&cfg_buf[..n]) {
                    let mut matched: Option<u8> = None;
                    let mut k = 0usize;
                    while k < GPT_MAX_SLOTS {
                        if snap.slots[k].present != 0 && snap.slots[k].is_esp == 0 {
                            if cfg.has_guid && snap.slots[k].part_guid == cfg.target_guid {
                                matched = Some(k as u8);
                                break;
                            }
                            if matched.is_none()
                                && cfg.target_lba != 0
                                && snap.slots[k].start_lba == cfg.target_lba
                            {
                                matched = Some(k as u8);
                            }
                        }
                        k += 1;
                    }
                    if let Some(m) = matched {
                        snap.target_slot = m;
                        snap.target_part_guid = snap.slots[m as usize].part_guid;
                        snap.boot_target_found = 1;
                        snap.slots[m as usize].is_target_os = 1;
                    }
                }
            }
        }
    }

    // Default fallback target = first AFS24 partition if ABANTO.CFG missing or unmatched
    if snap.target_slot == 0xFF {
        let mut k = 1usize;
        while k < GPT_MAX_SLOTS {
            if snap.slots[k].present != 0 && snap.slots[k].fs_kind == FS_KIND_AFS24 {
                snap.target_slot = k as u8;
                snap.target_part_guid = snap.slots[k].part_guid;
                snap.slots[k].is_target_os = 1;
                break;
            }
            k += 1;
        }
    }

    let (gap_start, gap_secs) =
        compute_largest_free_gap(&snap.slots, hdr.first_usable_lba, hdr.last_usable_lba);
    snap.largest_free_start_lba = gap_start;
    snap.largest_free_sectors = gap_secs;
    snap.largest_free_mib = gap_secs / 2048;
    snap
}

/// Writes Protective MBR (`LBA 0`) + synchronized Primary (`LBA 1..33`) & Backup GPT (`total-33..total-1`)
/// with real IEEE 802.3 CRC32 checksums from an 8-slot partition table.
pub fn write_gpt_tables<I: RawBlockIo>(
    io: &mut I,
    disk_guid: &[u8; 16],
    slots: &[DrivePartitionSlot; GPT_MAX_SLOTS],
) -> Result<(), &'static str> {
    let total = io.total_sectors();
    if total < 2048 + GPT_ENTRY_SECTORS + 64 {
        return Err("Disk too small for GPT");
    }

    // 1. Write Protective MBR (LBA 0)
    let mut mbr = [0u8; 512];
    mbr[446 + 4] = 0xEE; // GPT Protective MBR
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_secs = (total - 1).min(u32::MAX as u64) as u32;
    mbr[446 + 12..446 + 16].copy_from_slice(&mbr_secs.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    io.write_sector(0, &mbr).map_err(|_| "MBR write failed")?;

    // 2. Write all 32 partition entry sectors (128 entries) to Primary (LBA 2..34)
    // and Backup (total - 33 .. total - 1), hashing IEEE CRC32 in one streaming pass.
    let backup_entries_lba = total - 33;
    let backup_hdr_lba = total - 1;
    let first_usable = 34u64;
    let last_usable = total - 34;

    let mut entries_crc = 0xFFFF_FFFFu32;
    let mut sec_idx = 0usize;
    while sec_idx < GPT_ENTRY_SECTORS as usize {
        let mut esec = [0u8; 512];
        let mut e = 0usize;
        while e < 4 {
            let slot_id = sec_idx * 4 + e;
            if slot_id < GPT_MAX_SLOTS && slots[slot_id].present != 0 && slots[slot_id].sector_count > 0 {
                let s = &slots[slot_id];
                let off = e * 128;
                esec[off..off + 16].copy_from_slice(&s.type_guid);
                esec[off + 16..off + 32].copy_from_slice(&s.part_guid);
                esec[off + 32..off + 40].copy_from_slice(&s.start_lba.to_le_bytes());
                let end_lba = s.start_lba + s.sector_count - 1;
                esec[off + 40..off + 48].copy_from_slice(&end_lba.to_le_bytes());
                // UEFI attr bit 0 = system partition for ESP
                let attr: u64 = if s.is_esp != 0 { 1 } else { 0 };
                esec[off + 48..off + 56].copy_from_slice(&attr.to_le_bytes());
                let mut name72 = [0u8; 72];
                pack_utf16_name(s.label_bytes(), &mut name72);
                esec[off + 56..off + 128].copy_from_slice(&name72);
            }
            e += 1;
        }
        entries_crc = crc32_ieee_update(entries_crc, &esec);
        io.write_sector(2 + sec_idx as u64, &esec)
            .map_err(|_| "Primary GPT entries write failed")?;
        io.write_sector(backup_entries_lba + sec_idx as u64, &esec)
            .map_err(|_| "Backup GPT entries write failed")?;
        sec_idx += 1;
    }
    entries_crc ^= 0xFFFF_FFFF;

    // 3. Write Primary GPT Header (LBA 1) & Backup GPT Header (LBA total - 1)
    let pri_hdr = GptHeader::write_sector_bytes(
        1,
        backup_hdr_lba,
        first_usable,
        last_usable,
        disk_guid,
        2,
        entries_crc,
    );
    io.write_sector(1, &pri_hdr)
        .map_err(|_| "Primary GPT header write failed")?;

    let bak_hdr = GptHeader::write_sector_bytes(
        backup_hdr_lba,
        1,
        first_usable,
        last_usable,
        disk_guid,
        backup_entries_lba,
        entries_crc,
    );
    io.write_sector(backup_hdr_lba, &bak_hdr)
        .map_err(|_| "Backup GPT header write failed")?;

    Ok(())
}

/// Initializes a fresh GPT disk with Auto-Default Partition 1 (`64 MiB` FAT32 EFI System Partition).
pub fn init_gpt_with_default_esp<I: RawBlockIo>(
    io: &mut I,
) -> Result<PartitionTableSnapshot, &'static str> {
    let total = io.total_sectors();
    if total < DEFAULT_GPT_ESP_BASE_LBA + DEFAULT_GPT_ESP_SECTORS + 64 {
        return Err("Disk too small for 64 MiB ESP");
    }

    let mut slots = [DrivePartitionSlot::EMPTY; GPT_MAX_SLOTS];
    let mut esp = DrivePartitionSlot::EMPTY;
    esp.slot_index = 0;
    esp.present = 1;
    esp.fs_kind = FS_KIND_FAT32_ESP;
    esp.is_esp = 1;
    esp.start_lba = DEFAULT_GPT_ESP_BASE_LBA;
    esp.sector_count = DEFAULT_GPT_ESP_SECTORS;
    esp.size_mib = DEFAULT_GPT_ESP_SECTORS / 2048;
    esp.type_guid = ESP_TYPE_GUID;
    esp.part_guid = make_part_guid(1, esp.start_lba, esp.sector_count);
    let lbl = b"ABANTO-ESP";
    esp.label[..lbl.len()].copy_from_slice(lbl);
    slots[0] = esp;

    write_gpt_tables(io, &DEFAULT_DISK_GUID, &slots)?;
    format_fat32_esp(io, esp.start_lba, esp.sector_count)?;
    Ok(scan_gpt_snapshot(io))
}

/// Ensures Partition 1 (`64 MiB` FAT32 ESP) exists on a valid GPT disk without wiping existing OS partitions.
pub fn ensure_gpt_and_esp<I: RawBlockIo>(io: &mut I) -> Result<PartitionTableSnapshot, &'static str> {
    let snap = scan_gpt_snapshot(io);
    if snap.gpt_valid == 0 {
        return init_gpt_with_default_esp(io);
    }
    if snap.slots[0].present != 0 && snap.slots[0].is_esp != 0 {
        if snap.slots[0].fs_kind != FS_KIND_FAT32_ESP {
            format_fat32_esp(io, snap.slots[0].start_lba, snap.slots[0].sector_count)?;
            return Ok(scan_gpt_snapshot(io));
        }
        return Ok(snap);
    }
    // Slot 0 free: place ESP if first_usable..2048+ESP fits cleanly before next partition
    let esp_start = DEFAULT_GPT_ESP_BASE_LBA;
    let esp_secs = DEFAULT_GPT_ESP_SECTORS;
    let esp_end = esp_start + esp_secs - 1;
    let mut conflict = false;
    let mut i = 1usize;
    while i < GPT_MAX_SLOTS {
        if snap.slots[i].present != 0 {
            let s = snap.slots[i].start_lba;
            let e = s + snap.slots[i].sector_count - 1;
            if !(esp_end < s || esp_start > e) {
                conflict = true;
                break;
            }
        }
        i += 1;
    }
    if conflict {
        return Err("No free space at LBA 2048 for 64 MiB ESP");
    }
    let mut slots = snap.slots;
    let mut esp = DrivePartitionSlot::EMPTY;
    esp.slot_index = 0;
    esp.present = 1;
    esp.fs_kind = FS_KIND_FAT32_ESP;
    esp.is_esp = 1;
    esp.start_lba = esp_start;
    esp.sector_count = esp_secs;
    esp.size_mib = esp_secs / 2048;
    esp.type_guid = ESP_TYPE_GUID;
    esp.part_guid = make_part_guid(1, esp_start, esp_secs);
    let lbl = b"ABANTO-ESP";
    esp.label[..lbl.len()].copy_from_slice(lbl);
    slots[0] = esp;
    let disk_guid = if snap.disk_guid == [0u8; 16] {
        DEFAULT_DISK_GUID
    } else {
        snap.disk_guid
    };
    write_gpt_tables(io, &disk_guid, &slots)?;
    format_fat32_esp(io, esp_start, esp_secs)?;
    Ok(scan_gpt_snapshot(io))
}

/// Allocates a new 1 MiB-aligned GPT partition (`size_mib == 0` -> MAX unallocated space).
pub fn create_gpt_partition<I: RawBlockIo>(
    io: &mut I,
    size_mib: u64,
    label: &[u8],
) -> Result<(u8, PartitionTableSnapshot), &'static str> {
    let snap = ensure_gpt_and_esp(io)?;
    if snap.largest_free_sectors < 40_960 {
        // Require at least 20 MiB so AFS24 metadata (32768 sectors) fits cleanly
        return Err("Insufficient unallocated GPT space (need >= 20 MiB)");
    }
    let req_sectors = if size_mib == 0 {
        snap.largest_free_sectors
    } else {
        let s = size_mib.saturating_mul(2048);
        if s < 40_960 {
            return Err("Partition too small (min 20 MiB for AFS24)");
        }
        s.min(snap.largest_free_sectors)
    };

    let mut free_slot: Option<usize> = None;
    let mut k = 1usize;
    while k < GPT_MAX_SLOTS {
        if snap.slots[k].present == 0 {
            free_slot = Some(k);
            break;
        }
        k += 1;
    }
    let slot_idx = free_slot.ok_or("All 8 partition slots in use")?;

    let mut slots = snap.slots;
    let mut part = DrivePartitionSlot::EMPTY;
    part.slot_index = slot_idx as u8;
    part.present = 1;
    part.fs_kind = FS_KIND_RAW;
    part.start_lba = snap.largest_free_start_lba;
    part.sector_count = req_sectors;
    part.size_mib = req_sectors / 2048;
    part.type_guid = ABANTO_AFS_TYPE_GUID;
    part.part_guid = make_part_guid((slot_idx + 1) as u32, part.start_lba, part.sector_count);
    let clean_lbl = if label.is_empty() {
        b"ABANTO-AFS24".as_slice()
    } else {
        label
    };
    let n = clean_lbl.len().min(32);
    part.label[..n].copy_from_slice(&clean_lbl[..n]);
    slots[slot_idx] = part;

    let disk_guid = if snap.disk_guid == [0u8; 16] {
        DEFAULT_DISK_GUID
    } else {
        snap.disk_guid
    };
    write_gpt_tables(io, &disk_guid, &slots)?;
    Ok((slot_idx as u8, scan_gpt_snapshot(io)))
}

/// Deletes GPT partition `slot_idx` (protects slot 0 ESP unless `allow_esp == true`).
pub fn delete_gpt_partition<I: RawBlockIo>(
    io: &mut I,
    slot_idx: u8,
    allow_esp: bool,
) -> Result<PartitionTableSnapshot, &'static str> {
    let idx = slot_idx as usize;
    if idx >= GPT_MAX_SLOTS {
        return Err("Partition slot out of range");
    }
    let snap = scan_gpt_snapshot(io);
    if snap.gpt_valid == 0 {
        return Err("No valid GPT table");
    }
    if snap.slots[idx].present == 0 {
        return Err("Partition slot already empty");
    }
    if (idx == 0 || snap.slots[idx].is_esp != 0) && !allow_esp {
        return Err("Protected 64 MiB FAT32 EFI System Partition");
    }
    let mut slots = snap.slots;
    slots[idx] = DrivePartitionSlot::EMPTY;
    let disk_guid = if snap.disk_guid == [0u8; 16] {
        DEFAULT_DISK_GUID
    } else {
        snap.disk_guid
    };
    write_gpt_tables(io, &disk_guid, &slots)?;
    Ok(scan_gpt_snapshot(io))
}

// ============================================================================
// Pure `#![no_std]` Zero-Heap FAT32 EFI System Partition Engine
// ============================================================================

const FAT32_RESERVED_SECTORS: u32 = 32;
const FAT32_NUM_FATS: u32 = 2;
const FAT32_SECTORS_PER_FAT: u32 = 1024;
const FAT32_SPC: u32 = 8; // 4096 B clusters
const FAT32_EOC: u32 = 0x0FFF_FFF8;

#[derive(Copy, Clone)]
struct Fat32Vol {
    part_base: u64,
    spc: u32,
    reserved: u32,
    num_fats: u32,
    fat_sectors: u32,
    data_start_lba: u64,
    root_cluster: u32,
    total_clusters: u32,
}

impl Fat32Vol {
    fn open<I: RawBlockIo>(io: &I, part_base: u64) -> Result<Self, &'static str> {
        let mut bpb = [0u8; 512];
        io.read_sector(part_base, &mut bpb)
            .map_err(|_| "FAT32 BPB read failed")?;
        if bpb[510] != 0x55 || bpb[511] != 0xAA {
            return Err("Invalid FAT32 boot signature");
        }
        let bps = read_u16_le(&bpb, 11);
        let spc = bpb[13] as u32;
        let reserved = read_u16_le(&bpb, 14) as u32;
        let num_fats = bpb[16] as u32;
        let fat_sectors = read_u32_le(&bpb, 36);
        let total_secs = read_u32_le(&bpb, 32);
        let root_cluster = read_u32_le(&bpb, 44);
        if bps != 512 || spc == 0 || spc > 8 || reserved == 0 || num_fats == 0 || fat_sectors == 0 || root_cluster < 2 {
            return Err("Unsupported FAT32 BPB geometry");
        }
        let data_rel = reserved + num_fats * fat_sectors;
        if total_secs <= data_rel {
            return Err("Invalid FAT32 cluster count");
        }
        let total_clusters = (total_secs - data_rel) / spc;
        Ok(Self {
            part_base,
            spc,
            reserved,
            num_fats,
            fat_sectors,
            data_start_lba: part_base + data_rel as u64,
            root_cluster,
            total_clusters,
        })
    }

    #[inline]
    fn cluster_lba(&self, cluster: u32) -> u64 {
        self.data_start_lba + (cluster.saturating_sub(2) as u64) * (self.spc as u64)
    }

    fn read_cluster<I: RawBlockIo>(&self, io: &I, cluster: u32, out: &mut [u8; 4096]) -> Result<(), &'static str> {
        let lba = self.cluster_lba(cluster);
        let mut s = 0u32;
        while s < self.spc {
            let mut sec = [0u8; 512];
            io.read_sector(lba + s as u64, &mut sec)
                .map_err(|_| "FAT32 cluster read failed")?;
            let off = (s as usize) * 512;
            out[off..off + 512].copy_from_slice(&sec);
            s += 1;
        }
        Ok(())
    }

    fn write_cluster<I: RawBlockIo>(&self, io: &mut I, cluster: u32, buf: &[u8; 4096]) -> Result<(), &'static str> {
        let lba = self.cluster_lba(cluster);
        let mut s = 0u32;
        while s < self.spc {
            let mut sec = [0u8; 512];
            let off = (s as usize) * 512;
            sec.copy_from_slice(&buf[off..off + 512]);
            io.write_sector(lba + s as u64, &sec)
                .map_err(|_| "FAT32 cluster write failed")?;
            s += 1;
        }
        Ok(())
    }

    fn fat_get<I: RawBlockIo>(&self, io: &I, cluster: u32) -> Result<u32, &'static str> {
        let entry_sec = cluster / 128;
        let entry_off = ((cluster % 128) * 4) as usize;
        if entry_sec >= self.fat_sectors {
            return Err("FAT cluster index out of range");
        }
        let mut sec = [0u8; 512];
        io.read_sector(self.part_base + self.reserved as u64 + entry_sec as u64, &mut sec)
            .map_err(|_| "FAT sector read failed")?;
        Ok(read_u32_le(&sec, entry_off) & 0x0FFF_FFFF)
    }

    fn fat_set<I: RawBlockIo>(&self, io: &mut I, cluster: u32, val: u32) -> Result<(), &'static str> {
        let entry_sec = cluster / 128;
        let entry_off = ((cluster % 128) * 4) as usize;
        if entry_sec >= self.fat_sectors {
            return Err("FAT cluster index out of range");
        }
        let mut f = 0u32;
        while f < self.num_fats {
            let lba = self.part_base + (self.reserved + f * self.fat_sectors + entry_sec) as u64;
            let mut sec = [0u8; 512];
            io.read_sector(lba, &mut sec).map_err(|_| "FAT read failed")?;
            let masked = (read_u32_le(&sec, entry_off) & 0xF000_0000) | (val & 0x0FFF_FFFF);
            sec[entry_off..entry_off + 4].copy_from_slice(&masked.to_le_bytes());
            io.write_sector(lba, &sec).map_err(|_| "FAT write failed")?;
            f += 1;
        }
        Ok(())
    }

    fn alloc_cluster<I: RawBlockIo>(&self, io: &mut I) -> Result<u32, &'static str> {
        let max_c = self.total_clusters + 2;
        let mut c = 3u32;
        while c < max_c {
            let entry_sec = c / 128;
            let mut sec = [0u8; 512];
            io.read_sector(self.part_base + self.reserved as u64 + entry_sec as u64, &mut sec)
                .map_err(|_| "FAT scan failed")?;
            let mut idx = c % 128;
            while idx < 128 && c < max_c {
                let val = read_u32_le(&sec, (idx * 4) as usize) & 0x0FFF_FFFF;
                if val == 0 {
                    self.fat_set(io, c, FAT32_EOC)?;
                    return Ok(c);
                }
                idx += 1;
                c += 1;
            }
        }
        Err("ESP FAT32 volume full")
    }

    fn free_chain<I: RawBlockIo>(&self, io: &mut I, start_cluster: u32) -> Result<(), &'static str> {
        let mut cur = start_cluster;
        let mut guard = 0u32;
        while cur >= 2 && cur < 0x0FFF_FFF0 && guard < 131_072 {
            let next = self.fat_get(io, cur)?;
            self.fat_set(io, cur, 0)?;
            cur = next;
            guard += 1;
        }
        Ok(())
    }
}

fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    let mut i = 0usize;
    while i < 11 {
        sum = sum.rotate_right(1).wrapping_add(sfn[i]);
        i += 1;
    }
    sum
}

fn make_sfn(name: &[u8], idx: u8) -> [u8; 11] {
    let mut out = [b' '; 11];
    if name == b"." {
        out[0] = b'.';
        return out;
    }
    if name == b".." {
        out[0] = b'.';
        out[1] = b'.';
        return out;
    }
    let mut dot_pos: Option<usize> = None;
    let mut i = name.len();
    while i > 0 {
        i -= 1;
        if name[i] == b'.' {
            dot_pos = Some(i);
            break;
        }
    }
    let (stem, ext) = match dot_pos {
        Some(p) => (&name[..p], &name[p + 1..]),
        None => (name, &[][..]),
    };
    let mut clean_stem = [0u8; 16];
    let mut clean_len = 0usize;
    for &b in stem {
        let ub = b.to_ascii_uppercase();
        if (ub.is_ascii_alphanumeric() || ub == b'_' || ub == b'-') && clean_len < 16 {
            clean_stem[clean_len] = ub;
            clean_len += 1;
        }
    }
    let mut has_space = false;
    for &b in name {
        if b == b' ' {
            has_space = true;
            break;
        }
    }
    if clean_len <= 8 && ext.len() <= 3 && !has_space {
        let mut k = 0usize;
        while k < clean_len {
            out[k] = clean_stem[k];
            k += 1;
        }
        let mut e = 0usize;
        while e < ext.len().min(3) {
            out[8 + e] = ext[e].to_ascii_uppercase();
            e += 1;
        }
    } else {
        let take = clean_len.min(6);
        let mut k = 0usize;
        while k < take {
            out[k] = clean_stem[k];
            k += 1;
        }
        out[6] = b'~';
        out[7] = b'0' + (idx % 9) + 1;
        let mut e = 0usize;
        while e < ext.len().min(3) {
            out[8 + e] = ext[e].to_ascii_uppercase();
            e += 1;
        }
    }
    out
}

fn sfn_to_name_ascii(sfn: &[u8], out: &mut [u8; 32]) -> usize {
    let mut pos = 0usize;
    let mut stem_end = 8usize;
    while stem_end > 0 && sfn[stem_end - 1] == b' ' {
        stem_end -= 1;
    }
    let mut i = 0usize;
    while i < stem_end && pos < 32 {
        out[pos] = sfn[i];
        pos += 1;
        i += 1;
    }
    let mut ext_end = 11usize;
    while ext_end > 8 && sfn[ext_end - 1] == b' ' {
        ext_end -= 1;
    }
    if ext_end > 8 && pos < 31 {
        out[pos] = b'.';
        pos += 1;
        let mut j = 8usize;
        while j < ext_end && pos < 32 {
            out[pos] = sfn[j];
            pos += 1;
            j += 1;
        }
    }
    pos
}

#[derive(Copy, Clone)]
struct DirLookupHit {
    dir_cluster: u32,
    entry_byte_off: usize,
    is_dir: bool,
    first_cluster: u32,
    file_size: u32,
}

fn fat_find_in_dir<I: RawBlockIo>(
    io: &I,
    vol: &Fat32Vol,
    start_cluster: u32,
    target_name: &[u8],
) -> Result<Option<DirLookupHit>, &'static str> {
    let cluster_bytes = (vol.spc as usize) * 512;
    let mut c = start_cluster;
    let mut guard = 0usize;
    let mut lfn_buf = [0u8; 64];
    let mut lfn_len = 0usize;
    let mut lfn_active = false;

    while c >= 2 && c < 0x0FFF_FFF0 && guard < 1024 {
        let mut cbuf = [0u8; 4096];
        vol.read_cluster(io, c, &mut cbuf)?;
        let mut off = 0usize;
        while off + 32 <= cluster_bytes {
            let ent = &cbuf[off..off + 32];
            if ent[0] == 0x00 {
                return Ok(None);
            }
            if ent[0] == 0xE5 {
                lfn_active = false;
                lfn_len = 0;
                off += 32;
                continue;
            }
            if ent[11] == 0x0F {
                let ord = ent[0];
                let seq = (ord & 0x1F) as usize;
                if (ord & 0x40) != 0 {
                    lfn_buf.fill(0);
                    lfn_len = 0;
                    lfn_active = true;
                }
                if lfn_active && seq >= 1 && seq <= 4 {
                    let base = (seq - 1) * 13;
                    let mut chars = [0u16; 13];
                    let mut k = 0usize;
                    while k < 5 {
                        chars[k] = read_u16_le(ent, 1 + k * 2);
                        k += 1;
                    }
                    k = 0;
                    while k < 6 {
                        chars[5 + k] = read_u16_le(ent, 14 + k * 2);
                        k += 1;
                    }
                    chars[11] = read_u16_le(ent, 28);
                    chars[12] = read_u16_le(ent, 30);
                    let mut j = 0usize;
                    while j < 13 {
                        let ch = chars[j];
                        if ch != 0 && ch != 0xFFFF && base + j < lfn_buf.len() {
                            lfn_buf[base + j] = if ch < 0x80 { ch as u8 } else { b'?' };
                            if base + j + 1 > lfn_len {
                                lfn_len = base + j + 1;
                            }
                        }
                        j += 1;
                    }
                }
                off += 32;
                continue;
            }
            if (ent[11] & 0x08) == 0 {
                let mut sfn_ascii = [0u8; 32];
                let sfn_len = sfn_to_name_ascii(&ent[0..11], &mut sfn_ascii);
                let lfn_matches = lfn_active && lfn_len > 0 && lfn_buf[..lfn_len].eq_ignore_ascii_case(target_name);
                let sfn_matches = sfn_ascii[..sfn_len].eq_ignore_ascii_case(target_name);
                if lfn_matches || sfn_matches {
                    let hi = read_u16_le(ent, 20) as u32;
                    let lo = read_u16_le(ent, 26) as u32;
                    return Ok(Some(DirLookupHit {
                        dir_cluster: c,
                        entry_byte_off: off,
                        is_dir: (ent[11] & 0x10) != 0,
                        first_cluster: (hi << 16) | lo,
                        file_size: read_u32_le(ent, 28),
                    }));
                }
            }
            lfn_active = false;
            lfn_len = 0;
            off += 32;
        }
        c = vol.fat_get(io, c)?;
        guard += 1;
    }
    Ok(None)
}

fn fat_append_entry<I: RawBlockIo>(
    io: &mut I,
    vol: &Fat32Vol,
    dir_cluster: u32,
    name: &[u8],
    is_dir: bool,
    first_cluster: u32,
    file_size: u32,
) -> Result<(u32, usize), &'static str> {
    let lfn_slots = (name.len() + 12) / 13;
    let total_slots = lfn_slots + 1;
    let need_bytes = total_slots * 32;
    let cluster_bytes = (vol.spc as usize) * 512;
    let sfn = make_sfn(name, 1);
    let csum = sfn_checksum(&sfn);

    let mut cur = dir_cluster;
    let mut prev = 0u32;
    let mut guard = 0usize;
    let mut target_cluster = 0u32;
    let mut insert_off = 0usize;

    while cur >= 2 && cur < 0x0FFF_FFF0 && guard < 1024 {
        let mut cbuf = [0u8; 4096];
        vol.read_cluster(io, cur, &mut cbuf)?;
        let mut end_off = 0usize;
        while end_off + 32 <= cluster_bytes {
            if cbuf[end_off] == 0x00 {
                break;
            }
            end_off += 32;
        }
        if end_off + need_bytes <= cluster_bytes {
            target_cluster = cur;
            insert_off = end_off;
            break;
        }
        prev = cur;
        cur = vol.fat_get(io, cur)?;
        guard += 1;
    }

    if target_cluster == 0 {
        let new_c = vol.alloc_cluster(io)?;
        if prev != 0 {
            vol.fat_set(io, prev, new_c)?;
        }
        let empty = [0u8; 4096];
        vol.write_cluster(io, new_c, &empty)?;
        target_cluster = new_c;
        insert_off = 0;
    }

    let mut cbuf = [0u8; 4096];
    vol.read_cluster(io, target_cluster, &mut cbuf)?;
    let mut cursor = insert_off;
    let mut seq = lfn_slots;
    while seq >= 1 {
        let mut lfn = [0u8; 32];
        lfn[0] = if seq == lfn_slots { (seq as u8) | 0x40 } else { seq as u8 };
        lfn[11] = 0x0F;
        lfn[13] = csum;
        let base_idx = (seq - 1) * 13;
        let mut chars = [0xFFFFu16; 13];
        let mut j = 0usize;
        while j < 13 {
            let idx = base_idx + j;
            if idx < name.len() {
                chars[j] = name[idx] as u16;
            } else if idx == name.len() {
                chars[j] = 0x0000;
            }
            j += 1;
        }
        j = 0;
        while j < 5 {
            lfn[1 + j * 2..3 + j * 2].copy_from_slice(&chars[j].to_le_bytes());
            j += 1;
        }
        j = 0;
        while j < 6 {
            lfn[14 + j * 2..16 + j * 2].copy_from_slice(&chars[5 + j].to_le_bytes());
            j += 1;
        }
        lfn[28..30].copy_from_slice(&chars[11].to_le_bytes());
        lfn[30..32].copy_from_slice(&chars[12].to_le_bytes());
        cbuf[cursor..cursor + 32].copy_from_slice(&lfn);
        cursor += 32;
        seq -= 1;
    }

    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(&sfn);
    ent[11] = if is_dir { 0x10 } else { 0x20 };
    ent[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
    ent[26..28].copy_from_slice(&((first_cluster & 0xFFFF) as u16).to_le_bytes());
    let sz = if is_dir { 0 } else { file_size };
    ent[28..32].copy_from_slice(&sz.to_le_bytes());
    cbuf[cursor..cursor + 32].copy_from_slice(&ent);
    vol.write_cluster(io, target_cluster, &cbuf)?;
    Ok((target_cluster, cursor))
}

fn fat_init_dir_dots<I: RawBlockIo>(
    io: &mut I,
    vol: &Fat32Vol,
    dir_cluster: u32,
    parent_cluster: u32,
) -> Result<(), &'static str> {
    let mut cbuf = [0u8; 4096];
    let dot_sfn = make_sfn(b".", 0);
    cbuf[0..11].copy_from_slice(&dot_sfn);
    cbuf[11] = 0x10;
    cbuf[20..22].copy_from_slice(&((dir_cluster >> 16) as u16).to_le_bytes());
    cbuf[26..28].copy_from_slice(&((dir_cluster & 0xFFFF) as u16).to_le_bytes());

    let dotdot_sfn = make_sfn(b"..", 0);
    cbuf[32..43].copy_from_slice(&dotdot_sfn);
    cbuf[43] = 0x10;
    cbuf[52..54].copy_from_slice(&((parent_cluster >> 16) as u16).to_le_bytes());
    cbuf[58..60].copy_from_slice(&((parent_cluster & 0xFFFF) as u16).to_le_bytes());
    vol.write_cluster(io, dir_cluster, &cbuf)
}

/// Formats Partition 1 (`esp_base`, `esp_sectors`) with valid FAT32 BPB, FSInfo, dual FATs,
/// and canonical UEFI directories (`EFI/BOOT`, `boot`, `samples`, `updates`, `system/drivers`, `apps`).
pub fn format_fat32_esp<I: RawBlockIo>(
    io: &mut I,
    esp_base: u64,
    esp_sectors: u64,
) -> Result<(), &'static str> {
    if esp_sectors < 65_600 {
        return Err("ESP smaller than FAT32 minimum");
    }

    // 1. Write BPB Boot Sector (rel 0) + Backup Boot Sector (rel 6)
    let mut bpb = [0u8; 512];
    bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bpb[3..11].copy_from_slice(b"ABANTO80");
    bpb[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    bpb[13] = FAT32_SPC as u8;
    bpb[14..16].copy_from_slice(&(FAT32_RESERVED_SECTORS as u16).to_le_bytes());
    bpb[16] = FAT32_NUM_FATS as u8;
    bpb[21] = 0xF8;
    bpb[24..26].copy_from_slice(&63u16.to_le_bytes());
    bpb[26..28].copy_from_slice(&255u16.to_le_bytes());
    bpb[28..32].copy_from_slice(&(esp_base as u32).to_le_bytes());
    bpb[32..36].copy_from_slice(&(esp_sectors as u32).to_le_bytes());
    bpb[36..40].copy_from_slice(&FAT32_SECTORS_PER_FAT.to_le_bytes());
    bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // Root cluster = 2
    bpb[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo = 1
    bpb[50..52].copy_from_slice(&6u16.to_le_bytes()); // Backup boot = 6
    bpb[64] = 0x80;
    bpb[66] = 0x29;
    bpb[67..71].copy_from_slice(&0xAB80_0001u32.to_le_bytes());
    bpb[71..82].copy_from_slice(b"ABANTO_ESP ");
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;
    io.write_sector(esp_base, &bpb).map_err(|_| "BPB write failed")?;
    io.write_sector(esp_base + 6, &bpb).map_err(|_| "Backup BPB write failed")?;

    // 2. Write FSInfo (rel 1 & rel 7)
    let mut fsi = [0u8; 512];
    fsi[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    fsi[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    fsi[488..492].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    fsi[492..496].copy_from_slice(&3u32.to_le_bytes());
    fsi[510] = 0x55;
    fsi[511] = 0xAA;
    io.write_sector(esp_base + 1, &fsi).map_err(|_| "FSInfo write failed")?;
    io.write_sector(esp_base + 7, &fsi).map_err(|_| "FSInfo backup write failed")?;

    // 3. Zero dual FAT tables (sectors 32..2080)
    let zero = [0u8; 512];
    let fat_total_secs = (FAT32_NUM_FATS * FAT32_SECTORS_PER_FAT) as u64;
    let mut s = 0u64;
    while s < fat_total_secs {
        io.write_sector(esp_base + FAT32_RESERVED_SECTORS as u64 + s, &zero)
            .map_err(|_| "FAT clear failed")?;
        s += 1;
    }

    let vol = Fat32Vol::open(io, esp_base)?;
    vol.fat_set(io, 0, 0x0FFF_FFF8)?;
    vol.fat_set(io, 1, 0x0FFF_FFFF)?;
    vol.fat_set(io, 2, FAT32_EOC)?; // Root directory cluster

    let root_empty = [0u8; 4096];
    vol.write_cluster(io, 2, &root_empty)?;

    // Create default ESP directories: EFI/BOOT, boot, samples, updates, system/drivers, apps
    let efi_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, efi_c, 2)?;
    let _ = fat_append_entry(io, &vol, 2, b"EFI", true, efi_c, 0)?;

    let efi_boot_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, efi_boot_c, efi_c)?;
    let _ = fat_append_entry(io, &vol, efi_c, b"BOOT", true, efi_boot_c, 0)?;

    let boot_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, boot_c, 2)?;
    let _ = fat_append_entry(io, &vol, 2, b"boot", true, boot_c, 0)?;

    let samples_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, samples_c, 2)?;
    let _ = fat_append_entry(io, &vol, 2, b"samples", true, samples_c, 0)?;

    let updates_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, updates_c, 2)?;
    let _ = fat_append_entry(io, &vol, 2, b"updates", true, updates_c, 0)?;

    let sys_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, sys_c, 2)?;
    let _ = fat_append_entry(io, &vol, 2, b"system", true, sys_c, 0)?;

    let drv_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, drv_c, sys_c)?;
    let _ = fat_append_entry(io, &vol, sys_c, b"drivers", true, drv_c, 0)?;

    let apps_c = vol.alloc_cluster(io)?;
    fat_init_dir_dots(io, &vol, apps_c, 2)?;
    let _ = fat_append_entry(io, &vol, 2, b"apps", true, apps_c, 0)?;

    Ok(())
}

/// Reads a file from the FAT32 ESP by relative path (e.g. `EFI/BOOT/ABANTO.CFG`).
pub fn esp_read_file<I: RawBlockIo>(
    io: &I,
    esp_base: u64,
    path: &[u8],
    out: &mut [u8],
) -> Result<usize, &'static str> {
    let vol = Fat32Vol::open(io, esp_base)?;
    let mut cur_dir = vol.root_cluster;

    let mut clean = path;
    while let Some(&b'/') = clean.first() {
        clean = &clean[1..];
    }
    if clean.is_empty() {
        return Err("Empty ESP path");
    }

    let mut pos = 0usize;
    let mut file_hit: Option<DirLookupHit> = None;
    while pos < clean.len() {
        let start = pos;
        while pos < clean.len() && clean[pos] != b'/' && clean[pos] != b'\\' {
            pos += 1;
        }
        let seg = &clean[start..pos];
        let is_last = pos >= clean.len();
        if pos < clean.len() {
            pos += 1;
        }
        if seg.is_empty() {
            continue;
        }
        let hit = fat_find_in_dir(io, &vol, cur_dir, seg)?
            .ok_or("File or dir not found on ESP")?;
        if is_last {
            file_hit = Some(hit);
            break;
        } else {
            if !hit.is_dir {
                return Err("Expected directory on ESP");
            }
            cur_dir = hit.first_cluster;
        }
    }

    let hit = file_hit.ok_or("File not found on ESP")?;
    if hit.is_dir {
        return Err("ESP path is a directory");
    }
    let to_read = (hit.file_size as usize).min(out.len());
    let cluster_bytes = (vol.spc as usize) * 512;
    let mut c = hit.first_cluster;
    let mut copied = 0usize;
    let mut guard = 0usize;
    while copied < to_read && c >= 2 && c < 0x0FFF_FFF0 && guard < 131_072 {
        let mut cbuf = [0u8; 4096];
        vol.read_cluster(io, c, &mut cbuf)?;
        let take = cluster_bytes.min(to_read - copied);
        out[copied..copied + take].copy_from_slice(&cbuf[..take]);
        copied += take;
        c = vol.fat_get(io, c)?;
        guard += 1;
    }
    Ok(copied)
}

/// Writes or streams a chunk of a file to the FAT32 ESP (`EFI/BOOT/BOOTX64.EFI`, `boot/...`, `EFI/BOOT/ABANTO.CFG`).
pub fn esp_write_file_chunk<I: RawBlockIo>(
    io: &mut I,
    esp_base: u64,
    path: &[u8],
    offset: u64,
    total_size: u64,
    chunk_flags: u8,
    data: &[u8],
) -> Result<usize, &'static str> {
    let vol = Fat32Vol::open(io, esp_base)?;
    let mut cur_dir = vol.root_cluster;

    let mut clean = path;
    while let Some(&b'/') = clean.first() {
        clean = &clean[1..];
    }
    if clean.is_empty() {
        return Err("Empty ESP path");
    }

    // Walk/create parent directories
    let mut last_slash: Option<usize> = None;
    for (i, &b) in clean.iter().enumerate() {
        if b == b'/' || b == b'\\' {
            last_slash = Some(i);
        }
    }
    let file_name = if let Some(ls) = last_slash {
        let dir_part = &clean[..ls];
        let mut p = 0usize;
        while p < dir_part.len() {
            let s = p;
            while p < dir_part.len() && dir_part[p] != b'/' && dir_part[p] != b'\\' {
                p += 1;
            }
            let seg = &dir_part[s..p];
            if p < dir_part.len() {
                p += 1;
            }
            if seg.is_empty() {
                continue;
            }
            if let Some(hit) = fat_find_in_dir(io, &vol, cur_dir, seg)? {
                if !hit.is_dir {
                    return Err("ESP path segment is a file");
                }
                cur_dir = hit.first_cluster;
            } else {
                let nc = vol.alloc_cluster(io)?;
                fat_init_dir_dots(io, &vol, nc, cur_dir)?;
                let _ = fat_append_entry(io, &vol, cur_dir, seg, true, nc, 0)?;
                cur_dir = nc;
            }
        }
        &clean[ls + 1..]
    } else {
        clean
    };

    if file_name.is_empty() || file_name.len() > 50 {
        return Err("Invalid ESP file name");
    }

    let is_first = (chunk_flags & VFS_CHUNK_FLAG_FIRST) != 0 || offset == 0;
    let existing = fat_find_in_dir(io, &vol, cur_dir, file_name)?;

    let (entry_dir_c, entry_off, mut start_c) = if is_first {
        let new_first = vol.alloc_cluster(io)?;
        let empty = [0u8; 4096];
        vol.write_cluster(io, new_first, &empty)?;
        if let Some(hit) = existing {
            if !hit.is_dir && hit.first_cluster >= 2 {
                let _ = vol.free_chain(io, hit.first_cluster);
            }
            let mut cbuf = [0u8; 4096];
            vol.read_cluster(io, hit.dir_cluster, &mut cbuf)?;
            cbuf[hit.entry_byte_off + 20..hit.entry_byte_off + 22]
                .copy_from_slice(&((new_first >> 16) as u16).to_le_bytes());
            cbuf[hit.entry_byte_off + 26..hit.entry_byte_off + 28]
                .copy_from_slice(&((new_first & 0xFFFF) as u16).to_le_bytes());
            cbuf[hit.entry_byte_off + 28..hit.entry_byte_off + 32]
                .copy_from_slice(&(total_size as u32).to_le_bytes());
            vol.write_cluster(io, hit.dir_cluster, &cbuf)?;
            (hit.dir_cluster, hit.entry_byte_off, new_first)
        } else {
            let (dc, doff) = fat_append_entry(
                io,
                &vol,
                cur_dir,
                file_name,
                false,
                new_first,
                total_size as u32,
            )?;
            (dc, doff, new_first)
        }
    } else {
        let hit = existing.ok_or("Missing ESP file entry for continuation chunk")?;
        (hit.dir_cluster, hit.entry_byte_off, hit.first_cluster)
    };

    if start_c < 2 {
        start_c = vol.alloc_cluster(io)?;
        let mut cbuf = [0u8; 4096];
        vol.read_cluster(io, entry_dir_c, &mut cbuf)?;
        cbuf[entry_off + 20..entry_off + 22].copy_from_slice(&((start_c >> 16) as u16).to_le_bytes());
        cbuf[entry_off + 26..entry_off + 28].copy_from_slice(&((start_c & 0xFFFF) as u16).to_le_bytes());
        vol.write_cluster(io, entry_dir_c, &cbuf)?;
    }

    let cluster_bytes = (vol.spc as usize) * 512;
    let first_cluster_idx = (offset as usize) / cluster_bytes;
    let mut cur_c = start_c;
    let mut idx = 0usize;
    while idx < first_cluster_idx {
        let next = vol.fat_get(io, cur_c)?;
        if next >= 2 && next < 0x0FFF_FFF0 {
            cur_c = next;
        } else {
            let nc = vol.alloc_cluster(io)?;
            let empty = [0u8; 4096];
            vol.write_cluster(io, nc, &empty)?;
            vol.fat_set(io, cur_c, nc)?;
            cur_c = nc;
        }
        idx += 1;
    }

    let mut in_off = 0usize;
    let mut c_inner_off = (offset as usize) % cluster_bytes;
    while in_off < data.len() {
        let mut cbuf = [0u8; 4096];
        if c_inner_off > 0 || (data.len() - in_off) < cluster_bytes {
            let _ = vol.read_cluster(io, cur_c, &mut cbuf);
        }
        let take = (cluster_bytes - c_inner_off).min(data.len() - in_off);
        cbuf[c_inner_off..c_inner_off + take].copy_from_slice(&data[in_off..in_off + take]);
        vol.write_cluster(io, cur_c, &cbuf)?;
        in_off += take;
        c_inner_off = 0;

        if in_off < data.len() {
            let next = vol.fat_get(io, cur_c)?;
            if next >= 2 && next < 0x0FFF_FFF0 {
                cur_c = next;
            } else {
                let nc = vol.alloc_cluster(io)?;
                vol.fat_set(io, cur_c, nc)?;
                cur_c = nc;
            }
        }
    }

    if (chunk_flags & VFS_CHUNK_FLAG_FINAL) != 0 {
        let mut cbuf = [0u8; 4096];
        vol.read_cluster(io, entry_dir_c, &mut cbuf)?;
        let final_sz = total_size.max(offset + data.len() as u64) as u32;
        cbuf[entry_off + 28..entry_off + 32].copy_from_slice(&final_sz.to_le_bytes());
        vol.write_cluster(io, entry_dir_c, &cbuf)?;
    }

    Ok(in_off)
}
