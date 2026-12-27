//! Zero-Copy Offset-Indexed Package Catalog Verifier (`crates/abanto-os/src/catalog.rs`)
//!
//! Eliminates fixed per-package copy buffers when discovering and verifying `.adm` drivers
//! and `.aep` applications inside a mapped catalog bundle (`ACAT` v1, emitted by `xtask`).
//! Every entry stores exact `(byte_offset, payload_len, bss_len, fnv64)` descriptors and
//! FNV-1a 64-bit hashes are verified directly over `&catalog[offset .. offset + payload_len]`,
//! supporting binaries from a few KiB up to multi-megabyte payloads with zero heap allocation.

#![allow(dead_code)]

use abanto_abi::module_format::fnv1a_64;

/// Binary magic identifying an offset-indexed Abanto package catalog (`b"ACAT"`).
pub const CATALOG_INDEX_MAGIC: [u8; 4] = *b"ACAT";

/// Catalog index format version.
pub const CATALOG_INDEX_VERSION: u16 = 1;

/// Exact byte length of `CatalogIndexHeader`.
pub const CATALOG_HEADER_SIZE: usize = 32;

/// Exact byte length of `CatalogEntryDesc`.
pub const CATALOG_ENTRY_SIZE: usize = 96;

/// Entry flag: payload is a PQC v2 envelope (`ADMS` or `PQC8`).
pub const CATALOG_FLAG_PQC_V2: u32 = 1 << 0;

/// Entry flag: `.bss` is separated from initialized payload (`bss_len` bytes zero-filled on load).
pub const CATALOG_FLAG_BSS_SEPARATED: u32 = 1 << 1;

/// Errors returned while parsing or zero-copy verifying an `ACAT` catalog bundle.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CatalogError {
    TooSmall,
    BadMagic,
    BadVersion,
    HeaderCorrupt,
    IndexChecksumMismatch,
    EntryOutOfBounds,
    PayloadOutOfBounds,
    EmptyPayload,
    PayloadChecksumMismatch,
    NotFound,
}

/// Parsed 32-byte `ACAT` catalog bundle header.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CatalogIndexHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub entry_count: u16,
    pub table_offset: u32,
    pub arena_offset: u32,
    pub total_bytes: u32,
    pub flags: u32,
    pub index_fnv64: u64,
}

/// Parsed 96-byte offset-indexed descriptor for a single `.adm` or `.aep` package.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CatalogEntryDesc {
    pub byte_offset: u32,
    pub payload_len: u32,
    pub bss_len: u32,
    pub flags: u32,
    pub fnv64: u64,
    pub uri_len: u8,
    pub pkg_kind: u8,
    pub uri: [u8; 64],
}

impl CatalogEntryDesc {
    #[inline]
    pub fn uri_bytes(&self) -> &[u8] {
        let len = (self.uri_len as usize).min(self.uri.len());
        &self.uri[..len]
    }

    #[inline]
    pub const fn total_mem_len(&self) -> usize {
        (self.payload_len as usize).saturating_add(self.bss_len as usize)
    }
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

/// Parses and validates the 32-byte `ACAT` header and descriptor-table FNV-1a checksum.
pub fn parse_catalog_header(catalog: &[u8]) -> Result<CatalogIndexHeader, CatalogError> {
    if catalog.len() < CATALOG_HEADER_SIZE {
        return Err(CatalogError::TooSmall);
    }
    let magic = [catalog[0], catalog[1], catalog[2], catalog[3]];
    if magic != CATALOG_INDEX_MAGIC {
        return Err(CatalogError::BadMagic);
    }
    let version = read_u16_le(catalog, 4);
    if version != CATALOG_INDEX_VERSION {
        return Err(CatalogError::BadVersion);
    }
    let entry_count = read_u16_le(catalog, 6);
    let table_offset = read_u32_le(catalog, 8);
    let arena_offset = read_u32_le(catalog, 12);
    let total_bytes = read_u32_le(catalog, 16);
    let flags = read_u32_le(catalog, 20);
    let index_fnv64 = read_u64_le(catalog, 24);

    let table_start = table_offset as usize;
    let arena_start = arena_offset as usize;
    let table_bytes = (entry_count as usize)
        .checked_mul(CATALOG_ENTRY_SIZE)
        .ok_or(CatalogError::HeaderCorrupt)?;
    let expected_arena = table_start
        .checked_add(table_bytes)
        .ok_or(CatalogError::HeaderCorrupt)?;

    if table_start < CATALOG_HEADER_SIZE
        || arena_start < expected_arena
        || arena_start > catalog.len()
        || (total_bytes as usize) > catalog.len()
    {
        return Err(CatalogError::HeaderCorrupt);
    }

    if fnv1a_64(&catalog[table_start..arena_start]) != index_fnv64 {
        return Err(CatalogError::IndexChecksumMismatch);
    }

    Ok(CatalogIndexHeader {
        magic,
        version,
        entry_count,
        table_offset,
        arena_offset,
        total_bytes,
        flags,
        index_fnv64,
    })
}

/// Parses descriptor `idx` from an already-validated `ACAT` catalog header.
pub fn parse_catalog_entry(
    catalog: &[u8],
    hdr: &CatalogIndexHeader,
    idx: usize,
) -> Result<CatalogEntryDesc, CatalogError> {
    if idx >= hdr.entry_count as usize {
        return Err(CatalogError::EntryOutOfBounds);
    }
    let off = (hdr.table_offset as usize)
        .checked_add(idx.checked_mul(CATALOG_ENTRY_SIZE).ok_or(CatalogError::EntryOutOfBounds)?)
        .ok_or(CatalogError::EntryOutOfBounds)?;
    let end = off
        .checked_add(CATALOG_ENTRY_SIZE)
        .ok_or(CatalogError::EntryOutOfBounds)?;
    if end > hdr.arena_offset as usize || end > catalog.len() {
        return Err(CatalogError::EntryOutOfBounds);
    }
    let e = &catalog[off..end];
    let byte_offset = read_u32_le(e, 0);
    let payload_len = read_u32_le(e, 4);
    let bss_len = read_u32_le(e, 8);
    let flags = read_u32_le(e, 12);
    let fnv64 = read_u64_le(e, 16);
    let uri_len = e[24].min(64);
    let pkg_kind = e[25];
    let mut uri = [0u8; 64];
    uri.copy_from_slice(&e[32..96]);

    Ok(CatalogEntryDesc {
        byte_offset,
        payload_len,
        bss_len,
        flags,
        fnv64,
        uri_len,
        pkg_kind,
        uri,
    })
}

/// Verifies `entry` directly over the zero-copy catalog slice `&catalog[offset..offset + len]`
/// without copying into any fixed staging buffer.
pub fn verify_catalog_entry<'a>(
    catalog: &'a [u8],
    entry: &CatalogEntryDesc,
) -> Result<&'a [u8], CatalogError> {
    if entry.payload_len == 0 {
        return Err(CatalogError::EmptyPayload);
    }
    let start = entry.byte_offset as usize;
    let len = entry.payload_len as usize;
    let end = start.checked_add(len).ok_or(CatalogError::PayloadOutOfBounds)?;
    if end > catalog.len() {
        return Err(CatalogError::PayloadOutOfBounds);
    }
    let slice = &catalog[start..end];
    if fnv1a_64(slice) != entry.fnv64 {
        return Err(CatalogError::PayloadChecksumMismatch);
    }
    Ok(slice)
}

fn uri_matches(entry_uri: &[u8], query: &[u8]) -> bool {
    if entry_uri == query {
        return true;
    }
    if query.is_empty() || entry_uri.len() <= query.len() {
        return false;
    }
    entry_uri.ends_with(query) && entry_uri[entry_uri.len() - query.len() - 1] == b'/'
}

/// Looks up `uri` (exact URI or trailing basename) inside `catalog` and returns the descriptor
/// plus the zero-copy verified payload slice directly inside `catalog`.
pub fn find_and_verify_in_catalog<'a>(
    catalog: &'a [u8],
    uri: &[u8],
) -> Result<(CatalogEntryDesc, &'a [u8]), CatalogError> {
    let hdr = parse_catalog_header(catalog)?;
    let mut i = 0usize;
    while i < hdr.entry_count as usize {
        let entry = parse_catalog_entry(catalog, &hdr, i)?;
        if (entry.byte_offset as usize) < (hdr.arena_offset as usize) {
            return Err(CatalogError::PayloadOutOfBounds);
        }
        if uri_matches(entry.uri_bytes(), uri) {
            let payload = verify_catalog_entry(catalog, &entry)?;
            return Ok((entry, payload));
        }
        i += 1;
    }
    Err(CatalogError::NotFound)
}
