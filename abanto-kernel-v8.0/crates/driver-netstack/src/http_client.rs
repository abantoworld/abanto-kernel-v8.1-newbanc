//! Zero-Heap HTTP/1.1 Response Parser, Chunked Decoder & Redirect Resolver (`#![no_std]`)
//!
//! Used by `driver-netstack` (`netstack.adm`) inside `NetSocketOp::HttpFetch` with zero
//! dynamic allocation (`no alloc`, `no Box`, `no Vec`, `no String`, `no POSIX`).

pub const MAX_REDIRECT_HOPS: usize = 3;
pub const MAX_LOC_BYTES: usize = 192;

#[derive(Copy, Clone)]
pub struct HttpHeadInfo {
    pub status_code: u16,
    pub body_offset: usize,
    pub is_chunked: bool,
    pub loc_len: usize,
    pub location: [u8; MAX_LOC_BYTES],
}

impl HttpHeadInfo {
    pub const EMPTY: Self = Self {
        status_code: 0,
        body_offset: 0,
        is_chunked: false,
        loc_len: 0,
        location: [0; MAX_LOC_BYTES],
    };

    #[inline]
    pub fn location_bytes(&self) -> &[u8] {
        &self.location[..self.loc_len.min(MAX_LOC_BYTES)]
    }
}

#[inline]
fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    if hay.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while i < needle.len() {
        if ascii_lower(hay[i]) != ascii_lower(needle[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let last = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        if starts_with_ci(&hay[i..], needle) {
            return true;
        }
        i += 1;
    }
    false
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while !s.is_empty() && (s[0] == b' ' || s[0] == b'\t' || s[0] == b'\r' || s[0] == b'\n') {
        s = &s[1..];
    }
    while !s.is_empty() {
        let b = s[s.len() - 1];
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    if raw.len() >= 4 {
        let mut i = 0usize;
        while i + 4 <= raw.len() {
            if raw[i] == b'\r' && raw[i + 1] == b'\n' && raw[i + 2] == b'\r' && raw[i + 3] == b'\n' {
                return Some(i + 4);
            }
            i += 1;
        }
    }
    if raw.len() >= 2 {
        let mut i = 0usize;
        while i + 2 <= raw.len() {
            if raw[i] == b'\n' && raw[i + 1] == b'\n' {
                return Some(i + 2);
            }
            i += 1;
        }
    }
    None
}

fn parse_status_code(status_line: &[u8]) -> u16 {
    let sp = match status_line.iter().position(|&b| b == b' ') {
        Some(p) => p,
        None => return 0,
    };
    let mut rest = &status_line[sp + 1..];
    while !rest.is_empty() && rest[0] == b' ' {
        rest = &rest[1..];
    }
    let mut code = 0u16;
    let mut digits = 0usize;
    for &b in rest {
        if b.is_ascii_digit() && digits < 3 {
            code = code * 10 + (b - b'0') as u16;
            digits += 1;
        } else {
            break;
        }
    }
    if digits == 3 { code } else { 0 }
}

/// Parses HTTP/1.x status line and response headers up to `\r\n\r\n` (or `\n\n`).
pub fn parse_http_response_head(raw: &[u8]) -> Option<HttpHeadInfo> {
    if !starts_with_ci(raw, b"HTTP/") {
        return None;
    }
    let body_offset = find_header_end(raw)?;
    let header_block = &raw[..body_offset];
    let mut info = HttpHeadInfo::EMPTY;
    info.body_offset = body_offset;

    let mut start = 0usize;
    let mut first = true;
    let mut i = 0usize;
    while i <= header_block.len() {
        if i == header_block.len() || header_block[i] == b'\n' {
            let line = trim_ows(&header_block[start..i]);
            start = i + 1;
            if !line.is_empty() {
                if first {
                    info.status_code = parse_status_code(line);
                    first = false;
                } else if starts_with_ci(line, b"transfer-encoding:") {
                    let val = trim_ows(&line[18..]);
                    if contains_ci(val, b"chunked") {
                        info.is_chunked = true;
                    }
                } else if starts_with_ci(line, b"location:") {
                    let val = trim_ows(&line[9..]);
                    let n = val.len().min(MAX_LOC_BYTES);
                    info.location[..n].copy_from_slice(&val[..n]);
                    info.loc_len = n;
                }
            }
        }
        i += 1;
    }
    Some(info)
}

fn parse_hex_size(s: &[u8]) -> Option<usize> {
    let mut val = 0usize;
    let mut seen = false;
    for &b in s {
        if b == b';' || b == b' ' || b == b'\t' || b == b'\r' {
            break;
        }
        let d = if b.is_ascii_digit() {
            (b - b'0') as usize
        } else if (b'a'..=b'f').contains(&b) {
            (b - b'a' + 10) as usize
        } else if (b'A'..=b'F').contains(&b) {
            (b - b'A' + 10) as usize
        } else {
            return None;
        };
        val = val.checked_mul(16)?.checked_add(d)?;
        seen = true;
    }
    if seen { Some(val) } else { None }
}

/// Decodes RFC 9112 `Transfer-Encoding: chunked` body into `dst` without heap allocation.
pub fn unchunk_http_body(src: &[u8], dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut out = 0usize;
    while pos < src.len() && out < dst.len() {
        let mut nl = pos;
        while nl < src.len() && src[nl] != b'\n' {
            nl += 1;
        }
        if nl >= src.len() {
            break;
        }
        let size_line = trim_ows(&src[pos..nl]);
        pos = nl + 1;
        if size_line.is_empty() {
            continue;
        }
        let chunk_len = match parse_hex_size(size_line) {
            Some(c) => c,
            None => break,
        };
        if chunk_len == 0 {
            break;
        }
        let avail_src = src.len().saturating_sub(pos);
        let avail_dst = dst.len().saturating_sub(out);
        let take = chunk_len.min(avail_src).min(avail_dst);
        if take > 0 {
            dst[out..out + take].copy_from_slice(&src[pos..pos + take]);
            out += take;
        }
        pos = pos.saturating_add(chunk_len);
        if pos < src.len() && src[pos] == b'\r' {
            pos += 1;
        }
        if pos < src.len() && src[pos] == b'\n' {
            pos += 1;
        }
    }
    out
}

/// Strips HTTP response headers and decodes chunked body if present into `dst`.
/// Returns `(http_status, body_len)`.
pub fn strip_and_decode_http(raw: &[u8], dst: &mut [u8]) -> (u16, usize) {
    let Some(info) = parse_http_response_head(raw) else {
        let n = raw.len().min(dst.len());
        dst[..n].copy_from_slice(&raw[..n]);
        return (0, n);
    };
    let body = &raw[info.body_offset..];
    let out_len = if info.is_chunked {
        unchunk_http_body(body, dst)
    } else {
        let n = body.len().min(dst.len());
        dst[..n].copy_from_slice(&body[..n]);
        n
    };
    (info.status_code, out_len)
}

#[inline]
pub fn is_redirect_status(code: u16) -> bool {
    matches!(code, 301 | 302 | 303 | 307 | 308)
}

fn parse_u16_ascii(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return None;
        }
    }
    if v == 0 { None } else { Some(v as u16) }
}

/// Resolves a `Location:` header against the current `(host, port)` into `(host_len, path_len, port, use_tls)`.
pub fn resolve_redirect_location(
    loc: &[u8],
    cur_host: &[u8],
    cur_port: u16,
    out_host: &mut [u8; 256],
    out_path: &mut [u8; 256],
) -> Option<(usize, usize, u16, bool)> {
    let loc = trim_ows(loc);
    if loc.is_empty() {
        return None;
    }
    if starts_with_ci(loc, b"https://") || starts_with_ci(loc, b"http://") {
        let (tls, rest) = if starts_with_ci(loc, b"https://") {
            (true, &loc[8..])
        } else {
            (false, &loc[7..])
        };
        let (auth, path) = match rest.iter().position(|&b| b == b'/') {
            Some(p) => (&rest[..p], &rest[p..]),
            None => (rest, b"/".as_slice()),
        };
        let (host, port) = match auth.iter().rposition(|&b| b == b':') {
            Some(cp) => match parse_u16_ascii(&auth[cp + 1..]) {
                Some(p) => (&auth[..cp], p),
                None => (auth, if tls { 443 } else { 80 }),
            },
            None => (auth, if tls { 443 } else { 80 }),
        };
        if host.is_empty() {
            return None;
        }
        let hl = host.len().min(out_host.len());
        out_host[..hl].copy_from_slice(&host[..hl]);
        let pl = path.len().min(out_path.len());
        out_path[..pl].copy_from_slice(&path[..pl]);
        Some((hl, pl, port, tls))
    } else if loc.starts_with(b"/") {
        let hl = cur_host.len().min(out_host.len());
        out_host[..hl].copy_from_slice(&cur_host[..hl]);
        let pl = loc.len().min(out_path.len());
        out_path[..pl].copy_from_slice(&loc[..pl]);
        Some((hl, pl, cur_port, cur_port == 443))
    } else {
        None
    }
}
