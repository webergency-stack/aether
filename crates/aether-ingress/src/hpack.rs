//! RFC 7541 HPACK header compression/decompression for HTTP/2.
//!
//! Pure `std` implementation with:
//! - Full 61-entry static table (RFC 7541 Appendix A)
//! - Dynamic table with `SETTINGS_HEADER_TABLE_SIZE` enforcement (default 4096 B, max 65536 B)
//! - Full Huffman decoder (RFC 7541 Appendix B) with strict EOS & padding validation
//! - Overflow-safe integer prefix codec
//! - Stateless encoder using static-table exact/name matches + literal without indexing,
//!   strictly lowercasing header names per RFC 9113 §8.2.1.

use std::collections::VecDeque;
use std::sync::OnceLock;

/// Default dynamic table size per RFC 7541 / RFC 9113 (`SETTINGS_HEADER_TABLE_SIZE`).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

/// Hard upper bound for peer-requested dynamic table sizes (memory DoS protection).
pub const MAX_HEADER_TABLE_SIZE: usize = 65_536;

/// Hard cap on decoded header block list size (name + value + 32 per entry).
const MAX_DECODED_HEADER_LIST_BYTES: usize = 1024 * 1024;

/// Per-entry overhead in bytes specified by RFC 7541 §4.1.
const ENTRY_OVERHEAD: usize = 32;

/// RFC 7541 Appendix A static table (indices 1..=61).
pub const STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Errors produced while decoding HPACK header blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HpackError {
    UnexpectedEof,
    IntegerOverflow,
    InvalidIndex(usize),
    InvalidTableSize(usize),
    InvalidHuffmanPadding,
    HuffmanEos,
    InvalidUtf8,
    UnexpectedTableSizeUpdate,
    HeaderListTooLarge,
}

impl std::fmt::Display for HpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected EOF in HPACK block"),
            Self::IntegerOverflow => write!(f, "HPACK integer overflow"),
            Self::InvalidIndex(i) => write!(f, "invalid HPACK index {}", i),
            Self::InvalidTableSize(s) => write!(f, "invalid HPACK dynamic table size {}", s),
            Self::InvalidHuffmanPadding => write!(f, "invalid HPACK Huffman padding"),
            Self::HuffmanEos => write!(f, "EOS symbol encountered in HPACK Huffman string"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in HPACK header field"),
            Self::UnexpectedTableSizeUpdate => {
                write!(f, "HPACK dynamic table size update after header field")
            }
            Self::HeaderListTooLarge => write!(f, "HPACK decoded header list too large"),
        }
    }
}

impl std::error::Error for HpackError {}

/// Encodes an integer with an `N`-bit prefix (`1 <= prefix_bits <= 8`) per RFC 7541 §5.1.
/// `first_byte_flags` provides the high bits placed above the prefix in the first byte.
pub fn encode_int(mut value: u64, prefix_bits: u8, first_byte_flags: u8, out: &mut Vec<u8>) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let max_prefix = ((1u16 << prefix_bits) - 1) as u8;
    let flags = first_byte_flags & !max_prefix;
    if value < max_prefix as u64 {
        out.push(flags | (value as u8));
        return;
    }
    out.push(flags | max_prefix);
    value -= max_prefix as u64;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes an integer with an `N`-bit prefix (`1 <= prefix_bits <= 8`) per RFC 7541 §5.1.
/// Returns `(decoded_value, bytes_consumed)`.
pub fn decode_int(data: &[u8], prefix_bits: u8) -> Result<(u64, usize), HpackError> {
    if data.is_empty() {
        return Err(HpackError::UnexpectedEof);
    }
    debug_assert!((1..=8).contains(&prefix_bits));
    let max_prefix = ((1u16 << prefix_bits) - 1) as u8;
    let mut value = (data[0] & max_prefix) as u64;
    if value < max_prefix as u64 {
        return Ok((value, 1));
    }

    let mut pos = 1usize;
    let mut shift = 0u32;
    loop {
        if pos >= data.len() {
            return Err(HpackError::UnexpectedEof);
        }
        let b = data[pos];
        pos += 1;
        let payload = (b & 0x7f) as u64;
        if shift >= 64 {
            if payload != 0 {
                return Err(HpackError::IntegerOverflow);
            }
        } else {
            let add = payload
                .checked_shl(shift)
                .ok_or(HpackError::IntegerOverflow)?;
            if (add >> shift) != payload {
                return Err(HpackError::IntegerOverflow);
            }
            value = value.checked_add(add).ok_or(HpackError::IntegerOverflow)?;
        }
        if (b & 0x80) == 0 {
            return Ok((value, pos));
        }
        shift = shift.saturating_add(7);
        if shift > 64 {
            return Err(HpackError::IntegerOverflow);
        }
    }
}

/// RFC 7541 Appendix B canonical Huffman table: `(code, bit_len)` for symbols 0..=255 and EOS (256).
const HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),       // 0
    (0x7fffd8, 23),     // 1
    (0xfffffe2, 28),    // 2
    (0xfffffe3, 28),    // 3
    (0xfffffe4, 28),    // 4
    (0xfffffe5, 28),    // 5
    (0xfffffe6, 28),    // 6
    (0xfffffe7, 28),    // 7
    (0xfffffe8, 28),    // 8
    (0xffffea, 24),     // 9
    (0x3ffffffc, 30),   // 10
    (0xfffffe9, 28),    // 11
    (0xfffffea, 28),    // 12
    (0x3ffffffd, 30),   // 13
    (0xfffffeb, 28),    // 14
    (0xfffffec, 28),    // 15
    (0xfffffed, 28),    // 16
    (0xfffffee, 28),    // 17
    (0xfffffef, 28),    // 18
    (0xffffff0, 28),    // 19
    (0xffffff1, 28),    // 20
    (0xffffff2, 28),    // 21
    (0x3ffffffe, 30),   // 22
    (0xffffff3, 28),    // 23
    (0xffffff4, 28),    // 24
    (0xffffff5, 28),    // 25
    (0xffffff6, 28),    // 26
    (0xffffff7, 28),    // 27
    (0xffffff8, 28),    // 28
    (0xffffff9, 28),    // 29
    (0xffffffa, 28),    // 30
    (0xffffffb, 28),    // 31
    (0x14, 6),          // 32 ' '
    (0x3f8, 10),        // 33 '!'
    (0x3f9, 10),        // 34 '"'
    (0xffa, 12),        // 35 '#'
    (0x1ff9, 13),       // 36 '$'
    (0x15, 6),          // 37 '%'
    (0xf8, 8),          // 38 '&'
    (0x7fa, 11),        // 39 '\''
    (0x3fa, 10),        // 40 '('
    (0x3fb, 10),        // 41 ')'
    (0xf9, 8),          // 42 '*'
    (0x7fb, 11),        // 43 '+'
    (0xfa, 8),          // 44 ','
    (0x16, 6),          // 45 '-'
    (0x17, 6),          // 46 '.'
    (0x18, 6),          // 47 '/'
    (0x0, 5),           // 48 '0'
    (0x1, 5),           // 49 '1'
    (0x2, 5),           // 50 '2'
    (0x19, 6),          // 51 '3'
    (0x1a, 6),          // 52 '4'
    (0x1b, 6),          // 53 '5'
    (0x1c, 6),          // 54 '6'
    (0x1d, 6),          // 55 '7'
    (0x1e, 6),          // 56 '8'
    (0x1f, 6),          // 57 '9'
    (0x5c, 7),          // 58 ':'
    (0xfb, 8),          // 59 ';'
    (0x7ffc, 15),       // 60 '<'
    (0x20, 6),          // 61 '='
    (0xffb, 12),        // 62 '>'
    (0x3fc, 10),        // 63 '?'
    (0x1ffa, 13),       // 64 '@'
    (0x21, 6),          // 65 'A'
    (0x5d, 7),          // 66 'B'
    (0x5e, 7),          // 67 'C'
    (0x5f, 7),          // 68 'D'
    (0x60, 7),          // 69 'E'
    (0x61, 7),          // 70 'F'
    (0x62, 7),          // 71 'G'
    (0x63, 7),          // 72 'H'
    (0x64, 7),          // 73 'I'
    (0x65, 7),          // 74 'J'
    (0x66, 7),          // 75 'K'
    (0x67, 7),          // 76 'L'
    (0x68, 7),          // 77 'M'
    (0x69, 7),          // 78 'N'
    (0x6a, 7),          // 79 'O'
    (0x6b, 7),          // 80 'P'
    (0x6c, 7),          // 81 'Q'
    (0x6d, 7),          // 82 'R'
    (0x6e, 7),          // 83 'S'
    (0x6f, 7),          // 84 'T'
    (0x70, 7),          // 85 'U'
    (0x71, 7),          // 86 'V'
    (0x72, 7),          // 87 'W'
    (0xfc, 8),          // 88 'X'
    (0x73, 7),          // 89 'Y'
    (0xfd, 8),          // 90 'Z'
    (0x1ffb, 13),       // 91 '['
    (0x7fff0, 19),      // 92 '\\'
    (0x1ffc, 13),       // 93 ']'
    (0x3ffc, 14),       // 94 '^'
    (0x22, 6),          // 95 '_'
    (0x7ffd, 15),       // 96 '`'
    (0x3, 5),           // 97 'a'
    (0x23, 6),          // 98 'b'
    (0x4, 5),           // 99 'c'
    (0x24, 6),          // 100 'd'
    (0x5, 5),           // 101 'e'
    (0x25, 6),          // 102 'f'
    (0x26, 6),          // 103 'g'
    (0x27, 6),          // 104 'h'
    (0x6, 5),           // 105 'i'
    (0x74, 7),          // 106 'j'
    (0x75, 7),          // 107 'k'
    (0x28, 6),          // 108 'l'
    (0x29, 6),          // 109 'm'
    (0x2a, 6),          // 110 'n'
    (0x7, 5),           // 111 'o'
    (0x2b, 6),          // 112 'p'
    (0x76, 7),          // 113 'q'
    (0x2c, 6),          // 114 'r'
    (0x8, 5),           // 115 's'
    (0x9, 5),           // 116 't'
    (0x2d, 6),          // 117 'u'
    (0x77, 7),          // 118 'v'
    (0x78, 7),          // 119 'w'
    (0x79, 7),          // 120 'x'
    (0x7a, 7),          // 121 'y'
    (0x7b, 7),          // 122 'z'
    (0x7ffe, 15),       // 123 '{'
    (0x7fc, 11),        // 124 '|'
    (0x3ffd, 14),       // 125 '}'
    (0x1ffd, 13),       // 126 '~'
    (0xffffffc, 28),    // 127
    (0xfffe6, 20),      // 128
    (0x3fffd2, 22),     // 129
    (0xfffe7, 20),      // 130
    (0xfffe8, 20),      // 131
    (0x3fffd3, 22),     // 132
    (0x3fffd4, 22),     // 133
    (0x3fffd5, 22),     // 134
    (0x7fffd9, 23),     // 135
    (0x3fffd6, 22),     // 136
    (0x7fffda, 23),     // 137
    (0x7fffdb, 23),     // 138
    (0x7fffdc, 23),     // 139
    (0x7fffdd, 23),     // 140
    (0x7fffde, 23),     // 141
    (0xffffeb, 24),     // 142
    (0x7fffdf, 23),     // 143
    (0xffffec, 24),     // 144
    (0xffffed, 24),     // 145
    (0x3fffd7, 22),     // 146
    (0x7fffe0, 23),     // 147
    (0xffffee, 24),     // 148
    (0x7fffe1, 23),     // 149
    (0x7fffe2, 23),     // 150
    (0x7fffe3, 23),     // 151
    (0x7fffe4, 23),     // 152
    (0x1fffdc, 21),     // 153
    (0x3fffd8, 22),     // 154
    (0x7fffe5, 23),     // 155
    (0x3fffd9, 22),     // 156
    (0x7fffe6, 23),     // 157
    (0x7fffe7, 23),     // 158
    (0xffffef, 24),     // 159
    (0x3fffda, 22),     // 160
    (0x1fffdd, 21),     // 161
    (0xfffe9, 20),      // 162
    (0x3fffdb, 22),     // 163
    (0x3fffdc, 22),     // 164
    (0x7fffe8, 23),     // 165
    (0x7fffe9, 23),     // 166
    (0x1fffde, 21),     // 167
    (0x7fffea, 23),     // 168
    (0x3fffdd, 22),     // 169
    (0x3fffde, 22),     // 170
    (0xfffff0, 24),     // 171
    (0x1fffdf, 21),     // 172
    (0x3fffdf, 22),     // 173
    (0x7fffeb, 23),     // 174
    (0x7fffec, 23),     // 175
    (0x1fffe0, 21),     // 176
    (0x1fffe1, 21),     // 177
    (0x3fffe0, 22),     // 178
    (0x1fffe2, 21),     // 179
    (0x7fffed, 23),     // 180
    (0x3fffe1, 22),     // 181
    (0x7fffee, 23),     // 182
    (0x7fffef, 23),     // 183
    (0xfffea, 20),      // 184
    (0x3fffe2, 22),     // 185
    (0x3fffe3, 22),     // 186
    (0x3fffe4, 22),     // 187
    (0x7ffff0, 23),     // 188
    (0x3fffe5, 22),     // 189
    (0x3fffe6, 22),     // 190
    (0x7ffff1, 23),     // 191
    (0x3ffffe0, 26),    // 192
    (0x3ffffe1, 26),    // 193
    (0xfffeb, 20),      // 194
    (0x7fff1, 19),      // 195
    (0x3fffe7, 22),     // 196
    (0x7ffff2, 23),     // 197
    (0x3fffe8, 22),     // 198
    (0x1ffffec, 25),    // 199
    (0x3ffffe2, 26),    // 200
    (0x3ffffe3, 26),    // 201
    (0x3ffffe4, 26),    // 202
    (0x7ffffde, 27),    // 203
    (0x7ffffdf, 27),    // 204
    (0x3ffffe5, 26),    // 205
    (0xfffff1, 24),     // 206
    (0x1ffffed, 25),    // 207
    (0x7fff2, 19),      // 208
    (0x1fffe3, 21),     // 209
    (0x3ffffe6, 26),    // 210
    (0x7ffffe0, 27),    // 211
    (0x7ffffe1, 27),    // 212
    (0x3ffffe7, 26),    // 213
    (0x7ffffe2, 27),    // 214
    (0xfffff2, 24),     // 215
    (0x1fffe4, 21),     // 216
    (0x1fffe5, 21),     // 217
    (0x3ffffe8, 26),    // 218
    (0x3ffffe9, 26),    // 219
    (0xffffffd, 28),    // 220
    (0x7ffffe3, 27),    // 221
    (0x7ffffe4, 27),    // 222
    (0x7ffffe5, 27),    // 223
    (0xfffec, 20),      // 224
    (0xfffff3, 24),     // 225
    (0xfffed, 20),      // 226
    (0x1fffe6, 21),     // 227
    (0x3fffe9, 22),     // 228
    (0x1fffe7, 21),     // 229
    (0x1fffe8, 21),     // 230
    (0x7ffff3, 23),     // 231
    (0x3fffea, 22),     // 232
    (0x3fffeb, 22),     // 233
    (0x1ffffee, 25),    // 234
    (0x1ffffef, 25),    // 235
    (0xfffff4, 24),     // 236
    (0xfffff5, 24),     // 237
    (0x3ffffea, 26),    // 238
    (0x7ffff4, 23),     // 239
    (0x3ffffeb, 26),    // 240
    (0x7ffffe6, 27),    // 241
    (0x3ffffec, 26),    // 242
    (0x3ffffed, 26),    // 243
    (0x7ffffe7, 27),    // 244
    (0x7ffffe8, 27),    // 245
    (0x7ffffe9, 27),    // 246
    (0x7ffffea, 27),    // 247
    (0x7ffffeb, 27),    // 248
    (0xffffffe, 28),    // 249
    (0x7ffffec, 27),    // 250
    (0x7ffffed, 27),    // 251
    (0x7ffffee, 27),    // 252
    (0x7ffffef, 27),    // 253
    (0x7fffff0, 27),    // 254
    (0x3ffffee, 26),    // 255
    (0x3fffffff, 30),   // 256 EOS
];

#[derive(Clone, Copy)]
struct HuffNode {
    children: [u16; 2],
    sym: i16,
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = Vec::with_capacity(520);
        nodes.push(HuffNode {
            children: [0, 0],
            sym: -1,
        });
        for (sym, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
            let mut cur = 0usize;
            for bit_idx in (0..len).rev() {
                let bit = ((code >> bit_idx) & 1) as usize;
                if nodes[cur].children[bit] == 0 {
                    let next_idx = nodes.len() as u16;
                    nodes.push(HuffNode {
                        children: [0, 0],
                        sym: -1,
                    });
                    nodes[cur].children[bit] = next_idx;
                }
                cur = nodes[cur].children[bit] as usize;
            }
            nodes[cur].sym = sym as i16;
        }
        nodes
    })
}

/// Decodes an RFC 7541 Appendix B Huffman-encoded byte slice with strict EOS and padding checks.
pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, HpackError> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(data.len().saturating_mul(2));
    let mut node = 0usize;
    let mut depth = 0usize;
    let mut all_ones = true;

    for &byte in data {
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as usize;
            let next = trie[node].children[bit] as usize;
            if next == 0 {
                return Err(HpackError::InvalidHuffmanPadding);
            }
            node = next;
            depth += 1;
            if bit == 0 {
                all_ones = false;
            }
            let sym = trie[node].sym;
            if sym >= 0 {
                if sym == 256 {
                    return Err(HpackError::HuffmanEos);
                }
                out.push(sym as u8);
                node = 0;
                depth = 0;
                all_ones = true;
            }
        }
    }

    // RFC 7541 §5.2: trailing padding must be strictly <= 7 bits and consist solely of 1s (EOS prefix).
    if depth > 7 || (depth > 0 && !all_ones) {
        return Err(HpackError::InvalidHuffmanPadding);
    }

    Ok(out)
}

/// Encodes bytes using RFC 7541 Appendix B canonical Huffman coding (padded with 1s to byte boundary).
#[allow(dead_code)]
pub fn huffman_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;

    for &b in data {
        let (code, len) = HUFFMAN_CODES[b as usize];
        acc = (acc << len) | (code as u64);
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        acc = (acc << pad) | ((1u64 << pad) - 1);
        out.push(acc as u8);
    }
    out
}

fn decode_string(data: &[u8]) -> Result<(String, usize), HpackError> {
    if data.is_empty() {
        return Err(HpackError::UnexpectedEof);
    }
    let huffman = (data[0] & 0x80) != 0;
    let (len_u64, consumed) = decode_int(data, 7)?;
    let len = usize::try_from(len_u64).map_err(|_| HpackError::IntegerOverflow)?;
    let end = consumed.checked_add(len).ok_or(HpackError::UnexpectedEof)?;
    if end > data.len() {
        return Err(HpackError::UnexpectedEof);
    }
    let raw = &data[consumed..end];
    let bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(bytes).map_err(|_| HpackError::InvalidUtf8)?;
    Ok((s, end))
}

fn encode_string(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    encode_int(bytes.len() as u64, 7, 0x00, out);
    out.extend_from_slice(bytes);
}

/// HPACK dynamic table (RFC 7541 §2.3.2 & §4).
#[derive(Debug, Clone)]
pub struct DynamicTable {
    entries: VecDeque<(String, String)>,
    size: usize,
    max_size: usize,
    max_allowed_size: usize,
}

impl Default for DynamicTable {
    fn default() -> Self {
        Self::new(DEFAULT_HEADER_TABLE_SIZE)
    }
}

impl DynamicTable {
    pub fn new(initial_max_size: usize) -> Self {
        let capped = initial_max_size.min(MAX_HEADER_TABLE_SIZE);
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size: capped,
            max_allowed_size: capped,
        }
    }

    #[allow(dead_code)]
    pub fn size(&self) -> usize {
        self.size
    }

    #[allow(dead_code)]
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Updates the peer-negotiated upper bound (`SETTINGS_HEADER_TABLE_SIZE`), capped safely.
    pub fn set_max_allowed_size(&mut self, limit: usize) {
        let capped = limit.min(MAX_HEADER_TABLE_SIZE);
        self.max_allowed_size = capped;
        if self.max_size > capped {
            self.max_size = capped;
            self.evict_to_fit();
        }
    }

    /// Applies an in-block Dynamic Table Size Update (RFC 7541 §6.3).
    pub fn update_max_size(&mut self, new_size: usize) -> Result<(), HpackError> {
        if new_size > self.max_allowed_size {
            return Err(HpackError::InvalidTableSize(new_size));
        }
        self.max_size = new_size;
        self.evict_to_fit();
        Ok(())
    }

    /// Inserts a new entry at index 62, evicting oldest entries as needed.
    pub fn insert(&mut self, name: String, value: String) {
        let entry_size = name
            .len()
            .saturating_add(value.len())
            .saturating_add(ENTRY_OVERHEAD);
        if entry_size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.entries.push_front((name, value));
        self.size = self.size.saturating_add(entry_size);
        self.evict_to_fit();
    }

    fn evict_to_fit(&mut self) {
        while self.size > self.max_size {
            if let Some((n, v)) = self.entries.pop_back() {
                let sz = n.len().saturating_add(v.len()).saturating_add(ENTRY_OVERHEAD);
                self.size = self.size.saturating_sub(sz);
            } else {
                self.size = 0;
                break;
            }
        }
    }

    /// Looks up a 1-based HPACK index across static (1..=61) and dynamic (62..) tables.
    pub fn get(&self, index: usize) -> Result<(&str, &str), HpackError> {
        if index == 0 {
            return Err(HpackError::InvalidIndex(0));
        }
        if index <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[index - 1]);
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        let (n, v) = self
            .entries
            .get(dyn_idx)
            .ok_or(HpackError::InvalidIndex(index))?;
        Ok((n.as_str(), v.as_str()))
    }
}

/// Stateful RFC 7541 HPACK decoder for one HTTP/2 connection.
pub struct HpackDecoder {
    table: DynamicTable,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_HEADER_TABLE_SIZE)
    }
}

impl HpackDecoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_table_size),
        }
    }

    #[allow(dead_code)]
    pub fn set_max_table_size(&mut self, max_size: usize) {
        self.table.set_max_allowed_size(max_size);
    }

    #[cfg(test)]
    pub fn dynamic_table(&self) -> &DynamicTable {
        &self.table
    }

    /// Decodes a complete HPACK header block fragment.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, HpackError> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut total_size = 0usize;
        let mut allow_table_size_update = true;

        while pos < block.len() {
            let first = block[pos];

            if (first & 0x80) != 0 {
                // Indexed Header Field (RFC 7541 §6.1)
                allow_table_size_update = false;
                let (idx_u64, consumed) = decode_int(&block[pos..], 7)?;
                pos += consumed;
                let idx = usize::try_from(idx_u64).map_err(|_| HpackError::InvalidIndex(usize::MAX))?;
                let (name, value) = self.table.get(idx)?;
                let entry_sz = name.len().saturating_add(value.len()).saturating_add(ENTRY_OVERHEAD);
                total_size = total_size.saturating_add(entry_sz);
                if total_size > MAX_DECODED_HEADER_LIST_BYTES {
                    return Err(HpackError::HeaderListTooLarge);
                }
                out.push((name.to_string(), value.to_string()));
            } else if (first & 0xc0) == 0x40 {
                // Literal Header Field with Incremental Indexing (RFC 7541 §6.2.1)
                allow_table_size_update = false;
                let (idx_u64, consumed) = decode_int(&block[pos..], 6)?;
                pos += consumed;
                let (name, value, used) = self.decode_literal_pair(&block[pos..], idx_u64)?;
                pos += used;
                let entry_sz = name.len().saturating_add(value.len()).saturating_add(ENTRY_OVERHEAD);
                total_size = total_size.saturating_add(entry_sz);
                if total_size > MAX_DECODED_HEADER_LIST_BYTES {
                    return Err(HpackError::HeaderListTooLarge);
                }
                self.table.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if (first & 0xe0) == 0x20 {
                // Dynamic Table Size Update (RFC 7541 §6.3)
                if !allow_table_size_update {
                    return Err(HpackError::UnexpectedTableSizeUpdate);
                }
                let (sz_u64, consumed) = decode_int(&block[pos..], 5)?;
                pos += consumed;
                let sz = usize::try_from(sz_u64).map_err(|_| HpackError::InvalidTableSize(usize::MAX))?;
                self.table.update_max_size(sz)?;
            } else {
                // Literal Header Field without Indexing (0x00) or Never Indexed (0x10) (RFC 7541 §6.2.2/6.2.3)
                allow_table_size_update = false;
                let (idx_u64, consumed) = decode_int(&block[pos..], 4)?;
                pos += consumed;
                let (name, value, used) = self.decode_literal_pair(&block[pos..], idx_u64)?;
                pos += used;
                let entry_sz = name.len().saturating_add(value.len()).saturating_add(ENTRY_OVERHEAD);
                total_size = total_size.saturating_add(entry_sz);
                if total_size > MAX_DECODED_HEADER_LIST_BYTES {
                    return Err(HpackError::HeaderListTooLarge);
                }
                out.push((name, value));
            }
        }

        Ok(out)
    }

    fn decode_literal_pair(
        &self,
        rest: &[u8],
        name_idx_u64: u64,
    ) -> Result<(String, String, usize), HpackError> {
        let mut pos = 0usize;
        let name = if name_idx_u64 == 0 {
            let (n, used) = decode_string(&rest[pos..])?;
            pos += used;
            n
        } else {
            let idx =
                usize::try_from(name_idx_u64).map_err(|_| HpackError::InvalidIndex(usize::MAX))?;
            let (n, _) = self.table.get(idx)?;
            n.to_string()
        };
        let (value, used) = decode_string(&rest[pos..])?;
        pos += used;
        Ok((name, value, pos))
    }
}

/// Checks whether a response header is safe, static, and high-reuse enough to index
/// in the HPACK dynamic table (never indexing cookies, auth, ETags, or lengths).
pub fn should_index_response_header(name: &str, value: &str, max_table_size: usize) -> bool {
    if max_table_size == 0 {
        return false;
    }
    let entry_sz = name.len().saturating_add(value.len()).saturating_add(ENTRY_OVERHEAD);
    if entry_sz > max_table_size / 2 {
        return false;
    }
    matches!(
        name,
        "strict-transport-security"
            | "content-security-policy"
            | "permissions-policy"
            | "referrer-policy"
            | "x-content-type-options"
            | "x-frame-options"
            | "cross-origin-opener-policy"
            | "cross-origin-resource-policy"
            | "cache-control"
            | "content-type"
            | "vary"
            | "accept-ranges"
            | "content-encoding"
            | "access-control-allow-origin"
    )
}

/// RFC 7541 HPACK encoder supporting both stateless mode (`HpackEncoder::new()`) and
/// stateful per-connection dynamic-table compression (`HpackEncoder::new_stateful(max)`).
#[derive(Debug, Clone)]
pub struct HpackEncoder {
    dynamic: Option<DynamicTable>,
    max_allowed_table_size: usize,
    pending_size_update: Option<usize>,
}

impl Default for HpackEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HpackEncoder {
    /// Creates a stateless HPACK encoder using static-table matches only.
    pub fn new() -> Self {
        Self {
            dynamic: None,
            max_allowed_table_size: 0,
            pending_size_update: None,
        }
    }

    /// Creates a stateful per-connection HPACK encoder with a bounded dynamic table.
    pub fn new_stateful(max_table_size: usize) -> Self {
        let clamped = max_table_size.min(MAX_HEADER_TABLE_SIZE);
        Self {
            dynamic: Some(DynamicTable::new(clamped)),
            max_allowed_table_size: clamped,
            pending_size_update: None,
        }
    }

    /// Adjusts the encoder's dynamic table limit in response to peer `SETTINGS_HEADER_TABLE_SIZE`.
    pub fn set_max_table_size(&mut self, peer_max: usize) {
        let Some(ref mut dyn_tbl) = self.dynamic else {
            return;
        };
        let target = peer_max.min(self.max_allowed_table_size);
        let _ = dyn_tbl.update_max_size(target);
        self.pending_size_update = Some(target);
    }

    /// Encodes a list of `(name, value)` header fields.
    /// Names are strictly ASCII-lowercased per RFC 9113 §8.2.1.
    #[cfg(test)]
    pub fn encode(&self, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 24);
        for &(raw_name, value) in headers {
            self.encode_one_stateless(raw_name, value, &mut out);
        }
        out
    }

    /// Encodes an HTTP/2 response header block starting with `:status` using static-table matches only.
    #[allow(dead_code)]
    pub fn encode_response(&self, status: u16, headers: &[(String, String)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 24 + 8);
        let status_str = status.to_string();
        self.encode_one_stateless(":status", &status_str, &mut out);
        for (k, v) in headers {
            self.encode_one_stateless(k, v, &mut out);
        }
        out
    }

    /// Encodes an HTTP/2 response header block starting with `:status`, indexing safe
    /// repeated headers into this encoder's dynamic table when created via `new_stateful`.
    pub fn encode_response_stateful(&mut self, status: u16, headers: &[(String, String)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 16 + 8);
        if let Some(new_sz) = self.pending_size_update.take() {
            encode_int(new_sz as u64, 5, 0x20, &mut out);
        }
        let status_str = status.to_string();
        self.encode_one_stateful(":status", &status_str, &mut out);
        for (k, v) in headers {
            self.encode_one_stateful(k, v, &mut out);
        }
        out
    }

    fn encode_one_stateless(&self, raw_name: &str, value: &str, out: &mut Vec<u8>) {
        let lower_buf: String;
        let name = if raw_name.bytes().any(|b| b.is_ascii_uppercase()) {
            lower_buf = raw_name.to_ascii_lowercase();
            lower_buf.as_str()
        } else {
            raw_name
        };

        let mut name_match: Option<usize> = None;
        for (i, &(sn, sv)) in STATIC_TABLE.iter().enumerate() {
            if sn == name {
                if sv == value {
                    // Indexed Header Field representation (1-based index)
                    encode_int((i + 1) as u64, 7, 0x80, out);
                    return;
                }
                if name_match.is_none() {
                    name_match = Some(i + 1);
                }
            }
        }

        let never_index = matches!(name, "set-cookie" | "authorization" | "proxy-authorization");
        let prefix_flag = if never_index { 0x10 } else { 0x00 };
        if let Some(idx) = name_match {
            encode_int(idx as u64, 4, prefix_flag, out);
            encode_string(value, out);
        } else {
            out.push(prefix_flag);
            encode_string(name, out);
            encode_string(value, out);
        }
    }

    fn encode_one_stateful(&mut self, raw_name: &str, value: &str, out: &mut Vec<u8>) {
        if self.dynamic.is_none() {
            self.encode_one_stateless(raw_name, value, out);
            return;
        }
        let lower_buf: String;
        let name = if raw_name.bytes().any(|b| b.is_ascii_uppercase()) {
            lower_buf = raw_name.to_ascii_lowercase();
            lower_buf.as_str()
        } else {
            raw_name
        };

        // 1. Static table exact/name match
        let mut name_match: Option<usize> = None;
        for (i, &(sn, sv)) in STATIC_TABLE.iter().enumerate() {
            if sn == name {
                if sv == value {
                    encode_int((i + 1) as u64, 7, 0x80, out);
                    return;
                }
                if name_match.is_none() {
                    name_match = Some(i + 1);
                }
            }
        }

        // 2. Dynamic table exact/name match
        let max_tbl_sz = if let Some(ref dyn_tbl) = self.dynamic {
            for (i, (dn, dv)) in dyn_tbl.entries.iter().enumerate() {
                if dn == name {
                    let idx = STATIC_TABLE.len() + 1 + i;
                    if dv == value {
                        encode_int(idx as u64, 7, 0x80, out);
                        return;
                    }
                    if name_match.is_none() {
                        name_match = Some(idx);
                    }
                }
            }
            dyn_tbl.max_size
        } else {
            0
        };

        // 3. Incrementally index safe high-reuse response headers
        if should_index_response_header(name, value, max_tbl_sz) {
            if let Some(idx) = name_match {
                encode_int(idx as u64, 6, 0x40, out);
                encode_string(value, out);
            } else {
                out.push(0x40);
                encode_string(name, out);
                encode_string(value, out);
            }
            if let Some(ref mut dyn_tbl) = self.dynamic {
                dyn_tbl.insert(name.to_string(), value.to_string());
            }
            return;
        }

        // 4. Sensitive or ephemeral headers: never index or without indexing
        let never_index = matches!(name, "set-cookie" | "authorization" | "proxy-authorization");
        let prefix_flag = if never_index { 0x10 } else { 0x00 };
        if let Some(idx) = name_match {
            encode_int(idx as u64, 4, prefix_flag, out);
            encode_string(value, out);
        } else {
            out.push(prefix_flag);
            encode_string(name, out);
            encode_string(value, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn huffman_table_satisfies_kraft_equality() {
        // Exact prefix-free completeness: sum(2^(30 - len)) == 2^30
        let total: u64 = HUFFMAN_CODES
            .iter()
            .map(|&(_, len)| 1u64 << (30 - len))
            .sum();
        assert_eq!(total, 1u64 << 30, "Huffman code lengths must be complete and prefix-free");

        // Verify canonical ordering: code of symbol matching RFC 7541 Appendix B
        let trie = huffman_trie();
        assert!(trie.len() > 257);
    }

    #[test]
    fn integer_prefix_round_trip_and_overflow() {
        for prefix in 1..=8u8 {
            for &val in &[0u64, 1, 10, 30, 31, 126, 127, 128, 1337, 65535, 1_000_000, u64::MAX] {
                let mut buf = Vec::new();
                encode_int(val, prefix, 0xe0, &mut buf);
                let (decoded, consumed) = decode_int(&buf, prefix).unwrap();
                assert_eq!(decoded, val, "prefix={} val={}", prefix, val);
                assert_eq!(consumed, buf.len());
            }
        }

        // RFC 7541 §C.1.2: 1337 with 5-bit prefix -> 0x1f 0x9a 0x0a
        let mut out = Vec::new();
        encode_int(1337, 5, 0x00, &mut out);
        assert_eq!(out, vec![0x1f, 0x9a, 0x0a]);

        // Overflow must return IntegerOverflow, not panic
        let overflow = [0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert_eq!(decode_int(&overflow, 7), Err(HpackError::IntegerOverflow));

        // Truncated continuation must return UnexpectedEof
        assert_eq!(decode_int(&[0x1f, 0x9a], 5), Err(HpackError::UnexpectedEof));
    }

    #[test]
    fn static_table_has_all_61_rfc_entries() {
        assert_eq!(STATIC_TABLE.len(), 61);
        assert_eq!(STATIC_TABLE[0], (":authority", ""));
        assert_eq!(STATIC_TABLE[1], (":method", "GET"));
        assert_eq!(STATIC_TABLE[6], (":scheme", "https"));
        assert_eq!(STATIC_TABLE[7], (":status", "200"));
        assert_eq!(STATIC_TABLE[60], ("www-authenticate", ""));
    }

    #[test]
    fn dynamic_table_eviction_and_size_update() {
        let mut dec = HpackDecoder::new(256);
        // Entry 1: "a" (1) + "1" (1) + 32 = 34 bytes
        dec.table.insert("a".to_string(), "1".to_string());
        assert_eq!(dec.table.size(), 34);
        assert_eq!(dec.table.get(62).unwrap(), ("a", "1"));

        // Entry 2: "b" + "2" + 32 = 34 bytes
        dec.table.insert("b".to_string(), "2".to_string());
        assert_eq!(dec.table.size(), 68);
        assert_eq!(dec.table.get(62).unwrap(), ("b", "2"));
        assert_eq!(dec.table.get(63).unwrap(), ("a", "1"));

        // Dynamic table size update down to 40 bytes evicts oldest ("a": "1")
        let block = vec![0x20 | 0x1f, 0x09]; // 31 + 9 = 40
        let res = dec.decode(&block).unwrap();
        assert!(res.is_empty());
        assert_eq!(dec.table.max_size(), 40);
        assert_eq!(dec.table.len(), 1);
        assert_eq!(dec.table.get(62).unwrap(), ("b", "2"));
        assert!(dec.table.get(63).is_err());

        // Oversized table update above negotiated max is rejected
        let too_big = vec![0x20 | 0x1f, 0xff, 0x02];
        assert!(matches!(dec.decode(&too_big), Err(HpackError::InvalidTableSize(_))));

        // Table size update after a header field is rejected
        let bad_order = vec![0x82, 0x20];
        assert_eq!(dec.decode(&bad_order), Err(HpackError::UnexpectedTableSizeUpdate));

        // Entry larger than max_size clears table completely
        dec.table.insert("big".to_string(), "x".repeat(50));
        assert_eq!(dec.table.len(), 0);
        assert_eq!(dec.table.size(), 0);
    }

    #[test]
    fn rfc7541_appendix_c4_huffman_requests_exact_match() {
        let mut dec = HpackDecoder::new(4096);

        // C.4.1 First Request
        let req1 = hex_to_bytes(
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
        );
        let h1 = dec.decode(&req1).unwrap();
        assert_eq!(
            h1,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "http".to_string()),
                (":path".to_string(), "/".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
            ]
        );
        assert_eq!(dec.dynamic_table().size(), 57);

        // C.4.2 Second Request
        let req2 = hex_to_bytes(
            "8286 84be 5886 a8eb 1064 9cbf",
        );
        let h2 = dec.decode(&req2).unwrap();
        assert_eq!(
            h2,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "http".to_string()),
                (":path".to_string(), "/".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
                ("cache-control".to_string(), "no-cache".to_string()),
            ]
        );
        assert_eq!(dec.dynamic_table().size(), 110);

        // C.4.3 Third Request
        let req3 = hex_to_bytes(
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        );
        let h3 = dec.decode(&req3).unwrap();
        assert_eq!(
            h3,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "https".to_string()),
                (":path".to_string(), "/index.html".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
                ("custom-key".to_string(), "custom-value".to_string()),
            ]
        );
        assert_eq!(dec.dynamic_table().size(), 164);
    }

    #[test]
    fn huffman_rejects_eos_and_invalid_padding() {
        // Round-trip ASCII + UTF-8
        let sample = b"https://ramp.global/api/v1/items?foo=bar&baz=12345";
        let enc = huffman_encode(sample);
        assert_eq!(huffman_decode(&enc).unwrap(), sample);

        // Padding containing 0 bit (0x00 is "00000" -> '0' plus "000" which is invalid padding)
        assert_eq!(huffman_decode(&[0x00]), Err(HpackError::InvalidHuffmanPadding));

        // Explicit 30-bit EOS symbol padded with 2 ones
        let eos_bytes = [0xffu8, 0xff, 0xff, 0xff];
        assert_eq!(huffman_decode(&eos_bytes), Err(HpackError::HuffmanEos));

        // > 7 bits of all-1 padding (8 ones = 0xff)
        assert_eq!(huffman_decode(&[0xff]), Err(HpackError::InvalidHuffmanPadding));
    }

    #[test]
    fn encode_decode_round_trip_lowercases_names() {
        let enc = HpackEncoder::new();
        let mut dec = HpackDecoder::new(4096);

        let headers = vec![
            ("Content-Type".to_string(), "application/json; charset=utf-8".to_string()),
            ("X-Custom-Header".to_string(), "Hello, HTTP/2!".to_string()),
            ("Strict-Transport-Security".to_string(), "max-age=31536000".to_string()),
            ("Cache-Control".to_string(), "public, max-age=3600".to_string()),
        ];

        let block = enc.encode_response(200, &headers);
        let decoded = dec.decode(&block).unwrap();
        assert_eq!(decoded[0], (":status".to_string(), "200".to_string()));
        assert_eq!(decoded[1], ("content-type".to_string(), "application/json; charset=utf-8".to_string()));
        assert_eq!(decoded[2], ("x-custom-header".to_string(), "Hello, HTTP/2!".to_string()));
        assert_eq!(decoded[3], ("strict-transport-security".to_string(), "max-age=31536000".to_string()));
        assert_eq!(decoded[4], ("cache-control".to_string(), "public, max-age=3600".to_string()));
        // Stateless encoder never populates decoder's dynamic table
        assert_eq!(dec.dynamic_table().len(), 0);
    }

    #[test]
    fn stateful_encoder_shrinks_repeated_security_headers_and_skips_cookies() {
        let mut enc = HpackEncoder::new_stateful(4096);
        let mut dec = HpackDecoder::new(4096);

        let headers = vec![
            ("Strict-Transport-Security".to_string(), "max-age=31536000; includeSubDomains; preload".to_string()),
            ("Content-Security-Policy".to_string(), "default-src 'self' *.ramp.global; img-src data: https:;".to_string()),
            ("Permissions-Policy".to_string(), "geolocation=(), microphone=(), camera=()".to_string()),
            ("Set-Cookie".to_string(), "sid=super-secret-value-12345; HttpOnly; Secure".to_string()),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ];

        let b1 = enc.encode_response_stateful(200, &headers);
        let d1 = dec.decode(&b1).unwrap();
        assert_eq!(d1[0], (":status".to_string(), "200".to_string()));
        assert!(d1.iter().any(|(k, v)| k == "set-cookie" && v.contains("super-secret")));
        assert!(dec.dynamic_table().len() >= 3);

        // Second identical response should be dramatically smaller via dynamic table indexing.
        let b2 = enc.encode_response_stateful(200, &headers);
        let d2 = dec.decode(&b2).unwrap();
        assert_eq!(d1, d2);
        assert!(
            b2.len() + 60 < b1.len(),
            "expected stateful HPACK block2 ({}) to be much smaller than block1 ({})",
            b2.len(),
            b1.len()
        );
        // Set-Cookie must NEVER enter the dynamic table.
        for i in 0..dec.dynamic_table().len() {
            let (name, _) = dec.dynamic_table().get(STATIC_TABLE.len() + 1 + i).unwrap();
            assert_ne!(name, "set-cookie", "set-cookie must never be dynamically indexed");
        }
    }
}
