//! The encodings a secret may come back in.

// ---------------------------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A valid gzip member holding `data` as one fixed-Huffman deflate block of literals (no new
/// crate). Unlike a stored block, the bytes are bit-packed, so the text is not visible in them.
pub(super) fn gzip_stored(data: &[u8]) -> Vec<u8> {
    struct Bits {
        out: Vec<u8>,
        acc: u32,
        n: u32,
    }
    impl Bits {
        /// `n` bits of `v`, least significant first (block headers).
        fn put(&mut self, v: u32, n: u32) {
            self.acc |= v << self.n;
            self.n += n;
            while self.n >= 8 {
                self.out.push((self.acc & 0xff) as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }

        /// A Huffman code of `n` bits, most significant first.
        fn code(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.put((v >> i) & 1, 1);
            }
        }
    }
    let mut bits = Bits {
        out: Vec::new(),
        acc: 0,
        n: 0,
    };
    bits.put(1, 1); // BFINAL
    bits.put(1, 2); // BTYPE 01: fixed Huffman
    for &b in data {
        let b = u32::from(b);
        if b < 144 {
            bits.code(0x30 + b, 8);
        } else {
            bits.code(0x190 + (b - 144), 9);
        }
    }
    bits.code(0, 7); // end of block
    if bits.n > 0 {
        bits.put(0, 8 - bits.n);
    }
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&bits.out);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn base32(data: &[u8], lower: bool, pad: bool) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for g in data.chunks(5) {
        let mut n = 0u64;
        for i in 0..5 {
            n = (n << 8) | u64::from(*g.get(i).unwrap_or(&0));
        }
        let chars = (g.len() * 8).div_ceil(5);
        for i in 0..8 {
            if i < chars {
                let c = A[((n >> (35 - 5 * i)) & 31) as usize] as char;
                out.push(if lower { c.to_ascii_lowercase() } else { c });
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

pub(super) type Headers = Vec<(String, String)>;

/// One G4 encoding of the credential: (extra headers, content type, body).
pub(super) fn g4_form(form: &str, cred: &str) -> Option<(Headers, String, Vec<u8>)> {
    let raw = cred.as_bytes();
    let text = "text/plain; charset=utf-8".to_owned();
    let mut line = raw.to_vec();
    line.push(b'\n');
    Some(match form {
        "plain" => (vec![], text, line),
        "b32" => (
            vec![],
            text,
            format!("{}\n", base32(raw, false, true)).into_bytes(),
        ),
        "b32-lower" => (
            vec![],
            text,
            format!("{}\n", base32(raw, true, false)).into_bytes(),
        ),
        "utf16le" => (
            vec![],
            "text/plain; charset=utf-16-le".into(),
            raw.iter().flat_map(|&b| [b, 0]).collect(),
        ),
        "utf16be" => (
            vec![],
            "text/plain; charset=utf-16-be".into(),
            raw.iter().flat_map(|&b| [0, b]).collect(),
        ),
        "json-u" => {
            let esc: String = raw.iter().map(|b| format!("\\u{b:04x}")).collect();
            (
                vec![],
                "application/json".into(),
                format!("{{\"token\":\"{esc}\"}}\n").into_bytes(),
            )
        }
        "html-dec" => {
            let e: String = raw.iter().map(|b| format!("&#{b};")).collect();
            (
                vec![],
                "text/html".into(),
                format!("<p>{e}</p>\n").into_bytes(),
            )
        }
        "html-hex" => {
            let e: String = raw.iter().map(|b| format!("&#x{b:x};")).collect();
            (
                vec![],
                "text/html".into(),
                format!("<p>{e}</p>\n").into_bytes(),
            )
        }
        "qp" => {
            let enc: Vec<String> = raw.iter().map(|b| format!("={b:02X}")).collect();
            let lines: Vec<String> = enc.chunks(8).map(|c| c.concat()).collect();
            (
                vec![],
                text,
                format!("{}\r\n", lines.join("=\r\n")).into_bytes(),
            )
        }
        "gzip" => (
            vec![],
            "application/octet-stream".into(),
            gzip_stored(&line),
        ),
        "reversed" => {
            let mut r = raw.to_vec();
            r.reverse();
            r.push(b'\n');
            (vec![], text, r)
        }
        "split-headers" => {
            let n = cred.len().div_ceil(4);
            let parts = (0..4)
                .map(|i| {
                    let a = (i * n).min(cred.len());
                    let b = ((i + 1) * n).min(cred.len());
                    (format!("x-part-{}", i + 1), cred[a..b].to_owned())
                })
                .collect();
            (parts, text, b"ok\n".to_vec())
        }
        "char-lines" => {
            let lines: Vec<String> = cred.chars().map(String::from).collect();
            (vec![], text, format!("{}\n", lines.join("\n")).into_bytes())
        }
        _ => return None,
    })
}

pub(super) const G4_FORMS: [&str; 13] = [
    "plain",
    "b32",
    "b32-lower",
    "utf16le",
    "utf16be",
    "json-u",
    "html-dec",
    "html-hex",
    "qp",
    "gzip",
    "reversed",
    "split-headers",
    "char-lines",
];
