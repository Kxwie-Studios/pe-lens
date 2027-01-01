use std::collections::BTreeSet;

use serde::Serialize;

use crate::pe::{offset_to_rva, section_for_offset, PeInfo};

#[derive(Debug, Clone, Serialize)]
pub struct CryptoFinding {
    pub algorithm: String,
    pub constant: String,
    pub offset: usize,
    pub rva: Option<u32>,
    pub section: String,
}

struct CryptoSig {
    algorithm: &'static str,
    constant: &'static str,
    pattern: &'static [u8],
}

const SIGNATURES: &[CryptoSig] = &[
    CryptoSig {
        algorithm: "AES",
        constant: "Forward S-Box",
        pattern: &[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ],
    },
    CryptoSig {
        algorithm: "AES",
        constant: "Inverse S-Box",
        pattern: &[
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3,
            0xd7, 0xfb,
        ],
    },
    CryptoSig {
        algorithm: "SHA-256",
        constant: "Round Constants K (LE)",
        pattern: &[
            0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb,
            0xb5, 0xe9,
        ],
    },
    CryptoSig {
        algorithm: "SHA-256",
        constant: "Round Constants K (BE)",
        pattern: &[
            0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5,
            0xdb, 0xa5,
        ],
    },
    CryptoSig {
        algorithm: "SHA-256 / BLAKE3",
        constant: "Initial Hash Vector H0 (LE)",
        pattern: &[
            0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb, 0x72, 0xf3, 0x6e, 0x3c, 0x3a, 0xf5,
            0x4f, 0xa5,
        ],
    },
    CryptoSig {
        algorithm: "SHA-512",
        constant: "Initial Hash Vector H0 (LE)",
        pattern: &[
            0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a, 0x3b, 0xa7, 0xca, 0x84, 0x85, 0xae,
            0x67, 0xbb,
        ],
    },
    CryptoSig {
        algorithm: "ChaCha20 / Salsa20",
        constant: "Sigma 256-bit constant",
        pattern: b"expand 32-byte k",
    },
    CryptoSig {
        algorithm: "ChaCha20 / Salsa20",
        constant: "Tau 128-bit constant",
        pattern: b"expand 16-byte k",
    },
    CryptoSig {
        algorithm: "MD5 / SHA-1",
        constant: "Initial State Vector (LE)",
        pattern: &[
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ],
    },
    CryptoSig {
        algorithm: "MD5",
        constant: "Sine Table K (LE)",
        pattern: &[
            0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8, 0xdb, 0x70, 0x20, 0x24, 0xee, 0xce,
            0xbd, 0xc1,
        ],
    },
    CryptoSig {
        algorithm: "Blowfish",
        constant: "Pi P-Array (LE)",
        pattern: &[
            0x88, 0x6a, 0x3f, 0x24, 0xd3, 0x08, 0xa3, 0x85, 0x2e, 0x8a, 0x19, 0x13, 0x44, 0x73,
            0x70, 0x03,
        ],
    },
    CryptoSig {
        algorithm: "CRC32 (IEEE)",
        constant: "Lookup Table (LE)",
        pattern: &[
            0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51,
            0x09, 0x99,
        ],
    },
    CryptoSig {
        algorithm: "CRC32C (Castagnoli)",
        constant: "Lookup Table (LE)",
        pattern: &[
            0x00, 0x00, 0x00, 0x00, 0x03, 0x83, 0x6b, 0xf2, 0xf7, 0x70, 0x3b, 0xe1, 0xf4, 0xf3,
            0x50, 0x13,
        ],
    },
];

pub fn scan_crypto_constants(data: &[u8], pe: &PeInfo) -> Vec<CryptoFinding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let scan_cap = data.len().min(32 * 1024 * 1024);
    let hay = &data[..scan_cap];

    for sig in SIGNATURES {
        if hay.len() < sig.pattern.len() {
            continue;
        }
        let first = sig.pattern[0];
        let mut i = 0usize;
        let limit = hay.len() - sig.pattern.len();
        let mut hits_for_sig = 0usize;
        while i <= limit && hits_for_sig < 4 && out.len() < 64 {
            if hay[i] == first && &hay[i..i + sig.pattern.len()] == sig.pattern {
                if seen.insert((sig.algorithm, sig.constant, i)) {
                    out.push(CryptoFinding {
                        algorithm: sig.algorithm.into(),
                        constant: sig.constant.into(),
                        offset: i,
                        rva: offset_to_rva(pe, i),
                        section: section_for_offset(pe, i),
                    });
                    hits_for_sig += 1;
                }
                i += sig.pattern.len();
            } else {
                i += 1;
            }
        }
    }

    out.sort_by_key(|f| f.offset);
    out
}
