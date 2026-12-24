use serde::Serialize;
use sha2::{Digest, Sha256};

const MD5_SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

#[derive(Debug, Clone, Serialize)]
pub struct EntropySample {
    pub offset: usize,
    pub entropy: f64,
    pub section: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ByteHistogram {
    pub bins: Vec<u64>,
    pub null_pct: f64,
    pub ascii_pct: f64,
    pub high_pct: f64,
    pub chi_square: f64,
}

pub fn byte_histogram(data: &[u8]) -> ByteHistogram {
    let mut bins = vec![0u64; 256];
    for &b in data {
        bins[b as usize] += 1;
    }
    if data.is_empty() {
        return ByteHistogram {
            bins,
            null_pct: 0.0,
            ascii_pct: 0.0,
            high_pct: 0.0,
            chi_square: 0.0,
        };
    }
    let len = data.len() as f64;
    let null_count = bins[0] as f64;
    let ascii_count: u64 = bins[0x20..=0x7e].iter().sum();
    let high_count: u64 = bins[0x80..=0xff].iter().sum();
    let expected = len / 256.0;
    let mut chi = 0.0f64;
    for &c in &bins {
        let diff = (c as f64) - expected;
        chi += (diff * diff) / expected;
    }
    ByteHistogram {
        bins,
        null_pct: ((null_count / len) * 10000.0).round() / 100.0,
        ascii_pct: (((ascii_count as f64) / len) * 10000.0).round() / 100.0,
        high_pct: (((high_count as f64) / len) * 10000.0).round() / 100.0,
        chi_square: (chi * 100.0).round() / 100.0,
    }
}

fn entropy_from_counts(counts: &[u64; 256], total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let len = total as f64;
    let mut entropy = 0.0;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len())
}

pub fn peak_window_entropy(data: &[u8], window: usize, step: usize) -> f64 {
    if data.is_empty() || window == 0 {
        return 0.0;
    }
    if data.len() <= window {
        return shannon_entropy(data);
    }
    let stride = step.max(1);
    let mut counts = [0u64; 256];
    for &b in &data[..window] {
        counts[b as usize] += 1;
    }
    let mut peak = entropy_from_counts(&counts, window);
    let mut offset = 0usize;
    while offset + stride + window <= data.len() {
        if stride >= window {
            counts.fill(0);
            for &b in &data[offset + stride..offset + stride + window] {
                counts[b as usize] += 1;
            }
        } else {
            for &b in &data[offset..offset + stride] {
                counts[b as usize] -= 1;
            }
            for &b in &data[offset + window..offset + window + stride] {
                counts[b as usize] += 1;
            }
        }
        offset += stride;
        let e = entropy_from_counts(&counts, window);
        if e > peak {
            peak = e;
        }
    }
    let tail_start = data.len() - window;
    if tail_start > offset {
        let tail = shannon_entropy(&data[tail_start..]);
        if tail > peak {
            peak = tail;
        }
    }
    peak
}

pub fn entropy_profile<F>(data: &[u8], max_points: usize, section_lookup: F) -> Vec<EntropySample>
where
    F: Fn(usize) -> String,
{
    if data.is_empty() || max_points == 0 {
        return Vec::new();
    }
    let points = max_points.clamp(16, 240);
    let window = (data.len() / points).clamp(256, 4096).min(data.len());
    if data.len() <= window {
        return vec![EntropySample {
            offset: 0,
            entropy: shannon_entropy(data),
            section: section_lookup(0),
        }];
    }
    let span = data.len() - window;
    let count = points.min(span + 1);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let offset = if count == 1 {
            0
        } else {
            (i * span) / (count - 1)
        };
        let slice = &data[offset..offset + window];
        out.push(EntropySample {
            offset,
            entropy: shannon_entropy(slice),
            section: section_lookup(offset + window / 2),
        });
    }
    out
}

pub fn sparkline(samples: &[EntropySample], width: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if samples.is_empty() || width == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(width);
    for i in 0..width {
        let idx = (i * samples.len()) / width;
        let e = samples[idx.min(samples.len() - 1)].entropy;
        let level = ((e / 8.0) * 7.0).round().clamp(0.0, 7.0) as usize;
        out.push(BARS[level]);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    encode_hex(&digest)
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub fn md5_hex(data: &[u8]) -> String {
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() & 63) != 56 {
        padded.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) & 15),
                32..=47 => (b ^ c ^ d, (3 * i + 5) & 15),
                _ => (c ^ (b | (!d)), (7 * i) & 15),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_SHIFTS[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    encode_hex(&out)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn entropy_bounds_and_profile_hold() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 1024]), 0.0);
        let uniform: Vec<u8> = (0..=255).collect();
        assert_eq!(shannon_entropy(&uniform), 8.0);
        let samples = entropy_profile(&vec![0x55; 4096], 32, |_| ".text".to_string());
        assert_eq!(samples.len(), 32);
        assert_eq!(sparkline(&samples, 8).chars().count(), 8);
    }
}
