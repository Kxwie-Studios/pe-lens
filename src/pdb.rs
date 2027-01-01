use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

const MSF7_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

#[derive(Debug, Clone, Serialize)]
pub struct PdbSymbol {
    pub name: String,
    pub section: u16,
    pub offset: u32,
    pub rva: Option<u32>,
    pub length: Option<u32>,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PdbInfo {
    pub source_path: Option<String>,
    pub stream_count: usize,
    pub symbols: Vec<PdbSymbol>,
    pub rva_to_name: BTreeMap<u32, String>,
}

fn r16(d: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = d.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn r32(d: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = d.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_msf_stream(
    data: &[u8],
    block_size: usize,
    blocks: &[u32],
    byte_len: usize,
) -> Option<Vec<u8>> {
    if byte_len == 0 || byte_len == 0xffff_ffff {
        return Some(Vec::new());
    }
    let capped = byte_len.min(64 * 1024 * 1024);
    let mut out = Vec::with_capacity(capped);
    for &blk in blocks {
        if out.len() >= capped {
            break;
        }
        let start = (blk as usize).checked_mul(block_size)?;
        let rem = capped - out.len();
        let take = rem.min(block_size);
        let slice = data.get(start..start.checked_add(take)?)?;
        out.extend_from_slice(slice);
    }
    Some(out)
}

pub fn parse_pdb_bytes(data: &[u8], section_rvas: &[u32]) -> Option<PdbInfo> {
    if data.len() < 56 || data.get(0..32)? != MSF7_MAGIC {
        return None;
    }
    let block_size = r32(data, 32)? as usize;
    if !(512..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return None;
    }
    let num_dir_bytes = r32(data, 44)? as usize;
    let block_map_addr = r32(data, 52)? as usize;

    let num_dir_blocks = num_dir_bytes.div_ceil(block_size);
    let bm_off = block_map_addr.checked_mul(block_size)?;
    let mut dir_blocks = Vec::with_capacity(num_dir_blocks.min(4096));
    for i in 0..num_dir_blocks.min(4096) {
        dir_blocks.push(r32(data, bm_off.checked_add(i * 4)?)?);
    }

    let dir_bytes = read_msf_stream(data, block_size, &dir_blocks, num_dir_bytes)?;
    let num_streams = r32(&dir_bytes, 0)? as usize;
    if num_streams == 0 || num_streams > 65536 {
        return None;
    }

    let mut cursor = 4usize;
    let mut stream_sizes = Vec::with_capacity(num_streams);
    for _ in 0..num_streams {
        stream_sizes.push(r32(&dir_bytes, cursor)?);
        cursor += 4;
    }

    let mut stream_blocks: Vec<Vec<u32>> = Vec::with_capacity(num_streams);
    for &sz in &stream_sizes {
        let count = if sz == 0 || sz == u32::MAX {
            0usize
        } else {
            (sz as usize).div_ceil(block_size)
        };
        let mut blks = Vec::with_capacity(count);
        for _ in 0..count {
            blks.push(r32(&dir_bytes, cursor)?);
            cursor += 4;
        }
        stream_blocks.push(blks);
    }

    let dbi = if num_streams > 3 {
        read_msf_stream(
            data,
            block_size,
            &stream_blocks[3],
            stream_sizes[3] as usize,
        )?
    } else {
        return None;
    };
    if dbi.len() < 64 {
        return None;
    }

    let sym_record_stream = r16(&dbi, 20)? as usize;
    if sym_record_stream == 0xffff || sym_record_stream >= num_streams {
        return None;
    }

    let mut resolved_sec_rvas: Vec<u32> = section_rvas.to_vec();
    if resolved_sec_rvas.is_empty() {
        let mod_info_sz = r32(&dbi, 24).unwrap_or(0) as usize;
        let sec_contrib_sz = r32(&dbi, 28).unwrap_or(0) as usize;
        let sec_map_sz = r32(&dbi, 32).unwrap_or(0) as usize;
        let src_info_sz = r32(&dbi, 36).unwrap_or(0) as usize;
        let type_srv_sz = r32(&dbi, 40).unwrap_or(0) as usize;
        let opt_dbg_sz = r32(&dbi, 48).unwrap_or(0) as usize;
        let ec_sub_sz = r32(&dbi, 52).unwrap_or(0) as usize;
        let opt_off = 64usize
            .saturating_add(mod_info_sz)
            .saturating_add(sec_contrib_sz)
            .saturating_add(sec_map_sz)
            .saturating_add(src_info_sz)
            .saturating_add(type_srv_sz)
            .saturating_add(ec_sub_sz);
        if opt_dbg_sz >= 14 {
            if let Some(sec_hdr_stream) = r16(&dbi, opt_off + 12) {
                let idx = sec_hdr_stream as usize;
                if idx < num_streams && sec_hdr_stream != 0xffff {
                    if let Some(sec_bytes) = read_msf_stream(
                        data,
                        block_size,
                        &stream_blocks[idx],
                        stream_sizes[idx] as usize,
                    ) {
                        for chunk in sec_bytes.chunks_exact(40) {
                            if let Some(va) = r32(chunk, 12) {
                                resolved_sec_rvas.push(va);
                            }
                        }
                    }
                }
            }
        }
    }

    let sym_stream = read_msf_stream(
        data,
        block_size,
        &stream_blocks[sym_record_stream],
        stream_sizes[sym_record_stream] as usize,
    )?;

    let mut symbols = Vec::new();
    let mut rva_to_name = BTreeMap::new();
    let mut pos = 0usize;
    while pos + 4 <= sym_stream.len() && symbols.len() < 16_384 {
        let rec_len = r16(&sym_stream, pos)? as usize;
        if rec_len < 2 || pos + 2 + rec_len > sym_stream.len() {
            break;
        }
        let rec = &sym_stream[pos + 2..pos + 2 + rec_len];
        pos += 2 + rec_len;
        let kind = r16(rec, 0)?;

        match kind {
            0x110e if rec.len() > 12 => {
                let off = r32(rec, 6)?;
                let seg = r16(rec, 10)?;
                let name_slice = &rec[12..];
                let end = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                let name = String::from_utf8_lossy(&name_slice[..end]).into_owned();
                if !name.is_empty() {
                    let rva = seg
                        .checked_sub(1)
                        .and_then(|i| resolved_sec_rvas.get(i as usize))
                        .map(|&s_rva| s_rva.saturating_add(off));
                    if let Some(r) = rva {
                        rva_to_name.entry(r).or_insert_with(|| name.clone());
                    }
                    symbols.push(PdbSymbol {
                        name,
                        section: seg,
                        offset: off,
                        rva,
                        length: None,
                        kind: "PUB32".into(),
                    });
                }
            }
            0x110f | 0x1110 if rec.len() > 37 => {
                let len = r32(rec, 18)?;
                let off = r32(rec, 30)?;
                let seg = r16(rec, 34)?;
                let name_slice = &rec[37..];
                let end = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                let name = String::from_utf8_lossy(&name_slice[..end]).into_owned();
                if !name.is_empty() {
                    let rva = seg
                        .checked_sub(1)
                        .and_then(|i| resolved_sec_rvas.get(i as usize))
                        .map(|&s_rva| s_rva.saturating_add(off));
                    if let Some(r) = rva {
                        rva_to_name.insert(r, name.clone());
                    }
                    symbols.push(PdbSymbol {
                        name,
                        section: seg,
                        offset: off,
                        rva,
                        length: Some(len),
                        kind: if kind == 0x1110 {
                            "GPROC32".into()
                        } else {
                            "LPROC32".into()
                        },
                    });
                }
            }
            _ => {}
        }
    }

    Some(PdbInfo {
        source_path: None,
        stream_count: num_streams,
        symbols,
        rva_to_name,
    })
}

pub fn find_local_pdb(pe_path: &Path, embedded_pdb_path: Option<&str>) -> Option<PathBuf> {
    let sibling = pe_path.with_extension("pdb");
    if sibling.is_file() {
        return Some(sibling);
    }
    if let Some(emb) = embedded_pdb_path {
        let p = PathBuf::from(emb);
        if p.is_file() {
            return Some(p);
        }
        if let Some(fname) = p.file_name() {
            if let Some(parent) = pe_path.parent() {
                let cand = parent.join(fname);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

pub fn load_local_pdb_for_pe(
    pe_path: &Path,
    embedded_pdb_path: Option<&str>,
    section_rvas: &[u32],
) -> Option<PdbInfo> {
    let pdb_path = find_local_pdb(pe_path, embedded_pdb_path)?;
    let bytes = fs::read(&pdb_path).ok()?;
    let mut info = parse_pdb_bytes(&bytes, section_rvas)?;
    info.source_path = Some(pdb_path.display().to_string());
    Some(info)
}
