use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ClrStreamInfo {
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClrInfo {
    pub major_runtime_version: u16,
    pub minor_runtime_version: u16,
    pub metadata_rva: u32,
    pub metadata_size: u32,
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub entry_point_token: u32,
    pub has_strong_name: bool,
    pub runtime_version: Option<String>,
    pub uncompressed_tables: bool,
    pub streams: Vec<ClrStreamInfo>,
    pub assembly_name: Option<String>,
    pub assembly_refs: Vec<String>,
    pub type_def_count: u32,
    pub method_def_count: u32,
}

pub fn parse_clr<F>(data: &[u8], dir_rva: u32, dir_size: u32, rva_to_off: F) -> Option<ClrInfo>
where
    F: Fn(u32) -> Option<usize>,
{
    if dir_rva == 0 || dir_size < 72 {
        return None;
    }
    let cor_off = rva_to_off(dir_rva)?;
    if cor_off + 72 > data.len() {
        return None;
    }

    let major_runtime_version = read_u16(data, cor_off + 4)?;
    let minor_runtime_version = read_u16(data, cor_off + 6)?;
    let metadata_rva = read_u32(data, cor_off + 8)?;
    let metadata_size = read_u32(data, cor_off + 12)?;
    let flags = read_u32(data, cor_off + 16)?;
    let entry_point_token = read_u32(data, cor_off + 20)?;
    let strong_name_rva = read_u32(data, cor_off + 32).unwrap_or(0);
    let strong_name_size = read_u32(data, cor_off + 36).unwrap_or(0);

    let mut flag_names = Vec::new();
    if (flags & 0x0001) != 0 {
        flag_names.push("ILOnly".into());
    }
    if (flags & 0x0002) != 0 {
        flag_names.push("32BitRequired".into());
    }
    if (flags & 0x0008) != 0 {
        flag_names.push("StrongNameSigned".into());
    }
    if (flags & 0x0010) != 0 {
        flag_names.push("NativeEntryPoint".into());
    }
    if (flags & 0x0001_0000) != 0 {
        flag_names.push("TrackDebugData".into());
    }
    if (flags & 0x0002_0000) != 0 {
        flag_names.push("32BitPreferred".into());
    }

    let mut runtime_version = None;
    let mut streams = Vec::new();
    let mut uncompressed_tables = false;
    let mut assembly_name = None;
    let mut assembly_refs = Vec::new();
    let mut type_def_count = 0u32;
    let mut method_def_count = 0u32;

    if metadata_rva != 0 && metadata_size >= 16 {
        if let Some(meta_off) = rva_to_off(metadata_rva) {
            let meta_end = meta_off
                .saturating_add(metadata_size as usize)
                .min(data.len());
            if meta_off + 16 <= meta_end && &data[meta_off..meta_off + 4] == b"BSJB" {
                let ver_len = read_u32(data, meta_off + 12).unwrap_or(0) as usize;
                let ver_start = meta_off + 16;
                if ver_len > 0 && ver_len <= 256 && ver_start + ver_len <= meta_end {
                    let raw = &data[ver_start..ver_start + ver_len];
                    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let ver = String::from_utf8_lossy(&raw[..nul]).trim().to_string();
                    if !ver.is_empty() {
                        runtime_version = Some(ver);
                    }
                }
                let ver_padded = ver_len.saturating_add(3) & !3;
                let hdr2 = ver_start.saturating_add(ver_padded);
                if hdr2 + 4 <= meta_end {
                    let num_streams = usize::from(read_u16(data, hdr2 + 2).unwrap_or(0)).min(32);
                    let mut cur = hdr2 + 4;
                    let mut tilde_span: Option<(usize, usize)> = None;
                    let mut strings_span: Option<(usize, usize)> = None;

                    for _ in 0..num_streams {
                        if cur + 8 > meta_end {
                            break;
                        }
                        let s_off = read_u32(data, cur).unwrap_or(0);
                        let s_size = read_u32(data, cur + 4).unwrap_or(0);
                        cur += 8;
                        let name_start = cur;
                        while cur < meta_end && cur - name_start < 32 && data[cur] != 0 {
                            cur += 1;
                        }
                        let s_name = String::from_utf8_lossy(&data[name_start..cur]).into_owned();
                        if cur < meta_end {
                            cur += 1;
                        }
                        let consumed = cur - name_start;
                        let pad = (4 - (consumed & 3)) & 3;
                        cur = cur.saturating_add(pad);

                        if s_name == "#-" {
                            uncompressed_tables = true;
                        }
                        let abs_off = meta_off.saturating_add(s_off as usize);
                        let abs_end = abs_off.saturating_add(s_size as usize).min(meta_end);
                        if abs_off < abs_end {
                            if s_name == "#~" || s_name == "#-" {
                                tilde_span = Some((abs_off, abs_end));
                            } else if s_name == "#Strings" {
                                strings_span = Some((abs_off, abs_end));
                            }
                        }
                        streams.push(ClrStreamInfo {
                            name: s_name,
                            offset: s_off,
                            size: s_size,
                        });
                    }

                    if let (Some((t_off, t_end)), Some((s_off, s_end))) = (tilde_span, strings_span)
                    {
                        parse_tilde_tables(
                            &data[t_off..t_end],
                            &data[s_off..s_end],
                            &mut assembly_name,
                            &mut assembly_refs,
                            &mut type_def_count,
                            &mut method_def_count,
                        );
                    }
                }
            }
        }
    }

    Some(ClrInfo {
        major_runtime_version,
        minor_runtime_version,
        metadata_rva,
        metadata_size,
        flags,
        flag_names,
        entry_point_token,
        has_strong_name: (flags & 0x0008) != 0 || (strong_name_rva != 0 && strong_name_size != 0),
        runtime_version,
        uncompressed_tables,
        streams,
        assembly_name,
        assembly_refs,
        type_def_count,
        method_def_count,
    })
}

fn parse_tilde_tables(
    tilde: &[u8],
    strings_heap: &[u8],
    assembly_name: &mut Option<String>,
    assembly_refs: &mut Vec<String>,
    type_def_count: &mut u32,
    method_def_count: &mut u32,
) {
    if tilde.len() < 24 {
        return;
    }
    let heap_sizes = tilde[6];
    let str_idx_sz: usize = if (heap_sizes & 0x01) != 0 { 4 } else { 2 };
    let guid_idx_sz: usize = if (heap_sizes & 0x02) != 0 { 4 } else { 2 };
    let blob_idx_sz: usize = if (heap_sizes & 0x04) != 0 { 4 } else { 2 };
    let valid_mask = read_u64(tilde, 8).unwrap_or(0);

    let mut row_counts = [0u32; 64];
    let mut off = 24usize;
    for (tid, slot) in row_counts.iter_mut().enumerate() {
        if ((valid_mask >> tid) & 1) != 0 {
            let Some(c) = read_u32(tilde, off) else {
                return;
            };
            *slot = c;
            off += 4;
        }
    }
    if (heap_sizes & 0x40) != 0 {
        off = off.saturating_add(4);
        if off > tilde.len() {
            return;
        }
    }
    *type_def_count = row_counts[0x02];
    *method_def_count = row_counts[0x06];

    let small_idx = |tid: usize| -> usize {
        if row_counts[tid] < 65536 {
            2
        } else {
            4
        }
    };
    let coded_idx = |tids: &[usize], tag_bits: u32| -> usize {
        let max_rows = tids.iter().map(|&t| row_counts[t]).max().unwrap_or(0);
        if max_rows < (1u32 << (16 - tag_bits)) {
            2
        } else {
            4
        }
    };

    let res_scope = coded_idx(&[0x00, 0x1a, 0x23, 0x01], 2);
    let type_def_or_ref = coded_idx(&[0x02, 0x01, 0x1b], 2);
    let member_ref_parent = coded_idx(&[0x02, 0x01, 0x1a, 0x06, 0x1b], 3);
    let has_const = coded_idx(&[0x04, 0x08, 0x17], 2);
    let has_ca = coded_idx(
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b,
        ],
        5,
    );
    let ca_type = coded_idx(&[0x06, 0x0a], 3);
    let has_field_marshal = coded_idx(&[0x04, 0x08], 1);
    let has_decl_sec = coded_idx(&[0x02, 0x06, 0x20], 2);
    let has_sem = coded_idx(&[0x14, 0x17], 1);
    let method_def_or_ref = coded_idx(&[0x06, 0x0a], 1);
    let member_fwd = coded_idx(&[0x04, 0x06], 1);

    for (tid, &rows_u32) in row_counts.iter().enumerate().take(0x24) {
        let rows = rows_u32 as usize;
        if rows == 0 {
            continue;
        }
        let row_sz: Option<usize> = match tid {
            0x00 => Some(2 + str_idx_sz + guid_idx_sz * 3),
            0x01 => Some(res_scope + str_idx_sz * 2),
            0x02 => Some(4 + str_idx_sz * 2 + type_def_or_ref + small_idx(0x04) + small_idx(0x06)),
            0x03 => Some(small_idx(0x04)),
            0x04 => Some(2 + str_idx_sz + blob_idx_sz),
            0x05 => Some(small_idx(0x06)),
            0x06 => Some(4 + 2 + 2 + str_idx_sz + blob_idx_sz + small_idx(0x08)),
            0x07 => Some(small_idx(0x08)),
            0x08 => Some(2 + 2 + str_idx_sz),
            0x09 => Some(small_idx(0x02) + type_def_or_ref),
            0x0a => Some(member_ref_parent + str_idx_sz + blob_idx_sz),
            0x0b => Some(2 + has_const + blob_idx_sz),
            0x0c => Some(has_ca + ca_type + blob_idx_sz),
            0x0d => Some(has_field_marshal + blob_idx_sz),
            0x0e => Some(2 + has_decl_sec + blob_idx_sz),
            0x0f => Some(2 + 4 + small_idx(0x02)),
            0x10 => Some(4 + small_idx(0x04)),
            0x11 => Some(blob_idx_sz),
            0x12 => Some(small_idx(0x02) + small_idx(0x14)),
            0x13 => Some(small_idx(0x14)),
            0x14 => Some(2 + str_idx_sz + type_def_or_ref),
            0x15 => Some(small_idx(0x02) + small_idx(0x17)),
            0x16 => Some(small_idx(0x17)),
            0x17 => Some(2 + str_idx_sz + blob_idx_sz),
            0x18 => Some(2 + small_idx(0x06) + has_sem),
            0x19 => Some(small_idx(0x02) + method_def_or_ref * 2),
            0x1a => Some(str_idx_sz),
            0x1b => Some(blob_idx_sz),
            0x1c => Some(2 + member_fwd + str_idx_sz + small_idx(0x1a)),
            0x1d => Some(4 + small_idx(0x04)),
            0x1e => Some(4 + 4),
            0x1f => Some(4),
            0x20 => Some(4 + 8 + 4 + blob_idx_sz + str_idx_sz * 2),
            0x21 => Some(4),
            0x22 => Some(4 + 4 + 4),
            0x23 => Some(8 + 4 + blob_idx_sz + str_idx_sz * 2 + blob_idx_sz),
            _ => None,
        };
        let Some(rsz) = row_sz else {
            return;
        };
        let total = rows.saturating_mul(rsz);
        if off.saturating_add(total) > tilde.len() {
            return;
        }
        if tid == 0x20 {
            let name_off_in_row = 16 + blob_idx_sz;
            if let Some(sidx) = read_idx(tilde, off + name_off_in_row, str_idx_sz) {
                let s = read_heap_cstr(strings_heap, sidx);
                if !s.is_empty() {
                    *assembly_name = Some(s);
                }
            }
        } else if tid == 0x23 {
            let name_off_in_row = 12 + blob_idx_sz;
            for r in 0..rows.min(64) {
                let row_start = off + r * rsz;
                if let Some(sidx) = read_idx(tilde, row_start + name_off_in_row, str_idx_sz) {
                    let s = read_heap_cstr(strings_heap, sidx);
                    if !s.is_empty() && !assembly_refs.contains(&s) {
                        assembly_refs.push(s);
                    }
                }
            }
        }
        off += total;
    }
}

fn read_idx(data: &[u8], off: usize, sz: usize) -> Option<usize> {
    if sz == 4 {
        read_u32(data, off).map(|v| v as usize)
    } else {
        read_u16(data, off).map(usize::from)
    }
}

fn read_heap_cstr(heap: &[u8], off: usize) -> String {
    if off >= heap.len() {
        return String::new();
    }
    let slice = &heap[off..heap.len().min(off + 128)];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul]).into_owned()
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}
