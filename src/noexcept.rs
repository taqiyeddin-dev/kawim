//! noexcept provenance from ELF unwind/LSDA evidence.
//!
//! Neither DWARF nor PDB records `noexcept`. The one sound signal
//! in the binary itself is one-directional: a callsite whose
//! exception action terminates on escape proves the function was
//! compiled as non-throwing at that callsite. Two shapes are
//! recognized, both under the C++ personality
//! (`__gxx_personality_v0`):
//!
//! - gcc: an LSDA with an empty callsite table — no landing pad
//!   covers the call, so the personality terminates on escape.
//! - clang: a callsite landing pad that calls
//!   `__clang_call_terminate` (or `std::terminate` directly).
//!
//! Absence proves nothing: leaf noexcept functions, callers of
//! only-noexcept callees, and gcc `catch (...)` pairs leave no
//! trace. This module therefore only ever reports *proven*
//! addresses; everything else stays unverified, never
//! `noexcept = false`.

use std::collections::{BTreeMap, BTreeSet};

use goblin::elf::Elf;

struct Cie {
    personality: Option<String>,
    lsda_encoding: Option<u8>,
    fde_encoding: u8,
    has_z: bool,
}

fn uleb(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        if shift >= 64 {
            return None;
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

fn sleb(data: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        if shift >= 64 {
            return None;
        }
        result |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            return Some(result);
        }
    }
}

/// Decode a DWARF encoded pointer. `field_vaddr` is the virtual
/// address of the encoded field itself (for pcrel). Returns the
/// target virtual address; indirect encodings return the address
/// of the slot (callers resolve it through relocations).
fn encoded(data: &[u8], pos: &mut usize, encoding: u8, field_vaddr: u64) -> Option<u64> {
    if encoding == 0xff {
        return None;
    }
    let format = encoding & 0x0f;
    let application = encoding & 0x70;
    let raw: u64 = match format {
        0x00 => {
            let bytes = data.get(*pos..*pos + 8)?;
            *pos += 8;
            u64::from_le_bytes(bytes.try_into().ok()?)
        }
        0x01 => uleb(data, pos)?,
        0x02 => {
            let bytes = data.get(*pos..*pos + 2)?;
            *pos += 2;
            u64::from(u16::from_le_bytes(bytes.try_into().ok()?))
        }
        0x03 => {
            let bytes = data.get(*pos..*pos + 4)?;
            *pos += 4;
            u64::from(u32::from_le_bytes(bytes.try_into().ok()?))
        }
        0x04 => {
            let bytes = data.get(*pos..*pos + 8)?;
            *pos += 8;
            u64::from_le_bytes(bytes.try_into().ok()?)
        }
        0x09 => sleb(data, pos)? as u64,
        0x0a => {
            let bytes = data.get(*pos..*pos + 2)?;
            *pos += 2;
            i64::from(i16::from_le_bytes(bytes.try_into().ok()?)) as u64
        }
        0x0b => {
            let bytes = data.get(*pos..*pos + 4)?;
            *pos += 4;
            i64::from(i32::from_le_bytes(bytes.try_into().ok()?)) as u64
        }
        0x0c => {
            let bytes = data.get(*pos..*pos + 8)?;
            *pos += 8;
            u64::from_le_bytes(bytes.try_into().ok()?)
        }
        _ => return None,
    };
    match application {
        0x00 => Some(raw),
        0x10 => Some(field_vaddr.wrapping_add(raw)),
        // textrel/datarel/aligned need bases we do not model;
        // refusing is the honest answer.
        _ => None,
    }
}

fn section<'a>(bytes: &'a [u8], elf: &Elf, name: &str) -> Option<(&'a [u8], u64)> {
    let header = elf
        .section_headers
        .iter()
        .find(|h| elf.shdr_strtab.get_at(h.sh_name) == Some(name))?;
    let start = usize::try_from(header.sh_offset).ok()?;
    let end = start.checked_add(usize::try_from(header.sh_size).ok()?)?;
    Some((bytes.get(start..end)?, header.sh_addr))
}

fn vaddr_slice<'a>(bytes: &'a [u8], elf: &Elf, vaddr: u64, len: usize) -> Option<&'a [u8]> {
    for header in &elf.section_headers {
        if header.sh_addr == 0 || header.sh_size == 0 {
            continue;
        }
        if vaddr >= header.sh_addr && vaddr < header.sh_addr + header.sh_size {
            let offset = usize::try_from(header.sh_offset + (vaddr - header.sh_addr)).ok()?;
            return bytes.get(offset..offset + len.min(4096));
        }
    }
    None
}

/// Relocation slot address -> symbol name (dynamic relocations).
fn reloc_symbols(elf: &Elf) -> BTreeMap<u64, String> {
    let mut map = BTreeMap::new();
    for reloc in elf.dynrelas.iter().chain(elf.dynrels.iter()) {
        if reloc.r_sym == 0 {
            continue;
        }
        if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                map.insert(reloc.r_offset, name.to_string());
            }
        }
    }
    map
}

/// PLT stub address -> symbol name, for `.plt` and `.plt.sec`
/// (16-byte stubs; `.plt`'s first entry is the resolver).
fn plt_symbols(bytes: &[u8], elf: &Elf) -> BTreeMap<u64, String> {
    let mut map = BTreeMap::new();
    let relocs = reloc_symbols(elf);
    // JUMP_SLOT relocations in file order correspond to PLT order.
    let jump_slots: Vec<String> = elf
        .pltrelocs
        .iter()
        .filter_map(|reloc| relocs.get(&reloc.r_offset).cloned())
        .collect();
    for (name, skip_first) in [(".plt", true), (".plt.sec", false)] {
        if let Some((_, addr)) = section(bytes, elf, name) {
            for (i, sym) in jump_slots.iter().enumerate() {
                let index = if skip_first { i + 1 } else { i };
                map.insert(addr + (index as u64) * 16, sym.clone());
            }
        }
    }
    map
}

fn landing_pad_terminates(
    bytes: &[u8],
    elf: &Elf,
    pad_vaddr: u64,
    func_end: u64,
    plt: &BTreeMap<u64, String>,
) -> bool {
    let scan_len = usize::try_from(func_end.saturating_sub(pad_vaddr))
        .unwrap_or(0)
        .min(64);
    let Some(code) = vaddr_slice(bytes, elf, pad_vaddr, scan_len) else {
        return false;
    };
    // Scan for a direct call (E8 rel32) to a terminate helper.
    for i in 0..=code.len().saturating_sub(5) {
        if code[i] == 0xe8 {
            let rel = i32::from_le_bytes(code[i + 1..i + 5].try_into().unwrap());
            let target = (pad_vaddr + i as u64 + 5).wrapping_add(rel as i64 as u64);
            let defined = elf
                .syms
                .iter()
                .find(|sym| sym.st_value == target && target != 0)
                .and_then(|sym| elf.strtab.get_at(sym.st_name))
                .or_else(|| {
                    elf.dynsyms
                        .iter()
                        .find(|sym| sym.st_value == target && target != 0)
                        .and_then(|sym| elf.dynstrtab.get_at(sym.st_name))
                });
            if let Some(name) = plt.get(&target).map(String::as_str).or(defined) {
                if name == "__clang_call_terminate" || name == "_ZSt9terminatev" {
                    return true;
                }
            }
        }
    }
    false
}

/// True when the LSDA proves terminate-on-escape.
fn lsda_proves(
    bytes: &[u8],
    elf: &Elf,
    lsda_vaddr: u64,
    func_start: u64,
    func_end: u64,
    plt: &BTreeMap<u64, String>,
) -> bool {
    let Some(data) = vaddr_slice(bytes, elf, lsda_vaddr, 4096) else {
        return false;
    };
    let mut pos = 0usize;
    let Some(&lpstart_enc) = data.get(pos) else {
        return false;
    };
    pos += 1;
    let lpstart = if lpstart_enc == 0xff {
        func_start
    } else {
        let lpstart_field = lsda_vaddr + pos as u64;
        match encoded(data, &mut pos, lpstart_enc, lpstart_field) {
            Some(v) => v,
            None => return false,
        }
    };
    let Some(&ttype_enc) = data.get(pos) else {
        return false;
    };
    pos += 1;
    if ttype_enc != 0xff && uleb(data, &mut pos).is_none() {
        return false;
    }
    let Some(&callsite_enc) = data.get(pos) else {
        return false;
    };
    pos += 1;
    let Some(table_len) = uleb(data, &mut pos) else {
        return false;
    };
    if table_len == 0 {
        // gcc shape: personality present, no landing pad covers
        // any call — escape terminates.
        return true;
    }
    // clang shape: a callsite landing pad calls the terminate
    // helper. Callsite entries use the header encoding (uleb128
    // in practice).
    let table_end = pos.saturating_add(table_len as usize).min(data.len());
    let mut entries = 0;
    while pos < table_end && entries < 1024 {
        entries += 1;
        let read = |data: &[u8], pos: &mut usize| -> Option<u64> {
            if callsite_enc & 0x0f == 0x01 {
                uleb(data, pos)
            } else {
                {
                    let f = lsda_vaddr + *pos as u64;
                    encoded(data, pos, callsite_enc, f)
                }
            }
        };
        let (Some(_start), Some(_len), Some(pad), Some(_action)) = (
            read(data, &mut pos),
            read(data, &mut pos),
            read(data, &mut pos),
            read(data, &mut pos),
        ) else {
            return false;
        };
        if pad != 0 && landing_pad_terminates(bytes, elf, lpstart + pad, func_end, plt) {
            return true;
        }
    }
    false
}

/// Function start addresses with proven non-throwing provenance.
/// Empty for non-ELF, missing `.eh_frame`, or no evidence.
pub(crate) fn proven_noexcept_addresses(bytes: &[u8]) -> BTreeSet<u64> {
    let mut proven = BTreeSet::new();
    let Ok(goblin::Object::Elf(elf)) = goblin::Object::parse(bytes) else {
        return proven;
    };
    let Some((eh, eh_addr)) = section(bytes, &elf, ".eh_frame") else {
        return proven;
    };
    let relocs = reloc_symbols(&elf);
    let plt = plt_symbols(bytes, &elf);
    let mut cies: BTreeMap<usize, Cie> = BTreeMap::new();
    let mut pos = 0usize;
    while pos + 8 <= eh.len() {
        let entry_start = pos;
        let length = u32::from_le_bytes(eh[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if length == 0 {
            break; // terminator
        }
        if length == 0xffff_ffff {
            break; // 64-bit DWARF eh_frame: not modeled
        }
        let entry_end = entry_start + 4 + length as usize;
        if entry_end > eh.len() || length < 4 {
            break;
        }
        let cie_pointer = u32::from_le_bytes(eh[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if cie_pointer == 0 {
            // CIE
            let mut p = pos;
            let Some(&version) = eh.get(p) else { break };
            p += 1;
            let aug_start = p;
            while eh.get(p).is_some_and(|&b| b != 0) {
                p += 1;
            }
            let augmentation = &eh[aug_start..p];
            p += 1; // NUL
            if uleb(eh, &mut p).is_none() || sleb(eh, &mut p).is_none() {
                break;
            }
            if version == 1 {
                p += 1;
            } else if uleb(eh, &mut p).is_none() {
                break;
            }
            let has_z = augmentation.first() == Some(&b'z');
            let mut cie = Cie {
                personality: None,
                lsda_encoding: None,
                fde_encoding: 0x00,
                has_z,
            };
            if has_z {
                let Some(_aug_len) = uleb(eh, &mut p) else {
                    break;
                };
                for &flag in &augmentation[1..] {
                    match flag {
                        b'P' => {
                            let Some(&enc) = eh.get(p) else { break };
                            p += 1;
                            let field = eh_addr + p as u64;
                            if let Some(slot) = encoded(eh, &mut p, enc, field) {
                                cie.personality = relocs.get(&slot).cloned().or_else(|| {
                                    // Direct (non-indirect) personality:
                                    // match a defined symbol address.
                                    elf.dynsyms.iter().find_map(|sym| {
                                        (sym.st_value == slot && slot != 0).then(|| {
                                            elf.dynstrtab
                                                .get_at(sym.st_name)
                                                .unwrap_or_default()
                                                .to_string()
                                        })
                                    })
                                });
                            }
                        }
                        b'L' => {
                            cie.lsda_encoding = eh.get(p).copied();
                            p += 1;
                        }
                        b'R' => {
                            cie.fde_encoding = eh.get(p).copied().unwrap_or(0);
                            p += 1;
                        }
                        b'S' | b'B' | b'G' => {}
                        _ => {}
                    }
                }
            }
            cies.insert(entry_start, cie);
        } else {
            // FDE: CIE is at (this CIE_pointer field) - cie_pointer.
            let cie_offset = (entry_start + 4).saturating_sub(cie_pointer as usize);
            if let Some(cie) = cies.get(&cie_offset) {
                let mut p = pos;
                let field = eh_addr + p as u64;
                if let Some(func_start) = encoded(eh, &mut p, cie.fde_encoding, field) {
                    // Range uses the format half of the encoding.
                    let range = encoded(eh, &mut p, cie.fde_encoding & 0x0f, 0).unwrap_or(0);
                    let mut lsda = None;
                    if cie.has_z {
                        if let Some(_aug_len) = uleb(eh, &mut p) {
                            if let Some(enc) = cie.lsda_encoding {
                                let field = eh_addr + p as u64;
                                lsda = encoded(eh, &mut p, enc, field);
                            }
                        }
                    }
                    let is_cxx = cie
                        .personality
                        .as_deref()
                        .is_some_and(|n| n == "__gxx_personality_v0");
                    if is_cxx {
                        if let Some(lsda_vaddr) = lsda {
                            if lsda_proves(
                                bytes,
                                &elf,
                                lsda_vaddr,
                                func_start,
                                func_start + range,
                                &plt,
                            ) {
                                proven.insert(func_start);
                            }
                        }
                    }
                }
            }
        }
        pos = entry_end;
    }
    proven
}
