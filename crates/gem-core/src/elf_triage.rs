//! Raw-byte ELF triage shared by inspect/corpus pivots.
//!
//! Runs alongside `goblin`: on malformed/truncated ELFs this still emits
//! partial, evidence-backed triage. Checked slicing only, bounded loops.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::hash::sha256_hex;
use crate::normalize::normalize_import;
use crate::pe_triage::PeTriageDiagnostic;

pub const MAX_ELF_TRIAGE_SECTIONS: usize = 1024;
pub const MAX_ELF_TRIAGE_SEGMENTS: usize = 1024;
pub const MAX_ELF_TRIAGE_DYN: usize = 4096;
pub const MAX_ELF_TRIAGE_SYMBOLS: usize = 8192;
pub const MAX_ELF_NOTE_BYTES: usize = 64 * 1024;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fff9; // 1879048187
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;
const DF_1_PIE: u64 = 0x0800_0000;
const NT_GNU_BUILD_ID: u32 = 3;
const STB_LOCAL: u8 = 0;
const SHN_UNDEF: u16 = 0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElfEntropy {
    pub full_file: f64,
    pub sections: Vec<ElfSectionEntropy>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElfSectionEntropy {
    pub index: usize,
    pub name: String,
    pub section_type: u32,
    pub flags: u64,
    pub offset: u64,
    pub size: u64,
    pub hashed_size: u64,
    pub sha256: Option<String>,
    pub entropy: Option<f64>,
    pub clamped_to_eof: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfBuildId {
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfDynamicInfo {
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub bind_now: bool,
    pub flags: u64,
    pub flags1: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSecurity {
    pub nx: Option<bool>,
    pub pie: Option<bool>,
    pub relro: String,
    pub stack_canary: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfAnomaly {
    pub code: String,
    pub message: String,
    pub section_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElfTriage {
    pub entropy: ElfEntropy,
    pub build_id: Option<ElfBuildId>,
    pub dynamic: ElfDynamicInfo,
    pub security: ElfSecurity,
    pub import_hash_sha256: Option<String>,
    pub import_count: usize,
    pub anomalies: Vec<ElfAnomaly>,
    pub diagnostics: Vec<PeTriageDiagnostic>,
}

#[derive(Clone)]
struct SectionRaw {
    index: usize,
    name_off: u32,
    sh_type: u32,
    sh_flags: u64,
    _sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    _sh_entsize: u64,
}

#[derive(Clone)]
struct SegmentRaw {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_filesz: u64,
    p_vaddr: u64,
    p_memsz: u64,
}

pub(crate) fn triage_elf_bytes(bytes: &[u8]) -> Option<ElfTriage> {
    if bytes.len() < 16 || bytes.get(0..4) != Some(&[0x7f, b'E', b'L', b'F']) {
        return None;
    }
    let mut diagnostics = Vec::new();
    let mut anomalies = Vec::new();
    let class = bytes.get(4).copied().unwrap_or(0);
    let data = bytes.get(5).copied().unwrap_or(0);
    let is_64 = match class {
        2 => true,
        1 => false,
        _ => {
            diagnostics.push(d(PeDiagCode::Malformed, "unknown ELF class"));
            return Some(empty_triage(bytes, diagnostics, anomalies));
        }
    };
    let le = match data {
        1 => true,
        2 => false,
        _ => {
            diagnostics.push(d(PeDiagCode::Malformed, "unknown ELF endianness"));
            return Some(empty_triage(bytes, diagnostics, anomalies));
        }
    };
    let r = Reader { bytes, le, is_64 };

    let e_type = r.u16(16).unwrap_or(0);
    let e_entry = r.uaddr(24).unwrap_or(0);
    let e_phoff = r.uoff(if is_64 { 32 } else { 28 }).unwrap_or(0);
    let e_shoff = r.uoff(if is_64 { 40 } else { 32 }).unwrap_or(0);
    let e_phentsize = r.u16(if is_64 { 54 } else { 42 }).unwrap_or(0) as u64;
    let e_phnum = r.u16(if is_64 { 56 } else { 44 }).unwrap_or(0) as u64;
    let e_shentsize = r.u16(if is_64 { 58 } else { 46 }).unwrap_or(0) as u64;
    let e_shnum = r.u16(if is_64 { 60 } else { 48 }).unwrap_or(0) as u64;
    let e_shstrndx = r.u16(if is_64 { 62 } else { 50 }).unwrap_or(0) as usize;

    let segments = parse_segments(&r, e_phoff, e_phentsize, e_phnum, &mut diagnostics);
    let sections = parse_sections(&r, e_shoff, e_shentsize, e_shnum, &mut diagnostics);

    let shstr = load_shstrtab(bytes, &sections, e_shstrndx, &mut diagnostics);

    let entropy = compute_entropy(bytes, &sections, &shstr, &mut diagnostics);
    let build_id = extract_build_id(bytes, &sections, &segments, &mut diagnostics);
    let dynamic = extract_dynamic(bytes, &r, &sections, &segments, &shstr, &mut diagnostics);
    let (import_hash_sha256, import_count) =
        compute_import_hash(bytes, &r, &sections, &shstr, &mut diagnostics);
    let security = compute_security(
        &SecurityCtx {
            bytes,
            r: &r,
            sections: &sections,
            segments: &segments,
            e_type,
            dynamic: &dynamic,
        },
        &mut diagnostics,
    );
    compute_anomalies(bytes, &segments, &sections, &shstr, e_entry, &mut anomalies);

    Some(ElfTriage {
        entropy,
        build_id,
        dynamic,
        security,
        import_hash_sha256,
        import_count,
        anomalies,
        diagnostics,
    })
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    bytes: &'a [u8],
    le: bool,
    is_64: bool,
}
impl<'a> Reader<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        let b = self.bytes.get(off..off + 2)?;
        let a: [u8; 2] = b.try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    }
    fn u32(&self, off: usize) -> Option<u32> {
        let b = self.bytes.get(off..off + 4)?;
        let a: [u8; 4] = b.try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    }
    fn u64(&self, off: usize) -> Option<u64> {
        let b = self.bytes.get(off..off + 8)?;
        let a: [u8; 8] = b.try_into().ok()?;
        Some(if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    }
    fn uoff(&self, off: usize) -> Option<u64> {
        if self.is_64 {
            self.u64(off)
        } else {
            self.u32(off).map(u64::from)
        }
    }
    fn uaddr(&self, off: usize) -> Option<u64> {
        self.uoff(off)
    }
}

#[derive(Clone, Copy)]
enum PeDiagCode {
    Malformed,
    Truncated,
    OutOfBounds,
}
fn d(code: PeDiagCode, msg: impl Into<String>) -> PeTriageDiagnostic {
    let c = match code {
        PeDiagCode::Malformed => "ELF_MALFORMED",
        PeDiagCode::Truncated => "ELF_TRUNCATED",
        PeDiagCode::OutOfBounds => "ELF_OUT_OF_BOUNDS",
    };
    PeTriageDiagnostic {
        code: c.to_string(),
        message: msg.into(),
    }
}

fn empty_triage(
    bytes: &[u8],
    diagnostics: Vec<PeTriageDiagnostic>,
    anomalies: Vec<ElfAnomaly>,
) -> ElfTriage {
    ElfTriage {
        entropy: ElfEntropy {
            full_file: shannon(bytes),
            sections: Vec::new(),
        },
        build_id: None,
        dynamic: ElfDynamicInfo {
            interpreter: None,
            soname: None,
            rpath: None,
            runpath: None,
            bind_now: false,
            flags: 0,
            flags1: 0,
        },
        security: ElfSecurity {
            nx: None,
            pie: None,
            relro: "none".to_string(),
            stack_canary: None,
        },
        import_hash_sha256: None,
        import_count: 0,
        anomalies,
        diagnostics,
    }
}

fn parse_segments(
    r: &Reader<'_>,
    phoff: u64,
    entsize: u64,
    count: u64,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Vec<SegmentRaw> {
    let mut out = Vec::new();
    if phoff == 0 || count == 0 {
        return out;
    }
    let min_entsize = if r.is_64 { 56u64 } else { 32u64 };
    if entsize < min_entsize {
        diagnostics.push(d(
            PeDiagCode::Malformed,
            "program header entry size too small",
        ));
        return out;
    }
    let max = count.min(MAX_ELF_TRIAGE_SEGMENTS as u64);
    if count as usize > MAX_ELF_TRIAGE_SEGMENTS {
        diagnostics.push(d(
            PeDiagCode::Truncated,
            format!("program header table truncated to {MAX_ELF_TRIAGE_SEGMENTS} entries"),
        ));
    }
    for i in 0..max {
        let Some(base) = phoff.checked_add(i.saturating_mul(entsize)) else {
            diagnostics.push(d(PeDiagCode::OutOfBounds, "program header offset overflow"));
            break;
        };
        let b = base as usize;
        let Some(seg) = (|| {
            if r.is_64 {
                Some(SegmentRaw {
                    p_type: r.u32(b)?,
                    p_flags: r.u32(b + 4)?,
                    p_offset: r.u64(b + 8)?,
                    p_vaddr: r.u64(b + 16)?,
                    p_filesz: r.u64(b + 32)?,
                    p_memsz: r.u64(b + 40)?,
                })
            } else {
                Some(SegmentRaw {
                    p_type: r.u32(b)?,
                    p_offset: r.u32(b + 4)? as u64,
                    p_vaddr: r.u32(b + 8)? as u64,
                    p_filesz: r.u32(b + 16)? as u64,
                    p_memsz: r.u32(b + 20)? as u64,
                    p_flags: r.u32(b + 24)?,
                })
            }
        })() else {
            diagnostics.push(d(
                PeDiagCode::OutOfBounds,
                format!("program header {i} out of bounds"),
            ));
            break;
        };
        out.push(seg);
    }
    out
}

fn parse_sections(
    r: &Reader<'_>,
    shoff: u64,
    entsize: u64,
    count: u64,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Vec<SectionRaw> {
    let mut out = Vec::new();
    if shoff == 0 || count == 0 {
        return out;
    }
    let min_entsize = if r.is_64 { 64u64 } else { 40u64 };
    if entsize < min_entsize {
        diagnostics.push(d(
            PeDiagCode::Malformed,
            "section header entry size too small",
        ));
        return out;
    }
    let max = count.min(MAX_ELF_TRIAGE_SECTIONS as u64);
    if count as usize > MAX_ELF_TRIAGE_SECTIONS {
        diagnostics.push(d(
            PeDiagCode::Truncated,
            format!("section header table truncated to {MAX_ELF_TRIAGE_SECTIONS} entries"),
        ));
    }
    for i in 0..max {
        let Some(base) = shoff.checked_add(i.saturating_mul(entsize)) else {
            diagnostics.push(d(PeDiagCode::OutOfBounds, "section header offset overflow"));
            break;
        };
        let b = base as usize;
        let Some(sec) = (|| {
            if r.is_64 {
                Some(SectionRaw {
                    index: i as usize,
                    name_off: r.u32(b)?,
                    sh_type: r.u32(b + 4)?,
                    sh_flags: r.u64(b + 8)?,
                    _sh_addr: r.u64(b + 16)?,
                    sh_offset: r.u64(b + 24)?,
                    sh_size: r.u64(b + 32)?,
                    sh_link: r.u32(b + 40)?,
                    _sh_entsize: r.u64(b + 56)?,
                })
            } else {
                Some(SectionRaw {
                    index: i as usize,
                    name_off: r.u32(b)?,
                    sh_type: r.u32(b + 4)?,
                    sh_flags: r.u32(b + 8)? as u64,
                    _sh_addr: r.u32(b + 12)? as u64,
                    sh_offset: r.u32(b + 16)? as u64,
                    sh_size: r.u32(b + 20)? as u64,
                    sh_link: r.u32(b + 24)?,
                    _sh_entsize: r.u32(b + 36)? as u64,
                })
            }
        })() else {
            diagnostics.push(d(
                PeDiagCode::OutOfBounds,
                format!("section header {i} out of bounds"),
            ));
            break;
        };
        out.push(sec);
    }
    out
}

fn load_shstrtab(
    bytes: &[u8],
    sections: &[SectionRaw],
    e_shstrndx: usize,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Vec<u8> {
    let Some(sec) = sections.get(e_shstrndx) else {
        if !sections.is_empty() {
            diagnostics.push(d(
                PeDiagCode::Malformed,
                "section name string table index out of range",
            ));
        }
        return Vec::new();
    };
    if sec.sh_type != SHT_STRTAB {
        diagnostics.push(d(
            PeDiagCode::Malformed,
            "section name table has unexpected type",
        ));
    }
    slice_checked(bytes, sec.sh_offset, sec.sh_size, diagnostics, "shstrtab").to_vec()
}

fn section_name(shstr: &[u8], off: u32) -> String {
    let start = off as usize;
    if start >= shstr.len() {
        return String::new();
    }
    let tail = shstr.get(start..).unwrap_or(&[]);
    let end = tail
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(tail.len().min(MAX_ELF_NOTE_BYTES));
    String::from_utf8_lossy(tail.get(..end).unwrap_or(&[])).to_string()
}

fn slice_checked<'a>(
    bytes: &'a [u8],
    offset: u64,
    size: u64,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
    label: &str,
) -> &'a [u8] {
    let Ok(start) = usize::try_from(offset) else {
        diagnostics.push(d(
            PeDiagCode::OutOfBounds,
            format!("{label} offset overflow"),
        ));
        return &[];
    };
    let Ok(len) = usize::try_from(size) else {
        diagnostics.push(d(PeDiagCode::OutOfBounds, format!("{label} size overflow")));
        return &[];
    };
    let Some(end) = start.checked_add(len) else {
        diagnostics.push(d(
            PeDiagCode::OutOfBounds,
            format!("{label} range overflow"),
        ));
        return &[];
    };
    if start > bytes.len() || end > bytes.len() {
        diagnostics.push(d(
            PeDiagCode::Truncated,
            format!("{label} extends past end of file"),
        ));
        if start >= bytes.len() {
            return &[];
        }
        return bytes.get(start..bytes.len()).unwrap_or(&[]);
    }
    bytes.get(start..end).unwrap_or(&[])
}

fn shannon(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in bytes {
        if let Some(slot) = counts.get_mut(*b as usize) {
            *slot += 1;
        }
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts {
        if count == 0 {
            continue;
        }
        let p = f64::from(count) / len;
        entropy -= p * p.log2();
    }
    (entropy * 10_000.0).round() / 10_000.0
}

fn compute_entropy(
    bytes: &[u8],
    sections: &[SectionRaw],
    shstr: &[u8],
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> ElfEntropy {
    let full_file = shannon(bytes);
    let mut out = Vec::new();
    for sec in sections {
        let name = section_name(shstr, sec.name_off);
        let mut clamped = false;
        let mut data: &[u8] = &[];
        let mut hashed_size = 0u64;
        if sec.sh_type != SHT_NOBITS && sec.sh_size != 0 {
            let start = sec.sh_offset as usize;
            let size = sec.sh_size as usize;
            if sec.sh_offset > bytes.len() as u64 {
                diagnostics.push(d(
                    PeDiagCode::OutOfBounds,
                    format!("section {} offset out of range", sec.index),
                ));
            } else {
                let available = bytes.len().saturating_sub(start);
                let take = size.min(available);
                clamped = take < size;
                if clamped {
                    diagnostics.push(d(
                        PeDiagCode::Truncated,
                        format!("section {} extends past end of file", sec.index),
                    ));
                }
                data = bytes.get(start..start.saturating_add(take)).unwrap_or(&[]);
                hashed_size = data.len() as u64;
            }
        }
        let (ent, sha) = if sec.sh_type == SHT_NOBITS {
            (None, None)
        } else if sec.sh_size == 0 {
            (Some(0.0), Some(sha256_hex(&[])))
        } else if data.is_empty() {
            (None, None)
        } else {
            (Some(shannon(data)), Some(sha256_hex(data)))
        };
        out.push(ElfSectionEntropy {
            index: sec.index,
            name,
            section_type: sec.sh_type,
            flags: sec.sh_flags,
            offset: sec.sh_offset,
            size: sec.sh_size,
            hashed_size,
            sha256: sha,
            entropy: ent,
            clamped_to_eof: clamped,
        });
    }
    ElfEntropy {
        full_file,
        sections: out,
    }
}

fn parse_notes_from_blob(blob: &[u8], source: &str) -> Vec<(u32, String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 12 <= blob.len() && out.len() < 256 {
        let Some(namesz) = read_u32_le(blob, off) else {
            break;
        };
        let Some(descsz) = read_u32_le(blob, off + 4) else {
            break;
        };
        let Some(ntype) = read_u32_le(blob, off + 8) else {
            break;
        };
        let name_start = off + 12;
        let name_end = match name_start.checked_add(namesz as usize) {
            Some(v) => v,
            None => break,
        };
        let desc_start = align4(name_end);
        let desc_end = match desc_start.checked_add(descsz as usize) {
            Some(v) => v,
            None => break,
        };
        if name_end > blob.len() || desc_end > blob.len() {
            break;
        }
        let name_bytes = blob.get(name_start..name_end).unwrap_or(&[]);
        let name_len = name_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(name_bytes.get(..name_len).unwrap_or(&[])).to_string();
        let desc = blob.get(desc_start..desc_end).unwrap_or(&[]).to_vec();
        out.push((ntype, name, desc));
        let next = align4(desc_end);
        if next <= off {
            break;
        }
        off = next;
        if off > MAX_ELF_NOTE_BYTES {
            break;
        }
        let _ = source;
    }
    out
}

fn align4(v: usize) -> usize {
    (v + 3) & !3
}
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off + 4)?;
    let a: [u8; 4] = b.try_into().ok()?;
    Some(u32::from_le_bytes(a))
}

fn extract_build_id(
    bytes: &[u8],
    sections: &[SectionRaw],
    segments: &[SegmentRaw],
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Option<ElfBuildId> {
    // Prefer .note.gnu.build-id section
    for sec in sections {
        if sec.sh_type != 7 {
            continue;
        } // SHT_NOTE
        let blob = slice_checked(
            bytes,
            sec.sh_offset,
            sec.sh_size.min(MAX_ELF_NOTE_BYTES as u64),
            diagnostics,
            "note section",
        );
        for (ntype, name, desc) in parse_notes_from_blob(blob, "section") {
            if ntype == NT_GNU_BUILD_ID && name == "GNU" && !desc.is_empty() {
                return Some(ElfBuildId {
                    value: hex_lower(&desc),
                    source: "section".to_string(),
                });
            }
        }
    }
    // fallback PT_NOTE
    for seg in segments {
        if seg.p_type != PT_NOTE {
            continue;
        }
        let blob = slice_checked(
            bytes,
            seg.p_offset,
            seg.p_filesz.min(MAX_ELF_NOTE_BYTES as u64),
            diagnostics,
            "PT_NOTE",
        );
        for (ntype, name, desc) in parse_notes_from_blob(blob, "segment") {
            if ntype == NT_GNU_BUILD_ID && name == "GNU" && !desc.is_empty() {
                return Some(ElfBuildId {
                    value: hex_lower(&desc),
                    source: "segment".to_string(),
                });
            }
        }
    }
    None
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn extract_dynamic(
    bytes: &[u8],
    r: &Reader<'_>,
    sections: &[SectionRaw],
    segments: &[SegmentRaw],
    _shstr: &[u8],
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> ElfDynamicInfo {
    let mut info = ElfDynamicInfo {
        interpreter: None,
        soname: None,
        rpath: None,
        runpath: None,
        bind_now: false,
        flags: 0,
        flags1: 0,
    };

    // interpreter from PT_INTERP
    for seg in segments {
        if seg.p_type == PT_INTERP {
            let blob = slice_checked(
                bytes,
                seg.p_offset,
                seg.p_filesz.min(4096),
                diagnostics,
                "PT_INTERP",
            );
            let end = blob.iter().position(|b| *b == 0).unwrap_or(blob.len());
            let s = String::from_utf8_lossy(blob.get(..end).unwrap_or(&[])).to_string();
            if !s.is_empty() {
                info.interpreter = Some(s);
            }
            break;
        }
    }

    // find PT_DYNAMIC
    let dyn_seg = segments.iter().find(|s| s.p_type == PT_DYNAMIC).cloned();
    let Some(dyn_seg) = dyn_seg else {
        return info;
    };
    let dyn_blob = slice_checked(
        bytes,
        dyn_seg.p_offset,
        dyn_seg.p_filesz.min(256 * 1024),
        diagnostics,
        "PT_DYNAMIC",
    );
    let ent_size = if r.is_64 { 16usize } else { 8usize };
    let mut dt_strtab: Option<u64> = None;
    let mut dt_strsz: Option<u64> = None;
    let mut dt_soname: Option<u64> = None;
    let mut dt_rpath: Option<u64> = None;
    let mut dt_runpath: Option<u64> = None;
    let mut needed_count = 0usize;
    let mut entries = 0usize;
    let mut off = 0usize;
    while off + ent_size <= dyn_blob.len() && entries < MAX_ELF_TRIAGE_DYN {
        let (tag, val) = if r.is_64 {
            let Some(tag) = read_i64_le_or_be(dyn_blob, off, r.le) else {
                break;
            };
            let Some(val) = read_u64_le_or_be(dyn_blob, off + 8, r.le) else {
                break;
            };
            (tag, val)
        } else {
            let Some(tag) = read_i32_le_or_be(dyn_blob, off, r.le).map(i64::from) else {
                break;
            };
            let Some(val) = read_u32_le_or_be(dyn_blob, off + 4, r.le).map(u64::from) else {
                break;
            };
            (tag, val)
        };
        entries += 1;
        off += ent_size;
        if tag == DT_NULL {
            break;
        }
        match tag {
            x if x == DT_STRTAB => dt_strtab = Some(val),
            x if x == DT_STRSZ => dt_strsz = Some(val),
            x if x == DT_SONAME => dt_soname = Some(val),
            x if x == DT_RPATH => dt_rpath = Some(val),
            x if x == DT_RUNPATH => dt_runpath = Some(val),
            x if x == DT_FLAGS => {
                info.flags = val;
                if (val & DF_BIND_NOW) != 0 {
                    info.bind_now = true;
                }
            }
            x if x == DT_FLAGS_1 => {
                info.flags1 = val;
                if (val & DF_1_NOW) != 0 {
                    info.bind_now = true;
                }
            }
            x if x == DT_NEEDED => {
                needed_count += 1;
                let _ = needed_count;
            }
            _ => {}
        }
    }

    // Resolve dynstr: map DT_STRTAB vaddr to file offset via segments
    if let Some(strtab_va) = dt_strtab {
        let strsz = dt_strsz.unwrap_or(4096).min(1024 * 1024);
        if let Some(strtab_off) = vaddr_to_offset(segments, strtab_va) {
            let dynstr = slice_checked(bytes, strtab_off, strsz, diagnostics, "dynstr");
            info.soname = read_dynstr(dynstr, dt_soname);
            info.rpath = read_dynstr(dynstr, dt_rpath);
            info.runpath = read_dynstr(dynstr, dt_runpath);
        } else {
            // fallback: try to find SHT_STRTAB named .dynstr
            let _ = dynstr_fallback(
                bytes, sections, _shstr, &mut info, dt_soname, dt_rpath, dt_runpath,
            );
        }
    } else {
        let _ = dynstr_fallback(
            bytes, sections, _shstr, &mut info, dt_soname, dt_rpath, dt_runpath,
        );
    }
    info
}

fn dynstr_fallback(
    bytes: &[u8],
    sections: &[SectionRaw],
    shstr: &[u8],
    info: &mut ElfDynamicInfo,
    soname: Option<u64>,
    rpath: Option<u64>,
    runpath: Option<u64>,
) -> Option<()> {
    let sec = sections
        .iter()
        .find(|s| section_name(shstr, s.name_off) == ".dynstr" && s.sh_type == SHT_STRTAB)?;
    let start = usize::try_from(sec.sh_offset).ok()?;
    let len = usize::try_from(sec.sh_size.min(1024 * 1024)).ok()?;
    let end = start.checked_add(len)?;
    let dynstr = bytes.get(start..end)?;
    if info.soname.is_none() {
        info.soname = read_dynstr(dynstr, soname);
    }
    if info.rpath.is_none() {
        info.rpath = read_dynstr(dynstr, rpath);
    }
    if info.runpath.is_none() {
        info.runpath = read_dynstr(dynstr, runpath);
    }
    Some(())
}

fn read_dynstr(dynstr: &[u8], off: Option<u64>) -> Option<String> {
    let off = usize::try_from(off?).ok()?;
    if off >= dynstr.len() {
        return None;
    }
    let tail = dynstr.get(off..)?;
    let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
    let s = String::from_utf8_lossy(tail.get(..end)?).to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn read_u32_le_or_be(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    let b = bytes.get(off..off + 4)?;
    let a: [u8; 4] = b.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(a)
    } else {
        u32::from_be_bytes(a)
    })
}
fn read_u64_le_or_be(bytes: &[u8], off: usize, le: bool) -> Option<u64> {
    let b = bytes.get(off..off + 8)?;
    let a: [u8; 8] = b.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(a)
    } else {
        u64::from_be_bytes(a)
    })
}
fn read_i32_le_or_be(bytes: &[u8], off: usize, le: bool) -> Option<i32> {
    read_u32_le_or_be(bytes, off, le).map(|v| v as i32)
}
fn read_i64_le_or_be(bytes: &[u8], off: usize, le: bool) -> Option<i64> {
    read_u64_le_or_be(bytes, off, le).map(|v| v as i64)
}

fn vaddr_to_offset(segments: &[SegmentRaw], vaddr: u64) -> Option<u64> {
    for seg in segments {
        if seg.p_type != PT_LOAD {
            continue;
        }
        let start = seg.p_vaddr;
        let end = start.checked_add(seg.p_filesz)?;
        if vaddr >= start && vaddr < end {
            let delta = vaddr.checked_sub(start)?;
            return seg.p_offset.checked_add(delta);
        }
    }
    None
}

fn compute_import_hash(
    bytes: &[u8],
    r: &Reader<'_>,
    sections: &[SectionRaw],
    shstr: &[u8],
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> (Option<String>, usize) {
    let mut imports = collect_dynamic_import_names(bytes, r, sections, shstr, diagnostics);
    let count = imports.len();
    if imports.is_empty() {
        return (None, 0);
    }
    imports.sort();
    imports.dedup();
    let mut joined = String::new();
    for (i, name) in imports.iter().enumerate() {
        if i > 0 {
            joined.push('\n');
        }
        joined.push_str(name);
    }
    (Some(sha256_hex(joined.as_bytes())), count)
}

fn collect_dynamic_import_names(
    bytes: &[u8],
    r: &Reader<'_>,
    sections: &[SectionRaw],
    _shstr: &[u8],
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(dynsym) = sections.iter().find(|s| s.sh_type == SHT_DYNSYM) else {
        return out;
    };
    let strsec = sections.get(dynsym.sh_link as usize);
    let Some(strsec) = strsec else {
        diagnostics.push(d(PeDiagCode::Malformed, "dynsym string table link missing"));
        return out;
    };
    let str_blob = slice_checked(
        bytes,
        strsec.sh_offset,
        strsec.sh_size.min(2 * 1024 * 1024),
        diagnostics,
        "dynstr",
    );
    let ent_size = if r.is_64 { 24usize } else { 16usize };
    let sym_size = usize::try_from(
        dynsym
            .sh_size
            .min((MAX_ELF_TRIAGE_SYMBOLS * ent_size) as u64),
    )
    .unwrap_or(0);
    let start = usize::try_from(dynsym.sh_offset).unwrap_or(bytes.len());
    let Some(end) = start.checked_add(sym_size) else {
        return out;
    };
    let blob = bytes.get(start..end.min(bytes.len())).unwrap_or(&[]);
    let mut off = 0usize;
    let mut seen = 0usize;
    while off + ent_size <= blob.len() && seen < MAX_ELF_TRIAGE_SYMBOLS {
        seen += 1;
        let Some(name_off) = read_u32_le_or_be(blob, off, r.le) else {
            break;
        };
        let (st_shndx, st_info) = if r.is_64 {
            let info = blob.get(off + 4).copied().unwrap_or(0);
            let shndx = read_u16_le_or_be(blob, off + 6, r.le).unwrap_or(0);
            (shndx, info)
        } else {
            let shndx = read_u16_le_or_be(blob, off + 14, r.le).unwrap_or(0);
            let info = blob.get(off + 12).copied().unwrap_or(0);
            (shndx, info)
        };
        off += ent_size;
        let bind = st_info >> 4;
        let _stype = st_info & 0x0f;
        if st_shndx != SHN_UNDEF || bind == STB_LOCAL {
            continue;
        }
        let Some(name) = read_dynstr(str_blob, Some(u64::from(name_off))) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let normalized = normalize_import(&name, &std::collections::BTreeMap::new());
        out.push(normalized.normalized_value);
    }
    out
}

fn read_u16_le_or_be(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = bytes.get(off..off + 2)?;
    let a: [u8; 2] = b.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(a)
    } else {
        u16::from_be_bytes(a)
    })
}

struct SecurityCtx<'a> {
    bytes: &'a [u8],
    r: &'a Reader<'a>,
    sections: &'a [SectionRaw],
    segments: &'a [SegmentRaw],
    e_type: u16,
    dynamic: &'a ElfDynamicInfo,
}

fn compute_security(
    ctx: &SecurityCtx<'_>,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> ElfSecurity {
    let segments = ctx.segments;
    let sections = ctx.sections;
    let e_type = ctx.e_type;
    let dynamic = ctx.dynamic;
    let bytes = ctx.bytes;
    let r = ctx.r;
    let gnu_stack = segments.iter().find(|s| s.p_type == PT_GNU_STACK);
    let nx = gnu_stack.map(|s| (s.p_flags & PF_X) == 0);

    let has_relro = segments.iter().any(|s| s.p_type == PT_GNU_RELRO);
    let relro = if has_relro && dynamic.bind_now {
        "full".to_string()
    } else if has_relro {
        "partial".to_string()
    } else {
        "none".to_string()
    };

    let pie = match e_type {
        ET_EXEC => Some(false),
        ET_DYN => {
            let has_interp =
                segments.iter().any(|s| s.p_type == PT_INTERP) || dynamic.interpreter.is_some();
            let pie_flag = (dynamic.flags1 & DF_1_PIE) != 0;
            if has_interp || pie_flag {
                Some(true)
            } else {
                Some(false)
            } // shared object / not PIE executable
        }
        _ => None,
    };

    let stack_canary = detect_stack_canary(bytes, r, sections, &[], diagnostics);

    ElfSecurity {
        nx,
        pie,
        relro,
        stack_canary,
    }
}

fn detect_stack_canary(
    bytes: &[u8],
    r: &Reader<'_>,
    sections: &[SectionRaw],
    _shstr: &[u8],
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Option<bool> {
    let names = [
        "__stack_chk_fail",
        "__stack_chk_guard",
        "__stack_chk_fail_local",
    ];
    for sec in sections {
        if sec.sh_type != SHT_DYNSYM && sec.sh_type != SHT_SYMTAB {
            continue;
        }
        let strsec = match sections.get(sec.sh_link as usize) {
            Some(s) => s,
            None => continue,
        };
        let str_blob = slice_checked(
            bytes,
            strsec.sh_offset,
            strsec.sh_size.min(2 * 1024 * 1024),
            diagnostics,
            "symbol strings",
        );
        let ent_size = if r.is_64 { 24usize } else { 16usize };
        let sym_size = usize::try_from(sec.sh_size.min((MAX_ELF_TRIAGE_SYMBOLS * ent_size) as u64))
            .unwrap_or(0);
        let start = usize::try_from(sec.sh_offset).unwrap_or(bytes.len());
        let Some(end) = start.checked_add(sym_size) else {
            continue;
        };
        let blob = bytes.get(start..end.min(bytes.len())).unwrap_or(&[]);
        let mut off = 0usize;
        let mut seen = 0usize;
        while off + ent_size <= blob.len() && seen < MAX_ELF_TRIAGE_SYMBOLS {
            seen += 1;
            let Some(name_off) = read_u32_le_or_be(blob, off, r.le) else {
                break;
            };
            off += ent_size;
            let Some(name) = read_dynstr(str_blob, Some(u64::from(name_off))) else {
                continue;
            };
            if names.iter().any(|n| *n == name) {
                return Some(true);
            }
        }
    }
    // if we saw any symbol tables at all, absence is evidence; if none, unknown
    let had_syms = sections
        .iter()
        .any(|s| s.sh_type == SHT_DYNSYM || s.sh_type == SHT_SYMTAB);
    if had_syms { Some(false) } else { None }
}

fn compute_anomalies(
    bytes: &[u8],
    segments: &[SegmentRaw],
    sections: &[SectionRaw],
    shstr: &[u8],
    e_entry: u64,
    anomalies: &mut Vec<ElfAnomaly>,
) {
    let mut has_rwx_seg = false;
    for seg in segments {
        if seg.p_type == PT_LOAD {
            let rwx =
                (seg.p_flags & PF_R) != 0 && (seg.p_flags & PF_W) != 0 && (seg.p_flags & PF_X) != 0;
            if rwx {
                has_rwx_seg = true;
            }
        }
    }
    if has_rwx_seg {
        anomalies.push(ElfAnomaly {
            code: "rwx_segment".to_string(),
            message: "PT_LOAD segment has RWX permissions".to_string(),
            section_name: None,
        });
    }

    for sec in sections {
        let rwx = (sec.sh_flags & SHF_ALLOC) != 0
            && (sec.sh_flags & SHF_WRITE) != 0
            && (sec.sh_flags & SHF_EXECINSTR) != 0;
        if rwx {
            anomalies.push(ElfAnomaly {
                code: "rwx_section".to_string(),
                message: "section has alloc+write+exec flags".to_string(),
                section_name: Some(section_name(shstr, sec.name_off)),
            });
        }
    }

    if sections.is_empty() {
        anomalies.push(ElfAnomaly {
            code: "missing_section_header_table".to_string(),
            message: "ELF has no section headers (stripped or malformed)".to_string(),
            section_name: None,
        });
    }

    if e_entry != 0 {
        let in_exec_seg = segments.iter().any(|seg| {
            if seg.p_type != PT_LOAD || (seg.p_flags & PF_X) == 0 {
                return false;
            }
            let start = seg.p_vaddr;
            let end = start.saturating_add(seg.p_memsz);
            e_entry >= start && e_entry < end
        });
        if !in_exec_seg {
            anomalies.push(ElfAnomaly {
                code: "entrypoint_outside_executable_segment".to_string(),
                message: format!(
                    "entry point 0x{e_entry:x} is not within an executable PT_LOAD segment"
                ),
                section_name: None,
            });
        }
    }

    // high_entropy_stripped_binary heuristic: stripped (no SHT_SYMTAB) and high file entropy
    let has_symtab = sections.iter().any(|s| s.sh_type == SHT_SYMTAB);
    let has_exec = sections.iter().any(|s| (s.sh_flags & SHF_EXECINSTR) != 0)
        || segments
            .iter()
            .any(|s| s.p_type == PT_LOAD && (s.p_flags & PF_X) != 0);
    if !has_symtab && has_exec {
        let ent = shannon(bytes);
        if ent >= 7.0 {
            anomalies.push(ElfAnomaly {
                code: "high_entropy_stripped_binary".to_string(),
                message: format!("stripped executable with high file entropy ({ent:.4})"),
                section_name: None,
            });
        }
    }
}
