//! ELF inspection built on the `goblin` parser.

use goblin::elf::Elf;
use goblin::elf::header::{EI_ABIVERSION, EI_OSABI};
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_LOAD, pt_to_str};
use goblin::elf::section_header::{
    SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_GROUP, SHF_INFO_LINK, SHF_LINK_ORDER, SHF_MERGE,
    SHF_OS_NONCONFORMING, SHF_STRINGS, SHF_TLS, SHF_WRITE, SHT_NOBITS, sht_to_str,
};
use goblin::elf::sym::{
    STB_GLOBAL, STB_WEAK, STT_COMMON, STT_FILE, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT,
    STT_SECTION, STT_TLS, STV_DEFAULT, STV_PROTECTED,
};
use goblin::strtab::Strtab;

use crate::model::{
    Architecture, Diagnostic, ElfInfo, ElfSection, ElfSegment, ElfSymbol, Endianness, EntryPoint,
    MAX_REPORT_ENTRIES, SymbolTable,
};
use crate::pe::canonical_machine;

pub(crate) struct ElfInspection {
    pub info: ElfInfo,
    pub architecture: Architecture,
}

/// Parse and normalize an ELF image. Parse errors become diagnostics, not errors.
pub(crate) fn inspect(bytes: &[u8], diagnostics: &mut Vec<Diagnostic>) -> Option<ElfInspection> {
    let elf = match Elf::parse(bytes) {
        Ok(elf) => elf,
        Err(error) => {
            diagnostics.push(Diagnostic::error(format!("ELF parse failed: {error}")));
            return None;
        }
    };

    let machine = canonical_machine(goblin::elf::header::machine_to_str(elf.header.e_machine));
    let endianness = if elf.little_endian {
        Endianness::Little
    } else {
        Endianness::Big
    };
    let architecture = Architecture {
        name: machine.clone(),
        bits: Some(if elf.is_64 { 64 } else { 32 }),
        endianness: Some(endianness),
    };

    let sections = convert_sections(&elf, diagnostics);
    let segments = convert_segments(&elf, diagnostics);
    let dynamic_symbols = convert_symbol_table(
        &elf,
        &elf.dynsyms,
        &elf.dynstrtab,
        SymbolTable::Dynamic,
        diagnostics,
    );
    let static_symbols = convert_symbol_table(
        &elf,
        &elf.syms,
        &elf.strtab,
        SymbolTable::Static,
        diagnostics,
    );

    let imports: Vec<ElfSymbol> = dynamic_symbols
        .iter()
        .filter(|symbol| symbol.is_import)
        .cloned()
        .collect();
    let exports: Vec<ElfSymbol> = dynamic_symbols
        .iter()
        .filter(|symbol| symbol.is_export)
        .cloned()
        .collect();

    let entry_address = elf.entry;
    let (entry_offset, entry_section) = if entry_address == 0 {
        (None, None)
    } else {
        (
            map_virtual_address(&elf, entry_address),
            section_name_for_address(&elf, entry_address),
        )
    };

    let info = ElfInfo {
        class: if elf.is_64 { "elf64" } else { "elf32" }.to_string(),
        endianness,
        os_abi: os_abi_name(elf.header.e_ident[EI_OSABI]).to_string(),
        os_abi_raw: elf.header.e_ident[EI_OSABI],
        abi_version: elf.header.e_ident[EI_ABIVERSION],
        object_type: normalize_elf_type(goblin::elf::header::et_to_str(elf.header.e_type)),
        object_type_raw: elf.header.e_type,
        machine,
        machine_raw: elf.header.e_machine,
        flags_raw: elf.header.e_flags,
        entry_point: EntryPoint {
            rva: None,
            virtual_address: Some(entry_address),
            file_offset: entry_offset,
            section: entry_section,
        },
        interpreter: elf.interpreter.map(str::to_string),
        soname: elf.soname.map(str::to_string),
        libraries: elf
            .libraries
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
        sections,
        segments,
        imports,
        exports,
        symbols: static_symbols,
    };

    Some(ElfInspection { info, architecture })
}

fn convert_sections(elf: &Elf<'_>, diagnostics: &mut Vec<Diagnostic>) -> Vec<ElfSection> {
    if elf.section_headers.len() > MAX_REPORT_ENTRIES {
        diagnostics.push(Diagnostic::warning(format!(
            "ELF section list truncated to {MAX_REPORT_ENTRIES} entries ({} present)",
            elf.section_headers.len()
        )));
    }

    elf.section_headers
        .iter()
        .take(MAX_REPORT_ENTRIES)
        .enumerate()
        .map(|(index, section)| ElfSection {
            index,
            name: section_name(&elf.shdr_strtab, section.sh_name),
            section_type: normalize_type(sht_to_str(section.sh_type), "SHT_"),
            section_type_raw: section.sh_type,
            flags_raw: section.sh_flags,
            flags: decode_section_flags(section.sh_flags),
            address: section.sh_addr,
            offset: section.sh_offset,
            size: section.sh_size,
            entry_size: section.sh_entsize,
            link: section.sh_link,
            info: section.sh_info,
            alignment: section.sh_addralign,
        })
        .collect()
}

fn convert_segments(elf: &Elf<'_>, diagnostics: &mut Vec<Diagnostic>) -> Vec<ElfSegment> {
    if elf.program_headers.len() > MAX_REPORT_ENTRIES {
        diagnostics.push(Diagnostic::warning(format!(
            "ELF segment list truncated to {MAX_REPORT_ENTRIES} entries ({} present)",
            elf.program_headers.len()
        )));
    }

    elf.program_headers
        .iter()
        .take(MAX_REPORT_ENTRIES)
        .enumerate()
        .map(|(index, segment)| ElfSegment {
            index,
            segment_type: normalize_type(pt_to_str(segment.p_type), "PT_"),
            segment_type_raw: segment.p_type,
            flags_raw: segment.p_flags,
            flags: decode_segment_flags(segment.p_flags),
            file_offset: segment.p_offset,
            file_size: segment.p_filesz,
            virtual_address: segment.p_vaddr,
            physical_address: segment.p_paddr,
            memory_size: segment.p_memsz,
            alignment: segment.p_align,
        })
        .collect()
}

fn convert_symbol_table(
    elf: &Elf<'_>,
    symbols: &goblin::elf::Symtab<'_>,
    string_table: &Strtab<'_>,
    table: SymbolTable,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<ElfSymbol> {
    let mut converted = Vec::new();
    let mut skipped = 0_usize;

    for (index, symbol) in symbols.iter().enumerate() {
        if index == 0 {
            continue;
        }
        let Some(name) = string_table
            .get_at(symbol.st_name)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
        else {
            continue;
        };

        if converted.len() >= MAX_REPORT_ENTRIES {
            skipped += 1;
            continue;
        }

        let binding = symbol.st_bind();
        let visibility = symbol.st_visibility();
        let is_export = matches!(binding, STB_GLOBAL | STB_WEAK)
            && symbol.st_shndx != 0
            && matches!(visibility, STV_DEFAULT | STV_PROTECTED);

        converted.push(ElfSymbol {
            name,
            value: symbol.st_value,
            size: symbol.st_size,
            symbol_type: symbol_type_name(symbol.st_type()),
            binding: binding_name(binding),
            visibility: visibility_name(visibility),
            section_index: symbol.st_shndx,
            section: section_name_by_index(elf, symbol.st_shndx),
            table,
            is_import: symbol.is_import() && symbol.st_shndx == 0,
            is_export,
        });
    }

    if skipped > 0 {
        diagnostics.push(Diagnostic::warning(format!(
            "ELF symbol list truncated to {MAX_REPORT_ENTRIES} entries ({skipped} omitted)"
        )));
    }

    converted
}

fn section_name(string_table: &Strtab<'_>, offset: usize) -> String {
    string_table.get_at(offset).unwrap_or_default().to_string()
}

fn section_name_by_index(elf: &Elf<'_>, index: usize) -> Option<String> {
    let section = elf.section_headers.get(index)?;
    let name = section_name(&elf.shdr_strtab, section.sh_name);
    (!name.is_empty()).then_some(name)
}

fn section_name_for_address(elf: &Elf<'_>, address: u64) -> Option<String> {
    elf.section_headers.iter().find_map(|section| {
        let start = section.sh_addr;
        let end = start.saturating_add(section.sh_size);
        if section.sh_addr != 0 && address >= start && address < end {
            let name = section_name(&elf.shdr_strtab, section.sh_name);
            (!name.is_empty()).then_some(name)
        } else {
            None
        }
    })
}

fn map_virtual_address(elf: &Elf<'_>, address: u64) -> Option<u64> {
    for segment in &elf.program_headers {
        if segment.p_type == PT_LOAD && segment.p_filesz > 0 {
            let start = segment.p_vaddr;
            let end = start.saturating_add(segment.p_filesz);
            if address >= start && address < end {
                return Some(segment.p_offset.saturating_add(address - start));
            }
        }
    }

    for section in &elf.section_headers {
        if section.sh_type == SHT_NOBITS || section.sh_size == 0 {
            continue;
        }
        let start = section.sh_addr;
        let end = start.saturating_add(section.sh_size);
        if address >= start && address < end {
            return Some(section.sh_offset.saturating_add(address - start));
        }
    }

    None
}

fn normalize_type(name: &str, prefix: &str) -> String {
    let stripped = name.strip_prefix(prefix).unwrap_or(name);
    if stripped.starts_with("UNKNOWN") {
        "unknown".to_string()
    } else {
        stripped.to_ascii_lowercase()
    }
}

fn normalize_elf_type(name: &str) -> String {
    match name {
        "REL" => "relocatable",
        "EXEC" => "executable",
        "DYN" => "shared_object",
        "CORE" => "core",
        "NONE" => "none",
        _ => "unknown",
    }
    .to_string()
}

fn os_abi_name(abi: u8) -> &'static str {
    match abi {
        0 => "system_v",
        1 => "hp_ux",
        2 => "netbsd",
        3 => "linux",
        6 => "solaris",
        7 => "aix",
        8 => "irix",
        9 => "freebsd",
        10 => "tru64",
        11 => "modesto",
        12 => "openbsd",
        13 => "openvms",
        14 => "nonstop",
        15 => "aros",
        16 => "fenixos",
        17 => "cloudabi",
        64 => "arm_eabi",
        97 => "arm",
        255 => "standalone",
        _ => "other",
    }
}

fn binding_name(binding: u8) -> String {
    match binding {
        goblin::elf::sym::STB_LOCAL => "local",
        STB_GLOBAL => "global",
        STB_WEAK => "weak",
        goblin::elf::sym::STB_GNU_UNIQUE => "unique",
        _ => "other",
    }
    .to_string()
}

fn symbol_type_name(symbol_type: u8) -> String {
    match symbol_type {
        STT_NOTYPE => "notype",
        STT_OBJECT => "object",
        STT_FUNC => "function",
        STT_SECTION => "section",
        STT_FILE => "file",
        STT_COMMON => "common",
        STT_TLS => "tls",
        STT_GNU_IFUNC => "ifunc",
        _ => "other",
    }
    .to_string()
}

fn visibility_name(visibility: u8) -> String {
    match visibility {
        STV_DEFAULT => "default",
        goblin::elf::sym::STV_INTERNAL => "internal",
        goblin::elf::sym::STV_HIDDEN => "hidden",
        STV_PROTECTED => "protected",
        _ => "other",
    }
    .to_string()
}

fn decode_section_flags(value: u64) -> Vec<String> {
    const FLAGS: &[(u64, &str)] = &[
        (SHF_WRITE as u64, "write"),
        (SHF_ALLOC as u64, "alloc"),
        (SHF_EXECINSTR as u64, "execute"),
        (SHF_MERGE as u64, "merge"),
        (SHF_STRINGS as u64, "strings"),
        (SHF_INFO_LINK as u64, "info_link"),
        (SHF_LINK_ORDER as u64, "link_order"),
        (SHF_OS_NONCONFORMING as u64, "os_nonconforming"),
        (SHF_GROUP as u64, "group"),
        (SHF_TLS as u64, "tls"),
        (SHF_COMPRESSED as u64, "compressed"),
    ];
    FLAGS
        .iter()
        .filter(|(mask, _)| value & mask != 0)
        .map(|(_, name)| (*name).to_string())
        .collect()
}

fn decode_segment_flags(value: u32) -> Vec<String> {
    const FLAGS: &[(u32, &str)] = &[(PF_R, "read"), (PF_W, "write"), (PF_X, "execute")];
    FLAGS
        .iter()
        .filter(|(mask, _)| value & mask != 0)
        .map(|(_, name)| (*name).to_string())
        .collect()
}
