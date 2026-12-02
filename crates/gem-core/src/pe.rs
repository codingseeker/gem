//! PE inspection built on the `goblin` parser.

use goblin::pe::PE;
use goblin::pe::export::Reexport;
use goblin::pe::header::{self as pe_header, CoffHeader};
use goblin::pe::section_table::SectionTable;

use crate::model::{
    Architecture, Diagnostic, Endianness, EntryPoint, MAX_REPORT_ENTRIES, PeExport, PeImport,
    PeInfo, PeSection, PeSymbol,
};

pub(crate) struct PeInspection {
    pub info: PeInfo,
    pub architecture: Architecture,
}

/// Parse and normalize a PE image. Parse errors become diagnostics, not errors.
pub(crate) fn inspect(bytes: &[u8], diagnostics: &mut Vec<Diagnostic>) -> Option<PeInspection> {
    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(error) => {
            diagnostics.push(Diagnostic::error(format!("PE parse failed: {error}")));
            return None;
        }
    };

    let machine = canonical_machine(pe_header::machine_to_str(pe.header.coff_header.machine));
    let optional = pe.header.optional_header;
    let bits = optional.map(|_| if pe.is_64 { 64 } else { 32 });
    let architecture = Architecture {
        name: machine.clone(),
        bits,
        endianness: Some(Endianness::Little),
    };

    let subsystem_raw = optional.map_or(0, |header| header.windows_fields.subsystem);
    let dll_characteristics_raw =
        optional.map_or(0, |header| header.windows_fields.dll_characteristics);
    let size_of_image = optional.map_or(0, |header| header.windows_fields.size_of_image);

    let entry_rva = u64::from(pe.entry);
    let entry_point = EntryPoint {
        rva: Some(entry_rva),
        virtual_address: Some(pe.image_base.saturating_add(entry_rva)),
        file_offset: pe_rva_to_offset(&pe.sections, entry_rva),
        section: pe_section_for_rva(&pe.sections, entry_rva),
    };

    let sections = convert_sections(&pe.sections, diagnostics);
    let imports = convert_imports(&pe, diagnostics);
    let exports = convert_exports(&pe, diagnostics);
    let symbols = convert_symbols(&pe, bytes, diagnostics);

    let info = PeInfo {
        machine,
        machine_raw: pe.header.coff_header.machine,
        is_64_bit: pe.is_64,
        is_dll: pe.is_lib,
        characteristics_raw: pe.header.coff_header.characteristics,
        characteristics: decode_pe_characteristics(pe.header.coff_header.characteristics),
        timestamp: pe.header.coff_header.time_date_stamp,
        subsystem: subsystem_name(subsystem_raw).to_string(),
        subsystem_raw,
        dll_characteristics_raw,
        dll_characteristics: decode_dll_characteristics(dll_characteristics_raw),
        image_base: pe.image_base,
        size_of_image,
        export_name: pe.name.map(str::to_string),
        entry_point,
        libraries: pe
            .libraries
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
        sections,
        imports,
        exports,
        symbols,
    };

    Some(PeInspection { info, architecture })
}

fn convert_sections(
    sections: &[SectionTable],
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<PeSection> {
    if sections.len() > MAX_REPORT_ENTRIES {
        diagnostics.push(Diagnostic::warning(format!(
            "PE section list truncated to {MAX_REPORT_ENTRIES} entries ({} present)",
            sections.len()
        )));
    }

    sections
        .iter()
        .take(MAX_REPORT_ENTRIES)
        .map(|section| PeSection {
            name: section
                .name()
                .map_or_else(|_| String::new(), |name| name.to_string()),
            virtual_address: u64::from(section.virtual_address),
            virtual_size: u64::from(section.virtual_size),
            raw_offset: u64::from(section.pointer_to_raw_data),
            raw_size: u64::from(section.size_of_raw_data),
            characteristics_raw: section.characteristics,
            flags: decode_section_characteristics(section.characteristics),
        })
        .collect()
}

fn convert_imports(pe: &PE<'_>, diagnostics: &mut Vec<Diagnostic>) -> Vec<PeImport> {
    if pe.imports.len() > MAX_REPORT_ENTRIES {
        diagnostics.push(Diagnostic::warning(format!(
            "PE import list truncated to {MAX_REPORT_ENTRIES} entries ({} present)",
            pe.imports.len()
        )));
    }

    pe.imports
        .iter()
        .take(MAX_REPORT_ENTRIES)
        .map(|import| {
            let iat_rva = import.offset as u64;
            PeImport {
                library: import.dll.to_string(),
                name: import.name.to_string(),
                ordinal: import.ordinal,
                by_ordinal: import.name == format!("ORDINAL {}", import.ordinal),
                iat_rva,
                iat_file_offset: pe_rva_to_offset(&pe.sections, iat_rva),
            }
        })
        .collect()
}

fn convert_exports(pe: &PE<'_>, diagnostics: &mut Vec<Diagnostic>) -> Vec<PeExport> {
    if pe.exports.len() > MAX_REPORT_ENTRIES {
        diagnostics.push(Diagnostic::warning(format!(
            "PE export list truncated to {MAX_REPORT_ENTRIES} entries ({} present)",
            pe.exports.len()
        )));
    }

    pe.exports
        .iter()
        .take(MAX_REPORT_ENTRIES)
        .map(|export| PeExport {
            name: export.name.map(str::to_string),
            rva: export.rva as u64,
            file_offset: export.offset.map(|offset| offset as u64),
            size: export.size as u64,
            forwarder: export.reexport.as_ref().map(format_reexport),
        })
        .collect()
}

fn convert_symbols(pe: &PE<'_>, bytes: &[u8], diagnostics: &mut Vec<Diagnostic>) -> Vec<PeSymbol> {
    let Ok(symbol_table) = pe.header.coff_header.symbols(bytes) else {
        diagnostics.push(Diagnostic::warning(
            "PE COFF symbol table could not be parsed".to_string(),
        ));
        return Vec::new();
    };
    let Some(symbol_table) = symbol_table else {
        return Vec::new();
    };

    let string_table = parse_coff_string_table(&pe.header.coff_header, bytes);
    let mut symbols = Vec::new();
    for (_, name, symbol) in symbol_table.iter() {
        if symbols.len() >= MAX_REPORT_ENTRIES {
            diagnostics.push(Diagnostic::warning(format!(
                "PE symbol list truncated to {MAX_REPORT_ENTRIES} entries"
            )));
            break;
        }

        let name = name
            .map(str::to_string)
            .or_else(|| resolve_long_symbol_name(&symbol, string_table.as_ref()))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }

        symbols.push(PeSymbol {
            name,
            value: symbol.value,
            section_number: symbol.section_number,
            symbol_type: symbol.typ,
            storage_class: symbol.storage_class,
            section: symbol_section_name(&pe.sections, symbol.section_number),
        });
    }
    symbols
}

fn parse_coff_string_table<'a>(
    coff_header: &CoffHeader,
    bytes: &'a [u8],
) -> Option<goblin::strtab::Strtab<'a>> {
    coff_header.strings(bytes).ok().flatten()
}

fn resolve_long_symbol_name(
    symbol: &goblin::pe::symbol::Symbol,
    string_table: Option<&goblin::strtab::Strtab<'_>>,
) -> Option<String> {
    if symbol.name[..4] != [0, 0, 0, 0] {
        return None;
    }
    let offset = u32::from_le_bytes([
        symbol.name[4],
        symbol.name[5],
        symbol.name[6],
        symbol.name[7],
    ]) as usize;
    string_table
        .and_then(|table| table.get_at(offset))
        .map(str::to_string)
}

fn symbol_section_name(sections: &[SectionTable], section_number: i16) -> Option<String> {
    if section_number <= 0 {
        return None;
    }
    let index = usize::try_from(section_number).ok()?.checked_sub(1)?;
    sections.get(index).map(|section| {
        section
            .name()
            .map_or_else(|_| String::new(), |name| name.to_string())
    })
}

pub(crate) fn pe_rva_to_offset(sections: &[SectionTable], rva: u64) -> Option<u64> {
    for section in sections {
        let start = u64::from(section.virtual_address);
        let span = u64::from(section.virtual_size.max(section.size_of_raw_data));
        if rva >= start && rva < start.saturating_add(span) {
            let delta = rva - start;
            if delta < u64::from(section.size_of_raw_data) {
                return Some(u64::from(section.pointer_to_raw_data).saturating_add(delta));
            }
            return None;
        }
    }
    None
}

fn pe_section_for_rva(sections: &[SectionTable], rva: u64) -> Option<String> {
    sections.iter().find_map(|section| {
        let start = u64::from(section.virtual_address);
        let span = u64::from(section.virtual_size.max(section.size_of_raw_data));
        (rva >= start && rva < start.saturating_add(span)).then(|| {
            section
                .name()
                .map_or_else(|_| String::new(), |name| name.to_string())
        })
    })
}

fn format_reexport(reexport: &Reexport<'_>) -> String {
    match reexport {
        Reexport::DLLName { export, lib } => format!("{lib}.{export}"),
        Reexport::DLLOrdinal { ordinal, lib } => format!("{lib}#{ordinal}"),
    }
}

pub(crate) fn canonical_machine(name: &str) -> String {
    match name {
        "X86" | "386" => "x86".to_string(),
        "X86_64" => "x86_64".to_string(),
        "ARM64" | "AARCH64" => "arm64".to_string(),
        "ARM" | "ARM_NT" | "THUMB" => "arm".to_string(),
        "RISC-V_32" => "riscv32".to_string(),
        "RISC-V_64" => "riscv64".to_string(),
        "RISC-V_128" => "riscv128".to_string(),
        "PPC" | "POWERPC" => "ppc".to_string(),
        "PPC64" | "POWERPC64" => "ppc64".to_string(),
        "IA_64" => "ia64".to_string(),
        "68K" => "m68k".to_string(),
        "LOONGARCH32" => "loongarch32".to_string(),
        "LOONGARCH64" => "loongarch64".to_string(),
        "SPARCV9" => "sparc64".to_string(),
        "SPARC" => "sparc".to_string(),
        "UNKNOWN" | "UNKNOWN_ET" => "unknown".to_string(),
        other => other.to_ascii_lowercase(),
    }
}

fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        0 => "unknown",
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        5 => "os2_cui",
        7 => "posix_cui",
        8 => "native_windows",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        13 => "efi_rom",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "other",
    }
}

fn decode_pe_characteristics(value: u16) -> Vec<String> {
    const FLAGS: &[(u16, &str)] = &[
        (0x0001, "relocations_stripped"),
        (0x0002, "executable_image"),
        (0x0004, "line_numbers_stripped"),
        (0x0008, "local_symbols_stripped"),
        (0x0010, "aggressive_trim"),
        (0x0020, "large_address_aware"),
        (0x0080, "bytes_reversed_low"),
        (0x0100, "32_bit_machine"),
        (0x0200, "debug_stripped"),
        (0x0400, "removable_run_from_swap"),
        (0x0800, "net_run_from_swap"),
        (0x1000, "system"),
        (0x2000, "dll"),
        (0x4000, "up_system_only"),
        (0x8000, "bytes_reversed_high"),
    ];
    decode_flags(value, FLAGS)
}

fn decode_dll_characteristics(value: u16) -> Vec<String> {
    const FLAGS: &[(u16, &str)] = &[
        (0x0020, "high_entropy_va"),
        (0x0040, "dynamic_base"),
        (0x0080, "force_integrity"),
        (0x0100, "nx_compat"),
        (0x0200, "no_isolation"),
        (0x0400, "no_seh"),
        (0x0800, "no_bind"),
        (0x1000, "appcontainer"),
        (0x2000, "wdm_driver"),
        (0x4000, "guard_cf"),
        (0x8000, "terminal_server_aware"),
    ];
    decode_flags(value, FLAGS)
}

fn decode_section_characteristics(value: u32) -> Vec<String> {
    const FLAGS: &[(u32, &str)] = &[
        (0x0000_0020, "code"),
        (0x0000_0040, "initialized_data"),
        (0x0000_0080, "uninitialized_data"),
        (0x0000_0200, "linker_info"),
        (0x0000_0800, "linker_remove"),
        (0x0000_1000, "comdat"),
        (0x0000_8000, "gp_relative"),
        (0x0100_0000, "extended_relocations"),
        (0x0200_0000, "discardable"),
        (0x0400_0000, "not_cached"),
        (0x0800_0000, "not_paged"),
        (0x1000_0000, "shared"),
        (0x2000_0000, "execute"),
        (0x4000_0000, "read"),
        (0x8000_0000, "write"),
    ];
    decode_flags(value, FLAGS)
}

fn decode_flags<T: Copy + Into<u32>>(value: T, flags: &[(T, &'static str)]) -> Vec<String> {
    let value: u32 = value.into();
    flags
        .iter()
        .filter(|(mask, _)| {
            let mask: u32 = (*mask).into();
            value & mask != 0
        })
        .map(|(_, name)| (*name).to_string())
        .collect()
}
