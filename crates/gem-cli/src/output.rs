//! Human-readable output. JSON output is produced directly from the versioned
//! core model so it stays in sync with the library.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use gem_core::{
    DiagnosticLevel, Endianness, FileFormat, InspectionReport, PeInfo, StringExtraction,
};

pub(crate) fn write_report_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to write through symbolic link {}", path.display()),
            ));
        }
        if meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("output path {} is a directory", path.display()),
            ));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = fs::symlink_metadata(parent)
            && meta.file_type().is_symlink()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to write under symbolic link {}", parent.display()),
            ));
        }
        if !parent.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("parent directory {} does not exist", parent.display()),
            ));
        }
    }
    fs::write(path, bytes)
}

pub(crate) fn print_inspection(report: &InspectionReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "path: {}", report.path)?;
    writeln!(out, "size: {} bytes", report.size_bytes)?;
    writeln!(out, "sha256: {}", report.sha256)?;
    writeln!(out, "format: {}", report.format.as_str())?;
    if let Some(architecture) = &report.architecture {
        let bits = architecture
            .bits
            .map_or_else(|| "unknown bits".to_string(), |bits| format!("{bits}-bit"));
        let endianness = architecture
            .endianness
            .map_or_else(|| "unknown endianness".to_string(), endianness_label);
        writeln!(
            out,
            "architecture: {} ({bits}, {endianness})",
            architecture.name
        )?;
    } else {
        writeln!(out, "architecture: unknown")?;
    }

    for diagnostic in &report.diagnostics {
        let level = match diagnostic.level {
            DiagnosticLevel::Info => "info",
            DiagnosticLevel::Warning => "warning",
            DiagnosticLevel::Error => "error",
        };
        writeln!(out, "{level}: {}", diagnostic.message)?;
    }

    if let Some(pe) = &report.pe {
        print_pe(pe, out)?;
    }
    if let Some(elf) = &report.elf {
        print_elf(elf, out)?;
    }
    if let Some(strings) = &report.strings {
        writeln!(
            out,
            "strings: {} entries (min length {}, encodings: {})",
            strings.entries.len(),
            strings.min_length,
            strings
                .encodings
                .iter()
                .map(|encoding| encoding.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )?;
        if strings.truncated {
            writeln!(
                out,
                "warning: string extraction stopped at the configured limit"
            )?;
        }
    }

    Ok(())
}

fn print_pe(pe: &PeInfo, out: &mut impl Write) -> io::Result<()> {
    writeln!(out)?;
    writeln!(out, "PE")?;
    writeln!(
        out,
        "  machine: {} ({:#06x}), {}-bit",
        pe.machine,
        pe.machine_raw,
        if pe.is_64_bit { 64 } else { 32 }
    )?;
    writeln!(
        out,
        "  kind: {}",
        if pe.is_dll { "dll" } else { "executable" }
    )?;
    writeln!(out, "  timestamp: {}", pe.timestamp)?;
    writeln!(out, "  image base: {:#x}", pe.image_base)?;
    writeln!(out, "  size of image: {:#x}", pe.size_of_image)?;
    writeln!(out, "  subsystem: {} ({})", pe.subsystem, pe.subsystem_raw)?;
    writeln!(
        out,
        "  characteristics: {}",
        join_or_none(&pe.characteristics)
    )?;
    writeln!(
        out,
        "  dll characteristics: {}",
        join_or_none(&pe.dll_characteristics)
    )?;
    print_entry_point(&pe.entry_point, out)?;

    writeln!(out, "  sections ({}):", pe.sections.len())?;
    for section in &pe.sections {
        writeln!(
            out,
            "    {:<8} rva={:#010x} vsize={:#x} raw={:#x}+{:#x} [{}]",
            section.name,
            section.virtual_address,
            section.virtual_size,
            section.raw_offset,
            section.raw_size,
            section.flags.join(",")
        )?;
    }

    writeln!(out, "  libraries: {}", join_or_none(&pe.libraries))?;
    writeln!(out, "  imports ({}):", pe.imports.len())?;
    for import in &pe.imports {
        let file_offset = import
            .iat_file_offset
            .map_or_else(|| "unmapped".to_string(), |offset| format!("{offset:#x}"));
        let ordinal = if import.by_ordinal {
            format!("ordinal {}", import.ordinal)
        } else {
            "by name".to_string()
        };
        writeln!(
            out,
            "    {}!{}  iat={:#x} (file {})  {}",
            import.library, import.name, import.iat_rva, file_offset, ordinal
        )?;
    }

    writeln!(out, "  exports ({}):", pe.exports.len())?;
    for export in &pe.exports {
        writeln!(
            out,
            "    {}  rva={:#x} file={} size={:#x}{}",
            export.name.as_deref().unwrap_or("<ordinal-only>"),
            export.rva,
            hex_option(export.file_offset),
            export.size,
            export
                .forwarder
                .as_ref()
                .map_or_else(String::new, |forwarder| format!("  -> {forwarder}"))
        )?;
    }

    writeln!(out, "  symbols ({}):", pe.symbols.len())?;
    for symbol in &pe.symbols {
        writeln!(
            out,
            "    {}  value={:#x} section={} type={:#x} storage={:#x}",
            symbol.name,
            symbol.value,
            symbol.section.as_deref().unwrap_or("<none>"),
            symbol.symbol_type,
            symbol.storage_class
        )?;
    }

    Ok(())
}

fn print_elf(elf: &gem_core::ElfInfo, out: &mut impl Write) -> io::Result<()> {
    writeln!(out)?;
    writeln!(out, "ELF")?;
    writeln!(
        out,
        "  class: {}, {}, os abi: {} ({})",
        elf.class,
        endianness_label(elf.endianness),
        elf.os_abi,
        elf.os_abi_raw
    )?;
    writeln!(
        out,
        "  type: {} ({}), machine: {} ({:#06x})",
        elf.object_type, elf.object_type_raw, elf.machine, elf.machine_raw
    )?;
    if let Some(interpreter) = &elf.interpreter {
        writeln!(out, "  interpreter: {interpreter}")?;
    }
    if let Some(soname) = &elf.soname {
        writeln!(out, "  soname: {soname}")?;
    }
    print_entry_point(&elf.entry_point, out)?;
    writeln!(out, "  libraries: {}", join_or_none(&elf.libraries))?;

    writeln!(out, "  sections ({}):", elf.sections.len())?;
    for section in &elf.sections {
        writeln!(
            out,
            "    [{:>3}] {:<20} type={:<16} addr={:#010x} off={:#x} size={:#x} [{}]",
            section.index,
            section.name,
            section.section_type,
            section.address,
            section.offset,
            section.size,
            section.flags.join(",")
        )?;
    }

    writeln!(out, "  segments ({}):", elf.segments.len())?;
    for segment in &elf.segments {
        writeln!(
            out,
            "    [{:>3}] {:<16} vaddr={:#010x} off={:#x} filesz={:#x} memsz={:#x} [{}]",
            segment.index,
            segment.segment_type,
            segment.virtual_address,
            segment.file_offset,
            segment.file_size,
            segment.memory_size,
            segment.flags.join(",")
        )?;
    }

    writeln!(out, "  imports ({}):", elf.imports.len())?;
    for symbol in &elf.imports {
        writeln!(out, "    {}", describe_symbol(symbol))?;
    }

    writeln!(out, "  exports ({}):", elf.exports.len())?;
    for symbol in &elf.exports {
        writeln!(out, "    {}", describe_symbol(symbol))?;
    }

    writeln!(out, "  symbols ({}):", elf.symbols.len())?;
    for symbol in &elf.symbols {
        writeln!(out, "    {}", describe_symbol(symbol))?;
    }

    Ok(())
}

fn describe_symbol(symbol: &gem_core::ElfSymbol) -> String {
    let section = symbol.section.as_deref().unwrap_or("<none>");
    format!(
        "{}  value={:#x} size={:#x} {}/{} visibility={} section={}",
        symbol.name,
        symbol.value,
        symbol.size,
        symbol.symbol_type,
        symbol.binding,
        symbol.visibility,
        section
    )
}

fn print_entry_point(entry: &gem_core::EntryPoint, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "  entry point: rva={} va={} file={} section={}",
        hex_option_required(entry.rva),
        hex_option_required(entry.virtual_address),
        hex_option(entry.file_offset),
        entry.section.as_deref().unwrap_or("<none>")
    )
}

pub(crate) fn print_identification(
    report: &InspectionReport,
    out: &mut impl Write,
) -> io::Result<()> {
    let format = match report.format {
        FileFormat::Pe => "pe",
        FileFormat::Elf => "elf",
        FileFormat::Unknown => "unknown",
    };
    let architecture = report.architecture.as_ref().map_or_else(
        || "unknown".to_string(),
        |architecture| match architecture.bits {
            Some(bits) => format!("{} ({bits}-bit)", architecture.name),
            None => architecture.name.clone(),
        },
    );
    writeln!(
        out,
        "{format}  {architecture}  {}  {}  {}",
        report.size_bytes, report.sha256, report.path
    )
}

pub(crate) fn print_strings(
    strings: &StringExtraction,
    path: &str,
    out: &mut impl Write,
) -> io::Result<()> {
    for entry in &strings.entries {
        let suffix = if entry.truncated { " ..." } else { "" };
        writeln!(
            out,
            "0x{:08x}  {:<7}  {}{}",
            entry.offset,
            entry.encoding.as_str(),
            entry.value,
            suffix
        )?;
    }
    if strings.entries.is_empty() {
        eprintln!(
            "no strings found in {path} at minimum length {}",
            strings.min_length
        );
    }
    Ok(())
}

fn endianness_label(endianness: Endianness) -> String {
    match endianness {
        Endianness::Little => "little-endian",
        Endianness::Big => "big-endian",
    }
    .to_string()
}

fn join_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "<none>".to_string()
    } else {
        values.join(", ")
    }
}

fn hex_option(value: Option<u64>) -> String {
    value.map_or_else(|| "unmapped".to_string(), |value| format!("{value:#x}"))
}

fn hex_option_required(value: Option<u64>) -> String {
    value.map_or_else(|| "n/a".to_string(), |value| format!("{value:#x}"))
}
