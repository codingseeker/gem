#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};

use gem_core::{
    DiagnosticLevel, Endianness, FileFormat, InspectionOptions, StringEncoding, inspect_bytes,
    inspect_file,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn inspect_fixture(name: &str) -> gem_core::InspectionReport {
    inspect_file(fixture(name), &InspectionOptions::default())
        .unwrap_or_else(|error| panic!("failed to inspect {name}: {error}"))
}

fn has_error(report: &gem_core::InspectionReport) -> bool {
    report
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.level == DiagnosticLevel::Error)
}

#[test]
fn inspects_pe_header_sections_imports_exports_and_symbols() {
    let report = inspect_fixture("pe_x86_64.exe");
    assert_eq!(report.format, FileFormat::Pe);
    assert!(
        !has_error(&report),
        "unexpected diagnostics: {:?}",
        report.diagnostics
    );

    let architecture = report.architecture.expect("architecture");
    assert_eq!(architecture.name, "x86_64");
    assert_eq!(architecture.bits, Some(64));
    assert_eq!(architecture.endianness, Some(Endianness::Little));

    let pe = report.pe.expect("PE metadata");
    assert_eq!(pe.machine, "x86_64");
    assert_eq!(pe.machine_raw, 0x8664);
    assert!(pe.is_64_bit);
    assert!(!pe.is_dll);
    assert!(pe.characteristics.contains(&"executable_image".to_string()));
    assert_eq!(pe.subsystem, "windows_cui");
    assert_eq!(pe.subsystem_raw, 3);
    assert_eq!(pe.image_base, 0x140000000);
    assert_eq!(pe.size_of_image, 0x2000);

    assert_eq!(pe.entry_point.rva, Some(0x1000));
    assert_eq!(pe.entry_point.file_offset, Some(0x400));
    assert_eq!(pe.entry_point.section.as_deref(), Some(".text"));

    let text = pe
        .sections
        .iter()
        .find(|section| section.name == ".text")
        .expect(".text section");
    assert_eq!(text.virtual_address, 0x1000);
    assert_eq!(text.raw_offset, 0x400);
    assert_eq!(text.raw_size, 0x400);
    assert!(text.flags.contains(&"code".to_string()));
    assert!(text.flags.contains(&"execute".to_string()));
    assert!(text.flags.contains(&"read".to_string()));

    assert_eq!(pe.libraries, vec!["KERNEL32.dll"]);
    assert_eq!(pe.imports.len(), 2);
    assert_eq!(pe.imports[0].library, "KERNEL32.dll");
    assert_eq!(pe.imports[0].name, "Sleep");
    assert_eq!(pe.imports[0].iat_rva, 0x10e0);
    assert_eq!(pe.imports[0].iat_file_offset, Some(0x4e0));
    assert!(!pe.imports[0].by_ordinal);
    assert_eq!(pe.imports[1].name, "GetTickCount");

    assert_eq!(pe.exports.len(), 1);
    let export = &pe.exports[0];
    assert_eq!(export.name.as_deref(), Some("gem_fixture_export"));
    assert_eq!(export.rva, 0x1000);
    assert_eq!(export.file_offset, Some(0x400));
    assert!(export.forwarder.is_none());
    assert_eq!(pe.export_name.as_deref(), Some("fixture.dll"));

    assert_eq!(pe.symbols.len(), 1);
    assert_eq!(pe.symbols[0].name, "gem_code");
    assert_eq!(pe.symbols[0].section.as_deref(), Some(".text"));
}

#[test]
fn inspects_32_bit_pe() {
    let report = inspect_fixture("pe_x86_32.exe");
    assert_eq!(report.format, FileFormat::Pe);
    assert!(
        !has_error(&report),
        "unexpected diagnostics: {:?}",
        report.diagnostics
    );

    let architecture = report.architecture.expect("architecture");
    assert_eq!(architecture.name, "x86");
    assert_eq!(architecture.bits, Some(32));
    assert_eq!(architecture.endianness, Some(Endianness::Little));

    let pe = report.pe.expect("PE metadata");
    assert_eq!(pe.machine, "x86");
    assert_eq!(pe.machine_raw, 0x14c);
    assert!(!pe.is_64_bit);
    assert!(pe.characteristics.contains(&"32_bit_machine".to_string()));
    assert_eq!(pe.image_base, 0x40_0000);
    assert_eq!(pe.entry_point.rva, Some(0x1000));
    assert_eq!(pe.entry_point.virtual_address, Some(0x40_1000));
    assert_eq!(pe.entry_point.file_offset, Some(0x400));

    assert_eq!(pe.imports.len(), 2);
    assert_eq!(pe.imports[0].name, "Sleep");
    assert_eq!(pe.imports[0].iat_rva, 0x10e0);
    assert_eq!(pe.imports[0].iat_file_offset, Some(0x4e0));
    assert_eq!(pe.imports[1].iat_rva, 0x10e4);
    assert_eq!(pe.exports[0].name.as_deref(), Some("gem_fixture_export"));
}

#[test]
fn inspects_elf_executable() {
    let report = inspect_fixture("elf_x86_64_executable");
    assert_eq!(report.format, FileFormat::Elf);
    assert!(
        !has_error(&report),
        "unexpected diagnostics: {:?}",
        report.diagnostics
    );

    let architecture = report.architecture.expect("architecture");
    assert_eq!(architecture.name, "x86_64");
    assert_eq!(architecture.bits, Some(64));
    assert_eq!(architecture.endianness, Some(Endianness::Little));

    let elf = report.elf.expect("ELF metadata");
    assert_eq!(elf.class, "elf64");
    assert_eq!(elf.endianness, Endianness::Little);
    assert_eq!(elf.os_abi, "system_v");
    assert_eq!(elf.object_type, "executable");
    assert_eq!(elf.machine, "x86_64");
    assert!(elf.interpreter.is_some());

    assert!(elf.entry_point.virtual_address.unwrap_or_default() != 0);
    assert!(elf.entry_point.file_offset.is_some());
    assert!(elf.entry_point.section.is_some());

    let text = elf
        .sections
        .iter()
        .find(|section| section.name == ".text")
        .expect(".text section");
    assert!(text.flags.contains(&"alloc".to_string()));
    assert!(text.flags.contains(&"execute".to_string()));

    let load = elf
        .segments
        .iter()
        .find(|segment| segment.segment_type == "load")
        .expect("PT_LOAD segment");
    assert!(load.flags.contains(&"read".to_string()));

    assert!(elf.libraries.iter().any(|name| name.contains("libc.so")));
    assert!(
        elf.imports.iter().any(|symbol| symbol.name == "puts"),
        "puts import missing: {:?}",
        elf.imports
    );
    assert!(elf.imports.iter().all(|symbol| symbol.is_import));
    assert!(elf.symbols.iter().any(|symbol| symbol.name == "main"));
    assert!(
        elf.symbols
            .iter()
            .any(|symbol| symbol.name == "gem_fixture_export")
    );
}

#[test]
fn inspects_elf_shared_library_exports() {
    let report = inspect_fixture("elf_x86_64_shared.so");
    let elf = report.elf.expect("ELF metadata");
    assert_eq!(elf.object_type, "shared_object");
    assert!(
        elf.exports
            .iter()
            .any(|symbol| symbol.name == "gem_fixture_export"),
        "export missing: {:?}",
        elf.exports
    );
    assert!(elf.exports.iter().all(|symbol| symbol.is_export));
    assert!(elf.imports.iter().any(|symbol| symbol.name == "puts"));
}

#[test]
fn inspects_elf_relocatable_object() {
    let report = inspect_fixture("elf_x86_64_object.o");
    let elf = report.elf.expect("ELF metadata");
    assert_eq!(elf.object_type, "relocatable");
    assert_eq!(elf.entry_point.virtual_address, Some(0));
    assert_eq!(elf.entry_point.file_offset, None);
    assert!(!elf.sections.is_empty());
    assert!(
        elf.symbols
            .iter()
            .any(|symbol| symbol.name == "gem_fixture_export")
    );
}

#[test]
fn stripped_elf_keeps_dynamic_imports() {
    let report = inspect_fixture("elf_x86_64_stripped");
    let elf = report.elf.expect("ELF metadata");
    assert!(
        elf.symbols.is_empty(),
        "stripped binary should have no static symbols"
    );
    assert!(!elf.imports.is_empty());
    assert!(elf.imports.iter().any(|symbol| symbol.name == "puts"));
}

#[test]
fn extracts_ascii_and_utf16_with_offsets() {
    let report = inspect_fixture("elf_x86_64_executable");
    let bytes = fs::read(fixture("elf_x86_64_executable")).expect("fixture bytes");
    let strings = report.strings.expect("strings");

    let ascii = strings
        .entries
        .iter()
        .find(|entry| entry.value == "GEM_ASCII_FIXTURE_STRING")
        .expect("ASCII fixture string");
    assert_eq!(ascii.encoding, StringEncoding::Ascii);
    assert_eq!(
        ascii.offset as usize,
        index_of(&bytes, b"GEM_ASCII_FIXTURE_STRING")
    );
    assert!(!ascii.truncated);

    let utf16 = strings
        .entries
        .iter()
        .find(|entry| entry.value == "GEM_UTF16_FIXTURE")
        .expect("UTF-16 fixture string");
    assert_eq!(utf16.encoding, StringEncoding::Utf16Le);
    assert_eq!(utf16.byte_length, 34);
    assert_eq!(
        utf16.offset as usize,
        index_of(&bytes, b"G\0E\0M\0_\0U\0T\0F\0")
    );
}

#[test]
fn malformed_pe_is_identified_but_not_parsed() {
    let bytes = fs::read(fixture("pe_x86_64.exe")).expect("fixture bytes");
    let report = inspect_bytes(
        &bytes[..0x100],
        "truncated-pe",
        &InspectionOptions::default(),
    )
    .expect("inspection should succeed");

    assert_eq!(report.format, FileFormat::Pe);
    assert!(report.pe.is_none());
    assert_eq!(report.sha256.len(), 64);
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.level == DiagnosticLevel::Error && diagnostic.message.contains("PE parse failed")
    }));
}

#[test]
fn malformed_elf_is_identified_but_not_parsed() {
    let bytes = fs::read(fixture("elf_x86_64_executable")).expect("fixture bytes");
    let report = inspect_bytes(&bytes[..16], "truncated-elf", &InspectionOptions::default())
        .expect("inspection should succeed");

    assert_eq!(report.format, FileFormat::Elf);
    assert!(report.elf.is_none());
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.level == DiagnosticLevel::Error
            && diagnostic.message.contains("ELF parse failed")
    }));
}

#[test]
fn unknown_bytes_are_handled_without_error() {
    let report = inspect_bytes(
        b"\x00\x01binary-ish data\x00\xff",
        "unknown.bin",
        &InspectionOptions::default(),
    )
    .expect("inspection should succeed");
    assert_eq!(report.format, FileFormat::Unknown);
    assert!(report.pe.is_none());
    assert!(report.elf.is_none());
    assert_eq!(report.diagnostics.len(), 1);
    assert_eq!(report.diagnostics[0].level, DiagnosticLevel::Info);
}

#[test]
fn inspection_is_deterministic() {
    let path = fixture("elf_x86_64_shared.so");
    let first = inspect_file(&path, &InspectionOptions::default()).expect("first inspection");
    let second = inspect_file(&path, &InspectionOptions::default()).expect("second inspection");
    assert_eq!(first, second);
}

#[test]
fn missing_file_returns_structured_error() {
    let error = inspect_file(fixture("does-not-exist"), &InspectionOptions::default())
        .expect_err("missing file must fail");
    assert!(matches!(error, gem_core::GemError::Read { .. }));
}

#[test]
fn directory_is_rejected() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
    let error =
        inspect_file(directory, &InspectionOptions::default()).expect_err("directory must fail");
    assert!(matches!(error, gem_core::GemError::NotAFile { .. }));
}

fn index_of(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("needle in haystack")
}
