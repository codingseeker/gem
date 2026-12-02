/*
 * Harmless ELF fixture for GEM parser tests.
 *
 * This program is never executed by GEM and contains no malicious code. It
 * exists only to exercise section, symbol, import, export, and string
 * extraction paths with a real compiler-produced ELF file.
 */
#include <stdio.h>

__attribute__((used, visibility("default")))
const char gem_ascii_marker[] = "GEM_ASCII_FIXTURE_STRING";

/* UTF-16LE payload: GEM_UTF16_FIXTURE, including a trailing NUL code unit. */
__attribute__((used, visibility("default")))
const unsigned char gem_utf16_marker[] = {
    'G', 0, 'E', 0, 'M', 0, '_', 0, 'U', 0, 'T', 0, 'F', 0,
    '1', 0, '6', 0, '_', 0, 'F', 0, 'I', 0, 'X', 0, 'T', 0,
    'U', 0, 'R', 0, 'E', 0, 0, 0,
};

__attribute__((used, visibility("default")))
int gem_fixture_export(int value) {
    return value * 2;
}

int main(void) {
    printf("%s\n", gem_ascii_marker);
    return gem_fixture_export(3) == 6 ? 0 : 1;
}
