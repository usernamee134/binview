#pragma once

// Hand-built binaries of each supported format, shared by the unit tests and
// by the fuzzer's seed generator (fuzz/make_seeds.cpp).
//
// The fuzzer needs these because a corpus scraped from /usr/bin is pure ELF:
// no mutation will ever stumble onto "MZ" plus a valid e_lfanew plus "PE\0\0",
// so without a real PE and Mach-O seed those two parsers are never reached.

#include <QByteArray>
#include <QVector>
#include <cstdint>
#include <cstring>

namespace synth {

inline void putU16(QByteArray &buf, int off, uint16_t v) {
    buf[off] = static_cast<char>(v & 0xff);
    buf[off + 1] = static_cast<char>((v >> 8) & 0xff);
}

inline void putU32(QByteArray &buf, int off, uint32_t v) {
    buf[off] = static_cast<char>(v & 0xff);
    buf[off + 1] = static_cast<char>((v >> 8) & 0xff);
    buf[off + 2] = static_cast<char>((v >> 16) & 0xff);
    buf[off + 3] = static_cast<char>((v >> 24) & 0xff);
}

inline void putU64(QByteArray &buf, int off, uint64_t v) {
    putU32(buf, off, static_cast<uint32_t>(v & 0xffffffffULL));
    putU32(buf, off + 4, static_cast<uint32_t>(v >> 32));
}

inline void putU32Be(QByteArray &buf, int off, uint32_t v) {
    buf[off] = static_cast<char>((v >> 24) & 0xff);
    buf[off + 1] = static_cast<char>((v >> 16) & 0xff);
    buf[off + 2] = static_cast<char>((v >> 8) & 0xff);
    buf[off + 3] = static_cast<char>(v & 0xff);
}

inline void putU64Be(QByteArray &buf, int off, uint64_t v) {
    putU32Be(buf, off, static_cast<uint32_t>(v >> 32));
    putU32Be(buf, off + 4, static_cast<uint32_t>(v & 0xffffffffULL));
}

// Minimal, valid PE32+ executable: 2 sections, one import, one export, and a
// UTF-16LE string. The unit tests assert on these exact values.
inline QByteArray buildSyntheticPe64() {
    QByteArray pe(0x800, '\0');
    pe[0] = 'M';
    pe[1] = 'Z';
    putU32(pe, 0x3c, 0x80); // e_lfanew

    // PE signature + COFF header at 0x80
    std::memcpy(pe.data() + 0x80, "PE\0\0", 4);
    putU16(pe, 0x84, 0x8664); // x86-64
    putU16(pe, 0x86, 2);      // NumberOfSections
    putU32(pe, 0x88, 1700000000u); // TimeDateStamp (2023-11-14 22:13:20 UTC)
    putU16(pe, 0x94, 0xf0);   // SizeOfOptionalHeader (240 for PE32+)
    putU16(pe, 0x96, 0x0022); // Executable | LargeAddressAware

    // Optional Header PE32+ at 0x98
    const int opt = 0x98;
    putU16(pe, opt, 0x20b);               // PE32+
    putU32(pe, opt + 16, 0x1000);         // EntryPoint RVA
    putU64(pe, opt + 24, 0x140000000ULL); // ImageBase
    putU16(pe, opt + 68, 3);              // Windows Console
    putU16(pe, opt + 70, 0x4160);         // HighEntropyVA | DynamicBase | NXCompat | GuardCF
    putU32(pe, opt + 108, 16);            // NumberOfRvaAndSizes

    // Data Directory 0 (Export) -> RVA 0x2100, size 0x60
    putU32(pe, opt + 112, 0x2100);
    putU32(pe, opt + 116, 0x60);
    // Data Directory 1 (Import) -> RVA 0x2000, size 0x40
    putU32(pe, opt + 120, 0x2000);
    putU32(pe, opt + 124, 0x40);

    // Section table at opt + 0xf0 = 0x188
    const int sec = opt + 0xf0;
    // Section 0: .text (RVA 0x1000, raw 0x200, size 0x200, RX)
    std::memcpy(pe.data() + sec, ".text\0\0\0", 8);
    putU32(pe, sec + 8, 0x200);
    putU32(pe, sec + 12, 0x1000);
    putU32(pe, sec + 16, 0x200);
    putU32(pe, sec + 20, 0x200);
    putU32(pe, sec + 36, 0x60000020); // MEM_READ | MEM_EXECUTE | CNT_CODE

    // Section 1: .rdata (RVA 0x2000, raw 0x400, size 0x400, R)
    const int sec1 = sec + 40;
    std::memcpy(pe.data() + sec1, ".rdata\0\0", 8);
    putU32(pe, sec1 + 8, 0x400);
    putU32(pe, sec1 + 12, 0x2000);
    putU32(pe, sec1 + 16, 0x400);
    putU32(pe, sec1 + 20, 0x400);
    putU32(pe, sec1 + 36, 0x40000040); // MEM_READ | CNT_INITIALIZED_DATA

    // Import descriptor at file 0x400 (RVA 0x2000)
    putU32(pe, 0x400, 0x2040);      // OriginalFirstThunk
    putU32(pe, 0x400 + 12, 0x2060); // Name RVA ("KERNEL32.dll")
    putU32(pe, 0x400 + 16, 0x2040); // FirstThunk
    putU64(pe, 0x440, 0x2080);      // Thunk -> Hint/Name RVA
    std::memcpy(pe.data() + 0x460, "KERNEL32.dll\0", 13);
    putU16(pe, 0x480, 0);
    std::memcpy(pe.data() + 0x482, "ExitProcess\0", 12);

    // Export directory at file 0x500 (RVA 0x2100)
    putU32(pe, 0x500 + 20, 1);      // NumberOfFunctions
    putU32(pe, 0x500 + 24, 1);      // NumberOfNames
    putU32(pe, 0x500 + 28, 0x2130); // AddressOfFunctions
    putU32(pe, 0x500 + 32, 0x2138); // AddressOfNames
    putU32(pe, 0x500 + 36, 0x2140); // AddressOfNameOrdinals
    putU32(pe, 0x530, 0x1010);      // Exported fn RVA
    putU32(pe, 0x538, 0x2148);      // Exported name RVA
    putU16(pe, 0x540, 0);           // Ordinal 0
    std::memcpy(pe.data() + 0x548, "HelloExport\0", 12);

    // UTF-16LE string at 0x600: "WideBanner"
    const char *wide = "WideBanner";
    for (int i = 0; wide[i]; ++i) {
        pe[0x600 + i * 2] = wide[i];
        pe[0x600 + i * 2 + 1] = '\0';
    }
    return pe;
}

// The PE32+ file above with code: an unnamed function at 0x1020 that calls
// ExitProcess through a stub at 0x1040 and ends in a jump through the same slot,
// a chained piece of it at 0x1060, unwind data and two COFF symbols.
inline QByteArray buildPe64WithFunctions() {
    QByteArray pe = buildSyntheticPe64();
    const QByteArray body = QByteArray::fromHex("e81b000000" "ff2515100000"); // call 0x1040 ; jmp [0x2040]
    std::memcpy(pe.data() + 0x220, body.constData(), static_cast<size_t>(body.size()));
    const QByteArray stub = QByteArray::fromHex("ff25fa0f0000"); // jmp [0x2040]
    std::memcpy(pe.data() + 0x240, stub.constData(), static_cast<size_t>(stub.size()));

    putU32(pe, 0x98 + 112 + 3 * 8, 0x2280); // Exception directory, file 0x680
    putU32(pe, 0x98 + 116 + 3 * 8, 48);
    const uint32_t functions[4][3] = {
        {0x1010, 0x1018, 0x22c0}, // HelloExport
        {0x1020, 0x102b, 0x22c0},
        {0x1060, 0x1070, 0x22c4}, // chained
        {0x1080, 0x1090, 0x22c0}, // helper
    };
    for (int i = 0; i < 4; ++i)
        for (int k = 0; k < 3; ++k)
            putU32(pe, 0x680 + i * 12 + k * 4, functions[i][k]);
    pe[0x6c0] = 0x01;                     // UNWIND_INFO version 1, no flags
    pe[0x6c4] = 0x21;                     // UNW_FLAG_CHAININFO

    putU32(pe, 0x8c, 0x700); // PointerToSymbolTable
    putU32(pe, 0x90, 3);     // NumberOfSymbols
    std::memcpy(pe.data() + 0x700, "helper", 6);
    putU32(pe, 0x708, 0x80);
    putU16(pe, 0x70c, 1);    // .text
    pe[0x710] = 2;           // external
    pe[0x711] = 1;           // one auxiliary record, which is not a symbol
    std::memcpy(pe.data() + 0x712, "auxiliary", 9);
    putU32(pe, 0x728, 4);    // name in the string table
    putU32(pe, 0x72c, 0x10);
    putU16(pe, 0x730, 2);    // .rdata
    pe[0x734] = 3;           // static
    std::memcpy(pe.data() + 0x73a, "a_long_global_name", 18);
    return pe;
}

// Minimal PE32 (not PE32+) DLL. The 32-bit optional header puts ImageBase,
// NumberOfRvaAndSizes and the data directories at different offsets, so the
// PE32+ seed above never exercises this path. Carries a debug directory with
// an Extended DLL Characteristics entry (CET), a certificate directory and a
// CLR header directory, all of which are read only for PE images.
inline QByteArray buildSyntheticPe32() {
    QByteArray pe(0x800, '\0');
    pe[0] = 'M';
    pe[1] = 'Z';
    putU32(pe, 0x3c, 0x80);

    std::memcpy(pe.data() + 0x80, "PE\0\0", 4);
    putU16(pe, 0x84, 0x014c);      // i386
    putU16(pe, 0x86, 1);           // NumberOfSections
    putU32(pe, 0x88, 1000000000u); // TimeDateStamp
    putU16(pe, 0x94, 0xe0);        // SizeOfOptionalHeader (224 for PE32)
    putU16(pe, 0x96, 0x2102);      // DLL | Executable | 32BitMachine

    const int opt = 0x98;
    putU16(pe, opt, 0x10b);       // PE32
    putU32(pe, opt + 16, 0x1000); // EntryPoint RVA
    putU32(pe, opt + 28, 0x10000000u); // ImageBase (32-bit slot)
    putU16(pe, opt + 68, 2);      // Windows GUI
    putU16(pe, opt + 70, 0x0540); // DynamicBase | NXCompat | NoSEH
    putU32(pe, opt + 92, 16);     // NumberOfRvaAndSizes

    const int dd = opt + 96;
    putU32(pe, dd + 4 * 8, 0x3000);     // Directory 4 (Certificate)
    putU32(pe, dd + 4 * 8 + 4, 0x10);
    putU32(pe, dd + 6 * 8, 0x2000);     // Directory 6 (Debug)
    putU32(pe, dd + 6 * 8 + 4, 28);
    putU32(pe, dd + 14 * 8, 0x3100);    // Directory 14 (CLR header)
    putU32(pe, dd + 14 * 8 + 4, 0x48);

    const int sec = opt + 0xe0;
    std::memcpy(pe.data() + sec, ".rdata\0\0", 8);
    putU32(pe, sec + 8, 0x1000);
    putU32(pe, sec + 12, 0x2000);
    putU32(pe, sec + 16, 0x400);
    putU32(pe, sec + 20, 0x400);
    putU32(pe, sec + 36, 0x40000040);

    // Debug directory entry at file 0x400 (RVA 0x2000)
    putU32(pe, 0x400 + 12, 20);    // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
    putU32(pe, 0x400 + 16, 4);     // SizeOfData
    putU32(pe, 0x400 + 24, 0x500); // PointerToRawData (file offset)
    putU32(pe, 0x500, 0x0001);     // IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT

    return pe;
}

// Minimal Mach-O 64 executable: one __TEXT segment and LC_MAIN. The unit tests
// assert on these exact values.
inline QByteArray buildSyntheticMachO64() {
    QByteArray m(0x200, '\0');
    putU32(m, 0, 0xfeedfacfu);  // MH_MAGIC_64 (LE on disk: cf fa ed fe)
    putU32(m, 4, 0x0100000cu);  // ARM64
    putU32(m, 12, 2);           // MH_EXECUTE
    putU32(m, 16, 2);           // ncmds
    putU32(m, 24, 0x00200000u); // MH_PIE

    // LC_SEGMENT_64 (__TEXT, 72 bytes, no sections)
    putU32(m, 0x20, 0x19);
    putU32(m, 0x24, 72);
    std::memcpy(m.data() + 0x28, "__TEXT", 6);
    putU64(m, 0x38, 0x100000000ULL);
    putU64(m, 0x40, 0x4000);
    putU64(m, 0x48, 0);
    putU64(m, 0x50, 0x200);
    putU32(m, 0x5c, 5); // R-X

    // LC_MAIN (24 bytes, entryoff = 0x100)
    putU32(m, 0x68, 0x80000028u);
    putU32(m, 0x6c, 24);
    putU64(m, 0x70, 0x100);
    return m;
}

// Mach-O 64 dylib with sections inside the segment and an LC_LOAD_DYLIB.
// buildSyntheticMachO64 has nsects = 0 and no dylib command, so the section
// loop and the dylib-name path are unreachable from it. bigEndian produces the
// fe ed fa cf form, which takes the parser's other byte-order branch.
inline QByteArray buildSyntheticMachO64Rich(bool bigEndian = false) {
    QByteArray m(0x400, '\0');
    auto w32 = [&](int off, uint32_t v) { bigEndian ? putU32Be(m, off, v) : putU32(m, off, v); };
    auto w64 = [&](int off, uint64_t v) { bigEndian ? putU64Be(m, off, v) : putU64(m, off, v); };

    w32(0, 0xfeedfacfu);
    w32(4, 0x01000007u); // x86-64
    w32(12, 6);          // MH_DYLIB
    w32(16, 3);          // ncmds
    w32(24, 0x00200080u); // MH_PIE | MH_DYLDLINK

    // LC_SEGMENT_64 with 2 sections: 72 + 2 * 80 = 232 bytes.
    const int seg = 0x20;
    w32(seg, 0x19);
    w32(seg + 4, 232);
    std::memcpy(m.data() + seg + 8, "__TEXT", 6);
    w64(seg + 24, 0x100000000ULL); // vmaddr
    w64(seg + 32, 0x4000);         // vmsize
    w64(seg + 40, 0);              // fileoff
    w64(seg + 48, 0x400);          // filesize
    w32(seg + 60, 5);              // initprot R-X
    w32(seg + 64, 2);              // nsects

    const int s0 = seg + 72;
    std::memcpy(m.data() + s0, "__text", 6);
    std::memcpy(m.data() + s0 + 16, "__TEXT", 6);
    w64(s0 + 32, 0x100000100ULL);
    w64(s0 + 40, 0x100);
    w32(s0 + 48, 0x100);

    const int s1 = s0 + 80;
    std::memcpy(m.data() + s1, "__cstring", 9);
    std::memcpy(m.data() + s1 + 16, "__TEXT", 6);
    w64(s1 + 32, 0x100000200ULL);
    w64(s1 + 40, 0x80);
    w32(s1 + 48, 0x200);

    // LC_LOAD_DYLIB: 24-byte head then the path, padded to 56 bytes.
    const int dyl = seg + 232;
    w32(dyl, 0x0c);
    w32(dyl + 4, 56);
    w32(dyl + 8, 24); // name offset within the command
    std::memcpy(m.data() + dyl + 24, "/usr/lib/libSystem.B.dylib", 26);

    // LC_MAIN
    const int main = dyl + 56;
    w32(main, 0x80000028u);
    w32(main + 4, 24);
    w64(main + 8, 0x100);

    std::memcpy(m.data() + 0x200, "mach-o cstring payload", 22);
    return m;
}

// Minimal 32-bit Mach-O executable: one __TEXT segment with one __text
// section. Nothing in a 32-bit image sits where the 64-bit parser expects it:
// mach_header is 28 bytes rather than 32, so the load command chain starts four
// bytes earlier; the segment command is LC_SEGMENT (0x1) rather than
// LC_SEGMENT_64 (0x19) and is 56 bytes rather than 72; and its section entries
// are 68 bytes rather than 80. Reading this with the 64-bit layout finds no
// load command at all, so the whole report comes back empty.
inline QByteArray buildSyntheticMachO32() {
    QByteArray m(0x200, '\0');
    putU32(m, 0, 0xfeedfaceu);  // MH_MAGIC (LE on disk: ce fa ed fe)
    putU32(m, 4, 7);            // x86
    putU32(m, 12, 2);           // MH_EXECUTE
    putU32(m, 16, 1);           // ncmds
    putU32(m, 20, 56 + 68);     // sizeofcmds
    putU32(m, 24, 0x00200000u); // MH_PIE

    // LC_SEGMENT begins at 28, where mach_header_64's `reserved` field would be.
    const int seg = 28;
    putU32(m, seg, 0x1);
    putU32(m, seg + 4, 56 + 68);
    std::memcpy(m.data() + seg + 8, "__TEXT", 6);
    putU32(m, seg + 24, 0x1000);  // vmaddr (32-bit)
    putU32(m, seg + 28, 0x1000);  // vmsize (32-bit)
    putU32(m, seg + 32, 0);       // fileoff (32-bit)
    putU32(m, seg + 36, 0x200);   // filesize (32-bit)
    putU32(m, seg + 40, 7);       // maxprot
    putU32(m, seg + 44, 5);       // initprot R-X
    putU32(m, seg + 48, 1);       // nsects

    const int s0 = seg + 56;
    std::memcpy(m.data() + s0, "__text", 6);
    std::memcpy(m.data() + s0 + 16, "__TEXT", 6);
    putU32(m, s0 + 32, 0x1100); // addr (32-bit)
    putU32(m, s0 + 36, 0x80);   // size (32-bit)
    putU32(m, s0 + 40, 0x100);  // offset, four bytes earlier than in section_64
    std::memcpy(m.data() + 0x100, "32-bit mach-o text payload", 26);
    return m;
}

// Executable with a symbol table, two libraries (the first listed twice) and an
// LC_UNIXTHREAD entry point, in any word size and byte order.
inline QByteArray buildMachOWithSymbols(bool is64 = true, bool bigEndian = false, uint32_t nsyms = 7) {
    QByteArray m(0x500, '\0');
    auto w32 = [&](int off, uint32_t v) { bigEndian ? putU32Be(m, off, v) : putU32(m, off, v); };
    auto w64 = [&](int off, uint64_t v) { bigEndian ? putU64Be(m, off, v) : putU64(m, off, v); };
    auto word = [&](int off, uint64_t v) { is64 ? w64(off, v) : w32(off, static_cast<uint32_t>(v)); };
    const int w = is64 ? 8 : 4;

    w32(0, is64 ? 0xfeedfacfu : 0xfeedfaceu);
    w32(4, is64 ? 0x01000007u : 7u); // x86-64 or x86
    w32(12, 2);                      // MH_EXECUTE
    w32(16, 6);                      // ncmds
    w32(24, 0x00200085u);            // MH_PIE | MH_TWOLEVEL | MH_DYLDLINK | MH_NOUNDEFS

    int cmd = is64 ? 32 : 28;
    const int segHead = is64 ? 72 : 56, sectSize = is64 ? 80 : 68;
    w32(cmd, is64 ? 0x19 : 0x01);
    w32(cmd + 4, static_cast<uint32_t>(segHead + sectSize));
    std::memcpy(m.data() + cmd + 8, "__TEXT", 6);
    word(cmd + 24, 0x1000);
    word(cmd + 24 + w, 0x1000);
    word(cmd + 24 + 3 * w, 0x500);
    w32(cmd + 28 + 4 * w, 5); // initprot
    w32(cmd + 32 + 4 * w, 1); // nsects
    const int sect = cmd + segHead;
    std::memcpy(m.data() + sect, "__text", 6);
    std::memcpy(m.data() + sect + 16, "__TEXT", 6);
    word(sect + 32, 0x1400);
    word(sect + 32 + w, 0x100);
    w32(sect + 32 + 2 * w, 0x400);
    w32(sect + 48 + 2 * w, 0x80000400u); // instructions
    cmd += segHead + sectSize;

    for (const char *path : {"/usr/lib/libSystem.B.dylib", "/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib"}) {
        w32(cmd, 0x0c);
        w32(cmd + 4, 56);
        w32(cmd + 8, 24);
        std::memcpy(m.data() + cmd + 24, path, std::strlen(path));
        cmd += 56;
    }

    const uint32_t threadWords = is64 ? 42 : 16;
    w32(cmd, 0x05); // LC_UNIXTHREAD
    w32(cmd + 4, 16 + threadWords * 4);
    w32(cmd + 8, is64 ? 4 : 1);
    w32(cmd + 12, threadWords);
    word(cmd + 16 + (is64 ? 32 : 10) * 4, 0x1420);
    cmd += 16 + static_cast<int>(threadWords) * 4;

    const QByteArray names("\0_main\0_helper\0___stack_chk_fail\0__ZN3foo3barEv\0___strcpy_chk\0_version\0", 71);
    w32(cmd, 0x02); // LC_SYMTAB
    w32(cmd + 4, 24);
    w32(cmd + 8, 0x300);
    w32(cmd + 12, nsyms);
    w32(cmd + 16, 0x380);
    w32(cmd + 20, static_cast<uint32_t>(names.size()));
    std::memcpy(m.data() + 0x380, names.constData(), static_cast<size_t>(names.size()));

    struct Entry { uint32_t name; uint8_t type, sect; uint16_t desc; uint64_t value; };
    const Entry entries[] = {
        {1, 0x24, 1, 0, 0x1420},   // N_FUN stab, not a symbol
        {1, 0x0f, 1, 0, 0x1420},   // _main, exported
        {7, 0x0e, 1, 0, 0x1430},   // _helper, local
        {15, 0x01, 0, 0x0100, 0},  // ___stack_chk_fail from library 1
        {33, 0x01, 0, 0x0340, 0},  // foo::bar(), weak, from library 3
        {48, 0x01, 0, 0xfe00, 0},  // ___strcpy_chk, dynamic lookup
        {62, 0x03, 0, 0, 0x77},    // _version, absolute
    };
    int at = 0x300;
    for (const Entry &e : entries) {
        w32(at, e.name);
        m[at + 4] = static_cast<char>(e.type);
        m[at + 5] = static_cast<char>(e.sect);
        m[at + (bigEndian ? 7 : 6)] = static_cast<char>(e.desc & 0xff);
        m[at + (bigEndian ? 6 : 7)] = static_cast<char>(e.desc >> 8);
        word(at + 8, e.value);
        at += is64 ? 16 : 12;
    }
    return m;
}

// Fat (universal) container holding two thin 64-bit slices: the ARM64
// executable first, then the x86-64 dylib. The order is deliberate -- the
// parser prefers the x86-64 slice, so a report describing the ARM64 one means
// it simply took the first entry. fat_header and every fat_arch are big-endian
// on disk whatever byte order the slices themselves use.
inline QByteArray buildSyntheticMachOFat() {
    const QByteArray arm = buildSyntheticMachO64();          // ARM64, MH_EXECUTE
    const QByteArray x86 = buildSyntheticMachO64Rich(false); // x86-64, MH_DYLIB
    const int off0 = 0x1000, off1 = 0x2000;
    QByteArray f(off1 + static_cast<int>(x86.size()), '\0');

    putU32Be(f, 0, 0xcafebabeu); // FAT_MAGIC: ca fe ba be
    putU32Be(f, 4, 2);           // nfat_arch

    putU32Be(f, 8, 0x0100000cu); // fat_arch 0: cputype ARM64
    putU32Be(f, 12, 0);          // cpusubtype
    putU32Be(f, 16, off0);       // offset
    putU32Be(f, 20, static_cast<uint32_t>(arm.size()));
    putU32Be(f, 24, 12);         // align, 2^12

    putU32Be(f, 28, 0x01000007u); // fat_arch 1: cputype x86-64
    putU32Be(f, 32, 3);
    putU32Be(f, 36, off1);
    putU32Be(f, 40, static_cast<uint32_t>(x86.size()));
    putU32Be(f, 44, 12);

    std::memcpy(f.data() + off0, arm.constData(), static_cast<size_t>(arm.size()));
    std::memcpy(f.data() + off1, x86.constData(), static_cast<size_t>(x86.size()));
    return f;
}

// The same two slices in a FAT_MAGIC_64 container. fat_arch_64 widens offset
// and size to 64 bits and appends a `reserved` field, so an entry is 32 bytes
// rather than 20 and the second entry starts twelve bytes further along than a
// fat_arch reader would look for it.
inline QByteArray buildSyntheticMachOFat64() {
    const QByteArray arm = buildSyntheticMachO64();
    const QByteArray x86 = buildSyntheticMachO64Rich(false);
    const int off0 = 0x1000, off1 = 0x2000;
    QByteArray f(off1 + static_cast<int>(x86.size()), '\0');

    putU32Be(f, 0, 0xcafebabfu); // FAT_MAGIC_64: ca fe ba bf
    putU32Be(f, 4, 2);

    putU32Be(f, 8, 0x0100000cu);  // fat_arch_64 0: cputype ARM64
    putU32Be(f, 12, 0);           // cpusubtype
    putU64Be(f, 16, off0);        // offset, 64-bit
    putU64Be(f, 24, static_cast<uint64_t>(arm.size())); // size, 64-bit
    putU32Be(f, 32, 12);          // align
    putU32Be(f, 36, 0);           // reserved

    putU32Be(f, 40, 0x01000007u); // fat_arch_64 1: cputype x86-64
    putU32Be(f, 44, 3);
    putU64Be(f, 48, off1);
    putU64Be(f, 56, static_cast<uint64_t>(x86.size()));
    putU32Be(f, 64, 12);
    putU32Be(f, 68, 0);

    std::memcpy(f.data() + off0, arm.constData(), static_cast<size_t>(arm.size()));
    std::memcpy(f.data() + off1, x86.constData(), static_cast<size_t>(x86.size()));
    return f;
}

// Fat container whose slice table is pure fiction. Every field in it is
// attacker-controlled, so each of the four entries is one of the shapes a
// crafted header uses, and each is turned away by a different check.
//
// The slice at offset 0 is the one that would cost the most: there the slice is
// the fat file itself, so a parser that re-entered slices as containers would
// never come back. The last one is the subtle one -- a real Mach-O header, at
// an offset that is inside the file, declaring a length sixteen times the size
// of the whole file. Its magic and its offset both check out, so only the
// length check stands between it and a reader windowed far past the end of the
// buffer, which is a straight out-of-bounds read.
inline QByteArray buildHostileMachOFat() {
    QByteArray f(0x100, '\0');
    putU32Be(f, 0, 0xcafebabeu);
    putU32Be(f, 4, 4); // fat_arch table ends at 8 + 4 * 20 = 88

    putU32Be(f, 8, 0x01000007u);  // x86-64
    putU32Be(f, 16, 0x40000000u); // offset: a gigabyte past a 256-byte file
    putU32Be(f, 20, 0x1000);

    putU32Be(f, 28, 0x0100000cu); // ARM64
    putU32Be(f, 36, 0);           // offset: the container itself
    putU32Be(f, 40, static_cast<uint32_t>(f.size()));

    putU32Be(f, 48, 7);           // x86
    putU32Be(f, 56, 0x60);        // offset and size both inside the file, but
    putU32Be(f, 60, 0x20);        // no Mach-O magic sits at that offset

    putU32Be(f, 68, 0x01000007u); // x86-64
    putU32Be(f, 76, 0x80);        // offset past the table and inside the file
    putU32Be(f, 80, 0x10000);     // size: sixteen times the whole file

    // A real, complete mach_header_64 at that offset, so that nothing but the
    // declared length can keep this slice from being parsed.
    putU32(f, 0x80, 0xfeedfacfu);
    putU32(f, 0x84, 0x01000007u); // x86-64
    putU32(f, 0x8c, 2);           // MH_EXECUTE
    putU32(f, 0x90, 0);           // ncmds

    return f;
}

// A Java class file, which starts with the same 0xcafebabe as a fat Mach-O.
// The four bytes a fat header reads as nfat_arch are minor_version followed by
// major_version here, so for the usual minor_version of 0 the count comes out
// as the major version itself: 65 for Java 21, and never below 45, which is
// Java 1.1. The file has to be large enough to hold the 1300-byte fat_arch
// table those 65 slices would need, or the bounds check rather than the slice
// cap is what rejects it, and real class files are kilobytes.
inline QByteArray buildJavaClassFile() {
    QByteArray c(4096, '\0');
    putU32Be(c, 0, 0xcafebabeu);
    putU32Be(c, 4, 0x00000041u); // minor_version 0, major_version 65
    putU32Be(c, 8, 0x012d0700u); // constant_pool_count 301, then tag 7 (Class)
    std::memcpy(c.data() + 12, "\x00\x02\x01\x00\x10""java/lang/Object", 21);
    return c;
}

// Minimal ELF32 executable with PT_INTERP, a section header table, a string
// table and a .symtab holding __stack_chk_fail. Every real binary on an x86-64
// system is ELF64, so the whole 32-bit branch is otherwise never taken.
inline QByteArray buildSyntheticElf32() {
    QByteArray e(0x400, '\0');
    std::memcpy(e.data(), "\x7f""ELF", 4);
    e[4] = 1; // ELFCLASS32
    e[5] = 1; // ELFDATA2LSB
    e[6] = 1; // EV_CURRENT

    putU16(e, 16, 2);     // ET_EXEC
    putU16(e, 18, 3);     // EM_386
    putU32(e, 24, 0x08048100u); // e_entry
    putU32(e, 28, 52);    // e_phoff
    putU32(e, 32, 0x200); // e_shoff
    putU16(e, 42, 32);    // e_phentsize
    putU16(e, 44, 2);     // e_phnum
    putU16(e, 46, 40);    // e_shentsize
    putU16(e, 48, 4);     // e_shnum
    putU16(e, 50, 1);     // e_shstrndx

    // PT_LOAD
    putU32(e, 52, 1);
    putU32(e, 52 + 4, 0);
    putU32(e, 52 + 8, 0x08048000u);
    putU32(e, 52 + 16, 0x400);
    putU32(e, 52 + 20, 0x400);
    putU32(e, 52 + 24, 5); // R-X
    putU32(e, 52 + 28, 0x1000);

    // PT_INTERP
    putU32(e, 84, 3);
    putU32(e, 84 + 4, 0x180);
    putU32(e, 84 + 8, 0x08048180u);
    putU32(e, 84 + 16, 19);
    putU32(e, 84 + 20, 19);
    putU32(e, 84 + 24, 4);
    std::memcpy(e.data() + 0x180, "/lib/ld-linux.so.2", 18);

    // Section headers at 0x200. Index 0 stays the null entry.
    const int sh1 = 0x200 + 40; // .shstrtab
    putU32(e, sh1, 1);
    putU32(e, sh1 + 4, 3);     // SHT_STRTAB
    putU32(e, sh1 + 16, 0x300);
    putU32(e, sh1 + 20, 0x40);

    const int sh2 = 0x200 + 80; // .strtab
    putU32(e, sh2, 11);
    putU32(e, sh2 + 4, 3);
    putU32(e, sh2 + 16, 0x340);
    putU32(e, sh2 + 20, 0x40);

    const int sh3 = 0x200 + 120; // .symtab
    putU32(e, sh3, 19);
    putU32(e, sh3 + 4, 2);     // SHT_SYMTAB
    putU32(e, sh3 + 16, 0x380);
    putU32(e, sh3 + 20, 32);   // 2 entries
    putU32(e, sh3 + 24, 2);    // sh_link -> .strtab
    putU32(e, sh3 + 36, 16);   // sh_entsize

    std::memcpy(e.data() + 0x300, "\0.shstrtab\0.strtab\0.symtab", 26);
    std::memcpy(e.data() + 0x340, "\0__stack_chk_fail", 18);

    // Symbol 0 is the reserved null entry; symbol 1 is an undefined function.
    putU32(e, 0x390, 1);      // st_name
    e[0x390 + 12] = 0x12;     // GLOBAL | FUNC
    putU16(e, 0x390 + 14, 0); // SHN_UNDEF -> reported as an import

    return e;
}

// ELF64 whose .dynsym points every symbol name at a string table that claims
// to be 4 GiB and holds no NUL byte. ByteReader::cstring stops at the end of
// the file, but "the rest of the file" is not a bound: each symbol scans to EOF
// and keeps its own copy, and the unique st_value defeats the dedup key. Before
// the name clamp a 533 KiB file of this shape reached 5.1 GiB of RSS.
inline QByteArray buildSymbolBombElf64(int tailBytes = 8192, int nsyms = 500) {
    const QByteArray shstr("\0.shstrtab\0.dynsym\0.fakestr\0", 28);
    const int shoff = 0x40;
    const int nsh = 4;
    const int shstrOff = shoff + nsh * 64;
    const int dynsymOff = (shstrOff + static_cast<int>(shstr.size()) + 15) & ~15;
    const int dynsymSize = nsyms * 24;
    const int fakeOff = dynsymOff + dynsymSize;
    const int total = fakeOff + tailBytes;

    QByteArray e(total, '\0');
    std::memcpy(e.data(), "\x7f""ELF", 4);
    e[4] = 2; // ELFCLASS64
    e[5] = 1; // ELFDATA2LSB
    e[6] = 1; // EV_CURRENT
    putU16(e, 16, 3);    // ET_DYN
    putU16(e, 18, 0x3e); // EM_X86_64
    putU64(e, 40, static_cast<uint64_t>(shoff));
    putU16(e, 58, 64);   // e_shentsize
    putU16(e, 60, nsh);
    putU16(e, 62, 1);    // e_shstrndx

    auto shdr = [&](int i, uint32_t name, uint32_t type, uint64_t off,
                    uint64_t size, uint32_t link, uint64_t entsize) {
        const int b = shoff + i * 64;
        putU32(e, b, name);
        putU32(e, b + 4, type);
        putU64(e, b + 24, off);
        putU64(e, b + 32, size);
        putU32(e, b + 40, link);
        putU64(e, b + 56, entsize);
    };
    shdr(1, 1, 3, static_cast<uint64_t>(shstrOff), static_cast<uint64_t>(shstr.size()), 0, 0);
    shdr(2, 11, 11, static_cast<uint64_t>(dynsymOff), static_cast<uint64_t>(dynsymSize), 3, 24);
    shdr(3, 19, 3, static_cast<uint64_t>(fakeOff), 0xffffffffULL, 0, 0);

    std::memcpy(e.data() + shstrOff, shstr.constData(), static_cast<size_t>(shstr.size()));

    for (int i = 0; i < nsyms; ++i) {
        const int b = dynsymOff + i * 24;
        putU32(e, b, 1);  // st_name -> fakeOff + 1
        e[b + 4] = 0x12;  // GLOBAL | FUNC
        putU16(e, b + 6, 1);
        putU64(e, b + 8, 0x400000ULL + static_cast<uint64_t>(i)); // unique: no dedup
    }
    std::memset(e.data() + fakeOff, 'A', static_cast<size_t>(tailBytes));
    return e;
}

// ELF64 whose section header table declares many sections that each claim the
// whole payload. A 256 KiB header table used to buy gigabytes of entropy
// scanning, since every section got its own full pass.
inline QByteArray buildSectionEntropyBombElf64(int payloadBytes = 1024 * 1024,
                                               int nsec = 200) {
    const QByteArray shstr("\0.payload\0", 11);
    const int shoff = 0x40;
    const int shstrOff = shoff + nsec * 64;
    const int payloadOff = (shstrOff + static_cast<int>(shstr.size()) + 15) & ~15;
    const int total = payloadOff + payloadBytes;

    QByteArray e(total, '\0');
    std::memcpy(e.data(), "\x7f""ELF", 4);
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    putU16(e, 16, 3);
    putU16(e, 18, 0x3e);
    putU64(e, 40, static_cast<uint64_t>(shoff));
    putU16(e, 58, 64);
    putU16(e, 60, static_cast<uint16_t>(nsec));
    putU16(e, 62, 1);

    // Section 1 is the real string table; 2..n all claim the whole payload.
    putU32(e, shoff + 64, 1);
    putU32(e, shoff + 64 + 4, 3);
    putU64(e, shoff + 64 + 24, static_cast<uint64_t>(shstrOff));
    putU64(e, shoff + 64 + 32, static_cast<uint64_t>(shstr.size()));
    for (int i = 2; i < nsec; ++i) {
        const int b = shoff + i * 64;
        putU32(e, b, 1);     // sh_name -> ".payload"
        putU32(e, b + 4, 1); // SHT_PROGBITS
        putU64(e, b + 24, static_cast<uint64_t>(payloadOff));
        putU64(e, b + 32, static_cast<uint64_t>(payloadBytes));
    }
    std::memcpy(e.data() + shstrOff, shstr.constData(), static_cast<size_t>(shstr.size()));
    for (int i = 0; i < payloadBytes; ++i)
        e[payloadOff + i] = static_cast<char>((i * 7) & 0xff);
    return e;
}

// Which escape buildExtendedNumberingElf64 writes into the ELF header. A file
// with 65536 or more sections cannot say so in the 16-bit e_shnum, so it writes
// 0 there and the real count in sh_size of section header 0; e_shstrndx and
// e_phnum escape into sh_link and sh_info of the same header. Each escape is a
// separate branch in the parser, so each gets its own flag: a fixture that used
// all three at once would not say which of them regressed.
struct ExtendedNumberingOptions {
    bool shnumInShdr0 = false;    // e_shnum = 0, real count in sh_size
    bool shstrndxInShdr0 = false; // e_shstrndx = SHN_XINDEX, real index in sh_link
    bool phnumInShdr0 = false;    // e_phnum = PN_XNUM, real count in sh_info
    bool withSymtabShndx = true;  // emit the SHT_SYMTAB_SHNDX table at all
    uint16_t shentsize = 64;      // a stride under 64 (56 for segments) is
    uint16_t phentsize = 56;      // impossible: entries would overlap
    uint16_t forcedShnum = 0;     // non-zero overrides the header count, to show
    uint16_t forcedPhnum = 0;     // what a zero stride costs: one header, n times
};

// ELF64 built around extended numbering and the reserved section indexes.
// Section 5 is .text and .symtab holds one symbol per case the section column
// has to render: a plain index, SHN_ABS, SHN_COMMON, and SHN_XINDEX resolved
// through the parallel SHT_SYMTAB_SHNDX table at section 4.
inline QByteArray buildExtendedNumberingElf64(const ExtendedNumberingOptions &opt = {}) {
    const QByteArray shstr("\0.shstrtab\0.strtab\0.symtab\0.symtab_shndx\0.text\0", 47);
    const QByteArray str("\0text_sym\0abs_marker\0common_marker\0xindex_sym\0", 46);

    const int phoff = 0x40;
    const int shstrOff = 0x100;
    const int strOff = 0x140;
    const int symOff = 0x180;
    const int shndxOff = 0x280;
    const int textOff = 0x300;
    const int shoff = 0x400;
    const int nsyms = 5;
    const int nsec = 6;

    QByteArray e(0x600, '\0');
    std::memcpy(e.data(), "\x7f""ELF", 4);
    e[4] = 2; // ELFCLASS64
    e[5] = 1; // ELFDATA2LSB
    e[6] = 1; // EV_CURRENT

    putU16(e, 16, 3);    // ET_DYN
    putU16(e, 18, 0x3e); // EM_X86_64
    putU32(e, 20, 1);    // EV_CURRENT
    putU64(e, 24, 0x1000); // e_entry
    putU64(e, 32, static_cast<uint64_t>(phoff));
    putU64(e, 40, static_cast<uint64_t>(shoff));
    putU16(e, 52, 64);   // e_ehsize
    putU16(e, 54, opt.phentsize);
    putU16(e, 56, opt.forcedPhnum != 0 ? opt.forcedPhnum
                                       : static_cast<uint16_t>(opt.phnumInShdr0 ? 0xffff : 1));
    putU16(e, 58, opt.shentsize);
    putU16(e, 60, opt.forcedShnum != 0 ? opt.forcedShnum
                                       : static_cast<uint16_t>(opt.shnumInShdr0 ? 0 : nsec));
    putU16(e, 62, static_cast<uint16_t>(opt.shstrndxInShdr0 ? 0xffff : 1));

    // One PT_LOAD covering the whole file.
    putU32(e, phoff, 1);
    putU32(e, phoff + 4, 5); // R-X
    putU64(e, phoff + 8, 0);
    putU64(e, phoff + 16, 0);
    putU64(e, phoff + 32, 0x600);
    putU64(e, phoff + 40, 0x600);
    putU64(e, phoff + 48, 0x1000);

    auto shdr = [&](int i, uint32_t name, uint32_t type, uint64_t flags, uint64_t addr,
                    uint64_t off, uint64_t sz, uint32_t link, uint32_t info,
                    uint64_t align, uint64_t entsize) {
        const int b = shoff + i * 64;
        putU32(e, b, name);
        putU32(e, b + 4, type);
        putU64(e, b + 8, flags);
        putU64(e, b + 16, addr);
        putU64(e, b + 24, off);
        putU64(e, b + 32, sz);
        putU32(e, b + 40, link);
        putU32(e, b + 44, info);
        putU64(e, b + 48, align);
        putU64(e, b + 56, entsize);
    };

    // Section header 0 is the null entry, and the escapes ride in the fields a
    // null entry leaves at zero.
    shdr(0, 0, 0, 0, 0, 0,
         opt.shnumInShdr0 ? static_cast<uint64_t>(nsec) : 0,
         opt.shstrndxInShdr0 ? 1u : 0u,
         opt.phnumInShdr0 ? 1u : 0u,
         0, 0);
    shdr(1, 1, 3, 0, 0, shstrOff, static_cast<uint64_t>(shstr.size()), 0, 0, 1, 0);
    shdr(2, 11, 3, 0, 0, strOff, static_cast<uint64_t>(str.size()), 0, 0, 1, 0);
    shdr(3, 19, 2, 0, 0, symOff, nsyms * 24, 2, 1, 8, 24); // SHT_SYMTAB, sh_link -> .strtab
    // Without the parallel table the file still sets SHN_XINDEX on a symbol and
    // then leaves the real index nowhere. Blanking the header to SHT_NULL says
    // that without moving .text off index 5.
    if (opt.withSymtabShndx)
        shdr(4, 27, 18, 0, 0, shndxOff, nsyms * 4, 3, 0, 4, 4); // SHT_SYMTAB_SHNDX
    else
        shdr(4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    shdr(5, 41, 1, 0x6, 0x1000, textOff, 0x40, 0, 0, 16, 0); // SHF_ALLOC | SHF_EXECINSTR

    std::memcpy(e.data() + shstrOff, shstr.constData(), static_cast<size_t>(shstr.size()));
    std::memcpy(e.data() + strOff, str.constData(), static_cast<size_t>(str.size()));

    auto sym = [&](int i, uint32_t name, uint8_t info, uint16_t shndx,
                   uint64_t value, uint64_t sz) {
        const int b = symOff + i * 24;
        putU32(e, b, name);
        e[b + 4] = static_cast<char>(info);
        putU16(e, b + 6, shndx);
        putU64(e, b + 8, value);
        putU64(e, b + 16, sz);
    };
    // Symbol 0 is the reserved null entry.
    sym(1, 1, 0x12, 5, 0x1000, 0x20);       // GLOBAL FUNC in .text
    sym(2, 10, 0x11, 0xfff1, 0x2000, 4);    // SHN_ABS
    sym(3, 21, 0x11, 0xfff2, 8, 16);        // SHN_COMMON (st_value is an alignment)
    sym(4, 35, 0x12, 0xffff, 0x1100, 0x10); // SHN_XINDEX -> .text via the table below
    putU32(e, shndxOff + 4 * 4, 5);

    for (int i = 0; i < 0x40; ++i)
        e[textOff + i] = static_cast<char>(0x90 + (i & 0x0f));
    return e;
}

// Shared skeleton for the toolchain fixtures below: an ELF64 shared object with
// a section header table whose entries the caller fills in. The real Go, Rust
// and GCC samples on this machine are all ELF64, so the fixtures only differ
// from each other in which sections and payload bytes they carry.
struct Elf64Builder {
    QByteArray shstr{QByteArray(1, '\0')};
    QByteArray payload;
    struct Sec {
        uint32_t nameOff = 0;
        uint32_t type = 1;   // SHT_PROGBITS
        uint64_t flags = 2;  // SHF_ALLOC
        uint64_t offset = 0;
        uint64_t size = 0;
        uint32_t link = 0;
        uint64_t entsize = 0;
    };
    QVector<Sec> sections{Sec{}}; // index 0 is always SHT_NULL
    uint16_t eType = 3;           // ET_DYN

    // Appends a NUL-terminated name to .shstrtab and returns its offset.
    uint32_t addName(const char *name) {
        const uint32_t off = static_cast<uint32_t>(shstr.size());
        shstr.append(name, static_cast<qsizetype>(std::strlen(name)));
        shstr.append('\0');
        return off;
    }

    // Appends bytes to the payload blob, 16-byte aligned, and returns the
    // offset they will land at once build() has laid the file out.
    int addPayload(const QByteArray &bytes) {
        while (payload.size() % 16 != 0)
            payload.append('\0');
        const int off = static_cast<int>(payload.size());
        payload.append(bytes);
        return off;
    }

    QByteArray build() const {
        const int nsec = static_cast<int>(sections.size()) + 1; // + .shstrtab
        const int shoff = 0x40;
        const int shstrOff = shoff + nsec * 64;
        const int payloadOff = (shstrOff + static_cast<int>(shstr.size()) + 15) & ~15;

        QByteArray e(payloadOff + static_cast<int>(payload.size()), '\0');
        std::memcpy(e.data(), "\x7f""ELF", 4);
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // ELFDATA2LSB
        e[6] = 1; // EV_CURRENT
        putU16(e, 16, eType);
        putU16(e, 18, 0x3e); // EM_X86_64
        putU64(e, 40, static_cast<uint64_t>(shoff));
        putU16(e, 58, 64);
        putU16(e, 60, static_cast<uint16_t>(nsec));
        putU16(e, 62, static_cast<uint16_t>(nsec - 1)); // .shstrtab is last

        for (int i = 0; i < sections.size(); ++i) {
            const Sec &s = sections[i];
            const int b = shoff + i * 64;
            putU32(e, b, s.nameOff);
            putU32(e, b + 4, s.type);
            putU64(e, b + 8, s.flags);
            putU64(e, b + 24, s.offset == 0 && s.size == 0
                                  ? 0
                                  : static_cast<uint64_t>(payloadOff) + s.offset);
            putU64(e, b + 32, s.size);
            putU32(e, b + 40, s.link);
            putU64(e, b + 56, s.entsize);
        }
        const int shstrSec = shoff + (nsec - 1) * 64;
        putU32(e, shstrSec + 4, 3); // SHT_STRTAB
        putU64(e, shstrSec + 24, static_cast<uint64_t>(shstrOff));
        putU64(e, shstrSec + 32, static_cast<uint64_t>(shstr.size()));

        std::memcpy(e.data() + shstrOff, shstr.constData(), static_cast<size_t>(shstr.size()));
        if (!payload.isEmpty())
            std::memcpy(e.data() + payloadOff, payload.constData(), static_cast<size_t>(payload.size()));
        return e;
    }
};

// ELF64 shared object without section headers, as sstrip leaves it: puts and
// __stack_chk_fail imported, exported_fn defined. Which of the tables that
// reveal the symbol count are present is up to the caller.
struct SectionlessOptions {
    bool gnuHash = true;
    bool gnuHashStub = false;       // what GNU ld writes when nothing is exported
    bool sysvHash = false;
    uint32_t sysvChains = 4;
    bool relocations = false;
    uint32_t relocatedSymbol = 2;
    bool unterminatedChain = false;
    bool code = false; // a function at 0x3a0 that passes "puts" to __stack_chk_fail@plt
};

inline QByteArray buildSectionlessElf64(const SectionlessOptions &opt = {}) {
    constexpr uint64_t base = 0x400000;
    constexpr int dyn = 0x100, sym = 0x200, str = 0x280, gnu = 0x300, sysv = 0x340, rela = 0x380;
    QByteArray e(0x400, '\0');
    std::memcpy(e.data(), "\x7f""ELF", 4);
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    putU16(e, 16, 3);    // ET_DYN
    putU16(e, 18, 0x3e); // EM_X86_64
    putU64(e, 32, 0x40); // e_phoff
    putU16(e, 54, 56);
    putU16(e, 56, 2);

    putU32(e, 0x40, 1); // PT_LOAD
    putU32(e, 0x44, 5);
    putU64(e, 0x50, base);
    putU64(e, 0x60, static_cast<uint64_t>(e.size()));
    putU64(e, 0x68, static_cast<uint64_t>(e.size()));
    putU32(e, 0x78, 2); // PT_DYNAMIC
    putU32(e, 0x7c, 6);
    putU64(e, 0x80, dyn);
    putU64(e, 0x88, base + dyn);
    putU64(e, 0x98, 0x100);
    putU64(e, 0xa0, 0x100);

    int entry = dyn;
    auto addDynamic = [&](uint64_t tag, uint64_t value) {
        putU64(e, entry, tag);
        putU64(e, entry + 8, value);
        entry += 16;
    };
    const QByteArray names("\0puts\0__stack_chk_fail\0exported_fn\0", 35);
    std::memcpy(e.data() + str, names.constData(), static_cast<size_t>(names.size()));
    addDynamic(5, base + str);
    addDynamic(10, static_cast<uint64_t>(names.size()));
    addDynamic(6, base + sym);

    const uint32_t nameOffsets[] = {1, 6, 23};
    for (int i = 0; i < 3; ++i) {
        const int at = sym + (i + 1) * 24;
        putU32(e, at, nameOffsets[i]);
        e[at + 4] = 0x12; // GLOBAL | FUNC
        if (i == 2) {
            putU16(e, at + 6, 7);
            putU64(e, at + 8, base + 0x10);
        }
    }

    if (opt.gnuHash) {
        addDynamic(0x6ffffef5, base + gnu);
        putU32(e, gnu, 1);                           // nbuckets
        putU32(e, gnu + 4, opt.gnuHashStub ? 1 : 3); // first hashed symbol
        putU32(e, gnu + 8, 1);                       // bloom words
        putU32(e, gnu + 24, opt.gnuHashStub ? 0 : 3);
        putU32(e, gnu + 28, opt.unterminatedChain ? 0x1234 : 0x1235);
    }
    if (opt.sysvHash) {
        addDynamic(4, base + sysv);
        putU32(e, sysv, 1);
        putU32(e, sysv + 4, opt.sysvChains);
    }
    if (opt.relocations) {
        addDynamic(23, base + rela);
        addDynamic(2, 24);
        addDynamic(20, 7);
        putU64(e, rela, base + 0x3f0); // the GOT slot
        putU64(e, rela + 8, (static_cast<uint64_t>(opt.relocatedSymbol) << 32) | 7);
    }
    if (opt.code) {
        const QByteArray body = QByteArray::fromHex("488d3dda feffff" "e814000000" "c3");
        std::memcpy(e.data() + 0x3a0, body.constData(), static_cast<size_t>(body.size()));
        const QByteArray stub = QByteArray::fromHex("f30f1efa" "ff2526000000");
        std::memcpy(e.data() + 0x3c0, stub.constData(), static_cast<size_t>(stub.size()));
    }
    return e;
}

// Go's buildinfo blob: the 14-byte magic, ptrSize, the inline-strings flag,
// sixteen bytes the pre-1.18 encoding used for pointers, then the version and
// the module info as uvarint-prefixed strings. /usr/bin/go on this machine has
// exactly this shape, so the fixture pins the decoder for machines without Go.
inline QByteArray buildGoBuildinfoBlob(const char *goVersion) {
    QByteArray blob("\xff" " Go buildinf:", 14);
    blob.append('\x08'); // ptrSize
    blob.append('\x02'); // flagsVersionInl
    blob.append(16, '\0');
    const qsizetype len = static_cast<qsizetype>(std::strlen(goVersion));
    blob.append(static_cast<char>(len & 0x7f)); // uvarint, one byte for len < 128
    blob.append(goVersion, len);
    blob.append('\0'); // empty module info
    return blob;
}

// ELF64 Go executable: .go.buildinfo plus the .gopclntab and .note.go.buildid
// sections the toolchain always emits. Without the buildinfo section only the
// supporting signals are left, which is what a section-stripped Go binary looks
// like.
inline QByteArray buildGoElf64(const char *goVersion = "go1.22.3", bool withBuildinfo = true) {
    Elf64Builder b;
    b.eType = 2; // ET_EXEC: Go links non-PIE by default on Linux
    if (withBuildinfo) {
        const QByteArray blob = buildGoBuildinfoBlob(goVersion);
        const int off = b.addPayload(blob);
        b.sections.append({b.addName(".go.buildinfo"), 1, 2,
                           static_cast<uint64_t>(off), static_cast<uint64_t>(blob.size()), 0, 0});
    }
    const int pclnOff = b.addPayload(QByteArray(256, '\x5a'));
    b.sections.append({b.addName(".gopclntab"), 1, 2, static_cast<uint64_t>(pclnOff), 256, 0, 0});
    const int noteOff = b.addPayload(QByteArray("\x04\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00Go\0\0", 16));
    b.sections.append({b.addName(".note.go.buildid"), 7, 2, static_cast<uint64_t>(noteOff), 16, 0, 0});
    return b.build();
}

// ELF64 carrying one legacy-mangled Rust symbol and nothing else: no .comment
// banner, no std paths. Every Rust binary in /usr/bin here is stripped down to
// .dynsym and holds no mangled name at all, so this is the only way to reach
// the "17h" + 16 hex + "E" branch.
inline QByteArray buildRustMangledElf64(bool v0Scheme = false) {
    Elf64Builder b;
    const char *sym = v0Scheme
        ? "_RNvNtCse90kYqU4tfB_3std5alloc8rust_oom"
        : "_ZN4core3fmt9Formatter3pad17h0123456789abcdefE";

    QByteArray strtab(1, '\0');
    const uint32_t nameOff = static_cast<uint32_t>(strtab.size());
    strtab.append(sym, static_cast<qsizetype>(std::strlen(sym)));
    strtab.append('\0');
    const int strOff = b.addPayload(strtab);

    QByteArray symtab(2 * 24, '\0'); // index 0 is the reserved null entry
    QByteArray one(24, '\0');
    putU32(one, 0, nameOff);
    one[4] = 0x12; // GLOBAL | FUNC
    putU16(one, 6, 1);
    putU64(one, 8, 0x401000ULL);
    std::memcpy(symtab.data() + 24, one.constData(), 24);
    const int symOff = b.addPayload(symtab);

    const uint32_t strSecIdx = 1;
    b.sections.append({b.addName(".strtab"), 3, 0,
                       static_cast<uint64_t>(strOff), static_cast<uint64_t>(strtab.size()), 0, 0});
    b.sections.append({b.addName(".symtab"), 2, 0,
                       static_cast<uint64_t>(symOff), static_cast<uint64_t>(symtab.size()), strSecIdx, 24});
    return b.build();
}

// UPX-packed ELF64. No real UPX sample exists on this machine and upx is not
// installed, so this reproduces the layout from UPX's own format: section
// headers stripped (e_shoff = 0), the l_info magic right behind the headers,
// the stub's $Info/$Id banners, and the PackHeader closing the file. Because it
// is hand-built it proves the detector fires on that layout, not that the
// layout matches every UPX release.
inline QByteArray buildUpxPackedElf64() {
    // 192 KiB so that the two 64 KiB edge windows do not overlap: the l_info
    // magic is only in the first and the PackHeader only in the last.
    constexpr int kSize = 0x30000;
    QByteArray e(kSize, '\0');
    std::memcpy(e.data(), "\x7f""ELF", 4);
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    putU16(e, 16, 2);    // ET_EXEC
    putU16(e, 18, 0x3e); // EM_X86_64
    putU64(e, 24, 0x400120ULL);
    putU64(e, 32, 64);   // e_phoff
    putU64(e, 40, 0);    // e_shoff: UPX drops the section header table
    putU16(e, 54, 56);
    putU16(e, 56, 1);    // one PT_LOAD covering the whole packed image

    putU32(e, 64, 1);           // PT_LOAD
    putU32(e, 68, 5);           // R-X
    putU64(e, 72, 0);           // p_offset
    putU64(e, 80, 0x400000ULL); // p_vaddr
    putU64(e, 96, kSize);       // p_filesz
    putU64(e, 104, kSize);      // p_memsz

    // l_info: UPX writes its magic immediately after the headers it keeps.
    std::memcpy(e.data() + 0x78, "UPX!", 4);
    const char *info = "$Info: This file is packed with the UPX executable packer http://upx.sf.net $";
    std::memcpy(e.data() + 0x100, info, std::strlen(info));
    const char *id = "$Id: UPX 4.24 Copyright (C) 1996-2024 the UPX Team. All Rights Reserved. $";
    std::memcpy(e.data() + 0x160, id, std::strlen(id));

    // Compressed payload: high entropy, as a packed image has.
    uint32_t state = 0x1234567u;
    for (int i = 0x200; i < kSize - 32; ++i) {
        state = state * 1103515245u + 12345u;
        e[i] = static_cast<char>((state >> 16) & 0xff);
    }
    // PackHeader: magic, struct version, format, method, level.
    std::memcpy(e.data() + kSize - 32, "UPX!", 4);
    e[kSize - 28] = 0x0e;
    e[kSize - 27] = 0x16;
    e[kSize - 26] = 0x0e;
    e[kSize - 25] = 0x09;
    return e;
}

// PyInstaller bundle: a C bootloader with the CArchive appended, which ends the
// file with the MEI cookie. No PyInstaller is installed here either. With
// withCookie = false only the pyi- runtime option strings remain, which is the
// weak branch of the detector.
inline QByteArray buildPyInstallerElf64(bool withCookie = true) {
    Elf64Builder b;
    QByteArray rodata;
    rodata.append("pyi-runtime-tmpdir\0pyi-bootloader-ignore-signals\0", 49);
    rodata.append(QByteArray(512 - 49, 'x'));
    const int roOff = b.addPayload(rodata);
    b.sections.append({b.addName(".rodata"), 1, 2,
                       static_cast<uint64_t>(roOff), static_cast<uint64_t>(rodata.size()), 0, 0});

    QByteArray e = b.build();
    e.append(QByteArray(1024, '\x7f')); // the archive body
    if (withCookie) {
        QByteArray cookie("MEI\x0c\x0b\x0a\x0b\x0e", 8);
        cookie.append(QByteArray(16, '\0')); // lengths and the pylib name
        e.append(cookie);
    }
    return e;
}

// ELF64 with many sections all named .rodata, each claiming a distinct slice of
// the payload, and the Rust markers planted in either the first or the last of
// them. The signature scan is budgeted across the whole file, so a marker past
// the budget has to go unfound: that is the difference the test asserts on.
inline QByteArray buildRodataSignatureBombElf64(int sectionBytes = 256 * 1024,
                                                int nsec = 12,
                                                bool markerInFirst = false) {
    Elf64Builder b;
    const uint32_t name = b.addName(".rodata");
    QByteArray blob(sectionBytes * nsec, 'q');
    const int target = markerInFirst ? 0 : nsec - 1;
    const char *marker = "library/std/src/panicking.rs" "\0" ".cargo/registry/src/x.rs";
    std::memcpy(blob.data() + target * sectionBytes + 64, marker, 54);
    const int base = b.addPayload(blob);
    for (int i = 0; i < nsec; ++i) {
        b.sections.append({name, 1, 2,
                           static_cast<uint64_t>(base + i * sectionBytes),
                           static_cast<uint64_t>(sectionBytes), 0, 0});
    }
    return b.build();
}

} // namespace synth
