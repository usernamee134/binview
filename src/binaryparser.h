#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>
#include <cstdint>

struct BinarySection {
    QString name;
    QString type;
    uint64_t virtualAddress = 0;
    uint64_t fileOffset = 0;
    uint64_t fileSize = 0;
    uint64_t virtualSize = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;
    double entropy = 0.0;

    QString permissions() const;
};

struct BinarySegment {
    QString type;
    uint64_t virtualAddress = 0;
    uint64_t fileOffset = 0;
    uint64_t fileSize = 0;
    uint64_t memSize = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;

    QString permissions() const;
};

struct BinarySymbol {
    QString name;          // Demangled display name when applicable
    QString rawName;       // Original symbol table name
    QString library;       // DLL / dylib name for PE/Mach-O imports
    QString kind;          // "Import", "Export", "Symbol"
    QString type;          // "FUNC", "OBJECT", "ORDINAL", etc.
    QString binding;       // "GLOBAL", "LOCAL", "WEAK"
    QString section;
    uint64_t address = 0;
    uint64_t size = 0;
    uint64_t gotAddress = 0;   // ELF import: the GOT slot the loader fills in
    uint64_t pltAddress = 0;   // ELF and PE import: the stub that jumps through its slot
    bool unnamed = false;      // The name is made up from the address
    QString risk;              // Why this import deserves a look, else empty
};

struct ExtractedString {
    uint64_t fileOffset = 0;
    uint64_t virtualAddress = 0;
    QString section;
    QString encoding; // "ASCII" or "UTF-16LE"
    QString value;
    QVector<uint64_t> references; // Code that uses it, the first few
    int referenceCount = 0;       // All of it
};

struct MitigationItem {
    QString name;
    QString status;   // e.g. "Enabled", "Disabled", "Full", "Partial", "None"
    QString level;    // "good", "warn", "bad", "info"
    QString detail;
};

struct TriageFinding {
    QString severity; // "warn", "info"
    QString title;
    QString detail;
};

struct ParsedBinary {
    bool valid = false;
    QString error;

    QString filePath;
    QString fileName;
    uint64_t fileSize = 0;
    QString sha256;
    QString md5;

    QString format;       // "ELF64", "ELF32", "PE32+", "PE32", "Mach-O 64", "Mach-O 32",
                          // "Mach-O 64 Universal", "Mach-O 32 Universal", "Raw"
    QString fileType;     // "PIE Executable", "Shared Object (.so)", "DLL", ...
    QString architecture; // "x86-64", "x86", "ARM64", ...
    QString endianness;   // "Little-Endian" / "Big-Endian"
    uint64_t entryPoint = 0;
    uint64_t imageBase = 0;
    uint64_t gotBase = 0; // ELF DT_PLTGOT, which 32-bit PIC code addresses data from
    QString interpreter;  // ELF PT_INTERP
    QString subsystem;    // PE subsystem
    QString buildId;      // ELF NT_GNU_BUILD_ID hex
    QString abiTag;       // ELF NT_GNU_ABI_TAG (e.g. "Linux 4.4.0")
    QString isaLevel;     // ELF x86-64 ISA level (e.g. "x86-64-v1 (baseline)")
    QString compileTime;  // PE TimeDateStamp UTC ISO string
    QString imphash;      // PE import table MD5 hash
    QString toolchain;    // Producer or packer, e.g. "Go 1.22.3", "Rust 1.98.0",
                          // "UPX-packed", "GCC 16.2.1". Carries "(likely)" when
                          // only supporting signals were found, empty when none were.
    bool stripped = false;
    double overallEntropy = 0.0;

    QStringList neededLibraries;
    QVector<double> entropyProfile; // Up to 128 buckets (0.0 .. 8.0)
    QVector<BinarySection> sections;
    QVector<BinarySegment> segments;
    QVector<BinarySymbol> symbols;
    QVector<ExtractedString> strings;
    QVector<MitigationItem> mitigations;
    QVector<TriageFinding> findings;

    bool vaToOffset(uint64_t va, uint64_t *offsetOut) const;
    bool offsetToVa(uint64_t offset, uint64_t *vaOut) const;
    QString sectionForOffset(uint64_t offset) const;
};

class BinaryParser {
public:
    static ParsedBinary parseMemory(const uint8_t *data, size_t size,
                                    const QString &filePath = {},
                                    int minStringLength = 4);
    static QString demangleSymbol(const QString &raw);
    static double shannonEntropy(const uint8_t *data, size_t size);
    static QVector<double> computeEntropyProfile(const uint8_t *data, size_t size, int buckets = 128);
    static QVector<ExtractedString> extractStrings(const uint8_t *data, size_t size,
                                                   const ParsedBinary &meta,
                                                   int minLength = 4,
                                                   int maxStrings = 30000);
    static void linkStringReferences(const uint8_t *data, size_t size, const ParsedBinary &meta,
                                     QVector<ExtractedString> &strings);
};
