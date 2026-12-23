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
    QString name;
    QString library;   // DLL name for PE imports, or empty for ELF
    QString kind;      // "Import", "Export", "Symbol"
    QString type;      // "FUNC", "OBJECT", "ORDINAL", etc.
    QString binding;   // "GLOBAL", "LOCAL", "WEAK"
    QString section;
    uint64_t address = 0;
    uint64_t size = 0;
};

struct ExtractedString {
    uint64_t fileOffset = 0;
    uint64_t virtualAddress = 0;
    QString section;
    QString encoding; // "ASCII" or "UTF-16LE"
    QString value;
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

    QString format;       // "ELF64", "ELF32", "PE32+", "PE32", "Raw"
    QString fileType;     // "Executable", "PIE Executable", "Shared Object", "DLL", etc.
    QString architecture; // "x86-64", "x86", "ARM64", "ARM", "RISC-V", ...
    QString endianness;   // "Little-Endian" / "Big-Endian"
    uint64_t entryPoint = 0;
    uint64_t imageBase = 0;
    QString interpreter;  // ELF PT_INTERP
    QString subsystem;    // PE subsystem
    bool stripped = false;
    double overallEntropy = 0.0;

    QStringList neededLibraries;
    QVector<double> entropyProfile; // Up to 128 normalized buckets (0.0 .. 8.0)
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
    static double shannonEntropy(const uint8_t *data, size_t size);
    static QVector<double> computeEntropyProfile(const uint8_t *data, size_t size, int buckets = 128);
    static QVector<ExtractedString> extractStrings(const uint8_t *data, size_t size,
                                                   const ParsedBinary &meta,
                                                   int minLength = 4,
                                                   int maxStrings = 30000);
};
