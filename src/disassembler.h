#pragma once

#include "binaryparser.h"

#include <QHash>
#include <QString>
#include <QVector>
#include <cstdint>

struct DisasmLine {
    uint64_t address = 0;
    QByteArray bytes;
    QString text;      // "mov rbp, rsp"
    QString label;     // Function that starts here
    QString comment;   // What the operand refers to: an import, a function or a string
    uint64_t target = 0; // Where a direct jump or call goes, 0 if nowhere known
};

struct Disassembly {
    QString error;     // Empty when lines is usable
    QString title;     // "main @ 0x1149"
    uint64_t address = 0;
    QVector<DisasmLine> lines;
    bool truncated = false; // The function goes on past the limit
};

// Names and strings by address, built once per file.
class Disassembler {
public:
    static constexpr int kDefaultLimit = 4000;

    Disassembler() = default;
    Disassembler(const uint8_t *data, size_t size, const ParsedBinary &meta);

    // A symbol name, demangled or raw, or else a hexadecimal address.
    bool resolve(const QString &expr, uint64_t *address) const;
    // One function: up to its known end, or up to where control cannot go on.
    // A positive count asks for exactly that many instructions instead.
    Disassembly disassemble(uint64_t address, int count = 0) const;

private:
    QString describe(uint64_t address) const;
    QString shortString(uint64_t address) const;

    const uint8_t *m_data = nullptr;
    size_t m_size = 0;
    const ParsedBinary *m_meta = nullptr;
    QHash<uint64_t, QString> m_functions; // Code that has a name, PLT stubs included
    QHash<uint64_t, uint64_t> m_functionSizes;
    QVector<uint64_t> m_functionStarts;   // Sorted
    QHash<uint64_t, QString> m_slots;     // GOT and IAT entries
    QHash<uint64_t, QString> m_objects;
    QVector<int> m_strings;               // Indexes into meta.strings, by address
};
