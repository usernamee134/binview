#pragma once

#include "binaryparser.h"

#include <QHash>
#include <QSet>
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

// One place that refers to an address.
struct CodeReference {
    enum Kind { Call, Jump, Address, Pointer };

    uint64_t address = 0;
    uint64_t function = 0; // Start of the function it is in, 0 if unknown
    Kind kind = Call;      // Address: code takes or loads it. Pointer: stored in data
    QString place;         // "main+0x3f", or the object or section of a pointer

    QString kindName() const;
};

struct ReferenceList {
    QString error;
    QString title;
    uint64_t address = 0;
    QVector<CodeReference> references; // Code first, each part by address
    bool truncated = false;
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

    // Like resolve(), and also imports without a stub, data and the exact text
    // of a string.
    bool resolveReferenced(const QString &expr, uint64_t *address) const;
    // What calls, jumps to, loads or stores the address. An import is looked up
    // by its stub and its slot at once, whichever is given.
    ReferenceList references(uint64_t address) const;
    // Start of the function that contains the address, or 0.
    uint64_t functionAt(uint64_t address) const;

private:
    void findPointers(uint64_t address, ReferenceList *out) const;
    QString placeOf(uint64_t address) const;
    QString describe(uint64_t address) const;
    QString shortString(uint64_t address) const;

    const uint8_t *m_data = nullptr;
    size_t m_size = 0;
    const ParsedBinary *m_meta = nullptr;
    QHash<uint64_t, QString> m_functions; // Code that has a name, PLT stubs included
    QHash<uint64_t, uint64_t> m_functionSizes;
    QVector<uint64_t> m_functionStarts;   // Sorted
    QHash<uint64_t, QString> m_slots;     // GOT and IAT entries
    QSet<uint64_t> m_stubs;               // PLT stubs and import thunks
    QHash<uint64_t, QString> m_objects;
    QHash<uint64_t, uint64_t> m_objectSizes;
    QVector<uint64_t> m_objectStarts;     // Sorted
    QVector<int> m_strings;               // Indexes into meta.strings, by address
};
