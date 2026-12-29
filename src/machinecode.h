#pragma once

#include "binaryparser.h"

#include <QVector>
#include <algorithm>
#include <capstone/capstone.h>
#include <cstdint>

// What the disassembler, the cross-reference scan and the gadget search share:
// which decoder a file needs, and which of its bytes are code.

// One executable stretch of the file. fileOffset + size is always inside it.
struct CodeRegion {
    uint64_t address = 0;
    uint64_t fileOffset = 0;
    uint64_t size = 0;
    QString name;
};

// Owns a Capstone handle. Not valid() when the architecture is not supported.
class CapstoneHandle {
public:
    explicit CapstoneHandle(const ParsedBinary &meta) {
        cs_arch arch = CS_ARCH_X86;
        cs_mode mode = CS_MODE_64;
        const QString &a = meta.architecture;
        if (a == QLatin1String("x86-64")) {
            m_isX86 = true;
        } else if (a.startsWith(QLatin1String("x86"))) {
            mode = CS_MODE_32;
            m_isX86 = true;
        } else if (a.startsWith(QLatin1String("ARM64"))) {
            arch = CS_ARCH_ARM64;
            mode = CS_MODE_ARM; // A64 code is little-endian even in a big-endian image
            m_alignment = 4;
        } else {
            return;
        }
        m_open = cs_open(arch, mode, &m_handle) == CS_ERR_OK;
    }
    ~CapstoneHandle() {
        if (m_open)
            cs_close(&m_handle);
    }
    CapstoneHandle(const CapstoneHandle &) = delete;
    CapstoneHandle &operator=(const CapstoneHandle &) = delete;

    bool valid() const { return m_open; }
    bool isX86() const { return m_isX86; }
    unsigned alignment() const { return m_alignment; } // of an instruction, in bytes
    csh get() const { return m_handle; }

private:
    csh m_handle = 0;
    bool m_open = false;
    bool m_isX86 = false;
    unsigned m_alignment = 1;
};

// Executable sections, or the executable segments of a file without any. Sorted
// by address; regions that overlap an earlier one are cut, so the total never
// exceeds the file however many sections claim the same bytes.
inline QVector<CodeRegion> codeRegions(const ParsedBinary &meta, uint64_t fileSize) {
    QVector<CodeRegion> all;
    auto add = [&](uint64_t address, uint64_t offset, uint64_t size, const QString &name) {
        if (size == 0 || offset >= fileSize)
            return;
        size = std::min(size, fileSize - offset);
        if (address > UINT64_MAX - size)
            return;
        all.append({address, offset, size, name});
    };
    for (const auto &s : meta.sections)
        if (s.executable && s.virtualAddress != 0)
            add(s.virtualAddress, s.fileOffset, s.fileSize, s.name);
    if (all.isEmpty())
        for (const auto &s : meta.segments)
            if (s.executable && s.type != QLatin1String("PT_GNU_STACK"))
                add(s.virtualAddress, s.fileOffset, s.fileSize, s.type);

    std::sort(all.begin(), all.end(), [](const CodeRegion &x, const CodeRegion &y) { return x.address < y.address; });
    QVector<CodeRegion> out;
    uint64_t end = 0, total = 0;
    for (CodeRegion r : all) {
        if (!out.isEmpty() && r.address < end) {
            const uint64_t skip = end - r.address;
            if (skip >= r.size)
                continue;
            r.address += skip;
            r.fileOffset += skip;
            r.size -= skip;
        }
        if (total >= fileSize)
            break;
        r.size = std::min(r.size, fileSize - total);
        total += r.size;
        end = r.address + r.size;
        out.append(r);
    }
    return out;
}
