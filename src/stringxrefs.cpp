// Finds the code that uses each extracted string.
//
// A full disassembly of a large library takes tens of seconds, and this runs
// every time a file is opened. Compilers form the address of a string in only a
// few ways, so the scan looks for those encodings directly. An encoding found in
// the middle of another instruction would have to spell the address of a string
// by accident, which is rare enough to accept.

#include "binaryparser.h"
#include "machinecode.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace {

constexpr int kMaxStoredReferences = 16;

uint32_t readLe32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

int64_t signExtend(uint64_t value, unsigned bits) {
    const uint64_t sign = 1ULL << (bits - 1);
    return static_cast<int64_t>((value ^ sign) - sign);
}

// Strings ordered by address. A reference may point into one: linkers store
// "bar" as the tail of "foobar".
class StringIndex {
public:
    explicit StringIndex(QVector<ExtractedString> &strings) : m_strings(strings) {
        for (int i = 0; i < strings.size(); ++i)
            if (strings[i].virtualAddress != 0)
                m_order.append(i);
        std::sort(m_order.begin(), m_order.end(), [&](int a, int b) {
            return strings[a].virtualAddress < strings[b].virtualAddress;
        });
    }

    bool isEmpty() const { return m_order.isEmpty(); }

    // False when no string is there.
    bool addReference(uint64_t target, uint64_t from) {
        auto it = std::upper_bound(m_order.cbegin(), m_order.cend(), target, [&](uint64_t va, int i) {
            return va < m_strings[i].virtualAddress;
        });
        if (it == m_order.cbegin())
            return false;
        ExtractedString &s = m_strings[*--it];
        const uint64_t width = s.encoding == QLatin1String("ASCII") ? 1 : 2;
        if (target - s.virtualAddress >= static_cast<uint64_t>(s.value.size()) * width)
            return false;
        ++s.referenceCount;
        if (s.references.size() < kMaxStoredReferences)
            s.references.append(from);
        return true;
    }

private:
    QVector<ExtractedString> &m_strings;
    QVector<int> m_order;
};

void scanX86(const uint8_t *code, const CodeRegion &region, bool is64, bool fixedAddress,
             uint64_t gotBase, StringIndex &index) {
    const uint64_t n = region.size;
    for (uint64_t i = 0; i + 5 <= n; ++i) {
        const uint8_t op = code[i];
        const uint64_t at = region.address + i;
        if (op == 0x8d) {
            const uint8_t modrm = code[i + 1];
            if (i + 6 > n)
                continue;
            const int64_t disp = static_cast<int32_t>(readLe32(code + i + 2));
            if (is64) {
                // lea r64, [rip + disp32]
                if ((modrm & 0xc7) == 0x05 && i > 0 && (code[i - 1] & 0xf8) == 0x48)
                    index.addReference(at + 6 + static_cast<uint64_t>(disp), at - 1);
            } else if (gotBase != 0 && (modrm & 0xc0) == 0x80 && (modrm & 7) != 4) {
                // lea r32, [ebx + disp32], with the GOT address in ebx
                index.addReference((gotBase + static_cast<uint64_t>(disp)) & 0xffffffffu, at);
            }
            continue;
        }
        // An absolute address only appears in code that is not relocatable or
        // that the loader patches. Elsewhere addresses are small numbers, and
        // every constant would look like one.
        if (!fixedAddress)
            continue;
        if (op >= 0xb8 && op <= 0xbf) { // mov r32, imm32
            const uint8_t prefix = i > 0 ? code[i - 1] : 0;
            // mov r64, imm64, unless the prefix is the tail of the instruction before
            const bool wide = is64 && (prefix == 0x48 || prefix == 0x49) && i + 9 <= n
                && index.addReference(readLe32(code + i + 1)
                                      | (static_cast<uint64_t>(readLe32(code + i + 5)) << 32), at - 1);
            if (!wide) {
                index.addReference(readLe32(code + i + 1), (is64 && prefix == 0x41) ? at - 1 : at);
            }
        } else if (op == 0x68) { // push imm32
            index.addReference(readLe32(code + i + 1), at);
        } else if (op == 0xc7) { // mov dword/qword [...] or r64, imm32
            const uint8_t modrm = code[i + 1];
            if ((modrm & 0x38) != 0)
                continue;
            const uint8_t mod = modrm >> 6, rm = modrm & 7;
            uint64_t skip = 2;
            if (mod != 3 && rm == 4)
                ++skip; // SIB
            if (mod == 1)
                skip += 1;
            else if (mod == 2 || (mod == 0 && rm == 5))
                skip += 4;
            if (i + skip + 4 <= n) {
                const bool rex = is64 && i > 0 && (code[i - 1] & 0xf8) == 0x48;
                index.addReference(readLe32(code + i + skip), rex ? at - 1 : at);
            }
        }
    }
}

void scanArm64(const uint8_t *code, const CodeRegion &region, StringIndex &index) {
    struct Page {
        uint64_t address = 0;
        uint64_t validUntil = 0;
    };
    // The two halves of an address can be scheduled apart, but not far: a stale
    // page would invent references.
    constexpr uint64_t kWindow = 16 * 4;
    std::array<Page, 32> pages{};
    const uint64_t first = (4 - region.address % 4) % 4;
    for (uint64_t i = first; i + 4 <= region.size; i += 4) {
        const uint32_t insn = readLe32(code + i);
        const uint64_t at = region.address + i;
        const uint32_t rd = insn & 31, rn = (insn >> 5) & 31;
        if ((insn & 0x1f000000u) == 0x10000000u) { // adr, adrp
            const uint64_t imm = ((insn >> 5) & 0x7ffff) << 2 | ((insn >> 29) & 3);
            const int64_t offset = signExtend(imm, 21);
            if (insn & 0x80000000u)
                pages[rd] = {(at & ~0xfffULL) + static_cast<uint64_t>(offset) * 4096, i + kWindow};
            else
                index.addReference(at + static_cast<uint64_t>(offset), at);
        } else if ((insn & 0xffc00000u) == 0x91000000u) { // add x, x, #imm12
            if (i <= pages[rn].validUntil && pages[rn].validUntil != 0)
                index.addReference(pages[rn].address + ((insn >> 10) & 0xfff), at);
            pages[rd].validUntil = 0;
        } else if ((insn & 0xfc000000u) == 0x94000000u || (insn & 0xfffffc1fu) == 0xd63f0000u) { // bl, blr
            for (int r = 0; r < 19; ++r)
                pages[r].validUntil = 0;
        }
    }
}

} // namespace

void BinaryParser::linkStringReferences(const uint8_t *data, size_t size, const ParsedBinary &meta,
                                        QVector<ExtractedString> &strings) {
    const bool x64 = meta.architecture == QLatin1String("x86-64");
    const bool x86 = !x64 && meta.architecture.startsWith(QLatin1String("x86"));
    const bool arm64 = meta.architecture.startsWith(QLatin1String("ARM64"));
    if (!x64 && !x86 && !arm64)
        return;
    StringIndex index(strings);
    if (index.isEmpty())
        return;
    const bool fixedAddress = meta.imageBase >= 0x1000;
    for (const CodeRegion &region : codeRegions(meta, size)) {
        const uint8_t *code = data + region.fileOffset;
        if (arm64)
            scanArm64(code, region, index);
        else
            scanX86(code, region, x64, fixedAddress, meta.gotBase, index);
    }
}
