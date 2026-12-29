// Finds what refers to one address: calls, jumps, code that loads it, and
// pointers stored in data.
//
// A linear scan looks for the encodings that can hold the address, which stays
// fast on a library of 100 MiB. Each hit is then checked by disassembling up to
// it, so that a byte in the middle of an instruction is not taken for a call.

#include "disassembler.h"
#include "machinecode.h"

#include <QSet>
#include <algorithm>
#include <array>
#include <memory>

namespace {

constexpr int kMaxReferences = 20000;

struct InsnDeleter {
    void operator()(cs_insn *insn) const { cs_free(insn, 1); }
};

uint32_t le32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t le64(const uint8_t *p) {
    return le32(p) | (static_cast<uint64_t>(le32(p + 4)) << 32);
}

uint64_t signExtend(uint64_t value, unsigned bits) {
    const uint64_t sign = 1ULL << (bits - 1);
    return (value ^ sign) - sign;
}

// The address asked for and, for an import, its other faces: the stubs that
// code calls and the slots that the loader fills in.
struct Targets {
    QSet<uint64_t> code;
    QSet<uint64_t> imports;
    QSet<uint64_t> stubs;
};

struct Hit {
    uint64_t at = 0;    // The opcode byte; prefixes may come before it
    uint64_t end = 0;   // Where the instruction has to end
    CodeReference::Kind kind = CodeReference::Call;
    bool weak = false;  // One byte of distance matches by chance too often
};

// Calls found(hit) until it returns false.
template <typename Found>
void scanX86(const uint8_t *code, const CodeRegion &region, bool is64, bool fixedAddress, uint64_t gotBase,
             const Targets &targets, Found found) {
    using Ref = CodeReference;
    const uint64_t n = region.size;
    const uint64_t mask = is64 ? ~0ULL : 0xffffffffULL;
    auto isCode = [&](uint64_t va) { return targets.code.contains(va & mask); };
    auto isSlot = [&](uint64_t va) { return targets.imports.contains(va & mask); };
    for (uint64_t i = 0; i + 2 <= n; ++i) {
        const uint8_t op = code[i];
        const uint64_t at = region.address + i;
        if (op == 0xeb || (op & 0xf0) == 0x70) {
            if (isCode(at + 2 + signExtend(code[i + 1], 8)) && !found(Hit{at, at + 2, Ref::Jump, true}))
                return;
            continue;
        }
        if (i + 5 > n)
            continue;
        if (op == 0xe8 || op == 0xe9) {
            if (isCode(at + 5 + signExtend(le32(code + i + 1), 32))
                && !found(Hit{at, at + 5, op == 0xe8 ? Ref::Call : Ref::Jump}))
                return;
            continue;
        }
        if (op == 0x0f) {
            if (i + 6 <= n && (code[i + 1] & 0xf0) == 0x80 && isCode(at + 6 + signExtend(le32(code + i + 2), 32))
                && !found(Hit{at, at + 6, Ref::Jump}))
                return;
            continue;
        }
        if (op == 0xff || op == 0x8b || op == 0x8d) {
            if (i + 6 > n)
                continue;
            const uint8_t modrm = code[i + 1];
            const uint8_t reg = (modrm >> 3) & 7, mod = modrm >> 6, rm = modrm & 7;
            uint64_t va = 0, end = at + 6;
            bool have = false;
            if ((modrm & 0xc7) == 0x05) { // [rip + disp32], or [disp32] on x86
                va = is64 ? at + 6 + signExtend(le32(code + i + 2), 32) : le32(code + i + 2);
                have = true;
            } else if (rm == 4 && i + 7 <= n) {
                // A SIB byte: an indexed access, as a jump table or an array of
                // function pointers reached by call/jmp *tbl(,reg,scale) uses.
                const uint8_t sbase = code[i + 2] & 7;
                if (mod == 0 && sbase == 5) { // [disp32 + index*scale]
                    va = le32(code + i + 3) & mask;
                    end = at + 7;
                    have = true;
                } else if (mod == 2 && sbase == 3 && !is64 && gotBase != 0) { // [ebx + index*scale + disp32]
                    va = (gotBase + signExtend(le32(code + i + 3), 32)) & mask;
                    end = at + 7;
                    have = true;
                }
            } else if (!is64 && gotBase != 0 && mod == 2) { // [ebx + disp32], the GOT register
                va = (gotBase + signExtend(le32(code + i + 2), 32)) & mask;
                have = true;
            }
            if (!have)
                continue;
            // A REX prefix is part of a 64-bit lea or mov, but call and jump
            // through memory carry none, so a 0x48 before them is the tail of
            // the previous instruction, not a prefix.
            const uint64_t start = (op != 0xff && is64 && i > 0 && (code[i - 1] & 0xf8) == 0x48) ? at - 1 : at;
            if (op == 0x8d) {
                if ((isCode(va) || isSlot(va)) && !found(Hit{start, end, Ref::Address}))
                    return;
            } else {
                // call/jmp through a table of code addresses, or a load/call/jmp
                // through an import slot.
                const bool table = op == 0xff && (reg == 2 || reg == 4) && isCode(va);
                const bool slot = isSlot(va) && (op == 0x8b || reg == 2 || reg == 4);
                if (table || slot) {
                    const auto kind = op == 0x8b ? Ref::Address : (reg == 2 ? Ref::Call : Ref::Jump);
                    if (!found(Hit{start, end, kind}))
                        return;
                }
            }
            continue;
        }
        if (!is64 && op == 0xa1) { // mov eax, [abs32]
            if (isSlot(le32(code + i + 1)) && !found(Hit{at, at + 5, Ref::Address}))
                return;
            continue;
        }
        if (!fixedAddress)
            continue;
        if ((op >= 0xb8 && op <= 0xbf) || op == 0x68) { // mov r, imm ; push imm32
            const uint32_t low = le32(code + i + 1);
            const bool wide = is64 && op != 0x68 && i > 0 && (code[i - 1] & 0xfe) == 0x48 && i + 9 <= n;
            if (wide && isCode(low | (static_cast<uint64_t>(le32(code + i + 5)) << 32))) {
                if (!found(Hit{at, at + 9, Ref::Address}))
                    return;
            } else if (isCode(low) && !found(Hit{at, at + 5, Ref::Address})) {
                return;
            }
        } else if (op == 0xc7 && (code[i + 1] & 0x38) == 0) { // mov [...] or r64, imm32
            const uint8_t mod = code[i + 1] >> 6, rm = code[i + 1] & 7;
            uint64_t skip = 2;
            if (mod != 3 && rm == 4)
                ++skip; // SIB
            if (mod == 1)
                skip += 1;
            else if (mod == 2 || (mod == 0 && rm == 5))
                skip += 4;
            if (i + skip + 4 <= n && isCode(le32(code + i + skip))
                && !found(Hit{at, at + skip + 4, Ref::Address}))
                return;
        }
    }
}

template <typename Found>
void scanArm64(const uint8_t *code, const CodeRegion &region, const Targets &targets, Found found) {
    using Ref = CodeReference;
    struct Page {
        uint64_t address = 0;
        uint64_t validUntil = 0;
    };
    constexpr uint64_t kWindow = 16 * 4; // As for strings: a stale page invents references
    std::array<Page, 32> pages{};
    for (uint64_t i = (4 - region.address % 4) % 4; i + 4 <= region.size; i += 4) {
        const uint32_t insn = le32(code + i);
        const uint64_t at = region.address + i;
        const uint32_t rd = insn & 31, rn = (insn >> 5) & 31;
        bool hit = false;
        auto kind = Ref::Jump;
        if ((insn & 0x7c000000u) == 0x14000000u) { // b, bl
            hit = targets.code.contains(at + signExtend(insn & 0x3ffffff, 26) * 4);
            if (insn & 0x80000000u) {
                kind = Ref::Call;
                for (int r = 0; r < 19; ++r)
                    pages[r].validUntil = 0;
            }
        } else if ((insn & 0xff000000u) == 0x54000000u || (insn & 0x7e000000u) == 0x34000000u) { // b.cond, cbz
            hit = targets.code.contains(at + signExtend((insn >> 5) & 0x7ffff, 19) * 4);
        } else if ((insn & 0x7e000000u) == 0x36000000u) { // tbz
            hit = targets.code.contains(at + signExtend((insn >> 5) & 0x3fff, 14) * 4);
        } else if ((insn & 0x1f000000u) == 0x10000000u) { // adr, adrp
            const uint64_t offset = signExtend(((insn >> 5) & 0x7ffff) << 2 | ((insn >> 29) & 3), 21);
            if (insn & 0x80000000u) {
                pages[rd] = {(at & ~0xfffULL) + offset * 4096, i + kWindow};
            } else {
                kind = Ref::Address;
                hit = targets.code.contains(at + offset);
            }
        } else if ((insn & 0xffc00000u) == 0x91000000u || (insn & 0xffc00000u) == 0xf9400000u) {
            const bool load = (insn & 0xffc00000u) == 0xf9400000u; // ldr x, [x, #imm] or add x, x, #imm
            kind = Ref::Address;
            if (pages[rn].validUntil != 0 && i <= pages[rn].validUntil) {
                const uint64_t va = pages[rn].address + ((insn >> 10) & 0xfff) * (load ? 8 : 1);
                hit = targets.imports.contains(va) || (!load && targets.code.contains(va));
            }
            pages[rd].validUntil = 0;
        } else if ((insn & 0xfffffc1fu) == 0xd63f0000u) { // blr
            for (int r = 0; r < 19; ++r)
                pages[r].validUntil = 0;
        }
        if (hit && !found(Hit{at, at + 4, kind}))
            return;
    }
}

} // namespace

QString CodeReference::kindName() const {
    switch (kind) {
    case Call: return QStringLiteral("call");
    case Jump: return QStringLiteral("jump");
    case Address: return QStringLiteral("address");
    case Pointer: return QStringLiteral("pointer");
    }
    return {};
}

bool Disassembler::resolveReferenced(const QString &expr, uint64_t *address) const {
    if (!m_meta)
        return false;
    // An exact name wins over reading the text as a number: "cb" is the array,
    // not 0xcb. This also reaches imports without a stub, and plain data.
    const QString wanted = expr.trimmed();
    for (const auto &sym : m_meta->symbols) {
        if (sym.name != wanted && sym.rawName != wanted)
            continue;
        const uint64_t at = sym.kind == QLatin1String("Import") && sym.pltAddress != 0 ? sym.pltAddress
                          : sym.gotAddress != 0 ? sym.gotAddress : sym.address;
        if (at != 0) {
            *address = at;
            return true;
        }
    }
    for (const auto &s : m_meta->strings) {
        if (s.virtualAddress != 0 && s.value == expr) {
            *address = s.virtualAddress;
            return true;
        }
    }
    return resolve(expr, address);
}

uint64_t Disassembler::functionAt(uint64_t address) const {
    const auto next = std::upper_bound(m_functionStarts.cbegin(), m_functionStarts.cend(), address);
    if (next == m_functionStarts.cbegin())
        return 0;
    const uint64_t start = *(next - 1);
    const uint64_t size = m_functionSizes.value(start, 0);
    if (size != 0)
        return address - start < size ? start : 0;
    // ELF gives nearly every function a size. One without is a stub or a label,
    // and what follows it may be anything.
    return start == address || (!m_stubs.contains(start) && !m_meta->format.startsWith(QLatin1String("ELF"))) ? start : 0;
}

QString Disassembler::placeOf(uint64_t address) const {
    const uint64_t start = functionAt(address);
    if (start == 0)
        return {};
    const QString name = m_functions.value(start);
    return address == start ? name : name + QStringLiteral("+0x%1").arg(address - start, 0, 16);
}

ReferenceList Disassembler::references(uint64_t address) const {
    ReferenceList out;
    out.address = address;
    if (!m_meta || !m_data) {
        out.error = QStringLiteral("No file is open.");
        return out;
    }
    const CapstoneHandle decoder(*m_meta);
    if (!decoder.valid()) {
        out.error = QStringLiteral("References are not supported for %1.").arg(m_meta->architecture);
        return out;
    }
    const QString what = describe(address);
    const QString hexAddress = QStringLiteral("0x%1").arg(address, 0, 16);
    out.title = what.isEmpty() ? hexAddress : what + QLatin1String(" @ ") + hexAddress;

    const bool isPe = m_meta->format.startsWith(QLatin1String("PE"));
    const bool isElf = m_meta->format.startsWith(QLatin1String("ELF"));
    Targets targets;
    targets.code.insert(address);
    for (const auto &sym : m_meta->symbols) {
        if (sym.kind != QLatin1String("Import"))
            continue;
        const uint64_t slot = isPe ? sym.address : sym.gotAddress;
        if (address != 0 && (sym.pltAddress == address || slot == address)) {
            if (slot != 0)
                targets.imports.insert(slot);
            if (sym.pltAddress != 0) {
                targets.code.insert(sym.pltAddress);
                targets.stubs.insert(sym.pltAddress);
            }
        }
    }
    auto inOwnStub = [&](uint64_t at) {
        for (uint64_t stub : targets.stubs)
            if (at >= stub && at - stub < (isPe ? 8 : 16))
                return true;
        return false;
    };

    const csh handle = decoder.get();
    const std::unique_ptr<cs_insn, InsnDeleter> insn(cs_malloc(handle));
    if (!insn) {
        out.error = QStringLiteral("Out of memory.");
        return out;
    }
    const bool is64 = m_meta->architecture == QLatin1String("x86-64");
    const uint64_t ownSize = m_functionSizes.value(address, 0);
    for (const CodeRegion &region : codeRegions(*m_meta, m_size)) {
        const uint8_t *code = m_data + region.fileOffset;
        uint64_t cursor = 0; // Decoded up to here; hits come in ascending order
        auto found = [&](const Hit &hit) -> bool {
            if (inOwnStub(hit.at) || (isElf && !targets.stubs.isEmpty() && region.name.startsWith(QLatin1String(".plt"))))
                return true;
            // A loop back to the start of the function itself.
            if (hit.kind == CodeReference::Jump && hit.at >= address
                && (ownSize != 0 ? hit.at - address < ownSize : functionAt(hit.at) == address))
                return true;
            uint64_t start = hit.at;
            if (decoder.isX86()) {
                const uint64_t function = functionAt(hit.at);
                uint64_t from = function;
                if (from < region.address || hit.at - from > 0x10000)
                    from = std::max(region.address, hit.at - std::min<uint64_t>(hit.at, 512));
                if (cursor > from && cursor <= hit.at)
                    from = cursor;
                bool confirmed = false;
                while (from <= hit.at) {
                    const uint8_t *p = code + (from - region.address);
                    size_t left = static_cast<size_t>(region.address + region.size - from);
                    uint64_t next = from;
                    if (!cs_disasm_iter(handle, &p, &left, &next, insn.get()))
                        next = from + 1;
                    if (next > hit.at) {
                        confirmed = next == hit.end && insn->address == from;
                        if (confirmed)
                            start = from;
                        break;
                    }
                    from = next;
                }
                cursor = from;
                // Data between functions can throw the decoder off, so without a
                // function to start from only a match by chance is dropped.
                if (!confirmed && (hit.weak || function != 0))
                    return true;
            }
            if (out.references.size() >= kMaxReferences) {
                out.truncated = true;
                return false;
            }
            out.references.append({start, functionAt(start), hit.kind, placeOf(start)});
            return true;
        };
        if (decoder.isX86())
            scanX86(code, region, is64, m_meta->imageBase >= 0x1000, m_meta->gotBase, targets, found);
        else
            scanArm64(code, region, targets, found);
    }
    findPointers(address, &out);
    return out;
}

// Pointers in data: tables of functions or strings, and callbacks in a struct.
void Disassembler::findPointers(uint64_t address, ReferenceList *out) const {
    if (address == 0 || m_meta->endianness.startsWith(QLatin1String("Big")))
        return;
    const bool wide = !m_meta->architecture.startsWith(QLatin1String("x86 "));
    const uint64_t width = wide ? 8 : 4;
    if (!wide && address > 0xffffffffULL)
        return;
    const uint64_t relative = m_meta->architecture == QLatin1String("x86-64") ? 8 : 1027; // R_*_RELATIVE
    const bool isElf = m_meta->format.startsWith(QLatin1String("ELF"));

    QSet<uint64_t> seen;
    uint64_t scanned = 0;
    auto scan = [&](uint64_t base, uint64_t offset, uint64_t size, bool relocations) {
        if (base == 0 || offset >= m_size)
            return;
        size = std::min<uint64_t>(size, m_size - offset);
        if (size > m_size - scanned) // Sections that overlap claim more than the file
            return;
        scanned += size;
        for (uint64_t i = (width - base % width) % width; i + width <= size; i += width) {
            const uint8_t *p = m_data + offset + i;
            if ((wide ? le64(p) : le32(p)) != address)
                continue;
            uint64_t at = base + i;
            // In a position-independent file the value sits in the relocation
            // that will write it.
            if (isElf && wide && i >= 16 && le64(p - 8) == relative)
                at = le64(p - 16);
            else if (relocations)
                continue; // The place that gets patched, not a pointer to it
            if (seen.contains(at))
                continue;
            seen.insert(at);
            if (out->references.size() >= kMaxReferences) {
                out->truncated = true;
                return;
            }
            QString place;
            const auto next = std::upper_bound(m_objectStarts.cbegin(), m_objectStarts.cend(), at);
            if (next != m_objectStarts.cbegin()) {
                const uint64_t start = *(next - 1);
                if (at == start)
                    place = m_objects.value(start);
                else if (at - start < m_objectSizes.value(start, 0))
                    place = m_objects.value(start) + QStringLiteral("+0x%1").arg(at - start, 0, 16);
            }
            if (place.isEmpty())
                for (const auto &s : m_meta->sections)
                    if (s.virtualAddress != 0 && at >= s.virtualAddress && at - s.virtualAddress < s.virtualSize)
                        place = s.name;
            out->references.append({at, 0, CodeReference::Pointer, place});
        }
    };
    if (!m_meta->sections.isEmpty()) {
        for (const auto &s : m_meta->sections)
            // Symbol tables name the address, they do not use it.
            if (!s.executable && !s.type.contains(QLatin1String("SYM")))
                scan(s.virtualAddress, s.fileOffset, s.fileSize, s.type.startsWith(QLatin1String("REL")));
    } else {
        for (const auto &s : m_meta->segments)
            if (!s.executable && s.type == QLatin1String("PT_LOAD"))
                scan(s.virtualAddress, s.fileOffset, s.fileSize, false);
    }
}
