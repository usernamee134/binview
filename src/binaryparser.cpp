#include "binaryparser.h"

#include <QCryptographicHash>
#include <QFileInfo>
#include <QSet>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>

namespace {

class ByteReader {
public:
    ByteReader(const uint8_t *data, size_t size, bool littleEndian = true)
        : m_data(data), m_size(size), m_le(littleEndian) {}

    bool inRange(uint64_t offset, uint64_t length) const {
        return offset <= m_size && length <= (m_size - offset);
    }

    bool u8(uint64_t off, uint8_t *out) const {
        if (!inRange(off, 1)) return false;
        *out = m_data[off];
        return true;
    }

    bool u16(uint64_t off, uint16_t *out) const {
        if (!inRange(off, 2)) return false;
        if (m_le) {
            *out = static_cast<uint16_t>(m_data[off])
                 | (static_cast<uint16_t>(m_data[off + 1]) << 8);
        } else {
            *out = (static_cast<uint16_t>(m_data[off]) << 8)
                 | static_cast<uint16_t>(m_data[off + 1]);
        }
        return true;
    }

    bool u32(uint64_t off, uint32_t *out) const {
        if (!inRange(off, 4)) return false;
        if (m_le) {
            *out = static_cast<uint32_t>(m_data[off])
                 | (static_cast<uint32_t>(m_data[off + 1]) << 8)
                 | (static_cast<uint32_t>(m_data[off + 2]) << 16)
                 | (static_cast<uint32_t>(m_data[off + 3]) << 24);
        } else {
            *out = (static_cast<uint32_t>(m_data[off]) << 24)
                 | (static_cast<uint32_t>(m_data[off + 1]) << 16)
                 | (static_cast<uint32_t>(m_data[off + 2]) << 8)
                 | static_cast<uint32_t>(m_data[off + 3]);
        }
        return true;
    }

    bool u64(uint64_t off, uint64_t *out) const {
        if (!inRange(off, 8)) return false;
        uint32_t lo = 0, hi = 0;
        if (m_le) {
            u32(off, &lo);
            u32(off + 4, &hi);
            *out = (static_cast<uint64_t>(hi) << 32) | lo;
        } else {
            u32(off, &hi);
            u32(off + 4, &lo);
            *out = (static_cast<uint64_t>(hi) << 32) | lo;
        }
        return true;
    }

    QString cstring(uint64_t off, uint64_t maxLen = 512) const {
        if (off >= m_size) return {};
        const uint64_t limit = std::min<uint64_t>(m_size - off, maxLen);
        uint64_t len = 0;
        while (len < limit && m_data[off + len] != 0)
            ++len;
        return QString::fromUtf8(reinterpret_cast<const char *>(m_data + off), static_cast<qsizetype>(len));
    }

    const uint8_t *raw() const { return m_data; }
    size_t size() const { return m_size; }

private:
    const uint8_t *m_data;
    size_t m_size;
    bool m_le;
};

QString elfMachineName(uint16_t machine) {
    switch (machine) {
    case 3: return "x86 (i386)";
    case 8: return "MIPS";
    case 20: return "PowerPC";
    case 21: return "PowerPC64";
    case 40: return "ARM";
    case 62: return "x86-64";
    case 183: return "ARM64 (AArch64)";
    case 243: return "RISC-V";
    default: return QString("Machine 0x%1").arg(machine, 0, 16);
    }
}

QString elfPhTypeName(uint32_t type) {
    switch (type) {
    case 0: return "PT_NULL";
    case 1: return "PT_LOAD";
    case 2: return "PT_DYNAMIC";
    case 3: return "PT_INTERP";
    case 4: return "PT_NOTE";
    case 5: return "PT_SHLIB";
    case 6: return "PT_PHDR";
    case 7: return "PT_TLS";
    case 0x6474e550: return "PT_GNU_EH_FRAME";
    case 0x6474e551: return "PT_GNU_STACK";
    case 0x6474e552: return "PT_GNU_RELRO";
    case 0x6474e553: return "PT_GNU_PROPERTY";
    default: return QString("0x%1").arg(type, 8, 16, QChar('0'));
    }
}

QString elfShTypeName(uint32_t type) {
    switch (type) {
    case 0: return "NULL";
    case 1: return "PROGBITS";
    case 2: return "SYMTAB";
    case 3: return "STRTAB";
    case 4: return "RELA";
    case 5: return "HASH";
    case 6: return "DYNAMIC";
    case 7: return "NOTE";
    case 8: return "NOBITS";
    case 9: return "REL";
    case 11: return "DYNSYM";
    case 14: return "INIT_ARRAY";
    case 15: return "FINI_ARRAY";
    case 0x6ffffff6: return "GNU_HASH";
    case 0x6ffffffd: return "VERDEF";
    case 0x6ffffffe: return "VERNEED";
    case 0x6fffffff: return "VERSYM";
    default: return QString("0x%1").arg(type, 0, 16);
    }
}

QString elfSymBinding(uint8_t info) {
    switch (info >> 4) {
    case 0: return "LOCAL";
    case 1: return "GLOBAL";
    case 2: return "WEAK";
    default: return "OTHER";
    }
}

QString elfSymType(uint8_t info) {
    switch (info & 0x0f) {
    case 0: return "NOTYPE";
    case 1: return "OBJECT";
    case 2: return "FUNC";
    case 3: return "SECTION";
    case 4: return "FILE";
    case 6: return "TLS";
    case 10: return "IFUNC";
    default: return "OTHER";
    }
}

QString peMachineName(uint16_t machine) {
    switch (machine) {
    case 0x014c: return "x86 (i386)";
    case 0x8664: return "x86-64";
    case 0x01c0: return "ARM";
    case 0x01c4: return "ARMv7 Thumb-2";
    case 0xaa64: return "ARM64";
    default: return QString("Machine 0x%1").arg(machine, 4, 16, QChar('0'));
    }
}

QString peSubsystemName(uint16_t sub) {
    switch (sub) {
    case 1: return "Native";
    case 2: return "Windows GUI";
    case 3: return "Windows Console";
    case 7: return "POSIX Console";
    case 10: return "EFI Application";
    case 11: return "EFI Boot Driver";
    case 12: return "EFI Runtime Driver";
    default: return QString("Subsystem %1").arg(sub);
    }
}

void parseElf(const uint8_t *data, size_t size, ParsedBinary &out) {
    if (size < 16) {
        out.error = "Truncated ELF header";
        return;
    }
    const uint8_t elfClass = data[4];
    const uint8_t elfData = data[5];
    const bool is64 = (elfClass == 2);
    const bool isLe = (elfData != 2);

    out.format = is64 ? "ELF64" : "ELF32";
    out.endianness = isLe ? "Little-Endian" : "Big-Endian";

    ByteReader r(data, size, isLe);
    uint16_t eType = 0, eMachine = 0, ePhentsize = 0, ePhnum = 0, eShentsize = 0, eShnum = 0, eShstrndx = 0;
    uint64_t eEntry = 0, ePhoff = 0, eShoff = 0;

    if (is64) {
        if (!r.u16(16, &eType) || !r.u16(18, &eMachine)
            || !r.u64(24, &eEntry) || !r.u64(32, &ePhoff) || !r.u64(40, &eShoff)
            || !r.u16(54, &ePhentsize) || !r.u16(56, &ePhnum)
            || !r.u16(58, &eShentsize) || !r.u16(60, &eShnum) || !r.u16(62, &eShstrndx)) {
            out.error = "Truncated ELF64 header";
            return;
        }
    } else {
        uint32_t entry32 = 0, phoff32 = 0, shoff32 = 0;
        if (!r.u16(16, &eType) || !r.u16(18, &eMachine)
            || !r.u32(24, &entry32) || !r.u32(28, &phoff32) || !r.u32(32, &shoff32)
            || !r.u16(42, &ePhentsize) || !r.u16(44, &ePhnum)
            || !r.u16(46, &eShentsize) || !r.u16(48, &eShnum) || !r.u16(50, &eShstrndx)) {
            out.error = "Truncated ELF32 header";
            return;
        }
        eEntry = entry32;
        ePhoff = phoff32;
        eShoff = shoff32;
    }

    out.architecture = elfMachineName(eMachine);
    out.entryPoint = eEntry;

    bool hasGnuStack = false;
    bool stackExecutable = false;
    bool hasGnuRelro = false;
    uint64_t dynOffset = 0, dynSize = 0;
    uint64_t propOffset = 0, propSize = 0;

    // Program Headers (Segments)
    const uint16_t maxPh = std::min<uint16_t>(ePhnum, 512);
    for (uint16_t i = 0; i < maxPh; ++i) {
        const uint64_t off = ePhoff + static_cast<uint64_t>(i) * ePhentsize;
        if (!r.inRange(off, is64 ? 56 : 32))
            break;
        uint32_t pType = 0, pFlags = 0;
        uint64_t pOffset = 0, pVaddr = 0, pFilesz = 0, pMemsz = 0;
        if (is64) {
            r.u32(off, &pType);
            r.u32(off + 4, &pFlags);
            r.u64(off + 8, &pOffset);
            r.u64(off + 16, &pVaddr);
            r.u64(off + 32, &pFilesz);
            r.u64(off + 40, &pMemsz);
        } else {
            uint32_t foff = 0, va = 0, fsz = 0, msz = 0;
            r.u32(off, &pType);
            r.u32(off + 4, &foff);
            r.u32(off + 8, &va);
            r.u32(off + 16, &fsz);
            r.u32(off + 20, &msz);
            r.u32(off + 24, &pFlags);
            pOffset = foff;
            pVaddr = va;
            pFilesz = fsz;
            pMemsz = msz;
        }

        BinarySegment seg;
        seg.type = elfPhTypeName(pType);
        seg.fileOffset = pOffset;
        seg.virtualAddress = pVaddr;
        seg.fileSize = pFilesz;
        seg.memSize = pMemsz;
        seg.readable = (pFlags & 4) != 0;
        seg.writable = (pFlags & 2) != 0;
        seg.executable = (pFlags & 1) != 0;
        out.segments.append(seg);

        if (pType == 1 && out.imageBase == 0) // PT_LOAD
            out.imageBase = pVaddr;
        if (pType == 2) { // PT_DYNAMIC
            dynOffset = pOffset;
            dynSize = pFilesz;
        }
        if (pType == 3 && pFilesz > 0) // PT_INTERP
            out.interpreter = r.cstring(pOffset, std::min<uint64_t>(pFilesz, 256));
        if (pType == 0x6474e551) { // PT_GNU_STACK
            hasGnuStack = true;
            stackExecutable = seg.executable;
        }
        if (pType == 0x6474e552) // PT_GNU_RELRO
            hasGnuRelro = true;
        if (pType == 0x6474e553 && pFilesz > 0) { // PT_GNU_PROPERTY
            propOffset = pOffset;
            propSize = pFilesz;
        }
    }

    // Section Headers
    struct RawShdr {
        uint32_t nameOff = 0;
        uint32_t type = 0;
        uint64_t flags = 0;
        uint64_t addr = 0;
        uint64_t offset = 0;
        uint64_t size = 0;
        uint32_t link = 0;
        uint64_t entsize = 0;
    };

    QVector<RawShdr> rawSections;
    const uint16_t maxSh = std::min<uint16_t>(eShnum, 4096);
    rawSections.reserve(maxSh);
    for (uint16_t i = 0; i < maxSh; ++i) {
        const uint64_t off = eShoff + static_cast<uint64_t>(i) * eShentsize;
        if (!r.inRange(off, is64 ? 64 : 40))
            break;
        RawShdr sh;
        if (is64) {
            r.u32(off, &sh.nameOff);
            r.u32(off + 4, &sh.type);
            r.u64(off + 8, &sh.flags);
            r.u64(off + 16, &sh.addr);
            r.u64(off + 24, &sh.offset);
            r.u64(off + 32, &sh.size);
            r.u32(off + 40, &sh.link);
            r.u64(off + 56, &sh.entsize);
        } else {
            uint32_t flags32 = 0, addr32 = 0, off32 = 0, sz32 = 0, ent32 = 0;
            r.u32(off, &sh.nameOff);
            r.u32(off + 4, &sh.type);
            r.u32(off + 8, &flags32);
            r.u32(off + 12, &addr32);
            r.u32(off + 16, &off32);
            r.u32(off + 20, &sz32);
            r.u32(off + 24, &sh.link);
            r.u32(off + 36, &ent32);
            sh.flags = flags32;
            sh.addr = addr32;
            sh.offset = off32;
            sh.size = sz32;
            sh.entsize = ent32;
        }
        rawSections.append(sh);
    }

    uint64_t shstrOffset = 0, shstrSize = 0;
    if (eShstrndx < rawSections.size()) {
        shstrOffset = rawSections[eShstrndx].offset;
        shstrSize = rawSections[eShstrndx].size;
    }

    bool hasSymtab = false;
    uint64_t dynstrOffset = 0, dynstrSize = 0;
    for (int i = 0; i < rawSections.size(); ++i) {
        const auto &sh = rawSections[i];
        BinarySection sec;
        if (shstrSize > 0 && sh.nameOff < shstrSize)
            sec.name = r.cstring(shstrOffset + sh.nameOff, shstrSize - sh.nameOff);
        if (sec.name.isEmpty())
            sec.name = (i == 0) ? "(null)" : QString(".sec_%1").arg(i);
        sec.type = elfShTypeName(sh.type);
        sec.virtualAddress = sh.addr;
        sec.fileOffset = sh.offset;
        sec.virtualSize = sh.size;
        sec.fileSize = (sh.type == 8) ? 0 : sh.size; // SHT_NOBITS occupies no file bytes
        sec.readable = (sh.flags & 0x2) != 0 || sec.fileSize > 0; // SHF_ALLOC
        sec.writable = (sh.flags & 0x1) != 0;                     // SHF_WRITE
        sec.executable = (sh.flags & 0x4) != 0;                   // SHF_EXECINSTR
        if (sec.fileSize > 0 && r.inRange(sec.fileOffset, sec.fileSize))
            sec.entropy = BinaryParser::shannonEntropy(data + sec.fileOffset, static_cast<size_t>(sec.fileSize));

        if (sh.type == 2) // SHT_SYMTAB
            hasSymtab = true;
        if (sh.type == 6 && dynSize == 0) { // SHT_DYNAMIC fallback
            dynOffset = sh.offset;
            dynSize = sh.size;
        }
        if (sec.name == ".dynstr") {
            dynstrOffset = sh.offset;
            dynstrSize = sh.size;
        }
        if (sec.name == ".note.gnu.property" && propSize == 0 && sec.fileSize > 0) {
            propOffset = sec.fileOffset;
            propSize = sec.fileSize;
        }
        out.sections.append(sec);
    }

    // Parse NT_GNU_PROPERTY_TYPE_0 notes for Intel CET (IBT, SHSTK) and ARM64 (BTI, PAC).
    bool hasIbt = false;
    bool hasShstk = false;
    bool hasBti = false;
    bool hasPac = false;
    if (propSize >= 16 && r.inRange(propOffset, propSize)) {
        const uint64_t align = is64 ? 8 : 4;
        auto alignUp = [](uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); };
        uint64_t cur = propOffset;
        const uint64_t end = propOffset + propSize;
        while (cur + 12 <= end) {
            uint32_t namesz = 0, descsz = 0, ntype = 0;
            if (!r.u32(cur, &namesz) || !r.u32(cur + 4, &descsz) || !r.u32(cur + 8, &ntype))
                break;
            const uint64_t nameOff = cur + 12;
            const uint64_t descOff = nameOff + alignUp(namesz, 4);
            const uint64_t nextNote = descOff + alignUp(descsz, align);
            if (descOff > end || descsz > end - descOff)
                break;
            if (ntype == 5 && namesz == 4 && r.cstring(nameOff, 4) == "GNU") {
                uint64_t pcur = descOff;
                const uint64_t pend = descOff + descsz;
                while (pcur + 8 <= pend) {
                    uint32_t prType = 0, prDatasz = 0;
                    if (!r.u32(pcur, &prType) || !r.u32(pcur + 4, &prDatasz))
                        break;
                    if (prDatasz > pend - (pcur + 8))
                        break;
                    if (prType == 0xc0000002 && prDatasz >= 4) { // GNU_PROPERTY_X86_FEATURE_1_AND
                        uint32_t bits = 0;
                        if (r.u32(pcur + 8, &bits)) {
                            hasIbt = (bits & 0x1u) != 0;
                            hasShstk = (bits & 0x2u) != 0;
                        }
                    } else if (prType == 0xc0000000 && prDatasz >= 4) { // GNU_PROPERTY_AARCH64_FEATURE_1_AND
                        uint32_t bits = 0;
                        if (r.u32(pcur + 8, &bits)) {
                            hasBti = (bits & 0x1u) != 0;
                            hasPac = (bits & 0x2u) != 0;
                        }
                    }
                    const uint64_t step = alignUp(8 + static_cast<uint64_t>(prDatasz), align);
                    if (step == 0 || pcur + step <= pcur)
                        break;
                    pcur += step;
                }
            }
            if (nextNote <= cur)
                break;
            cur = nextNote;
        }
    }

    // Parse DT_* dynamic entries (DT_NEEDED, DT_BIND_NOW, DT_TEXTREL, DT_FLAGS, DT_FLAGS_1, DT_RPATH, DT_RUNPATH).
    bool bindNow = false;
    bool df1Pie = false;
    bool hasTextRel = false;
    QString rpath, runpath;
    if (dynSize > 0 && r.inRange(dynOffset, dynSize)) {
        const uint64_t entrySize = is64 ? 16 : 8;
        const uint64_t count = std::min<uint64_t>(dynSize / entrySize, 4096);
        for (uint64_t i = 0; i < count; ++i) {
            const uint64_t off = dynOffset + i * entrySize;
            uint64_t tag = 0, val = 0;
            if (is64) {
                r.u64(off, &tag);
                r.u64(off + 8, &val);
            } else {
                uint32_t t32 = 0, v32 = 0;
                r.u32(off, &t32);
                r.u32(off + 4, &v32);
                tag = t32;
                val = v32;
            }
            if (tag == 0) // DT_NULL
                break;
            if (tag == 1 && dynstrSize > 0 && val < dynstrSize) { // DT_NEEDED
                const QString lib = r.cstring(dynstrOffset + val, dynstrSize - val);
                if (!lib.isEmpty() && !out.neededLibraries.contains(lib))
                    out.neededLibraries.append(lib);
            } else if (tag == 15 && dynstrSize > 0 && val < dynstrSize) { // DT_RPATH
                rpath = r.cstring(dynstrOffset + val, dynstrSize - val);
            } else if (tag == 22) { // DT_TEXTREL
                hasTextRel = true;
            } else if (tag == 29 && dynstrSize > 0 && val < dynstrSize) { // DT_RUNPATH
                runpath = r.cstring(dynstrOffset + val, dynstrSize - val);
            } else if (tag == 24) { // DT_BIND_NOW
                bindNow = true;
            } else if (tag == 30) { // DT_FLAGS
                if (val & 0x4) hasTextRel = true; // DF_TEXTREL
                if (val & 0x8) bindNow = true;    // DF_BIND_NOW
            } else if (tag == 0x6ffffffb) { // DT_FLAGS_1
                if (val & 0x1) bindNow = true; // DF_1_NOW
                if (val & 0x08000000) df1Pie = true; // DF_1_PIE
            }
        }
    }

    // Parse .dynsym and .symtab symbols.
    bool hasCanary = false;
    bool hasFortify = false;
    QSet<QString> seenSymbols;

    for (int sIdx = 0; sIdx < rawSections.size(); ++sIdx) {
        const auto &sh = rawSections[sIdx];
        if (sh.type != 2 && sh.type != 11) // SHT_SYMTAB or SHT_DYNSYM
            continue;
        if (sh.link >= static_cast<uint32_t>(rawSections.size()))
            continue;
        const auto &strSec = rawSections[sh.link];
        const uint64_t entSize = sh.entsize > 0 ? sh.entsize : (is64 ? 24 : 16);
        if (entSize < (is64 ? 24 : 16) || !r.inRange(sh.offset, sh.size))
            continue;
        const uint64_t count = std::min<uint64_t>(sh.size / entSize, 20000);
        const bool isDyn = (sh.type == 11);

        for (uint64_t i = 0; i < count; ++i) {
            const uint64_t off = sh.offset + i * entSize;
            uint32_t stName = 0;
            uint8_t stInfo = 0;
            uint16_t stShndx = 0;
            uint64_t stValue = 0, stSize = 0;
            if (is64) {
                r.u32(off, &stName);
                r.u8(off + 4, &stInfo);
                r.u16(off + 6, &stShndx);
                r.u64(off + 8, &stValue);
                r.u64(off + 16, &stSize);
            } else {
                uint32_t v32 = 0, s32 = 0;
                r.u32(off, &stName);
                r.u32(off + 4, &v32);
                r.u32(off + 8, &s32);
                r.u8(off + 12, &stInfo);
                r.u16(off + 14, &stShndx);
                stValue = v32;
                stSize = s32;
            }

            if (stName == 0 || stName >= strSec.size)
                continue;
            const QString name = r.cstring(strSec.offset + stName, strSec.size - stName);
            if (name.isEmpty())
                continue;

            if (name == "__stack_chk_fail" || name == "__stack_chk_guard")
                hasCanary = true;
            if (isDyn && name.endsWith("_chk") && name != "__stack_chk_fail")
                hasFortify = true;

            BinarySymbol sym;
            sym.name = name;
            sym.type = elfSymType(stInfo);
            sym.binding = elfSymBinding(stInfo);
            sym.address = stValue;
            sym.size = stSize;
            if (stShndx == 0) {
                sym.kind = "Import";
                sym.section = "UND";
            } else {
                sym.kind = (isDyn && (sym.binding == "GLOBAL" || sym.binding == "WEAK")) ? "Export" : "Symbol";
                if (stShndx < out.sections.size())
                    sym.section = out.sections[stShndx].name;
                else
                    sym.section = QString("0x%1").arg(stShndx, 0, 16);
            }

            const QString dedupKey = sym.kind + ":" + sym.name + ":" + QString::number(sym.address);
            if (!seenSymbols.contains(dedupKey)) {
                seenSymbols.insert(dedupKey);
                out.symbols.append(sym);
            }
        }
    }

    // File type classification.
    if (eType == 1)
        out.fileType = "Relocatable Object";
    else if (eType == 2)
        out.fileType = "Executable (No-PIE)";
    else if (eType == 3)
        out.fileType = (!out.interpreter.isEmpty() || df1Pie) ? "PIE Executable" : "Shared Object (.so)";
    else if (eType == 4)
        out.fileType = "Core Dump";
    else
        out.fileType = QString("ELF Type %1").arg(eType);

    out.stripped = !hasSymtab;

    // Security Mitigations (first principles from ELF headers & tables).
    const bool isPie = (eType == 3);
    out.mitigations.append({
        "PIE",
        isPie ? "Enabled" : "Disabled",
        isPie ? "good" : "bad",
        isPie ? "ET_DYN allows kernel ASLR randomization of binary base address."
              : "Fixed load address (ET_EXEC); binary base is not randomized."
    });

    const bool nxEnabled = hasGnuStack && !stackExecutable;
    out.mitigations.append({
        "NX",
        nxEnabled ? "Enabled" : (hasGnuStack ? "Disabled" : "Unknown"),
        nxEnabled ? "good" : "bad",
        nxEnabled ? "PT_GNU_STACK lacks PF_X (non-executable stack)."
                  : "Stack segment is executable or PT_GNU_STACK is absent."
    });

    const QString relroStatus = hasGnuRelro ? (bindNow ? "Full" : "Partial") : "None";
    out.mitigations.append({
        "RELRO",
        relroStatus,
        (hasGnuRelro && bindNow) ? "good" : (hasGnuRelro ? "warn" : "bad"),
        (hasGnuRelro && bindNow)
            ? "PT_GNU_RELRO + BIND_NOW makes GOT entries read-only before main()."
            : (hasGnuRelro ? "PT_GNU_RELRO present, but lazy binding leaves .got.plt writable."
                           : "No PT_GNU_RELRO segment; relocation tables remain writable.")
    });

    out.mitigations.append({
        "Stack Canary",
        hasCanary ? "Enabled" : "Not Found",
        hasCanary ? "good" : "warn",
        hasCanary ? "Imports __stack_chk_fail / __stack_chk_guard."
                  : "No stack smash protector symbols detected in symbol tables."
    });

    out.mitigations.append({
        "FORTIFY",
        hasFortify ? "Enabled" : "Not Found",
        hasFortify ? "good" : "info",
        hasFortify ? "Fortified *_chk libc wrappers imported."
                   : "No fortified *_chk wrappers detected."
    });

    if (eMachine == 62 || eMachine == 3) {
        out.mitigations.append({
            "CET: IBT",
            hasIbt ? "Enabled" : "Disabled",
            hasIbt ? "good" : "warn",
            hasIbt ? "Intel CET Indirect Branch Tracking (GNU_PROPERTY_X86_FEATURE_1_IBT)."
                   : "Missing IBT property; compile with -fcf-protection=full to harden indirect jumps."
        });
        out.mitigations.append({
            "CET: SHSTK",
            hasShstk ? "Enabled" : "Disabled",
            hasShstk ? "good" : "warn",
            hasShstk ? "Intel CET Shadow Stack (GNU_PROPERTY_X86_FEATURE_1_SHSTK)."
                     : "Missing Shadow Stack property; compile with -fcf-protection=full."
        });
    } else if (eMachine == 183) {
        out.mitigations.append({
            "ARM64 BTI",
            hasBti ? "Enabled" : "Disabled",
            hasBti ? "good" : "warn",
            hasBti ? "Branch Target Identification enabled in GNU property note."
                   : "Missing BTI property; compile with -mbranch-protection=standard."
        });
        out.mitigations.append({
            "ARM64 PAC",
            hasPac ? "Enabled" : "Disabled",
            hasPac ? "good" : "warn",
            hasPac ? "Pointer Authentication enabled in GNU property note."
                   : "Missing PAC property; compile with -mbranch-protection=standard."
        });
    }

    if (hasTextRel) {
        out.mitigations.append({
            "TEXTREL",
            "Present",
            "bad",
            "Text relocations require writable code pages at load time (breaks W^X)."
        });
    }

    if (!rpath.isEmpty() || !runpath.isEmpty()) {
        out.mitigations.append({
            !rpath.isEmpty() ? "RPATH" : "RUNPATH",
            "Set",
            "warn",
            !rpath.isEmpty() ? rpath : runpath
        });
    }
}

bool peRvaToOffset(uint64_t rva, const QVector<BinarySection> &sections, uint64_t imageBase, uint64_t *offsetOut) {
    for (const auto &sec : sections) {
        const uint64_t secRva = sec.virtualAddress >= imageBase ? (sec.virtualAddress - imageBase) : sec.virtualAddress;
        const uint64_t span = std::max(sec.virtualSize, sec.fileSize);
        if (rva >= secRva && rva < secRva + span) {
            const uint64_t delta = rva - secRva;
            if (delta < sec.fileSize) {
                *offsetOut = sec.fileOffset + delta;
                return true;
            }
        }
    }
    return false;
}

void parsePe(const uint8_t *data, size_t size, ParsedBinary &out) {
    ByteReader r(data, size, true);
    uint32_t peOff = 0;
    if (!r.u32(0x3c, &peOff) || !r.inRange(peOff, 24)) {
        out.error = "Invalid PE e_lfanew pointer";
        return;
    }
    if (std::memcmp(data + peOff, "PE\0\0", 4) != 0) {
        out.error = "Missing PE\\0\\0 signature";
        return;
    }

    uint16_t machine = 0, numSections = 0, optSize = 0, characteristics = 0;
    const uint64_t coffOff = peOff + 4;
    r.u16(coffOff, &machine);
    r.u16(coffOff + 2, &numSections);
    r.u16(coffOff + 16, &optSize);
    r.u16(coffOff + 18, &characteristics);

    const uint64_t optOff = coffOff + 20;
    uint16_t magic = 0;
    if (!r.u16(optOff, &magic) || (magic != 0x10b && magic != 0x20b)) {
        out.error = "Unsupported PE optional header magic";
        return;
    }
    const bool is64 = (magic == 0x20b);

    out.format = is64 ? "PE32+" : "PE32";
    out.endianness = "Little-Endian";
    out.architecture = peMachineName(machine);
    out.fileType = (characteristics & 0x2000) ? "DLL" : "Windows Executable";

    uint32_t entryRva = 0;
    uint64_t imageBase = 0;
    uint16_t subsystem = 0, dllChars = 0;
    uint32_t numDataDirs = 0;
    uint64_t dataDirOff = 0;

    r.u32(optOff + 16, &entryRva);
    if (is64) {
        r.u64(optOff + 24, &imageBase);
        r.u16(optOff + 68, &subsystem);
        r.u16(optOff + 70, &dllChars);
        r.u32(optOff + 108, &numDataDirs);
        dataDirOff = optOff + 112;
    } else {
        uint32_t ib32 = 0;
        r.u32(optOff + 28, &ib32);
        imageBase = ib32;
        r.u16(optOff + 68, &subsystem);
        r.u16(optOff + 70, &dllChars);
        r.u32(optOff + 92, &numDataDirs);
        dataDirOff = optOff + 96;
    }

    out.imageBase = imageBase;
    out.entryPoint = imageBase + entryRva;
    out.subsystem = peSubsystemName(subsystem);

    // Section Table
    const uint64_t secTableOff = optOff + optSize;
    const uint16_t maxSecs = std::min<uint16_t>(numSections, 512);
    for (uint16_t i = 0; i < maxSecs; ++i) {
        const uint64_t off = secTableOff + static_cast<uint64_t>(i) * 40;
        if (!r.inRange(off, 40))
            break;
        char rawName[9]{};
        std::memcpy(rawName, data + off, 8);
        uint32_t vsize = 0, vaddr = 0, rawSize = 0, rawPtr = 0, secChars = 0;
        r.u32(off + 8, &vsize);
        r.u32(off + 12, &vaddr);
        r.u32(off + 16, &rawSize);
        r.u32(off + 20, &rawPtr);
        r.u32(off + 36, &secChars);

        BinarySection sec;
        sec.name = QString::fromLatin1(rawName).trimmed();
        if (sec.name.isEmpty())
            sec.name = QString(".sec_%1").arg(i);
        sec.type = (secChars & 0x20) ? "CODE" : ((secChars & 0x40) ? "IDATA" : ((secChars & 0x80) ? "UDATA" : "SECTION"));
        sec.virtualAddress = imageBase + vaddr;
        sec.virtualSize = vsize;
        sec.fileOffset = rawPtr;
        sec.fileSize = rawSize;
        sec.readable = (secChars & 0x40000000) != 0;
        sec.writable = (secChars & 0x80000000) != 0;
        sec.executable = (secChars & 0x20000000) != 0;
        if (sec.fileSize > 0 && r.inRange(sec.fileOffset, sec.fileSize))
            sec.entropy = BinaryParser::shannonEntropy(data + sec.fileOffset, static_cast<size_t>(sec.fileSize));
        out.sections.append(sec);
    }

    auto readDataDir = [&](uint32_t index, uint32_t *rvaOut, uint32_t *szOut) -> bool {
        if (index >= numDataDirs) return false;
        const uint64_t off = dataDirOff + static_cast<uint64_t>(index) * 8;
        return r.u32(off, rvaOut) && r.u32(off + 4, szOut) && *rvaOut != 0 && *szOut != 0;
    };

    // Import Directory Table (Directory 1)
    uint32_t impRva = 0, impSize = 0;
    if (readDataDir(1, &impRva, &impSize)) {
        uint64_t impOff = 0;
        if (peRvaToOffset(impRva, out.sections, imageBase, &impOff)) {
            for (int d = 0; d < 512; ++d) {
                const uint64_t descOff = impOff + static_cast<uint64_t>(d) * 20;
                uint32_t origFirstThunk = 0, nameRva = 0, firstThunk = 0;
                if (!r.u32(descOff, &origFirstThunk) || !r.u32(descOff + 12, &nameRva) || !r.u32(descOff + 16, &firstThunk))
                    break;
                if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                    break;
                uint64_t dllNameOff = 0;
                if (!peRvaToOffset(nameRva, out.sections, imageBase, &dllNameOff))
                    continue;
                const QString dllName = r.cstring(dllNameOff, 256);
                if (!dllName.isEmpty() && !out.neededLibraries.contains(dllName))
                    out.neededLibraries.append(dllName);

                const uint32_t thunkRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
                uint64_t thunkOff = 0;
                if (!peRvaToOffset(thunkRva, out.sections, imageBase, &thunkOff))
                    continue;

                const uint64_t step = is64 ? 8 : 4;
                for (int t = 0; t < 4096; ++t) {
                    const uint64_t entryOff = thunkOff + static_cast<uint64_t>(t) * step;
                    uint64_t val = 0;
                    if (is64) {
                        if (!r.u64(entryOff, &val)) break;
                    } else {
                        uint32_t v32 = 0;
                        if (!r.u32(entryOff, &v32)) break;
                        val = v32;
                    }
                    if (val == 0)
                        break;

                    BinarySymbol sym;
                    sym.kind = "Import";
                    sym.library = dllName;
                    sym.address = imageBase + firstThunk + static_cast<uint64_t>(t) * step;
                    const bool byOrdinal = is64 ? ((val & (1ULL << 63)) != 0) : ((val & (1ULL << 31)) != 0);
                    if (byOrdinal) {
                        sym.type = "ORDINAL";
                        sym.name = QString("Ordinal #%1").arg(val & 0xffff);
                    } else {
                        uint64_t hintNameOff = 0;
                        if (peRvaToOffset(val & 0x7fffffffULL, out.sections, imageBase, &hintNameOff))
                            sym.name = r.cstring(hintNameOff + 2, 256);
                        sym.type = "FUNC";
                    }
                    if (!sym.name.isEmpty())
                        out.symbols.append(sym);
                }
            }
        }
    }

    // Export Directory Table (Directory 0)
    uint32_t expRva = 0, expSize = 0;
    if (readDataDir(0, &expRva, &expSize)) {
        uint64_t expOff = 0;
        if (peRvaToOffset(expRva, out.sections, imageBase, &expOff)) {
            uint32_t numFuncs = 0, numNames = 0, funcsRva = 0, namesRva = 0, ordsRva = 0;
            if (r.u32(expOff + 20, &numFuncs) && r.u32(expOff + 24, &numNames)
                && r.u32(expOff + 28, &funcsRva) && r.u32(expOff + 32, &namesRva) && r.u32(expOff + 36, &ordsRva)) {
                uint64_t funcsOff = 0, namesOff = 0, ordsOff = 0;
                if (peRvaToOffset(funcsRva, out.sections, imageBase, &funcsOff)
                    && peRvaToOffset(namesRva, out.sections, imageBase, &namesOff)
                    && peRvaToOffset(ordsRva, out.sections, imageBase, &ordsOff)) {
                    const uint32_t limit = std::min<uint32_t>(numNames, 4096);
                    for (uint32_t i = 0; i < limit; ++i) {
                        uint32_t nRva = 0;
                        uint16_t ord = 0;
                        if (!r.u32(namesOff + i * 4, &nRva) || !r.u16(ordsOff + i * 2, &ord))
                            break;
                        uint64_t nOff = 0;
                        if (!peRvaToOffset(nRva, out.sections, imageBase, &nOff))
                            continue;
                        uint32_t fnRva = 0;
                        if (ord < numFuncs)
                            r.u32(funcsOff + static_cast<uint64_t>(ord) * 4, &fnRva);
                        BinarySymbol sym;
                        sym.kind = "Export";
                        sym.type = "FUNC";
                        sym.name = r.cstring(nOff, 256);
                        sym.address = fnRva != 0 ? (imageBase + fnRva) : 0;
                        if (!sym.name.isEmpty())
                            out.symbols.append(sym);
                    }
                }
            }
        }
    }

    // Security Mitigations from PE DllCharacteristics & Data Directories.
    const bool aslr = (dllChars & 0x0040) != 0;
    const bool highEntropy = (dllChars & 0x0020) != 0;
    const bool dep = (dllChars & 0x0100) != 0;
    const bool cfg = (dllChars & 0x4000) != 0;
    const bool noSeh = (dllChars & 0x0400) != 0;
    uint32_t secRva = 0, secSz = 0;
    const bool hasCert = readDataDir(4, &secRva, &secSz);
    uint32_t clrRva = 0, clrSz = 0;
    const bool isDotNet = readDataDir(14, &clrRva, &clrSz);

    // Check Debug Directory (Directory 6) for IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (20) -> CET Shadow Stack compat.
    bool peCetCompat = false;
    uint32_t dbgRva = 0, dbgSz = 0;
    if (readDataDir(6, &dbgRva, &dbgSz)) {
        uint64_t dbgOff = 0;
        if (peRvaToOffset(dbgRva, out.sections, imageBase, &dbgOff)) {
            const uint32_t entries = std::min<uint32_t>(dbgSz / 28, 64);
            for (uint32_t i = 0; i < entries; ++i) {
                const uint64_t eOff = dbgOff + static_cast<uint64_t>(i) * 28;
                uint32_t dbgType = 0, rawSz = 0, rawPtr = 0;
                if (r.u32(eOff + 12, &dbgType) && r.u32(eOff + 16, &rawSz) && r.u32(eOff + 24, &rawPtr)) {
                    if (dbgType == 20 && rawSz >= 4) {
                        uint32_t exChars = 0;
                        if (r.u32(rawPtr, &exChars) && (exChars & 0x0001u))
                            peCetCompat = true;
                    }
                }
            }
        }
    }

    out.mitigations.append({"ASLR", aslr ? "Enabled" : "Disabled", aslr ? "good" : "bad",
                            "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040)."});
    if (is64) {
        out.mitigations.append({"HighEntropyVA", highEntropy ? "Enabled" : "Disabled", highEntropy ? "good" : "warn",
                                "64-bit high-entropy ASLR address space (0x0020)."});
    }
    out.mitigations.append({"DEP / NX", dep ? "Enabled" : "Disabled", dep ? "good" : "bad",
                            "IMAGE_DLLCHARACTERISTICS_NX_COMPAT (0x0100)."});
    out.mitigations.append({"CFG", cfg ? "Enabled" : "Disabled", cfg ? "good" : "info",
                            "Control Flow Guard indirect-call validation (0x4000)."});
    out.mitigations.append({"CET: SHSTK", peCetCompat ? "Enabled" : "Disabled", peCetCompat ? "good" : "warn",
                            "PE Extended DLL Characteristics CET_COMPAT shadow stack support."});
    out.mitigations.append({"NoSEH", noSeh ? "Enabled" : "Disabled", noSeh ? "info" : "info",
                            "Image does not use Structured Exception Handling (0x0400)."});
    if (hasCert)
        out.mitigations.append({"Authenticode", "Present", "good", "Embedded PE Security Certificate directory."});
    if (isDotNet)
        out.mitigations.append({".NET / CLR", "Managed", "info", "Contains CLR Runtime Header (managed assembly)."});
}

void buildDefensiveTriage(ParsedBinary &out) {
    static const QSet<QString> kPackerNames{"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".petite", ".nsp0"};

    for (const auto &sec : out.sections) {
        if (sec.writable && sec.executable) {
            out.findings.append({
                "warn",
                QString("Writable + Executable section (%1)").arg(sec.name),
                QString("Section %1 has %2 permissions at 0x%3.")
                    .arg(sec.name, sec.permissions())
                    .arg(sec.virtualAddress, 0, 16)
            });
        }
        if (sec.fileSize >= 1024 && sec.entropy >= 7.2) {
            out.findings.append({
                "warn",
                QString("High entropy in %1 (%2)").arg(sec.name).arg(sec.entropy, 0, 'f', 2),
                "Shannon entropy >= 7.2 often indicates compressed, encrypted, or packed data."
            });
        }
        if (kPackerNames.contains(sec.name)) {
            out.findings.append({
                "warn",
                QString("Known packer section name: %1").arg(sec.name),
                "Section name matches a common executable packer signature."
            });
        }
    }

    for (const auto &seg : out.segments) {
        if (seg.type == "PT_LOAD" && seg.writable && seg.executable) {
            out.findings.append({
                "warn",
                "Writable + Executable PT_LOAD segment",
                QString("PT_LOAD at 0x%1 maps RWX memory.").arg(seg.virtualAddress, 0, 16)
            });
        }
    }

    if (out.fileSize >= 2048 && out.overallEntropy >= 7.3) {
        out.findings.append({
            "warn",
            QString("High overall file entropy (%1 / 8.0)").arg(out.overallEntropy, 0, 'f', 2),
            "Most of the file appears compressed or encrypted."
        });
    }

    // Surface missing or weakened hardening mitigations directly in Triage Findings.
    for (const auto &m : out.mitigations) {
        if (m.level == "bad") {
            out.findings.append({
                "warn",
                QString("Missing/weak hardening: %1 (%2)").arg(m.name, m.status),
                m.detail
            });
        } else if (m.level == "warn" && (m.name == "RELRO" || m.name == "RPATH" || m.name == "RUNPATH")) {
            out.findings.append({
                "warn",
                QString("Hardening notice: %1 (%2)").arg(m.name, m.status),
                m.detail
            });
        }
    }
}

} // namespace

QString BinarySection::permissions() const {
    return QString("%1%2%3")
        .arg(readable ? "R" : "-")
        .arg(writable ? "W" : "-")
        .arg(executable ? "X" : "-");
}

QString BinarySegment::permissions() const {
    return QString("%1%2%3")
        .arg(readable ? "R" : "-")
        .arg(writable ? "W" : "-")
        .arg(executable ? "X" : "-");
}

bool ParsedBinary::vaToOffset(uint64_t va, uint64_t *offsetOut) const {
    for (const auto &sec : sections) {
        if (sec.fileSize == 0 || sec.virtualAddress == 0)
            continue;
        if (va >= sec.virtualAddress && va < sec.virtualAddress + sec.fileSize) {
            *offsetOut = sec.fileOffset + (va - sec.virtualAddress);
            return true;
        }
    }
    for (const auto &seg : segments) {
        if (seg.fileSize == 0)
            continue;
        if (va >= seg.virtualAddress && va < seg.virtualAddress + seg.fileSize) {
            *offsetOut = seg.fileOffset + (va - seg.virtualAddress);
            return true;
        }
    }
    return false;
}

bool ParsedBinary::offsetToVa(uint64_t offset, uint64_t *vaOut) const {
    for (const auto &sec : sections) {
        if (sec.fileSize == 0 || sec.virtualAddress == 0)
            continue;
        if (offset >= sec.fileOffset && offset < sec.fileOffset + sec.fileSize) {
            *vaOut = sec.virtualAddress + (offset - sec.fileOffset);
            return true;
        }
    }
    for (const auto &seg : segments) {
        if (seg.fileSize == 0)
            continue;
        if (offset >= seg.fileOffset && offset < seg.fileOffset + seg.fileSize) {
            *vaOut = seg.virtualAddress + (offset - seg.fileOffset);
            return true;
        }
    }
    return false;
}

QString ParsedBinary::sectionForOffset(uint64_t offset) const {
    for (const auto &sec : sections) {
        if (sec.fileSize > 0 && offset >= sec.fileOffset && offset < sec.fileOffset + sec.fileSize)
            return sec.name;
    }
    return {};
}

double BinaryParser::shannonEntropy(const uint8_t *data, size_t size) {
    if (!data || size == 0)
        return 0.0;
    std::array<uint64_t, 256> counts{};
    for (size_t i = 0; i < size; ++i)
        ++counts[data[i]];
    double entropy = 0.0;
    const double total = static_cast<double>(size);
    for (uint64_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

QVector<double> BinaryParser::computeEntropyProfile(const uint8_t *data, size_t size, int buckets) {
    QVector<double> profile;
    if (!data || size == 0 || buckets <= 0)
        return profile;
    const int n = std::min<int>(buckets, static_cast<int>(size));
    profile.reserve(n);
    for (int i = 0; i < n; ++i) {
        const size_t start = (size * static_cast<size_t>(i)) / static_cast<size_t>(n);
        const size_t end = (size * static_cast<size_t>(i + 1)) / static_cast<size_t>(n);
        profile.append(shannonEntropy(data + start, end > start ? (end - start) : 1));
    }
    return profile;
}

QVector<ExtractedString> BinaryParser::extractStrings(const uint8_t *data, size_t size,
                                                      const ParsedBinary &meta,
                                                      int minLength,
                                                      int maxStrings) {
    QVector<ExtractedString> result;
    if (!data || size == 0 || minLength < 2)
        return result;

    auto isPrintable = [](uint8_t b) { return (b >= 0x20 && b <= 0x7e) || b == '\t'; };

    // Pass 1: ASCII strings.
    size_t i = 0;
    while (i < size && result.size() < maxStrings) {
        if (!isPrintable(data[i])) {
            ++i;
            continue;
        }
        const size_t start = i;
        while (i < size && isPrintable(data[i]) && (i - start) < 512)
            ++i;
        const size_t len = i - start;
        if (static_cast<int>(len) >= minLength) {
            ExtractedString s;
            s.fileOffset = start;
            meta.offsetToVa(start, &s.virtualAddress);
            s.section = meta.sectionForOffset(start);
            s.encoding = "ASCII";
            s.value = QString::fromLatin1(reinterpret_cast<const char *>(data + start), static_cast<qsizetype>(len));
            result.append(s);
        }
    }

    // Pass 2: UTF-16LE strings (common in Windows PE binaries).
    size_t j = 0;
    while (j + 1 < size && result.size() < maxStrings) {
        if (!isPrintable(data[j]) || data[j + 1] != 0) {
            ++j;
            continue;
        }
        const size_t start = j;
        QString chars;
        while (j + 1 < size && isPrintable(data[j]) && data[j + 1] == 0 && chars.size() < 256) {
            chars.append(QChar(data[j]));
            j += 2;
        }
        if (chars.size() >= minLength) {
            ExtractedString s;
            s.fileOffset = start;
            meta.offsetToVa(start, &s.virtualAddress);
            s.section = meta.sectionForOffset(start);
            s.encoding = "UTF-16LE";
            s.value = chars;
            result.append(s);
        }
    }

    std::sort(result.begin(), result.end(), [](const ExtractedString &a, const ExtractedString &b) {
        return a.fileOffset < b.fileOffset;
    });
    return result;
}

ParsedBinary BinaryParser::parseMemory(const uint8_t *data, size_t size,
                                       const QString &filePath,
                                       int minStringLength) {
    ParsedBinary out;
    out.filePath = filePath;
    out.fileName = filePath.isEmpty() ? QStringLiteral("(memory)") : QFileInfo(filePath).fileName();
    out.fileSize = size;

    if (!data || size == 0) {
        out.error = "File is empty.";
        return out;
    }

    // Compute cryptographic digests in chunks to avoid QByteArrayView int overflow on huge files.
    QCryptographicHash sha(QCryptographicHash::Sha256);
    QCryptographicHash md5(QCryptographicHash::Md5);
    constexpr size_t kChunk = 16 * 1024 * 1024;
    for (size_t off = 0; off < size; off += kChunk) {
        const qsizetype len = static_cast<qsizetype>(std::min(kChunk, size - off));
        const QByteArrayView view(reinterpret_cast<const char *>(data + off), len);
        sha.addData(view);
        md5.addData(view);
    }
    out.sha256 = QString::fromLatin1(sha.result().toHex());
    out.md5 = QString::fromLatin1(md5.result().toHex());

    out.overallEntropy = shannonEntropy(data, size);
    out.entropyProfile = computeEntropyProfile(data, size, 128);

    if (size >= 4 && std::memcmp(data, "\x7f""ELF", 4) == 0) {
        parseElf(data, size, out);
    } else if (size >= 64 && data[0] == 'M' && data[1] == 'Z') {
        parsePe(data, size, out);
    } else {
        out.format = "Raw";
        out.fileType = "Unrecognized / Raw Binary";
        out.architecture = "Unknown";
        out.endianness = "Unknown";
    }

    out.valid = out.error.isEmpty();
    out.strings = extractStrings(data, size, out, minStringLength);
    buildDefensiveTriage(out);
    return out;
}
