#include "binaryparser.h"
#include "ordinalnames.h"
#include "riskyimports.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QFileInfo>
#include <QHash>
#include <QSet>
#include <QTimeZone>
#include <algorithm>
#include <array>
#include <cmath>
#include <csetjmp>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>

// From libiberty. Declared here because its header redeclares basename() in a
// way that does not compile next to glibc's.
extern "C" int cplus_demangle_v3_callback(const char *mangled, int options,
                                          void (*callback)(const char *, size_t, void *),
                                          void *opaque);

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
        } else {
            u32(off, &hi);
            u32(off + 4, &lo);
        }
        *out = (static_cast<uint64_t>(hi) << 32) | lo;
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

// Every name a parser reads is clamped to this. ByteReader::cstring already
// stops at the end of the file, but "the rest of the file" is not a bound: the
// callers used to pass the remaining size of a string table, and a crafted
// table that lies about its size and holds no NUL turns every lookup into a
// scan to EOF. The longest mangled symbol in libLLVM.so is 715 bytes, so 4 KiB
// leaves a wide margin over anything a real toolchain emits.
constexpr uint64_t kMaxNameLength = 4096;

// Caps for a whole file, not per section. The old per-section limit of 20000
// symbols did nothing against a header table that declares 4096 symbol-table
// sections: that is 81.9M iterations, each one a string-table scan.
constexpr uint64_t kMaxSymbolsPerFile = 250000;
constexpr uint64_t kMaxSymbolNameBytes = 16ULL * 1024 * 1024;
constexpr uint64_t kMaxNoteEntries = 4096;

// A mangled name can refer back to itself, so its output can double with every
// ten bytes of input: 240 bytes demangle to 285 MB. abi::__cxa_demangle has no
// limit on that, so the names go through libiberty, the same GCC code with a
// callback, and the callback stops it.
constexpr uint64_t kMaxDemangledLength = 64 * 1024;
constexpr int kDemangleOptions = (1 << 0) | (1 << 4); // DMGL_PARAMS | DMGL_TYPES

struct DemangleSink {
    std::string text;
    size_t limit = 0;
    std::jmp_buf bail;
};

void appendDemangled(const char *chunk, size_t length, void *opaque) {
    auto *sink = static_cast<DemangleSink *>(opaque);
    // The demangler is C and holds no heap memory in this mode, so jumping out
    // of it leaks nothing. The text is reserved up front and never reallocates.
    if (length > sink->limit - sink->text.size())
        std::longjmp(sink->bail, 1);
    sink->text.append(chunk, length);
}

// Kept apart from its caller so that no object with a destructor lives in the
// frame that setjmp returns to twice.
bool runDemangler(const char *mangled, DemangleSink *sink) {
    if (setjmp(sink->bail) != 0)
        return false;
    return cplus_demangle_v3_callback(mangled, kDemangleOptions, appendDemangled, sink) != 0;
}

// Takes what the demangler wrote out of *budget, whether or not the name was
// kept, since it is the writing that takes the time.
QString demangleWithin(const QString &raw, uint64_t *budget) {
    if (*budget == 0 || !raw.startsWith("_Z"))
        return raw;
    const QByteArray utf8 = raw.toUtf8();
    DemangleSink sink;
    sink.limit = static_cast<size_t>(std::min<uint64_t>(*budget, kMaxDemangledLength));
    sink.text.reserve(sink.limit);
    const bool ok = runDemangler(utf8.constData(), &sink);
    *budget -= sink.text.size();
    return ok ? QString::fromStdString(sink.text) : raw;
}

// The name a symbol would carry in an ELF file. Mach-O puts an underscore in
// front of every C-level name, so main is _main and _ZN3foo is __ZN3foo.
QString withoutMachOUnderscore(const QString &raw) {
    return raw.startsWith(QChar('_')) ? raw.mid(1) : raw;
}

// Section entropy is a heuristic ("is this section packed?"), so a sample
// answers it as well as the whole section does -- and it has to be a sample,
// because a 256 KiB section header table can declare 4096 sections that each
// claim the entire file. Scanning all of them is quadratic in the file size.
constexpr uint64_t kEntropySampleBytes = 4ULL * 1024 * 1024;
constexpr uint64_t kEntropyBudgetBytes = 64ULL * 1024 * 1024;

double budgetedSectionEntropy(const uint8_t *data, uint64_t offset, uint64_t size,
                              uint64_t *budget) {
    const uint64_t sample = std::min<uint64_t>(size, kEntropySampleBytes);
    if (sample == 0 || *budget < sample)
        return 0.0;
    *budget -= sample;
    if (sample == size)
        return BinaryParser::shannonEntropy(data + offset, static_cast<size_t>(size));

    // Spread the sample evenly over the whole section instead of taking a
    // prefix. The first megabyte of libLLVM's 59 MiB .rodata reads 5.52 while
    // the section as a whole reads 4.85, so a prefix is not representative.
    constexpr uint64_t kChunks = 64;
    const uint64_t chunk = sample / kChunks;
    std::array<uint64_t, 256> counts{};
    for (uint64_t c = 0; c < kChunks; ++c) {
        const uint64_t start = ((size - chunk) * c) / (kChunks - 1);
        for (uint64_t i = 0; i < chunk; ++i)
            ++counts[data[offset + start + i]];
    }
    const double total = static_cast<double>(chunk * kChunks);
    double entropy = 0.0;
    for (uint64_t n : counts) {
        if (n == 0)
            continue;
        const double p = static_cast<double>(n) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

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
    case 0x6474e554: return "PT_GNU_SFRAME";
    default: return QString("0x%1").arg(type, 8, 16, QChar('0'));
    }
}

QString elfShTypeName(uint32_t type, uint16_t machine) {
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
    case 16: return "PREINIT_ARRAY";
    case 17: return "GROUP";
    case 18: return "SYMTAB_SHNDX";
    case 19: return "RELR";
    case 0x6ffffff4: return "GNU_SFRAME";
    case 0x6ffffff5: return "GNU_ATTRIBUTES";
    case 0x6ffffff6: return "GNU_HASH";
    case 0x6ffffff7: return "GNU_LIBLIST";
    case 0x6ffffffd: return "VERDEF";
    case 0x6ffffffe: return "VERNEED";
    case 0x6fffffff: return "VERSYM";
    case 0x70000001:
        if (machine == 62) return "X86_64_UNWIND";
        if (machine == 40) return "ARM_EXIDX";
        return QString("0x%1").arg(type, 0, 16);
    default: return QString("0x%1").arg(type, 0, 16);
    }
}

QString elfSymBinding(uint8_t info) {
    switch (info >> 4) {
    case 0: return "LOCAL";
    case 1: return "GLOBAL";
    case 2: return "WEAK";
    case 10: return "UNIQUE"; // STB_GNU_UNIQUE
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

QString elfAbiOsName(uint32_t os) {
    switch (os) {
    case 0: return "Linux";
    case 1: return "GNU/Hurd";
    case 2: return "Solaris";
    case 3: return "FreeBSD";
    case 4: return "NetBSD";
    default: return QString("OS %1").arg(os);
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

QString machoCpuName(uint32_t cpu) {
    switch (cpu) {
    case 0x01000007: return "x86-64";
    case 0x0100000c: return "ARM64";
    case 7: return "x86";
    case 12: return "ARM";
    default: return QString("CPU 0x%1").arg(cpu, 0, 16);
    }
}

QString machoFileTypeName(uint32_t ft) {
    switch (ft) {
    case 1: return "Mach-O Object";
    case 2: return "Mach-O Executable";
    case 6: return "Mach-O Dynamic Library (.dylib)";
    case 8: return "Mach-O Bundle";
    case 10: return "Mach-O dSYM";
    default: return QString("Mach-O Type %1").arg(ft);
    }
}

void parseElfNotesRegion(const ByteReader &r, uint64_t offset, uint64_t size,
                         uint64_t align, bool is64, uint16_t machine,
                         uint64_t *noteBudget, ParsedBinary &out,
                         bool &hasIbt, bool &hasShstk, bool &hasBti, bool &hasPac) {
    if (size < 12 || !r.inRange(offset, size) || *noteBudget == 0)
        return;
    auto alignUp = [](uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); };
    const uint64_t propAlign = is64 ? 8 : 4;
    uint64_t cur = offset;
    const uint64_t end = offset + size;

    while (cur + 12 <= end && *noteBudget > 0) {
        --(*noteBudget);
        uint32_t namesz = 0, descsz = 0, ntype = 0;
        if (!r.u32(cur, &namesz) || !r.u32(cur + 4, &descsz) || !r.u32(cur + 8, &ntype))
            break;
        const uint64_t nameOff = cur + 12;
        const uint64_t descOff = cur + alignUp(12 + static_cast<uint64_t>(namesz), align);
        const uint64_t nextNote = descOff + alignUp(descsz, align);
        if (descOff > end || descsz > end - descOff)
            break;

        const QString owner = (namesz > 0 && namesz <= 64) ? r.cstring(nameOff, namesz) : QString();
        if (owner == "GNU") {
            if (ntype == 3 && descsz > 0 && descsz <= 64 && out.buildId.isEmpty()) { // NT_GNU_BUILD_ID
                out.buildId = QString::fromLatin1(
                    QByteArray(reinterpret_cast<const char *>(r.raw() + descOff), static_cast<qsizetype>(descsz)).toHex());
            } else if (ntype == 1 && descsz >= 16 && out.abiTag.isEmpty()) { // NT_GNU_ABI_TAG
                uint32_t os = 0, maj = 0, min = 0, sub = 0;
                if (r.u32(descOff, &os) && r.u32(descOff + 4, &maj)
                    && r.u32(descOff + 8, &min) && r.u32(descOff + 12, &sub)) {
                    out.abiTag = QString("%1 %2.%3.%4").arg(elfAbiOsName(os)).arg(maj).arg(min).arg(sub);
                }
            } else if (ntype == 5) { // NT_GNU_PROPERTY_TYPE_0
                uint64_t pcur = descOff;
                const uint64_t pend = descOff + descsz;
                while (pcur + 8 <= pend && *noteBudget > 0) {
                    --(*noteBudget);
                    uint32_t prType = 0, prDatasz = 0;
                    if (!r.u32(pcur, &prType) || !r.u32(pcur + 4, &prDatasz))
                        break;
                    if (prDatasz > pend - (pcur + 8))
                        break;
                    if ((machine == 62 || machine == 3) && prType == 0xc0000002 && prDatasz >= 4) { // GNU_PROPERTY_X86_FEATURE_1_AND
                        uint32_t bits = 0;
                        if (r.u32(pcur + 8, &bits)) {
                            hasIbt = hasIbt || ((bits & 0x1u) != 0);
                            hasShstk = hasShstk || ((bits & 0x2u) != 0);
                        }
                    } else if (machine == 183 && prType == 0xc0000000 && prDatasz >= 4) { // GNU_PROPERTY_AARCH64_FEATURE_1_AND
                        uint32_t bits = 0;
                        if (r.u32(pcur + 8, &bits)) {
                            hasBti = hasBti || ((bits & 0x1u) != 0);
                            hasPac = hasPac || ((bits & 0x2u) != 0);
                        }
                    } else if (machine == 62 && prType == 0xc0008002 && prDatasz >= 4 && out.isaLevel.isEmpty()) { // GNU_PROPERTY_X86_ISA_1_NEEDED
                        uint32_t bits = 0;
                        if (r.u32(pcur + 8, &bits)) {
                            if (bits & 0x8u) out.isaLevel = "x86-64-v4";
                            else if (bits & 0x4u) out.isaLevel = "x86-64-v3";
                            else if (bits & 0x2u) out.isaLevel = "x86-64-v2";
                            else if (bits & 0x1u) out.isaLevel = "x86-64-v1 (baseline)";
                        }
                    }
                    const uint64_t step = alignUp(8 + static_cast<uint64_t>(prDatasz), propAlign);
                    if (step == 0 || pcur + step <= pcur)
                        break;
                    pcur += step;
                }
            }
        }
        if (nextNote <= cur)
            break;
        cur = nextNote;
    }
}

// ELF reserves the top of the 16-bit section index space, so a count or an
// index that reads 0xffff is a marker and not a value: both e_shnum and
// e_phnum escape to fields of section header 0, and st_shndx escapes to a
// parallel table (ELF gABI, "Special Section Indexes" and "Section Header").
constexpr uint16_t kShnUndef = 0;
constexpr uint16_t kShnAbs = 0xfff1;
constexpr uint16_t kShnCommon = 0xfff2;
constexpr uint16_t kShnXindex = 0xffff;
constexpr uint16_t kPnXnum = 0xffff;
constexpr uint32_t kShtSymtabShndx = 18;

constexpr uint64_t kDtPltrelsz = 2;
constexpr uint64_t kDtPltgot = 3;
constexpr uint64_t kDtHash = 4;
constexpr uint64_t kDtStrtab = 5;
constexpr uint64_t kDtSymtab = 6;
constexpr uint64_t kDtRela = 7;
constexpr uint64_t kDtRelasz = 8;
constexpr uint64_t kDtStrsz = 10;
constexpr uint64_t kDtRel = 17;
constexpr uint64_t kDtRelsz = 18;
constexpr uint64_t kDtPltrel = 20;
constexpr uint64_t kDtJmprel = 23;
constexpr uint64_t kDtGnuHash = 0x6ffffef5;
constexpr uint64_t kDtMipsSymtabno = 0x70000011;

// Number of symbols a DT_GNU_HASH table accounts for, 0 if it is malformed. The
// table has no count: the last symbol is at the end of the chain that starts at
// the highest bucket.
uint64_t countGnuHashSymbols(const ByteReader &r, uint64_t offset, uint64_t avail, bool is64) {
    uint32_t nbuckets = 0, symOffset = 0, bloomWords = 0;
    if (avail < 16 || !r.u32(offset, &nbuckets) || !r.u32(offset + 4, &symOffset)
        || !r.u32(offset + 8, &bloomWords))
        return 0;
    const uint64_t buckets = 16 + static_cast<uint64_t>(bloomWords) * (is64 ? 8 : 4);
    const uint64_t chains = buckets + static_cast<uint64_t>(nbuckets) * 4;
    if (chains > avail)
        return 0;
    uint32_t last = 0;
    for (uint64_t i = 0; i < nbuckets; ++i) {
        uint32_t bucket = 0;
        r.u32(offset + buckets + i * 4, &bucket);
        last = std::max(last, bucket);
    }
    if (last < symOffset || last == 0)
        return symOffset; // every bucket is empty
    for (uint64_t index = last;; ++index) {
        const uint64_t at = chains + (index - symOffset) * 4;
        uint32_t hash = 0;
        if (at > avail - 4 || !r.u32(offset + at, &hash))
            return 0;
        if (hash & 1)
            return index + 1;
    }
}

// Nothing in the dynamic section states the size of DT_SYMTAB, so it has to be
// derived. `fits` is how many symbols the segment has room for; an index past
// that is damage and must not stretch the result.
template <typename Locate>
uint64_t countDynamicSymbols(const ByteReader &r, bool is64, uint16_t machine,
                             const QHash<uint64_t, uint64_t> &dyn, uint64_t fits, Locate locate) {
    constexpr uint16_t kEmMips = 8;
    if (machine == kEmMips && dyn.contains(kDtMipsSymtabno))
        return dyn.value(kDtMipsSymtabno);

    uint64_t count = 0, offset = 0, avail = 0;
    if (dyn.contains(kDtGnuHash) && locate(dyn.value(kDtGnuHash), &offset, &avail))
        count = countGnuHashSymbols(r, offset, avail, is64);
    if (count == 0 && dyn.contains(kDtHash) && locate(dyn.value(kDtHash), &offset, &avail)) {
        // DT_HASH has one chain entry per symbol. Its words are 32 bits wide
        // everywhere but on 64-bit s390 and Alpha.
        const bool wide = is64 && (machine == 22 || machine == 0x9026);
        uint64_t nbucket = 0, nchain = 0;
        if (wide) {
            r.u64(offset, &nbucket);
            r.u64(offset + 8, &nchain);
        } else {
            uint32_t b = 0, c = 0;
            r.u32(offset, &b);
            r.u32(offset + 4, &c);
            nbucket = b;
            nchain = c;
        }
        const uint64_t words = avail / (wide ? 8 : 4);
        if (words >= 2 && nbucket <= words - 2 && nchain <= words - 2 - nbucket)
            count = nchain;
    }
    if (count > fits)
        count = 0;

    // DT_GNU_HASH covers defined symbols only, and for a file that defines none
    // GNU ld writes a stub claiming a single entry. The imports of an ordinary
    // executable then show up only in the relocations that refer to them.
    auto scanRelocations = [&](uint64_t addrTag, uint64_t sizeTag, bool rela) {
        const uint64_t declared = dyn.value(sizeTag, 0);
        if (declared == 0 || !dyn.contains(addrTag) || !locate(dyn.value(addrTag), &offset, &avail))
            return;
        const uint64_t word = is64 ? 8 : 4;
        const uint64_t entry = word * (rela ? 3 : 2);
        const uint64_t entries = std::min(declared, avail) / entry;
        for (uint64_t i = 0; i < entries; ++i) {
            uint64_t symbol = 0;
            if (is64) {
                r.u64(offset + i * entry + word, &symbol);
                symbol >>= 32;
            } else {
                uint32_t info = 0;
                r.u32(offset + i * entry + word, &info);
                symbol = info >> 8;
            }
            if (symbol < fits)
                count = std::max(count, symbol + 1);
        }
    };
    scanRelocations(kDtRela, kDtRelasz, true);
    scanRelocations(kDtRel, kDtRelsz, false);
    scanRelocations(kDtJmprel, kDtPltrelsz, dyn.value(kDtPltrel, 0) == kDtRela);
    return count;
}

// Reports every jump through a memory slot and where its stub starts. Going by the jump and not
// by the layout of .plt covers lazy, IBT (.plt.sec) and BIND_NOW (.plt.got)
// stubs alike.
template <typename Found>
void findImportJumps(const ByteReader &r, uint64_t offset, uint64_t size, uint64_t address, uint16_t machine,
                     uint64_t gotBase, Found found) {
    const uint8_t *code = r.raw() + offset;
    auto le32 = [code](uint64_t at) {
        return static_cast<uint32_t>(code[at]) | (static_cast<uint32_t>(code[at + 1]) << 8)
             | (static_cast<uint32_t>(code[at + 2]) << 16) | (static_cast<uint32_t>(code[at + 3]) << 24);
    };

    if (machine == 62 || machine == 3) {
        for (uint64_t i = 0; i + 6 <= size; ++i) {
            if (code[i] != 0xff || (code[i + 1] != 0x25 && code[i + 1] != 0xa3))
                continue;
            const uint64_t disp = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(le32(i + 2))));
            uint64_t slot = 0;
            if (machine == 62) {
                if (code[i + 1] != 0x25)
                    continue;
                slot = address + i + 6 + disp;                  // jmp [rip + disp]
            } else {
                slot = (code[i + 1] == 0x25 ? disp : gotBase + disp) & 0xffffffffu; // jmp [abs], jmp [ebx + disp]
            }
            uint64_t start = i;
            if (start >= 1 && (code[start - 1] == 0xf2 || (machine == 62 && code[start - 1] == 0x48)))
                --start; // bnd, or the REX.W of a one-line wrapper on Windows
            if (start >= 4 && (le32(start - 4) == 0xfa1e0ff3u || le32(start - 4) == 0xfb1e0ff3u)) // endbr
                start -= 4;
            found(slot, address + start);
        }
    } else if (machine == 183) {
        for (uint64_t i = (4 - address % 4) % 4; i + 8 <= size; i += 4) {
            const uint32_t adrp = le32(i), ldr = le32(i + 4);
            // adrp x16, page ; ldr x17, [x16, #offset]. Windows loads into x16.
            if ((adrp & 0x9f00001fu) != 0x90000010u || (ldr & 0xffc003feu) != 0xf9400210u)
                continue;
            uint64_t pages = (static_cast<uint64_t>((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3);
            pages = (pages ^ 0x100000) - 0x100000; // sign-extend 21 bits
            const uint64_t slot = ((address + i) & ~0xfffULL) + pages * 4096 + ((ldr >> 10) & 0xfff) * 8;
            found(slot, address + (i >= 4 && le32(i - 4) == 0xd503245fu ? i - 4 : i)); // bti c
        }
    }
}

// Tells each import where its address ends up (GOT) and where to call it (PLT).
template <typename Locate>
void resolveGotAndPlt(const ByteReader &r, bool is64, bool isLe, uint16_t machine,
                      const QHash<uint64_t, uint64_t> &dyn, const QHash<uint64_t, int> &symbolAt,
                      Locate locate, ParsedBinary &out) {
    uint32_t jumpSlot = 0, globDat = 0;
    switch (machine) {
    case 3: case 62: jumpSlot = 7; globDat = 6; break;
    case 40: jumpSlot = 22; globDat = 21; break;
    case 183: jumpSlot = 1026; globDat = 1025; break;
    case 243: jumpSlot = globDat = 5; break; // GOT entries share R_RISCV_64 with plain pointers
    default: return;
    }

    QHash<uint64_t, int> gotSlots;
    auto readTable = [&](uint64_t addrTag, uint64_t sizeTag, bool rela) {
        uint64_t offset = 0, avail = 0;
        const uint64_t declared = dyn.value(sizeTag, 0);
        if (declared == 0 || !dyn.contains(addrTag) || !locate(dyn.value(addrTag), &offset, &avail))
            return;
        const uint64_t word = is64 ? 8 : 4;
        const uint64_t entry = word * (rela ? 3 : 2);
        const uint64_t entries = std::min(declared, avail) / entry;
        for (uint64_t i = 0; i < entries; ++i) {
            uint64_t slot = 0, index = 0;
            uint32_t type = 0;
            if (is64) {
                uint64_t info = 0;
                r.u64(offset + i * entry, &slot);
                r.u64(offset + i * entry + 8, &info);
                index = info >> 32;
                type = static_cast<uint32_t>(info);
            } else {
                uint32_t slot32 = 0, info = 0;
                r.u32(offset + i * entry, &slot32);
                r.u32(offset + i * entry + 4, &info);
                slot = slot32;
                index = info >> 8;
                type = info & 0xff;
            }
            if (type != jumpSlot && type != globDat)
                continue;
            const auto it = symbolAt.constFind(index);
            if (it == symbolAt.constEnd() || out.symbols[*it].kind != QLatin1String("Import"))
                continue;
            gotSlots.insert(slot, *it);
            // A function can have both; calls go through the jump slot.
            if (out.symbols[*it].gotAddress == 0 || type == jumpSlot)
                out.symbols[*it].gotAddress = slot;
        }
    };
    readTable(kDtRela, kDtRelasz, true);
    readTable(kDtRel, kDtRelsz, false);
    readTable(kDtJmprel, kDtPltrelsz, dyn.value(kDtPltrel, 0) == kDtRela);
    if (gotSlots.isEmpty() || !isLe)
        return;

    uint64_t scanned = 0;
    auto scan = [&](uint64_t offset, uint64_t size, uint64_t address, bool alignedOnly) {
        // Headers may claim the same bytes any number of times.
        if (size == 0 || !r.inRange(offset, size) || size > r.size() - scanned)
            return;
        scanned += size;
        findImportJumps(r, offset, size, address, machine, out.gotBase, [&](uint64_t slot, uint64_t start) {
            const auto it = gotSlots.constFind(slot);
            if (it != gotSlots.constEnd() && out.symbols[*it].pltAddress == 0 && (!alignedOnly || start % 8 == 0))
                out.symbols[*it].pltAddress = start;
        });
    };
    for (const auto &sec : out.sections)
        if (sec.executable && sec.name.startsWith(QLatin1String(".plt")))
            scan(sec.fileOffset, sec.fileSize, sec.virtualAddress, false);
    if (out.sections.isEmpty()) {
        for (const auto &seg : out.segments)
            if (seg.executable && seg.type == QLatin1String("PT_LOAD"))
                scan(seg.fileOffset, seg.fileSize, seg.virtualAddress, true);
    }
}

void parseElf(const uint8_t *data, size_t size, ParsedBinary &out) {
    if (size < 16) {
        out.error = "Truncated ELF header";
        return;
    }
    const uint8_t elfClass = data[4];
    const uint8_t elfData = data[5];
    // Linux does not check EI_CLASS or EI_DATA when it executes a file, and
    // corrupting them is a known way to blind analysis tools, so an invalid
    // value is worked around rather than refused: assume little-endian, and
    // take the class from e_machine where that settles it.
    const bool isLe = (elfData != 2);
    bool is64 = (elfClass == 2);
    if (elfClass != 1 && elfClass != 2 && size >= 20) {
        uint16_t machine = 0;
        ByteReader(data, size, isLe).u16(18, &machine);
        is64 = (machine == 62 || machine == 183);
    }

    out.format = is64 ? "ELF64" : "ELF32";
    out.endianness = isLe ? "Little-Endian" : "Big-Endian";

    ByteReader r(data, size, isLe);
    uint64_t entropyBudget = kEntropyBudgetBytes;
    uint64_t noteBudget = kMaxNoteEntries;
    auto readTableString = [&](uint64_t tblOff, uint64_t tblSize, uint64_t nameOff) -> QString {
        if (tblOff >= r.size())
            return {};
        const uint64_t avail = std::min<uint64_t>(tblSize, r.size() - tblOff);
        if (nameOff >= avail)
            return {};
        return r.cstring(tblOff + nameOff, std::min<uint64_t>(avail - nameOff, kMaxNameLength));
    };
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

    bool hasImageBase = false;
    bool hasGnuStack = false;
    bool stackExecutable = false;
    bool hasGnuRelro = false;
    bool hasIbt = false, hasShstk = false, hasBti = false, hasPac = false;
    uint64_t dynOffset = 0, dynSize = 0;

    struct RawShdr {
        uint32_t nameOff = 0;
        uint32_t type = 0;
        uint64_t flags = 0;
        uint64_t addr = 0;
        uint64_t offset = 0;
        uint64_t size = 0;
        uint32_t link = 0;
        uint32_t info = 0;
        uint64_t addralign = 4;
        uint64_t entsize = 0;
    };

    const uint64_t shdrSize = is64 ? 64 : 40;
    const uint64_t phdrSize = is64 ? 56 : 32;

    // e_shentsize and e_phentsize are the strides the two header loops step by,
    // so a stride below the architecture's real header size is not a harmless
    // lie: at 0 every iteration re-reads header 0 and reports it up to 4096
    // times over, and at any value under 64 (40 for ELF32) consecutive entries
    // overlap, so no field read out of them is the field it claims to be.
    // readelf -h reports exactly 64 and 56 on all of /usr/bin/ls, /usr/bin/bash,
    // libQt6Gui, libstdc++ and libLLVM, and no linker emits anything else, so a
    // short stride means the table is fiction and the table is dropped. That is
    // deliberately not an out.error: the ELF header, the notes and the string
    // scan all still hold, a parse that reports what it does know is worth more
    // than a bare error line, and both tables are optional in a valid ELF
    // anyway -- an ET_REL object carries no program headers and e_shoff 0 means
    // no sections -- so every reader downstream already copes with an empty one.
    const bool shdrStrideValid = (eShentsize >= shdrSize);
    const bool phdrStrideValid = (ePhentsize >= phdrSize);

    uint64_t shdrsThatFit = 0;
    if (shdrStrideValid && eShoff != 0 && size >= shdrSize && eShoff <= size - shdrSize)
        shdrsThatFit = (size - shdrSize - eShoff) / eShentsize + 1;

    auto readShdr = [&](uint64_t index, RawShdr *sh) {
        if (index >= shdrsThatFit)
            return false;
        const uint64_t off = eShoff + index * eShentsize;
        if (!r.inRange(off, shdrSize))
            return false;
        if (is64) {
            r.u32(off, &sh->nameOff);
            r.u32(off + 4, &sh->type);
            r.u64(off + 8, &sh->flags);
            r.u64(off + 16, &sh->addr);
            r.u64(off + 24, &sh->offset);
            r.u64(off + 32, &sh->size);
            r.u32(off + 40, &sh->link);
            r.u32(off + 44, &sh->info);
            r.u64(off + 48, &sh->addralign);
            r.u64(off + 56, &sh->entsize);
        } else {
            uint32_t flags32 = 0, addr32 = 0, off32 = 0, sz32 = 0, al32 = 4, ent32 = 0;
            r.u32(off, &sh->nameOff);
            r.u32(off + 4, &sh->type);
            r.u32(off + 8, &flags32);
            r.u32(off + 12, &addr32);
            r.u32(off + 16, &off32);
            r.u32(off + 20, &sz32);
            r.u32(off + 24, &sh->link);
            r.u32(off + 28, &sh->info);
            r.u32(off + 32, &al32);
            r.u32(off + 36, &ent32);
            sh->flags = flags32;
            sh->addr = addr32;
            sh->offset = off32;
            sh->size = sz32;
            sh->addralign = al32;
            sh->entsize = ent32;
        }
        return true;
    };

    // Extended numbering parks the counts that outgrew the ELF header's 16-bit
    // fields in section header 0, which is otherwise all zeroes: sh_size holds
    // the real e_shnum, sh_link the real e_shstrndx and sh_info the real
    // e_phnum. Header 0 has to be read here, ahead of the program header loop,
    // because PN_XNUM is the case that moves the segment count into it.
    RawShdr shdr0;
    const bool haveShdr0 = readShdr(0, &shdr0);

    uint64_t phnum = (ePhnum == kPnXnum) ? (haveShdr0 ? shdr0.info : 0) : ePhnum;

    // Program Headers (Segments)
    const uint64_t maxPh = (phdrStrideValid && ePhoff != 0) ? std::min<uint64_t>(phnum, 512) : 0;
    for (uint64_t i = 0; i < maxPh; ++i) {
        const uint64_t off = ePhoff + i * ePhentsize;
        if (!r.inRange(off, phdrSize))
            break;
        uint32_t pType = 0, pFlags = 0;
        uint64_t pOffset = 0, pVaddr = 0, pFilesz = 0, pMemsz = 0, pAlign = 4;
        if (is64) {
            r.u32(off, &pType);
            r.u32(off + 4, &pFlags);
            r.u64(off + 8, &pOffset);
            r.u64(off + 16, &pVaddr);
            r.u64(off + 32, &pFilesz);
            r.u64(off + 40, &pMemsz);
            r.u64(off + 48, &pAlign);
        } else {
            uint32_t foff = 0, va = 0, fsz = 0, msz = 0, al = 4;
            r.u32(off, &pType);
            r.u32(off + 4, &foff);
            r.u32(off + 8, &va);
            r.u32(off + 16, &fsz);
            r.u32(off + 20, &msz);
            r.u32(off + 24, &pFlags);
            r.u32(off + 28, &al);
            pOffset = foff;
            pVaddr = va;
            pFilesz = fsz;
            pMemsz = msz;
            pAlign = al;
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

        // First PT_LOAD sets Image Base (0x0 for PIE executables).
        if (pType == 1 && !hasImageBase) {
            out.imageBase = pVaddr;
            hasImageBase = true;
        }
        if (pType == 2 && pFilesz > 0 && r.inRange(pOffset, pFilesz)) { // PT_DYNAMIC
            dynOffset = pOffset;
            dynSize = pFilesz;
        }
        if (pType == 3 && pFilesz > 0 && out.interpreter.isEmpty()) // PT_INTERP
            out.interpreter = r.cstring(pOffset, std::min<uint64_t>(pFilesz, 256));
        if (pType == 4 && pFilesz > 0) { // PT_NOTE
            const uint64_t noteAlign = (is64 && pAlign == 8) ? 8 : 4;
            parseElfNotesRegion(r, pOffset, pFilesz, noteAlign, is64, eMachine, &noteBudget,
                                out, hasIbt, hasShstk, hasBti, hasPac);
        }
        if (pType == 0x6474e551) { // PT_GNU_STACK; the kernel obeys the last one
            hasGnuStack = true;
            stackExecutable = seg.executable;
        }
        if (pType == 0x6474e552) // PT_GNU_RELRO
            hasGnuRelro = true;
        if (pType == 0x6474e553 && pFilesz > 0) // PT_GNU_PROPERTY
            parseElfNotesRegion(r, pOffset, pFilesz, is64 ? 8 : 4, is64, eMachine, &noteBudget,
                                out, hasIbt, hasShstk, hasBti, hasPac);
    }

    // Section Headers. A file with 65536 or more of them cannot say so in
    // e_shnum, so it stores 0 there and the real count in sh_size of section
    // header 0; ld -r and LTO links reach that. binview read the literal 0 and
    // showed an empty section table, which also emptied the symbol list, since
    // the symbol tables are found by walking the sections.
    uint64_t shnum = eShnum;
    if (eShnum == 0 && haveShdr0)
        shnum = shdr0.size;

    // The resolved count is as much the file's claim as e_shnum was, so it gets
    // the same 4096 cap, and on top of that only as many headers as fit between
    // e_shoff and the end of the file. The loop below already stops at the
    // first header that runs past EOF, so this second clamp is about what the
    // count is used for before that: sh_size is 64 bits wide, and a file that
    // claims 0xffffffffffffffff sections would otherwise hand that straight to
    // QVector::reserve.
    const uint64_t maxSh = std::min<uint64_t>(std::min<uint64_t>(shnum, 4096), shdrsThatFit);

    if (shnum > 4096 && maxSh == 4096) {
        out.findings.append({"info", QStringLiteral("Section table truncated"),
                             QStringLiteral("The file declares %1 sections; only the first 4096 are read.").arg(shnum)});
    }

    QVector<RawShdr> rawSections;
    rawSections.reserve(static_cast<qsizetype>(maxSh));
    for (uint64_t i = 0; i < maxSh; ++i) {
        RawShdr sh;
        if (!readShdr(i, &sh))
            break;
        rawSections.append(sh);
    }

    // SHN_XINDEX in e_shstrndx is the same escape as a zero e_shnum: the index
    // of the section name string table outgrew the header field and sits in
    // sh_link of section header 0. Read the target header directly with
    // readShdr so a .shstrtab past the 4096-section cap still resolves, and
    // ignore SHN_UNDEF (0), where sh_size holds the extended section count.
    uint64_t shstrIndex = eShstrndx;
    if (eShstrndx == kShnXindex)
        shstrIndex = haveShdr0 ? shdr0.link : kShnUndef;

    uint64_t shstrOffset = 0, shstrSize = 0;
    if (shstrIndex != kShnUndef && shstrIndex < shnum) {
        RawShdr shstrSec;
        if (readShdr(shstrIndex, &shstrSec) && shstrSec.type != 0 && shstrSec.type != 8) {
            shstrOffset = shstrSec.offset;
            shstrSize = shstrSec.size;
        }
    }

    bool hasSymtab = false;
    uint64_t dynstrOffset = 0, dynstrSize = 0;
    uint32_t dynLink = 0;
    for (int i = 0; i < rawSections.size(); ++i) {
        const auto &sh = rawSections[i];
        BinarySection sec;
        if (sh.type != 0 && shstrSize > 0)
            sec.name = readTableString(shstrOffset, shstrSize, sh.nameOff);
        if (sec.name.isEmpty())
            sec.name = (i == 0) ? "(null)" : QString(".sec_%1").arg(i);
        sec.type = elfShTypeName(sh.type, eMachine);
        sec.virtualAddress = sh.addr;
        sec.fileOffset = sh.offset;
        if (sh.type == 0) {
            // SHT_NULL carries no section data; in header 0 sh_size is the
            // extended section count rather than a byte length.
            sec.virtualSize = 0;
            sec.fileSize = 0;
        } else {
            sec.virtualSize = sh.size;
            sec.fileSize = (sh.type == 8) ? 0 : sh.size;
            sec.readable = (sh.flags & 0x2) != 0 || sec.fileSize > 0;
            sec.writable = (sh.flags & 0x1) != 0;
            sec.executable = (sh.flags & 0x4) != 0;
            if (sec.fileSize > 0 && r.inRange(sec.fileOffset, sec.fileSize))
                sec.entropy = budgetedSectionEntropy(data, sec.fileOffset, sec.fileSize, &entropyBudget);
        }

        if (sh.type == 2)
            hasSymtab = true;
        if (sh.type == 6) {
            if (dynSize == 0 && sh.size > 0 && r.inRange(sh.offset, sh.size)) {
                dynOffset = sh.offset;
                dynSize = sh.size;
            }
            if (dynLink == 0 && sh.link != kShnUndef)
                dynLink = sh.link;
        }
        if (sec.name == ".dynstr" && sh.type != 0 && sh.type != 8 && dynstrSize == 0) {
            dynstrOffset = sh.offset;
            dynstrSize = sh.size;
        }
        if (sh.type == 7 && sec.fileSize > 0) { // SHT_NOTE fallback if PT_NOTE omitted
            const uint64_t noteAlign = (is64 && sh.addralign == 8) ? 8 : 4;
            parseElfNotesRegion(r, sec.fileOffset, sec.fileSize, noteAlign, is64, eMachine, &noteBudget,
                                out, hasIbt, hasShstk, hasBti, hasPac);
        }
        out.sections.append(sec);
    }

    if (dynLink != kShnUndef && dynLink < shnum) {
        RawShdr dynstrSec;
        if (readShdr(dynLink, &dynstrSec) && dynstrSec.type != 0 && dynstrSec.type != 8
            && dynstrSec.offset < r.size() && dynstrSec.size > 0) {
            dynstrOffset = dynstrSec.offset;
            dynstrSize = dynstrSec.size;
        }
    }

    // Parse DT_* dynamic entries.
    bool bindNow = false;
    bool df1Pie = false;
    bool hasSoname = false;
    bool hasTextRel = false;
    QString rpath, runpath;
    // DT_NEEDED can repeat up to the 4096-entry cap, and QStringList::contains
    // compares every string it already holds, so the dedup was itself O(n^2).
    QSet<QString> seenLibraries;
    QHash<uint64_t, uint64_t> dynValues;

    // Finds the file bytes behind an address the way the loader would, through
    // PT_LOAD. availOut is what is left of that segment in the file.
    auto locateAddress = [&](uint64_t va, uint64_t *offsetOut, uint64_t *availOut) {
        for (const auto &seg : out.segments) {
            if (seg.type != QLatin1String("PT_LOAD") || va < seg.virtualAddress)
                continue;
            const uint64_t delta = va - seg.virtualAddress;
            if (delta >= seg.fileSize || seg.fileOffset > r.size() || delta >= r.size() - seg.fileOffset)
                continue;
            *offsetOut = seg.fileOffset + delta;
            *availOut = std::min<uint64_t>(seg.fileSize - delta, r.size() - *offsetOut);
            return true;
        }
        return false;
    };
    // The same for a table whose address and byte size are two dynamic entries.
    auto locateDynamicTable = [&](uint64_t addrTag, uint64_t sizeTag, uint64_t *offsetOut, uint64_t *sizeOut) {
        const auto addr = dynValues.constFind(addrTag);
        const uint64_t declared = dynValues.value(sizeTag, 0);
        uint64_t offset = 0, avail = 0;
        if (addr == dynValues.constEnd() || declared == 0 || !locateAddress(*addr, &offset, &avail))
            return false;
        *offsetOut = offset;
        *sizeOut = std::min(declared, avail);
        return true;
    };

    if (dynSize > 0 && r.inRange(dynOffset, dynSize)) {
        const uint64_t entrySize = is64 ? 16 : 8;
        const uint64_t count = std::min<uint64_t>(dynSize / entrySize, 4096);
        auto readDyn = [&](uint64_t idx, uint64_t *tagOut, uint64_t *valOut) {
            const uint64_t off = dynOffset + idx * entrySize;
            if (is64) {
                r.u64(off, tagOut);
                r.u64(off + 8, valOut);
            } else {
                uint32_t t32 = 0, v32 = 0;
                r.u32(off, &t32);
                r.u32(off + 4, &v32);
                *tagOut = t32;
                *valOut = v32;
            }
        };

        for (uint64_t i = 0; i < count; ++i) {
            uint64_t tag = 0, val = 0;
            readDyn(i, &tag, &val);
            if (tag == 0)
                break;
            dynValues.insert(tag, val); // as in ld.so, the last one counts
        }

        // Section headers are optional for linked ELF images: fall back to
        // DT_STRTAB + DT_STRSZ when no .dynstr section header was resolved.
        if (dynstrSize == 0 || dynstrOffset >= r.size())
            locateDynamicTable(kDtStrtab, kDtStrsz, &dynstrOffset, &dynstrSize);

        for (uint64_t i = 0; i < count; ++i) {
            uint64_t tag = 0, val = 0;
            readDyn(i, &tag, &val);
            if (tag == 0)
                break;
            if (tag == 1 && dynstrSize > 0) {
                const QString lib = readTableString(dynstrOffset, dynstrSize, val);
                if (!lib.isEmpty() && !seenLibraries.contains(lib)) {
                    seenLibraries.insert(lib);
                    out.neededLibraries.append(lib);
                }
            } else if (tag == 14) {
                hasSoname = true;
            } else if (tag == 15 && dynstrSize > 0) {
                const QString p = readTableString(dynstrOffset, dynstrSize, val);
                if (!p.isEmpty())
                    rpath = p;
            } else if (tag == 22) {
                hasTextRel = true;
            } else if (tag == 29 && dynstrSize > 0) {
                const QString p = readTableString(dynstrOffset, dynstrSize, val);
                if (!p.isEmpty())
                    runpath = p;
            } else if (tag == 24) {
                bindNow = true;
            } else if (tag == 30) {
                if (val & 0x4) hasTextRel = true;
                if (val & 0x8) bindNow = true;
            } else if (tag == 0x6ffffffb) {
                if (val & 0x1) bindNow = true;
                if (val & 0x08000000) df1Pie = true;
            }
        }
    }

    // Parse .dynsym and .symtab symbols (with native C++ demangling).
    bool hasCanary = false;
    bool hasFortify = false;
    bool sawSymbolTable = false;
    QHash<QString, int> seenSymbols;
    // Relocations name a dynamic symbol by its index in the table.
    QHash<uint64_t, int> dynamicSymbolAt;
    uint64_t symbolBudget = kMaxSymbolsPerFile;
    uint64_t nameByteBudget = kMaxSymbolNameBytes;
    uint64_t demangledByteBudget = kMaxSymbolNameBytes;

    // A symbol whose st_shndx reads SHN_XINDEX keeps its real section index in
    // a parallel SHT_SYMTAB_SHNDX table: one 32-bit index per symbol, in the
    // section whose sh_link names the symbol table it belongs to. Mapping
    // sh_link once beats scanning the section list again per symbol table,
    // which at the 4096-section cap is 16.7M comparisons in the worst case.
    QHash<uint32_t, int> shndxTableFor;
    for (int i = 0; i < rawSections.size(); ++i) {
        if (rawSections[i].type == kShtSymtabShndx)
            shndxTableFor.insert(rawSections[i].link, i);
    }

    struct SymbolTable {
        uint64_t offset = 0, count = 0, entSize = 0;
        uint64_t strOffset = 0, strSize = 0;
        uint64_t shndxOffset = 0, shndxCount = 0;
        bool isDyn = false;
    };
    auto readSymbols = [&](const SymbolTable &table) {
        const uint64_t count = std::min(table.count, symbolBudget);
        symbolBudget -= count;
        if (count > 0)
            sawSymbolTable = true;
        for (uint64_t i = 0; i < count; ++i) {
            const uint64_t off = table.offset + i * table.entSize;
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

            if (stName == 0)
                continue;
            QString rawName = readTableString(table.strOffset, table.strSize, stName);
            // GNU ld writes puts@GLIBC_2.2.5 into .symtab where .dynsym has a
            // plain puts. Left on, the version hides duplicates and stops the
            // demangler. A leading '?' is an MSVC name, whose '@' is its own.
            if (!table.isDyn && !rawName.startsWith(QChar('?'))) {
                const qsizetype at = rawName.indexOf(QChar('@'));
                if (at > 0)
                    rawName.truncate(at);
            }
            if (rawName.isEmpty())
                continue;
            // Names are kept twice over, in the symbol and in the dedup key, so
            // the count cap alone is not enough: 250000 names of 4 KiB each
            // would still be a gigabyte.
            const uint64_t nameCost = static_cast<uint64_t>(rawName.size());
            if (nameCost > nameByteBudget)
                break;
            nameByteBudget -= nameCost;

            uint32_t secIndex = stShndx;
            bool secIndexKnown = true;
            if (stShndx == kShnXindex) {
                uint32_t extended = 0;
                if (i < table.shndxCount && r.u32(table.shndxOffset + i * 4, &extended))
                    secIndex = extended;
                else
                    secIndexKnown = false;
            }

            const bool isUndef = secIndexKnown && secIndex == kShnUndef;
            if (rawName == "__stack_chk_fail" || rawName == "__stack_chk_guard"
                || rawName == "__stack_chk_fail_local")
                hasCanary = true;
            if (table.isDyn && isUndef && rawName.size() > 6
                && rawName.startsWith(QLatin1String("__")) && rawName.endsWith(QLatin1String("_chk")))
                hasFortify = true;

            BinarySymbol sym;
            sym.rawName = rawName;
            sym.type = elfSymType(stInfo);
            sym.binding = elfSymBinding(stInfo);
            sym.address = stValue;
            sym.size = stSize;

            if (isUndef) {
                sym.kind = "Import";
                sym.section = "UND";
            } else {
                sym.kind = (table.isDyn && (sym.binding == "GLOBAL" || sym.binding == "WEAK" || sym.binding == "UNIQUE")) ? "Export" : "Symbol";
                if (!secIndexKnown) {
                    // The file set the escape marker and then left out the
                    // SHT_SYMTAB_SHNDX table that holds the real index, so the
                    // section is not merely large, it is unknowable. Printing
                    // the marker as an index, which is what the old raw-hex
                    // branch did, names a section that cannot exist.
                    sym.section = "UNKNOWN";
                } else if (stShndx == kShnAbs) {
                    // Tested on st_shndx and not on secIndex: an index that came
                    // out of SHT_SYMTAB_SHNDX is a plain section number, and
                    // section 0xfff1 of a huge object is not SHN_ABS.
                    // SHN_ABS is an absolute value no relocation moves and
                    // SHN_COMMON an unplaced tentative definition; readelf
                    // prints them as ABS and COM. Both arrive as reserved
                    // indexes, so the raw-hex branch caught them and printed
                    // "0xfff1" in the section column: libstdc++.so.6 alone has
                    // 56 of them, one per GLIBCXX_* version definition.
                    sym.section = "ABS";
                } else if (stShndx == kShnCommon) {
                    sym.section = "COMMON";
                } else if (secIndex < static_cast<uint32_t>(out.sections.size())) {
                    sym.section = out.sections[static_cast<qsizetype>(secIndex)].name;
                } else {
                    sym.section = QString("0x%1").arg(secIndex, 0, 16);
                }
            }

            const QString dedupKey = sym.kind + ":" + sym.rawName + ":" + QString::number(sym.address);
            const auto known = seenSymbols.constFind(dedupKey);
            if (table.isDyn)
                dynamicSymbolAt.insert(i, known != seenSymbols.constEnd() ? *known : static_cast<int>(out.symbols.size()));
            if (known == seenSymbols.constEnd()) {
                seenSymbols.insert(dedupKey, static_cast<int>(out.symbols.size()));
                sym.name = demangleWithin(rawName, &demangledByteBudget);
                out.symbols.append(sym);
            }
        }
    };

    bool sawDynsym = false;
    for (int sIdx = 0; sIdx < rawSections.size(); ++sIdx) {
        if (symbolBudget == 0 || nameByteBudget == 0)
            break;
        const auto &sh = rawSections[sIdx];
        if (sh.type != 2 && sh.type != 11)
            continue;
        if (sh.link == kShnUndef || sh.link >= shnum)
            continue;
        RawShdr strSec;
        if (!readShdr(sh.link, &strSec) || strSec.type == 0 || strSec.type == 8)
            continue;
        const uint64_t entSize = sh.entsize > 0 ? sh.entsize : (is64 ? 24 : 16);
        if (entSize < (is64 ? 24 : 16) || !r.inRange(sh.offset, sh.size))
            continue;
        SymbolTable table;
        table.offset = sh.offset;
        table.count = sh.size / entSize;
        table.entSize = entSize;
        table.strOffset = strSec.offset;
        table.strSize = strSec.size;
        table.isDyn = (sh.type == 11);
        if (table.isDyn && table.count > 0)
            sawDynsym = true;

        const auto shndxIt = shndxTableFor.constFind(static_cast<uint32_t>(sIdx));
        if (shndxIt != shndxTableFor.constEnd()) {
            const auto &shndxSec = rawSections[*shndxIt];
            if (r.inRange(shndxSec.offset, shndxSec.size)) {
                table.shndxOffset = shndxSec.offset;
                table.shndxCount = shndxSec.size / 4;
            }
        }

        readSymbols(table);
    }

    // The loader never looks at section headers, so sstrip and most packers
    // drop them. The dynamic symbols are still there, behind DT_SYMTAB.
    if (!sawDynsym && dynValues.contains(kDtSymtab)) {
        SymbolTable table;
        table.isDyn = true;
        table.entSize = is64 ? 24 : 16; // ld.so ignores DT_SYMENT as well
        uint64_t symAvail = 0;
        if (locateAddress(dynValues.value(kDtSymtab), &table.offset, &symAvail)
            && locateDynamicTable(kDtStrtab, kDtStrsz, &table.strOffset, &table.strSize)) {
            const uint64_t fits = symAvail / table.entSize;
            table.count = std::min(countDynamicSymbols(r, is64, eMachine, dynValues, fits, locateAddress), fits);
            // Entry 0 is always the null symbol: alone it proves nothing.
            if (table.count > 1)
                readSymbols(table);
        }
    }

    out.gotBase = dynValues.value(kDtPltgot, 0);
    if (!dynamicSymbolAt.isEmpty())
        resolveGotAndPlt(r, is64, isLe, eMachine, dynValues, dynamicSymbolAt, locateAddress, out);

    if (eType == 1)
        out.fileType = "Relocatable Object";
    else if (eType == 2)
        out.fileType = "Executable (No-PIE)";
    else if (eType == 3)
        // libc.so.6 is runnable and so has an interpreter, but its DT_SONAME
        // makes it a library. PIEs older than DF_1_PIE have only the former.
        out.fileType = (df1Pie || (!out.interpreter.isEmpty() && !hasSoname)) ? "PIE Executable" : "Shared Object (.so)";
    else if (eType == 4)
        out.fileType = "Core Dump";
    else
        out.fileType = QString("ELF Type %1").arg(eType);

    out.stripped = !hasSymtab;

    if (eType == 2 || eType == 3) {
        const bool isPie = (eType == 3);
        out.mitigations.append({
            "PIE",
            isPie ? "Enabled" : "Disabled",
            isPie ? "good" : "bad",
            isPie ? "ET_DYN allows kernel ASLR randomization of binary base address."
                  : "Fixed load address (ET_EXEC); compile with -fPIE -pie."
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
                : (hasGnuRelro ? "PT_GNU_RELRO present, but lazy binding leaves .got.plt writable (-Wl,-z,relro,-z,now)."
                               : "No PT_GNU_RELRO segment; relocation tables remain writable.")
        });
    } else {
        const QString naDetail = (eType == 1)
            ? QStringLiteral("Not applicable to relocatable object files (ET_REL); decided at link time.")
            : QStringLiteral("Not applicable to %1.").arg(out.fileType);
        out.mitigations.append({"PIE", "N/A", "info", naDetail});
        out.mitigations.append({"NX", "N/A", "info", naDetail});
        out.mitigations.append({"RELRO", "N/A", "info", naDetail});
    }

    out.mitigations.append({
        "Stack Canary",
        hasCanary ? "Enabled" : (sawSymbolTable ? "Not Found" : "Unknown"),
        hasCanary ? "good" : (sawSymbolTable ? "warn" : "info"),
        hasCanary ? "Imports __stack_chk_fail / __stack_chk_guard."
                  : (sawSymbolTable ? "No stack smash protector symbols detected (-fstack-protector-strong)."
                                    : "No symbol table could be read, so its use cannot be determined.")
    });

    out.mitigations.append({
        "FORTIFY",
        hasFortify ? "Enabled" : (sawSymbolTable ? "Not Found" : "Unknown"),
        hasFortify ? "good" : "info",
        hasFortify ? "Fortified *_chk libc wrappers imported."
                   : (sawSymbolTable ? "No fortified *_chk wrappers detected (-D_FORTIFY_SOURCE=3)."
                                     : "No symbol table could be read, so its use cannot be determined.")
    });

    if (eMachine == 62 || eMachine == 3) {
        out.mitigations.append({
            "CET: IBT",
            hasIbt ? "Enabled" : "Disabled",
            hasIbt ? "good" : "warn",
            hasIbt ? "Intel CET Indirect Branch Tracking (GNU_PROPERTY_X86_FEATURE_1_IBT)."
                   : "Missing IBT property; compile with -fcf-protection=full."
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

    if (!rpath.isEmpty()) {
        out.mitigations.append({
            "RPATH",
            "Set",
            "warn",
            rpath
        });
    }
    if (!runpath.isEmpty()) {
        out.mitigations.append({
            "RUNPATH",
            "Set",
            "warn",
            runpath
        });
    }
}

bool peRvaToOffset(uint64_t rva, const QVector<BinarySection> &sections, uint64_t imageBase, uint64_t *offsetOut) {
    if (rva == 0)
        return false;
    for (const auto &sec : sections) {
        const uint64_t secRva = sec.virtualAddress - imageBase;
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

// What is left of the per-file limits on symbols.
struct SymbolBudget {
    uint64_t symbols = kMaxSymbolsPerFile;
    uint64_t nameBytes = kMaxSymbolNameBytes;
    uint64_t demangledBytes = kMaxSymbolNameBytes;

    bool take(uint64_t cost) {
        if (symbols == 0 || cost > nameBytes)
            return false;
        --symbols;
        nameBytes -= cost;
        return true;
    }
};

// The COFF symbol table. MSVC keeps names in a separate PDB, but MinGW and Go
// leave them here until the file is stripped.
void parseCoffSymbols(const ByteReader &r, uint32_t tableOffset, uint32_t declared, bool is32BitX86,
                      SymbolBudget &budget, ParsedBinary &out) {
    constexpr uint64_t kEntrySize = 18;
    if (tableOffset == 0 || tableOffset >= r.size())
        return;
    const uint64_t count = std::min<uint64_t>(declared, (r.size() - tableOffset) / kEntrySize);
    const uint64_t strings = tableOffset + static_cast<uint64_t>(declared) * kEntrySize;

    QSet<uint64_t> exported;
    for (const auto &sym : out.symbols)
        if (sym.kind == QLatin1String("Export") && sym.address != 0)
            exported.insert(sym.address);

    uint8_t auxiliary = 0;
    for (uint64_t i = 0; i < count; i += 1 + static_cast<uint64_t>(auxiliary)) {
        const uint64_t off = tableOffset + i * kEntrySize;
        uint32_t zeroes = 0, nameOffset = 0, value = 0;
        uint16_t section = 0;
        uint8_t storage = 0;
        r.u32(off, &zeroes);
        r.u32(off + 4, &nameOffset);
        r.u32(off + 8, &value);
        r.u16(off + 12, &section);
        r.u8(off + 16, &storage);
        r.u8(off + 17, &auxiliary);
        // Externals and statics that live in a section. The rest are file names,
        // absolute values and records for the debugger.
        if ((storage != 2 && storage != 3) || section == 0 || section > out.sections.size())
            continue;
        const QString rawName = zeroes == 0
            ? (nameOffset >= 4 ? r.cstring(strings + nameOffset, kMaxNameLength) : QString())
            : r.cstring(off, 8);
        // ".text" and the like name sections; __imp_ names are the imports again.
        if (rawName.isEmpty() || rawName.startsWith(QChar('.')) || rawName.startsWith(QLatin1String("__imp_")))
            continue;
        const BinarySection &sec = out.sections[section - 1];
        BinarySymbol sym;
        sym.address = sec.virtualAddress + value;
        if (exported.contains(sym.address))
            continue;
        if (!budget.take(static_cast<uint64_t>(rawName.size())))
            return;
        // 32-bit Windows puts an underscore in front of C names, like Mach-O.
        const QString plainName = is32BitX86 ? withoutMachOUnderscore(rawName) : rawName;
        sym.rawName = rawName;
        sym.name = demangleWithin(plainName, &budget.demangledBytes);
        if (sym.name == plainName)
            sym.name = rawName;
        sym.kind = "Symbol";
        sym.binding = storage == 2 ? "GLOBAL" : "LOCAL";
        sym.type = sec.executable ? "FUNC" : "OBJECT";
        sym.section = sec.name;
        out.symbols.append(sym);
    }
}

// The exception directory lists the extent of nearly every function in 64-bit
// code, names or no names: the system needs it to unwind the stack. Functions
// that no symbol names are listed as sub_<address>.
void parsePeFunctionTable(const ByteReader &r, uint16_t machine, uint32_t tableRva, uint32_t tableSize,
                          uint64_t imageBase, SymbolBudget &budget, ParsedBinary &out) {
    const bool arm64 = machine == 0xaa64;
    if (machine != 0x8664 && !arm64)
        return;
    uint64_t table = 0;
    if (!peRvaToOffset(tableRva, out.sections, imageBase, &table) || table >= r.size())
        return;
    const uint64_t entrySize = arm64 ? 8 : 12;
    const uint64_t count = std::min<uint64_t>(std::min<uint64_t>(tableSize, r.size() - table) / entrySize,
                                              kMaxSymbolsPerFile);

    QHash<uint64_t, uint64_t> sizes;
    QVector<uint64_t> order;
    for (uint64_t i = 0; i < count; ++i) {
        const uint64_t off = table + i * entrySize;
        uint32_t begin = 0, second = 0;
        r.u32(off, &begin);
        r.u32(off + 4, &second);
        uint64_t length = 0, unwind = 0;
        if (arm64) {
            // Either packed into the entry or the first word of the unwind record,
            // both counted in instructions.
            uint32_t header = 0;
            if ((second & 3) == 1)
                length = static_cast<uint64_t>((second >> 2) & 0x7ff) * 4;
            else if ((second & 3) == 0 && peRvaToOffset(second, out.sections, imageBase, &unwind) && r.u32(unwind, &header))
                length = static_cast<uint64_t>(header & 0x3ffff) * 4;
        } else {
            uint32_t unwindRva = 0;
            uint8_t flags = 0;
            r.u32(off + 8, &unwindRva);
            if (second > begin)
                length = second - begin;
            // UNW_FLAG_CHAININFO: a piece of a function that starts elsewhere.
            if (peRvaToOffset(unwindRva, out.sections, imageBase, &unwind) && r.u8(unwind, &flags) && ((flags >> 3) & 4))
                continue;
        }
        if (begin == 0 || length == 0 || sizes.contains(imageBase + begin))
            continue;
        sizes.insert(imageBase + begin, length);
        order.append(imageBase + begin);
    }

    QSet<uint64_t> named;
    for (auto &sym : out.symbols) {
        if (sym.kind == QLatin1String("Import") || sym.address == 0)
            continue;
        named.insert(sym.address);
        if (sym.size == 0 && sym.type != QLatin1String("OBJECT"))
            sym.size = sizes.value(sym.address, 0);
    }

    // Looked up per function, so walking 512 sections each time would add up.
    QVector<const BinarySection *> code;
    for (const auto &sec : out.sections)
        if (sec.executable)
            code.append(&sec);
    std::sort(code.begin(), code.end(), [](const BinarySection *a, const BinarySection *b) {
        return a->virtualAddress < b->virtualAddress;
    });
    for (uint64_t address : order) {
        if (named.contains(address))
            continue;
        const auto next = std::upper_bound(code.cbegin(), code.cend(), address, [](uint64_t va, const BinarySection *s) {
            return va < s->virtualAddress;
        });
        if (next == code.cbegin() || address - (*(next - 1))->virtualAddress >= (*(next - 1))->fileSize)
            continue;
        BinarySymbol sym;
        sym.rawName = QStringLiteral("sub_%1").arg(address, 0, 16);
        if (!budget.take(static_cast<uint64_t>(sym.rawName.size())))
            return;
        sym.name = sym.rawName;
        sym.kind = "Symbol";
        sym.type = "FUNC";
        sym.section = (*(next - 1))->name;
        sym.address = address;
        sym.size = sizes.value(address);
        sym.unnamed = true;
        out.symbols.append(sym);
    }
}

// Import thunks: "jmp [IAT slot]" stubs that calls go through when the compiler
// did not know a function came from a DLL.
void findPeThunks(const ByteReader &r, uint16_t machine, ParsedBinary &out) {
    const uint16_t elfMachine = machine == 0x8664 ? 62 : (machine == 0x014c ? 3 : (machine == 0xaa64 ? 183 : 0));
    QHash<uint64_t, int> gotSlots;
    for (int i = 0; i < out.symbols.size(); ++i)
        if (out.symbols[i].kind == QLatin1String("Import") && out.symbols[i].address != 0)
            gotSlots.insert(out.symbols[i].address, i);
    if (elfMachine == 0 || gotSlots.isEmpty())
        return;

    // A function can also end in such a jump. Only an address that something
    // calls is a stub.
    uint64_t scanned = 0;
    QVector<const BinarySection *> code;
    for (const auto &sec : out.sections) {
        if (!sec.executable || sec.fileSize == 0 || !r.inRange(sec.fileOffset, sec.fileSize)
            || sec.fileSize > r.size() - scanned)
            continue;
        scanned += sec.fileSize;
        code.append(&sec);
    }
    QHash<uint64_t, uint64_t> stubs; // start -> slot
    for (const BinarySection *sec : code)
        findImportJumps(r, sec->fileOffset, sec->fileSize, sec->virtualAddress, elfMachine, 0,
                        [&](uint64_t slot, uint64_t start) {
                            if (gotSlots.contains(slot))
                                stubs.insert(start, slot);
                        });
    if (stubs.isEmpty())
        return;
    for (const BinarySection *sec : code) {
        const uint64_t step = machine == 0xaa64 ? 4 : 1;
        for (uint64_t i = 0; i + 5 <= sec->fileSize || (step == 4 && i + 4 <= sec->fileSize); i += step) {
            const uint64_t off = sec->fileOffset + i;
            uint32_t word = 0;
            uint64_t target = 0;
            if (step == 4) {
                r.u32(off, &word);
                if ((word & 0xfc000000u) != 0x94000000u) // bl
                    continue;
                const uint64_t words = ((word & 0x3ffffffu) ^ 0x2000000u) - 0x2000000ULL;
                target = sec->virtualAddress + i + words * 4;
            } else {
                if (r.raw()[off] != 0xe8) // call rel32
                    continue;
                r.u32(off + 1, &word);
                target = sec->virtualAddress + i + 5 + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(word)));
            }
            const auto stub = stubs.constFind(target);
            if (stub == stubs.constEnd())
                continue;
            BinarySymbol &sym = out.symbols[gotSlots.value(*stub)];
            if (sym.pltAddress == 0)
                sym.pltAddress = target;
        }
    }
}

void parsePe(const uint8_t *data, size_t size, ParsedBinary &out) {
    ByteReader r(data, size, true);
    uint64_t entropyBudget = kEntropyBudgetBytes;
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
    uint32_t timeDateStamp = 0;
    const uint64_t coffOff = static_cast<uint64_t>(peOff) + 4;
    r.u16(coffOff, &machine);
    r.u16(coffOff + 2, &numSections);
    r.u32(coffOff + 4, &timeDateStamp);
    r.u16(coffOff + 16, &optSize);
    r.u16(coffOff + 18, &characteristics);

    if (timeDateStamp > 0) {
        out.compileTime = QDateTime::fromSecsSinceEpoch(timeDateStamp, QTimeZone::utc())
                              .toString("yyyy-MM-dd HH:mm:ss 'UTC'");
    }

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

    const uint64_t minOptSize = is64 ? 112 : 96;
    if (optSize < minOptSize || !r.inRange(optOff, optSize)) {
        out.error = "Truncated PE optional header";
        return;
    }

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
    out.entryPoint = entryRva != 0 ? (imageBase + entryRva) : 0;
    out.subsystem = peSubsystemName(subsystem);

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
            sec.entropy = budgetedSectionEntropy(data, sec.fileOffset, sec.fileSize, &entropyBudget);
        out.sections.append(sec);
    }

    const uint64_t maxDirs = std::min<uint64_t>(numDataDirs, (optSize - minOptSize) / 8);
    auto readDataDir = [&](uint32_t index, uint32_t *rvaOut, uint32_t *szOut) -> bool {
        if (index >= maxDirs) return false;
        const uint64_t off = dataDirOff + static_cast<uint64_t>(index) * 8;
        return r.u32(off, rvaOut) && r.u32(off + 4, szOut) && *rvaOut != 0 && *szOut != 0;
    };

    // Import Directory Table (Directory 1) + imphash collection.
    SymbolBudget budget;
    QCryptographicHash impHash(QCryptographicHash::Md5);
    bool hasImpHashEntry = false;
    bool importsTruncated = false;
    // Set when a per-DLL or descriptor cap cut the list short. Unlike
    // importsTruncated it does not stop the walk, so later DLLs still show.
    bool importsCapped = false;
    QSet<QString> seenLibraries;
    uint32_t impRva = 0, impSize = 0;
    if (readDataDir(1, &impRva, &impSize)) {
        uint64_t impOff = 0;
        if (peRvaToOffset(impRva, out.sections, imageBase, &impOff)) {
            for (int d = 0; d <= 512 && !importsTruncated; ++d) {
                const uint64_t descOff = impOff + static_cast<uint64_t>(d) * 20;
                uint32_t origFirstThunk = 0, nameRva = 0, firstThunk = 0;
                if (!r.u32(descOff, &origFirstThunk) || !r.u32(descOff + 12, &nameRva) || !r.u32(descOff + 16, &firstThunk))
                    break;
                if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                    break;
                if (d == 512) {
                    importsCapped = true;
                    break;
                }
                uint64_t dllNameOff = 0;
                if (!peRvaToOffset(nameRva, out.sections, imageBase, &dllNameOff))
                    continue;
                const QString dllName = r.cstring(dllNameOff, 256);
                if (dllName.isEmpty())
                    continue;
                if (!seenLibraries.contains(dllName)) {
                    seenLibraries.insert(dllName);
                    out.neededLibraries.append(dllName);
                }

                const QString dllLower = dllName.toLower();
                QString dllBase = dllLower;
                for (const char *ext : {".dll", ".ocx", ".sys"}) {
                    if (dllBase.endsWith(QLatin1String(ext))) {
                        dllBase.chop(4);
                        break;
                    }
                }

                const uint32_t thunkRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
                uint64_t thunkOff = 0;
                if (!peRvaToOffset(thunkRva, out.sections, imageBase, &thunkOff))
                    continue;

                const uint64_t step = is64 ? 8 : 4;
                for (int t = 0; t <= 4096; ++t) {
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
                    if (t == 4096) {
                        importsCapped = true;
                        break;
                    }

                    BinarySymbol sym;
                    sym.kind = "Import";
                    sym.library = dllName;
                    sym.address = firstThunk != 0 ? (imageBase + firstThunk + static_cast<uint64_t>(t) * step) : 0;
                    const bool byOrdinal = is64 ? ((val & (1ULL << 63)) != 0) : ((val & (1ULL << 31)) != 0);
                    if (byOrdinal) {
                        sym.type = "ORDINAL";
                        const uint16_t ordinal = static_cast<uint16_t>(val & 0xffff);
                        const QLatin1String known = knownOrdinalName(dllLower, ordinal);
                        if (known.isEmpty()) {
                            sym.rawName = QString("ord%1").arg(ordinal);
                            sym.name = QString("Ordinal #%1").arg(ordinal);
                        } else {
                            sym.rawName = known;
                            sym.name = QString("%1 (#%2)").arg(known).arg(ordinal);
                        }
                    } else {
                        uint64_t hintNameOff = 0;
                        if (peRvaToOffset(val & 0x7fffffffULL, out.sections, imageBase, &hintNameOff))
                            sym.rawName = r.cstring(hintNameOff + 2, 256);
                        sym.name = demangleWithin(sym.rawName, &budget.demangledBytes);
                        sym.type = "FUNC";
                    }
                    if (!sym.rawName.isEmpty()) {
                        const uint64_t nameCost = static_cast<uint64_t>(sym.rawName.size())
                                                + static_cast<uint64_t>(sym.name.size())
                                                + static_cast<uint64_t>(dllName.size());
                        if (!budget.take(nameCost)) {
                            importsTruncated = true;
                            break;
                        }
                        if (hasImpHashEntry)
                            impHash.addData(QByteArrayView(",", 1));
                        const QByteArray part = (dllBase + QLatin1Char('.') + sym.rawName.toLower()).toUtf8();
                        impHash.addData(QByteArrayView(part.constData(), part.size()));
                        hasImpHashEntry = true;
                        out.symbols.append(sym);
                    }
                }
            }
        }
    }
    // A hash over part of the imports looks valid and matches nothing.
    if (importsTruncated || importsCapped) {
        out.findings.append({"info", QStringLiteral("Import list truncated"),
                             QStringLiteral("The file has more imports than are read; the list is partial and no imphash is given.")});
    } else if (hasImpHashEntry) {
        out.imphash = QString::fromLatin1(impHash.result().toHex());
    }

    // Export Directory Table (Directory 0)
    uint32_t expRva = 0, expSize = 0;
    if (readDataDir(0, &expRva, &expSize)) {
        uint64_t expOff = 0;
        if (peRvaToOffset(expRva, out.sections, imageBase, &expOff)) {
            uint32_t ordinalBase = 0, numFuncs = 0, numNames = 0, funcsRva = 0, namesRva = 0, ordsRva = 0;
            uint64_t funcsOff = 0;
            if (r.u32(expOff + 16, &ordinalBase) && r.u32(expOff + 20, &numFuncs) && r.u32(expOff + 24, &numNames)
                && r.u32(expOff + 28, &funcsRva) && r.u32(expOff + 32, &namesRva) && r.u32(expOff + 36, &ordsRva)
                && peRvaToOffset(funcsRva, out.sections, imageBase, &funcsOff)) {
                // Name ordinals are 16 bits wide, so a larger table is only a claim.
                constexpr uint32_t kMaxExports = 65536;
                bool exportsTruncated = false;
                QSet<uint32_t> named;

                // Returns false once a budget is spent.
                auto addExport = [&](uint32_t index, const QString &rawName) -> bool {
                    uint32_t fnRva = 0;
                    if (index < numFuncs)
                        r.u32(funcsOff + static_cast<uint64_t>(index) * 4, &fnRva);
                    if (rawName.isEmpty() && fnRva == 0)
                        return true; // a gap in the ordinal range
                    const bool isForwarder = fnRva >= expRva && fnRva < static_cast<uint64_t>(expRva) + expSize;
                    BinarySymbol sym;
                    sym.kind = "Export";
                    sym.type = isForwarder ? "FORWARD" : (rawName.isEmpty() ? "ORDINAL" : "FUNC");
                    if (rawName.isEmpty()) {
                        const uint64_t ordinal = static_cast<uint64_t>(ordinalBase) + index;
                        sym.rawName = QString("ord%1").arg(ordinal);
                        sym.name = QString("Ordinal #%1").arg(ordinal);
                    } else {
                        sym.rawName = rawName;
                        sym.name = demangleWithin(rawName, &budget.demangledBytes);
                    }
                    sym.address = (fnRva != 0 && !isForwarder) ? (imageBase + fnRva) : 0;
                    const uint64_t nameCost = static_cast<uint64_t>(sym.rawName.size())
                                            + static_cast<uint64_t>(sym.name.size());
                    if (!budget.take(nameCost)) {
                        exportsTruncated = true;
                        return false;
                    }
                    out.symbols.append(sym);
                    return true;
                };

                uint64_t namesOff = 0, ordsOff = 0;
                if (peRvaToOffset(namesRva, out.sections, imageBase, &namesOff)
                    && peRvaToOffset(ordsRva, out.sections, imageBase, &ordsOff)) {
                    const uint32_t limit = std::min(numNames, kMaxExports);
                    for (uint32_t i = 0; i < limit; ++i) {
                        uint32_t nRva = 0;
                        uint16_t index = 0;
                        if (!r.u32(namesOff + static_cast<uint64_t>(i) * 4, &nRva)
                            || !r.u16(ordsOff + static_cast<uint64_t>(i) * 2, &index))
                            break;
                        uint64_t nOff = 0;
                        if (!peRvaToOffset(nRva, out.sections, imageBase, &nOff))
                            continue;
                        const QString rawName = r.cstring(nOff, 256);
                        if (rawName.isEmpty())
                            continue;
                        named.insert(index);
                        if (!addExport(index, rawName))
                            break;
                    }
                }
                const uint32_t limit = std::min(numFuncs, kMaxExports);
                for (uint32_t i = 0; i < limit && !exportsTruncated; ++i) {
                    if (!r.inRange(funcsOff + static_cast<uint64_t>(i) * 4, 4))
                        break;
                    if (!named.contains(i) && !addExport(i, QString()))
                        break;
                }
                if (exportsTruncated || numNames > kMaxExports || numFuncs > kMaxExports) {
                    out.findings.append({"info", QStringLiteral("Export list truncated"),
                                         QStringLiteral("The file declares more exports than are read; the list is partial.")});
                }
            }
        }
    }

    uint32_t coffTable = 0, coffCount = 0;
    r.u32(coffOff + 8, &coffTable);
    r.u32(coffOff + 12, &coffCount);
    parseCoffSymbols(r, coffTable, coffCount, machine == 0x014c, budget, out);
    uint32_t pdataRva = 0, pdataSize = 0;
    if (readDataDir(3, &pdataRva, &pdataSize))
        parsePeFunctionTable(r, machine, pdataRva, pdataSize, imageBase, budget, out);
    findPeThunks(r, machine, out);

    const bool dep = (dllChars & 0x0100) != 0;
    const bool cfg = (dllChars & 0x4000) != 0;
    const bool noSeh = (dllChars & 0x0400) != 0;
    uint32_t secRva = 0, secSz = 0;
    const bool hasCert = readDataDir(4, &secRva, &secSz);
    uint32_t clrRva = 0, clrSz = 0;
    const bool isDotNet = readDataDir(14, &clrRva, &clrSz);

    // Without relocations the loader cannot move the image, whatever
    // DYNAMIC_BASE says. Managed images are exempt: IL needs no relocations.
    const bool relocsStripped = (characteristics & 0x0001) != 0 && !isDotNet;
    const bool aslr = (dllChars & 0x0040) != 0 && !relocsStripped;
    const bool highEntropy = (dllChars & 0x0020) != 0 && aslr;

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
                    // IMAGE_DEBUG_TYPE_REPRO: a reproducible build stores a
                    // content hash in TimeDateStamp, not a time.
                    if (dbgType == 16)
                        out.compileTime.clear();
                    if (dbgType == 20 && rawSz >= 4 && rawPtr != 0) {
                        uint32_t exChars = 0;
                        if (r.u32(rawPtr, &exChars) && (exChars & 0x0001u))
                            peCetCompat = true;
                    }
                }
            }
        }
    }

    out.mitigations.append({"ASLR", aslr ? "Enabled" : "Disabled", aslr ? "good" : "bad",
                            relocsStripped ? "Relocations are stripped (IMAGE_FILE_RELOCS_STRIPPED), so the image cannot be rebased."
                                           : "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040)."});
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
    out.mitigations.append({"NoSEH", noSeh ? "Enabled" : "Disabled", "info",
                            "Image does not use Structured Exception Handling (0x0400)."});
    if (hasCert)
        out.mitigations.append({"Authenticode", "Present", "good", "Embedded PE Security Certificate directory."});
    if (isDotNet)
        out.mitigations.append({".NET / CLR", "Managed", "info", "Contains CLR Runtime Header (managed assembly)."});
}

// What the four bytes at a Mach-O image's start say about it. The magic is the
// only place a Mach-O states its word size and its byte order, and both the
// top-level dispatch and every fat slice have to answer that question before
// reading one field further, so both go through this.
struct MachOImageKind {
    bool valid = false;
    bool is64 = false;
    bool littleEndian = false;
};

MachOImageKind classifyMachOMagic(const uint8_t *data, size_t size, uint64_t offset) {
    if (offset > size || size - offset < 4)
        return {};
    const uint8_t *p = data + offset;
    // MH_MAGIC_64 is 0xfeedfacf and MH_MAGIC is 0xfeedface, so on disk a
    // little-endian image starts cf fa ed fe or ce fa ed fe and a big-endian
    // one fe ed fa cf or fe ed fa ce. Only these four are a Mach-O image:
    // 0xcafebabe is deliberately absent, which is what makes it impossible for
    // a slice to be re-entered as a container.
    if (p[0] == 0xcf && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe)
        return {true, true, true};
    if (p[0] == 0xfe && p[1] == 0xed && p[2] == 0xfa && p[3] == 0xcf)
        return {true, true, false};
    if (p[0] == 0xce && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe)
        return {true, false, true};
    if (p[0] == 0xfe && p[1] == 0xed && p[2] == 0xfa && p[3] == 0xce)
        return {true, false, false};
    return {};
}

// LC_SYMTAB, with offsets relative to the slice.
struct MachOSymtab {
    uint32_t symOffset = 0, symCount = 0, strOffset = 0, strSize = 0;
};

// Reads the nlist table and judges what follows from it. sectionFlags runs
// parallel to out.sections, and dylibs holds every load command in order,
// duplicates included, because imports name their library by that position.
void parseMachOSymbols(const ByteReader &r, bool is64, uint32_t fileType, uint32_t headerFlags,
                       const MachOSymtab &table, const QVector<uint32_t> &sectionFlags,
                       const QStringList &dylibs, ParsedBinary &out) {
    const uint64_t entrySize = is64 ? 16 : 12;
    const bool twoLevel = (headerFlags & 0x80u) != 0; // MH_TWOLEVEL
    const bool isObject = fileType == 1;
    uint64_t nameByteBudget = kMaxSymbolNameBytes;
    uint64_t demangledByteBudget = kMaxSymbolNameBytes;
    bool sawSymbol = false, hasCanary = false, hasFortify = false;

    const uint64_t strSize = table.strOffset < r.size()
        ? std::min<uint64_t>(table.strSize, r.size() - table.strOffset) : 0;
    const uint64_t count = table.symOffset < r.size()
        ? std::min<uint64_t>(table.symCount, (r.size() - table.symOffset) / entrySize) : 0;

    for (uint64_t i = 0; i < count && out.symbols.size() < static_cast<qsizetype>(kMaxSymbolsPerFile); ++i) {
        const uint64_t off = table.symOffset + i * entrySize;
        uint32_t strx = 0;
        uint8_t type = 0, sect = 0;
        uint16_t desc = 0;
        uint64_t value = 0;
        r.u32(off, &strx);
        r.u8(off + 4, &type);
        r.u8(off + 5, &sect);
        r.u16(off + 6, &desc);
        if (is64) {
            r.u64(off + 8, &value);
        } else {
            uint32_t v32 = 0;
            r.u32(off + 8, &v32);
            value = v32;
        }
        if ((type & 0xe0) != 0) // N_STAB: debugger records, not symbols
            continue;
        if (strx == 0 || strx >= strSize)
            continue;
        const QString rawName = r.cstring(table.strOffset + strx,
                                          std::min<uint64_t>(strSize - strx, kMaxNameLength));
        if (rawName.isEmpty())
            continue;
        const uint64_t nameCost = static_cast<uint64_t>(rawName.size());
        if (nameCost > nameByteBudget)
            break;
        nameByteBudget -= nameCost;
        sawSymbol = true;

        const uint8_t kind = type & 0x0e;
        const bool external = (type & 0x01) != 0;
        const bool privateExternal = (type & 0x10) != 0;
        // A tentative definition is an undefined symbol with its size as value.
        const bool isCommon = kind == 0x0 && external && isObject && value != 0;
        const bool isImport = (kind == 0x0 && !isCommon) || kind == 0xc; // N_UNDF, N_PBUD

        const QString plainName = withoutMachOUnderscore(rawName);
        if (plainName == "__stack_chk_fail" || plainName == "__stack_chk_guard")
            hasCanary = true;
        if (isImport && plainName.size() > 6
            && plainName.startsWith(QLatin1String("__")) && plainName.endsWith(QLatin1String("_chk")))
            hasFortify = true;

        BinarySymbol sym;
        sym.rawName = rawName;
        sym.name = demangleWithin(plainName, &demangledByteBudget);
        if (sym.name == plainName) // nothing to demangle: show it as nm does
            sym.name = rawName;
        const bool weak = (desc & (isImport ? 0x40 : 0x80)) != 0; // N_WEAK_REF, N_WEAK_DEF
        sym.binding = !external ? "LOCAL" : (weak && !isCommon ? "WEAK" : "GLOBAL");
        sym.type = "NOTYPE";

        if (isImport) {
            sym.kind = "Import";
            sym.section = "UND";
            const int ordinal = desc >> 8;
            if (twoLevel && !isObject && ordinal >= 1 && ordinal <= dylibs.size())
                sym.library = dylibs[ordinal - 1].section(QChar('/'), -1);
        } else {
            sym.kind = (external && !privateExternal && !isObject) ? "Export" : "Symbol";
            if (isCommon) {
                sym.type = "OBJECT";
                sym.section = "COMMON";
                sym.size = value;
            } else if (kind == 0x2) { // N_ABS
                sym.section = "ABS";
                sym.address = value;
            } else if (kind == 0xa) { // N_INDR: value is the name it stands for
                sym.section = "INDIRECT";
            } else {
                sym.address = value;
                if (sect >= 1 && sect <= out.sections.size()) {
                    const uint32_t flags = sectionFlags[sect - 1];
                    const uint32_t sectionType = flags & 0xff;
                    sym.section = out.sections[sect - 1].name;
                    // nlist has no symbol type. What the section holds is the
                    // next best thing.
                    if (flags & 0x80000400u) // S_ATTR_PURE_ / SOME_INSTRUCTIONS
                        sym.type = "FUNC";
                    else if (sectionType >= 0x11 && sectionType <= 0x15)
                        sym.type = "TLS";
                    else
                        sym.type = "OBJECT";
                } else {
                    sym.section = "UNKNOWN";
                }
            }
        }
        out.symbols.append(sym);
    }

    const QString unknown = "No symbol table could be read, so its use cannot be determined.";
    out.mitigations.append({
        "Stack Canary",
        hasCanary ? "Enabled" : (sawSymbol ? "Not Found" : "Unknown"),
        hasCanary ? "good" : (sawSymbol ? "warn" : "info"),
        hasCanary ? "References ___stack_chk_fail / ___stack_chk_guard."
                  : (sawSymbol ? "No stack smash protector symbols detected (-fstack-protector-strong)." : unknown)
    });
    out.mitigations.append({
        "FORTIFY",
        hasFortify ? "Enabled" : (sawSymbol ? "Not Found" : "Unknown"),
        hasFortify ? "good" : "info",
        hasFortify ? "Fortified *_chk libc wrappers imported."
                   : (sawSymbol ? "No fortified *_chk wrappers detected (-D_FORTIFY_SOURCE)." : unknown)
    });
}

// The program counter in LC_UNIXTHREAD, how executables named their entry point
// before LC_MAIN. The command is a list of (flavor, word count, registers).
bool readMachOThreadEntry(const ByteReader &r, uint64_t cmdOffset, uint32_t cmdsize,
                          uint32_t cpuType, uint64_t *entry) {
    uint32_t wantedFlavor = 0;
    uint64_t pcWord = 0;
    bool wide = false;
    switch (cpuType) {
    case 7: wantedFlavor = 1; pcWord = 10; break;                       // x86: eip
    case 0x01000007: wantedFlavor = 4; pcWord = 32; wide = true; break; // x86-64: rip
    case 12: wantedFlavor = 1; pcWord = 15; break;                      // ARM: pc
    case 0x0100000c: wantedFlavor = 6; pcWord = 64; wide = true; break; // ARM64: pc
    default: return false;
    }
    uint64_t at = 8;
    while (at + 8 <= cmdsize) {
        uint32_t flavor = 0, words = 0;
        r.u32(cmdOffset + at, &flavor);
        r.u32(cmdOffset + at + 4, &words);
        at += 8;
        if (words > (cmdsize - at) / 4)
            return false;
        if (flavor == wantedFlavor && pcWord + (wide ? 2 : 1) <= words) {
            if (wide)
                return r.u64(cmdOffset + at + pcWord * 4, entry);
            uint32_t pc = 0;
            if (!r.u32(cmdOffset + at + pcWord * 4, &pc))
                return false;
            *entry = pc;
            return true;
        }
        at += static_cast<uint64_t>(words) * 4;
    }
    return false;
}

// Parses one thin Mach-O image: the whole file when it was not fat, or a single
// slice of a fat container. The reader is built over just [sliceOffset,
// sliceOffset + sliceSize), so every load command, section entry and name is
// bounds-checked against the slice rather than against the rest of the file,
// while the offsets that reach the report are turned back into absolute file
// offsets -- the hex viewer, sectionForOffset and vaToOffset all address the
// real file, not the slice. The caller owns the one invariant this cannot
// check for itself: sliceOffset + sliceSize must be inside the file.
void parseMachOImage(const uint8_t *data, uint64_t sliceOffset, uint64_t sliceSize,
                     bool is64, bool littleEndian, ParsedBinary &out) {
    // mach_header is 28 bytes where mach_header_64 is 32: the 64-bit one ends
    // in a `reserved` field that the 32-bit one does not have, which shifts the
    // whole load command chain by four. Every field before it -- cputype,
    // filetype, ncmds, flags -- sits at the same offset in both.
    const uint64_t headerSize = is64 ? 32 : 28;
    if (sliceSize < headerSize) {
        out.error = is64 ? "Truncated Mach-O 64 header" : "Truncated Mach-O 32 header";
        return;
    }
    ByteReader r(data + sliceOffset, sliceSize, littleEndian);
    uint64_t entropyBudget = kEntropyBudgetBytes;
    uint32_t cpuType = 0, fileType = 0, ncmds = 0, flags = 0;
    r.u32(4, &cpuType);
    r.u32(12, &fileType);
    r.u32(16, &ncmds);
    r.u32(24, &flags);

    out.format = is64 ? "Mach-O 64" : "Mach-O 32";
    out.endianness = littleEndian ? "Little-Endian" : "Big-Endian";
    out.architecture = machoCpuName(cpuType);
    out.fileType = machoFileTypeName(fileType);

    // LC_SEGMENT_64 (0x19) carries segment_command_64, 72 bytes with 64-bit
    // addresses and section_64 entries of 80 bytes. LC_SEGMENT (0x1) carries
    // segment_command, 56 bytes with 32-bit addresses and section entries of
    // 68. A 32-bit image uses only the latter and a 64-bit image only the
    // former, so reading the wrong struct off the wrong command is not a
    // mismatch worth tolerating: each word size accepts one command number.
    const uint32_t segCmd = is64 ? 0x19u : 0x01u;
    const uint64_t segHeaderSize = is64 ? 72 : 56;
    const uint64_t sectionSize = is64 ? 80 : 68;

    // Lets the 32-bit layout reuse the loop body below instead of a second copy
    // of it. A failed read leaves the field zero, and every call here sits
    // inside a command whose cmdsize has already been bounds-checked.
    auto u32Wide = [&r](uint64_t off) -> uint64_t {
        uint32_t v = 0;
        r.u32(off, &v);
        return v;
    };

    uint64_t cur = headerSize;
    bool hasBase = false;
    uint64_t mainEntryOff = 0;
    bool hasMain = false;
    uint64_t threadEntry = 0;
    bool hasThreadEntry = false;
    MachOSymtab symtab;
    QVector<uint32_t> sectionFlags;
    QStringList dylibs;

    constexpr uint32_t kMaxMachOSections = 4096;
    QSet<QString> seenLibraries;
    const uint32_t maxCmds = std::min<uint32_t>(ncmds, 1024);
    for (uint32_t i = 0; i < maxCmds; ++i) {
        uint32_t cmd = 0, cmdsize = 0;
        if (!r.u32(cur, &cmd) || !r.u32(cur + 4, &cmdsize) || cmdsize < 8 || !r.inRange(cur, cmdsize))
            break;

        if (cmd == segCmd && cmdsize >= segHeaderSize) {
            const QString segName = r.cstring(cur + 8, 16);
            uint64_t vmaddr = 0, vmsize = 0, fileoff = 0, filesize = 0;
            uint32_t initprot = 0, nsects = 0;
            if (is64) {
                r.u64(cur + 24, &vmaddr);
                r.u64(cur + 32, &vmsize);
                r.u64(cur + 40, &fileoff);
                r.u64(cur + 48, &filesize);
                r.u32(cur + 60, &initprot);
                r.u32(cur + 64, &nsects);
            } else {
                // The four address and size fields are 32 bits wide here, which
                // pulls maxprot, initprot and nsects sixteen bytes earlier.
                vmaddr = u32Wide(cur + 24);
                vmsize = u32Wide(cur + 28);
                fileoff = u32Wide(cur + 32);
                filesize = u32Wide(cur + 36);
                r.u32(cur + 44, &initprot);
                r.u32(cur + 48, &nsects);
            }

            BinarySegment seg;
            seg.type = segName;
            seg.virtualAddress = vmaddr;
            seg.memSize = vmsize;
            // A slice is a byte-for-byte copy of the thin image it was built
            // from, so its internal file offsets are relative to the slice.
            if (filesize > 0 && fileoff < sliceSize) {
                seg.fileOffset = sliceOffset + fileoff;
                seg.fileSize = std::min<uint64_t>(filesize, sliceSize - fileoff);
            } else {
                seg.fileOffset = 0;
                seg.fileSize = 0;
            }
            seg.readable = (initprot & 1) != 0;
            seg.writable = (initprot & 2) != 0;
            seg.executable = (initprot & 4) != 0;
            out.segments.append(seg);

            if (segName == "__TEXT" && !hasBase) {
                out.imageBase = vmaddr;
                hasBase = true;
            }

            uint64_t secCur = cur + segHeaderSize;
            const uint32_t maxSects = std::min<uint32_t>(nsects, 256);
            for (uint32_t s = 0; s < maxSects && secCur + sectionSize <= cur + cmdsize
                                 && out.sections.size() < static_cast<qsizetype>(kMaxMachOSections); ++s) {
                BinarySection sec;
                sec.name = r.cstring(secCur, 16);
                sec.type = r.cstring(secCur + 16, 16);
                uint64_t sAddr = 0, sSize = 0;
                uint32_t sOff = 0, sFlags = 0;
                if (is64) {
                    r.u64(secCur + 32, &sAddr);
                    r.u64(secCur + 40, &sSize);
                    r.u32(secCur + 48, &sOff);
                    r.u32(secCur + 64, &sFlags);
                } else {
                    // addr and size are 32 bits in `section`, so offset moves
                    // from +48 back to +40.
                    sAddr = u32Wide(secCur + 32);
                    sSize = u32Wide(secCur + 36);
                    r.u32(secCur + 40, &sOff);
                    r.u32(secCur + 56, &sFlags);
                }
                sec.virtualAddress = sAddr;
                sec.virtualSize = sSize;
                const uint8_t secType = static_cast<uint8_t>(sFlags & 0xffu);
                const bool isZeroFill = (secType == 0x1u || secType == 0xcu || secType == 0x12u);
                if (!isZeroFill && sOff > 0 && sOff < sliceSize) {
                    sec.fileOffset = sliceOffset + sOff;
                    sec.fileSize = std::min<uint64_t>(sSize, sliceSize - sOff);
                } else {
                    sec.fileOffset = 0;
                    sec.fileSize = 0;
                }
                sec.readable = seg.readable;
                sec.writable = seg.writable;
                sec.executable = seg.executable;
                // Checked slice-relative and then scored absolute: the bounds
                // above prove sOff + fileSize is inside the slice, and the
                // slice is inside the file, so the absolute range is too.
                if (sec.fileSize > 0 && r.inRange(sOff, sec.fileSize))
                    sec.entropy = budgetedSectionEntropy(data, sec.fileOffset, sec.fileSize, &entropyBudget);
                out.sections.append(sec);
                sectionFlags.append(sFlags);
                secCur += sectionSize;
            }
        } else if (cmd == 0x0c || cmd == 0x80000018 || cmd == 0x8000001f
                   || cmd == 0x20 || cmd == 0x80000023) {
            // LC_LOAD_DYLIB, then its WEAK, REEXPORT, LAZY and UPWARD variants.
            uint32_t strOff = 0;
            dylibs.append(QString()); // keeps its position even if unreadable
            if (cmdsize >= 24 && r.u32(cur + 8, &strOff) && strOff >= 24 && strOff < cmdsize) {
                const QString dylib = r.cstring(cur + strOff,
                                                std::min<uint64_t>(cmdsize - strOff, kMaxNameLength));
                dylibs.last() = dylib;
                if (!dylib.isEmpty() && !seenLibraries.contains(dylib)) {
                    seenLibraries.insert(dylib);
                    out.neededLibraries.append(dylib);
                }
            }
        } else if (cmd == 0x80000028 && cmdsize >= 24) { // LC_MAIN
            r.u64(cur + 8, &mainEntryOff);
            hasMain = true;
        } else if (cmd == 0x05) { // LC_UNIXTHREAD
            hasThreadEntry = readMachOThreadEntry(r, cur, cmdsize, cpuType, &threadEntry);
        } else if (cmd == 0x02 && cmdsize >= 24) { // LC_SYMTAB
            r.u32(cur + 8, &symtab.symOffset);
            r.u32(cur + 12, &symtab.symCount);
            r.u32(cur + 16, &symtab.strOffset);
            r.u32(cur + 20, &symtab.strSize);
        }
        cur += cmdsize;
    }

    if (hasMain)
        out.entryPoint = out.imageBase + mainEntryOff;
    else if (hasThreadEntry)
        out.entryPoint = threadEntry; // an address, not an offset

    const bool pie = (flags & 0x00200000u) != 0;
    const bool allowStackExec = (flags & 0x00020000u) != 0;
    const bool noHeapExec = (flags & 0x01000000u) != 0;

    if (fileType == 2) { // MH_EXECUTE
        out.mitigations.append({"PIE", pie ? "Enabled" : "Disabled", pie ? "good" : "bad",
                                "MH_PIE enables ASLR for Mach-O images."});
    } else {
        out.mitigations.append({"PIE", "N/A", "info",
                                "MH_PIE is only defined for main executables (MH_EXECUTE)."});
    }
    out.mitigations.append({"NX Stack", !allowStackExec ? "Enabled" : "Disabled", !allowStackExec ? "good" : "bad",
                            "Absence of MH_ALLOW_STACK_EXECUTION keeps the stack non-executable."});
    out.mitigations.append({"NX Heap", noHeapExec ? "Enabled" : "Default", noHeapExec ? "good" : "info",
                            "MH_NO_HEAP_EXECUTION marks heap pages non-executable."});
    parseMachOSymbols(r, is64, fileType, flags, symtab, sectionFlags, dylibs, out);
}

// A fat (universal) container's header, once it has been checked. tableEnd is
// where the fat_arch table ends, which is also the lowest offset a real slice
// can start at.
struct MachOFatHeader {
    bool is64 = false;      // magic 0xcafebabf: fat_arch_64 entries, not fat_arch
    uint32_t sliceCount = 0;
    uint64_t tableEnd = 0;
};

// Universal binaries hold a handful of slices: two for a current macOS
// universal build, and half a dozen for an old framework carrying both device
// and simulator architectures, so 32 is far above anything real. Unlike the
// ncmds and nsects caps above, this one rejects rather than clamps, because the
// count is what tells a fat header apart from a Java class file. Both start
// 0xcafebabe, and in a class file the four bytes a fat header reads as
// nfat_arch are minor_version followed by major_version, so for the usual
// minor_version of 0 the count comes out as the major version itself: 45 for
// Java 1.1, which is the oldest version ever issued, and 65 for Java 21.
// Rejecting a count over 32 is therefore what keeps binview from announcing a
// .class as a universal binary, where clamping it to 32 would announce exactly
// that.
constexpr uint32_t kMaxFatSlices = 32;

bool readMachOFatHeader(const uint8_t *data, size_t size, MachOFatHeader *fat) {
    // fat_header and the fat_arch table are big-endian on disk whatever byte
    // order the slices inside them use, so the byte-swapped be ba fe ca form is
    // not a container and is not accepted here.
    if (size < 8 || data[0] != 0xca || data[1] != 0xfe || data[2] != 0xba)
        return false;
    if (data[3] != 0xbe && data[3] != 0xbf)
        return false;

    ByteReader r(data, size, false);
    uint32_t nfat = 0;
    if (!r.u32(4, &nfat) || nfat == 0 || nfat > kMaxFatSlices)
        return false;

    // fat_arch is 20 bytes (five 32-bit fields); fat_arch_64 is 32, because
    // offset and size widen to 64 bits and a `reserved` field is appended.
    const bool is64 = (data[3] == 0xbf);
    const uint64_t entrySize = is64 ? 32 : 20;
    const uint64_t tableEnd = 8 + static_cast<uint64_t>(nfat) * entrySize;
    if (!r.inRange(8, tableEnd - 8))
        return false;

    fat->is64 = is64;
    fat->sliceCount = nfat;
    fat->tableEnd = tableEnd;
    return true;
}

void parseMachOFat(const uint8_t *data, size_t size, const MachOFatHeader &fat, ParsedBinary &out) {
    ByteReader r(data, size, false);
    const uint64_t entrySize = fat.is64 ? 32 : 20;

    // Which slice the report is about. binview runs on x86-64, and the file
    // offsets it prints are the ones the user scrolls to in the hex pane, so
    // the x86-64 slice is the useful default; ARM64 is second because every
    // Apple Silicon build carries one; anything else only wins when neither is
    // present. A tie goes to the earlier slice.
    auto rank = [](uint32_t cpu) {
        switch (cpu) {
        case 0x01000007: return 0; // x86-64
        case 0x0100000c: return 1; // ARM64
        default: return 2;
        }
    };

    QStringList archNames;
    int chosen = -1, chosenRank = 3, readable = 0;
    uint64_t chosenOffset = 0, chosenSize = 0;
    MachOImageKind chosenKind;

    for (uint32_t i = 0; i < fat.sliceCount; ++i) {
        const uint64_t entry = 8 + static_cast<uint64_t>(i) * entrySize;
        uint32_t cpu = 0;
        uint64_t offset = 0, length = 0;
        r.u32(entry, &cpu);
        if (fat.is64) {
            r.u64(entry + 8, &offset);
            r.u64(entry + 16, &length);
        } else {
            uint32_t offset32 = 0, length32 = 0;
            r.u32(entry + 8, &offset32);
            r.u32(entry + 12, &length32);
            offset = offset32;
            length = length32;
        }
        // The architecture list is what the container claims it holds, so a
        // slice that turns out to be unreadable still appears in it.
        archNames.append(machoCpuName(cpu));

        // Three independent reasons to drop a slice, each of them something a
        // crafted header does and a real one never does: it does not fit inside
        // the file; it overlaps the fat_arch table that described it, which at
        // offset 0 would make the slice the container itself and parsing it
        // again unbounded recursion; or it does not begin with a thin Mach-O
        // magic, which is also how a nested 0xcafebabe is turned away.
        if (!r.inRange(offset, length) || offset < fat.tableEnd)
            continue;
        const MachOImageKind kind = classifyMachOMagic(data, size, offset);
        if (!kind.valid || length < (kind.is64 ? 32u : 28u))
            continue;

        ++readable;
        if (rank(cpu) < chosenRank) {
            chosenRank = rank(cpu);
            chosen = static_cast<int>(i);
            chosenOffset = offset;
            chosenSize = length;
            chosenKind = kind;
        }
    }

    if (chosen < 0) {
        out.error = QString("Mach-O universal binary declares %1 architecture slice(s) (%2) "
                            "but none of them holds a readable Mach-O image inside the file.")
                        .arg(fat.sliceCount)
                        .arg(archNames.join(", "));
        return;
    }

    parseMachOImage(data, chosenOffset, chosenSize, chosenKind.is64, chosenKind.littleEndian, out);

    // Everything above this line describes one slice, so the container itself
    // is only visible in the format and in this note. Both are already printed
    // by the CLI report and shown by the GUI, which is why the architecture
    // list lives in a finding rather than in a new field nothing renders.
    out.format = chosenKind.is64 ? QStringLiteral("Mach-O 64 Universal")
                                 : QStringLiteral("Mach-O 32 Universal");
    QString detail = QString("Mach-O fat container. This report describes the %1 slice at "
                             "file offset 0x%2 (%3 bytes); the other slices are not parsed.")
                         .arg(archNames.at(chosen))
                         .arg(chosenOffset, 0, 16)
                         .arg(chosenSize);
    const int skipped = static_cast<int>(fat.sliceCount) - readable;
    if (skipped > 0) {
        detail += QString(" %1 declared %2 skipped: no readable Mach-O image at the stated offset.")
                      .arg(skipped)
                      .arg(skipped == 1 ? "slice was" : "slices were");
    }
    out.findings.append({"info",
                         QString("Universal binary: %1").arg(archNames.join(", ")),
                         detail});
}

// ---------------------------------------------------------------------------
// Toolchain and packer identification.
//
// Cost is the whole design constraint here. binview identifies whatever it is
// pointed at, including the 165 MiB /usr/lib/libLLVM.so.23.1 and including a
// file written to be expensive, so not one of the signatures below is looked
// for with a pass over the input. Each is read either out of what the format
// parsers have already extracted -- section names, symbol names, the 120-byte
// .comment section -- or out of a window whose size does not depend on the size
// of the file. Same discipline as kMaxNameLength and budgetedSectionEntropy
// above, for the same reason.
//
// out.strings is deliberately not used even though it is already extracted. It
// is truncated by its own budget (22500 ASCII strings), so on a large binary it
// stops a few hundred KiB in at an offset that depends on how string-dense the
// file happens to be, which is not a bound anyone can reason about; and walking
// 30000 QStrings looking for six substrings is not cheaper than one memchr pass
// over a window of known size. out.symbols and out.sections are reused.
// ---------------------------------------------------------------------------

// UPX writes its l_info struct just past the ELF header and its PackHeader at
// the very end of the file, and PyInstaller's CArchive cookie sits in the last
// 88 bytes, so both ends have to be read. 64 KiB each is far more than any of
// those needs and is still a constant.
constexpr uint64_t kSigEdgeWindowBytes = 64ULL * 1024;

// "UPX!" is four printable characters, so unlike the longer signatures it is
// only trusted right at the edges where UPX puts it: l_info directly behind the
// headers and the PackHeader in the last bytes of the file.
constexpr uint64_t kUpxMagicWindowBytes = 4ULL * 1024;

// Budget for the read-only data prefix scan, shared by every candidate section
// in the file: a section header table that declares 4096 sections all named
// .rodata and all claiming the whole file must not buy 4096 scans.
constexpr uint64_t kSigDataPrefixBytes = 1024ULL * 1024;

// memchr is the part of a substring search that glibc vectorises, and every
// needle below starts with a byte that is uncommon in the windows being
// searched, so the memcmp hardly ever runs. std::search does the same work
// without the vectorised skip.
const uint8_t *findBytes(const uint8_t *hay, uint64_t hayLen,
                         const char *needle, uint64_t needleLen) {
    if (needleLen == 0 || hayLen < needleLen)
        return nullptr;
    const uint8_t *p = hay;
    uint64_t left = hayLen - needleLen + 1;
    while (left > 0) {
        const uint8_t *q = static_cast<const uint8_t *>(
            std::memchr(p, static_cast<unsigned char>(needle[0]), static_cast<size_t>(left)));
        if (!q)
            return nullptr;
        if (std::memcmp(q, needle, static_cast<size_t>(needleLen)) == 0)
            return q;
        left -= static_cast<uint64_t>(q - p) + 1;
        p = q + 1;
    }
    return nullptr;
}

// N - 1 drops the terminating NUL of the string literal, which is not part of
// any of these signatures. Every needle used here is NUL-free.
template <size_t N>
const uint8_t *findSig(const uint8_t *hay, uint64_t hayLen, const char (&needle)[N]) {
    return findBytes(hay, hayLen, needle, N - 1);
}

// Version strings are read out of the file under inspection and end up in a
// terminal and in the JSON export, so take only the characters a version is
// made of and stop at the first byte that is not one, rather than trusting
// whatever was there. ':' and '+' are allowed because Go writes its experiment
// tags that way ("go1.27.3-X:nodwarf5" on this machine).
QString versionToken(const uint8_t *p, uint64_t avail, qsizetype maxChars = 40) {
    QString v;
    for (uint64_t i = 0; i < avail && v.size() < maxChars; ++i) {
        const char ch = static_cast<char>(p[i]);
        const bool ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z')
                     || (ch >= 'A' && ch <= 'Z')
                     || ch == '.' || ch == '-' || ch == '_' || ch == '+' || ch == ':';
        if (!ok)
            break;
        v.append(QLatin1Char(ch));
    }
    return v;
}

bool readUvarint(const uint8_t *p, uint64_t avail, uint64_t *value, uint64_t *used) {
    uint64_t v = 0;
    int shift = 0;
    for (uint64_t i = 0; i < avail && i < 10; ++i) {
        if (i == 9 && p[i] > 1)
            return false;
        v |= static_cast<uint64_t>(p[i] & 0x7f) << shift;
        if ((p[i] & 0x80) == 0) {
            *value = v;
            *used = i + 1;
            return true;
        }
        shift += 7;
        if (shift > 63)
            return false;
    }
    return false;
}

// The .go.buildinfo header is 32 bytes: the 14-byte magic, then ptrSize, then
// flags, then 16 bytes that the pre-1.18 encoding filled with two pointers into
// .data. Since Go 1.18 bit 0x2 of flags says the version and the module info
// follow the header inline instead, each as a uvarint length and then the
// bytes. /usr/bin/go here reads 08 02, sixteen zero bytes, then 13
// "go1.27.3-X:nodwarf5". The pointer encoding is not decoded, so a pre-1.18
// binary is still reported as Go but without a version -- there is no such
// binary on this machine to test a pointer-chasing decoder against, and an
// untested decoder is worse than none.
constexpr uint64_t kGoBuildInfoHeaderSize = 32;

QString goVersionFromBuildinfo(const uint8_t *blob, uint64_t avail) {
    if (avail < kGoBuildInfoHeaderSize + 2 || (blob[15] & 0x2) == 0)
        return {};
    uint64_t len = 0, used = 0;
    if (!readUvarint(blob + kGoBuildInfoHeaderSize, avail - kGoBuildInfoHeaderSize, &len, &used))
        return {};
    if (len < 3 || len > 64 || kGoBuildInfoHeaderSize + used + len > avail)
        return {};
    const QString raw = versionToken(blob + kGoBuildInfoHeaderSize + used, len, 48);
    if (!raw.startsWith(QLatin1String("go")) || raw.size() < 3)
        return {};
    return raw.mid(2);
}

// Legacy rustc mangling is C++ mangling with one extra path component: the
// symbol ends in "17h", 16 hex digits and "E", where the 17 is that component's
// own length. __cxa_demangle accepts the whole thing, so by the time binview
// has a BinarySymbol the hash survives only in rawName -- name has already been
// rewritten to "core::fmt::Formatter::pad::h0123456789abcdef".
bool hasLegacyRustHash(const QString &raw) {
    constexpr qsizetype kTail = 3 + 16 + 1;
    if (raw.size() < kTail + 3) // "_ZN" at the very least in front of it
        return false;
    const QStringView tail = QStringView(raw).right(kTail);
    if (!tail.startsWith(QLatin1String("17h")) || tail.back().unicode() != u'E')
        return false;
    for (qsizetype i = 3; i < 3 + 16; ++i) {
        const char16_t c = tail.at(i).unicode();
        if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f')))
            return false;
    }
    return true;
}

// The v0 scheme drops the hash for a structured encoding: "_R", then a path
// that opens with one of these tags and spells every identifier as a decimal
// length followed by its bytes. Demanding the tag and at least one digit keeps
// out ordinary symbols that merely begin with _R.
bool hasRustV0Mangling(const QString &raw) {
    if (raw.size() < 8 || !raw.startsWith(QLatin1String("_R")))
        return false;
    switch (raw.at(2).unicode()) {
    case u'C': case u'N': case u'M': case u'X': case u'Y': case u'I': case u'B':
        break;
    default:
        return false;
    }
    for (qsizetype i = 3; i < raw.size(); ++i) {
        const char16_t c = raw.at(i).unicode();
        if (c >= u'0' && c <= u'9')
            return true;
    }
    return false;
}

void detectToolchain(const uint8_t *data, size_t size, ParsedBinary &out) {
    if (!data || size == 0)
        return;

    auto windowFor = [&](uint64_t off, uint64_t len) -> uint64_t {
        // A crafted header can put a section anywhere; clamp to the mapping.
        if (off >= size)
            return 0;
        return std::min<uint64_t>(len, size - off);
    };

    // --- Signals that cost nothing: names the parsers have already read ---
    bool goBuildinfoSection = false, goPclntab = false, goBuildIdSection = false;
    bool upxSection = false, rustcMetadataSection = false;
    uint64_t goBlobOff = 0, goBlobLen = 0;
    uint64_t commentOff = 0, commentLen = 0;
    QVector<std::pair<uint64_t, uint64_t>> dataWindows;

    for (const auto &sec : out.sections) {
        if (sec.name == ".go.buildinfo" || sec.name == "__go_buildinfo") {
            goBuildinfoSection = true;
            goBlobOff = sec.fileOffset;
            goBlobLen = sec.fileSize;
        } else if (sec.name == ".gopclntab" || sec.name == "__gopclntab" || sec.name == ".go.func" || sec.name == ".go.type") {
            goPclntab = true;
        } else if (sec.name == ".note.go.buildid") {
            goBuildIdSection = true;
        } else if (sec.name == "UPX0" || sec.name == "UPX1" || sec.name == "UPX2") {
            upxSection = true;
        } else if (sec.name == ".rustc" || sec.name == ".rmeta") {
            rustcMetadataSection = true;
        } else if (sec.name == ".comment" && commentLen == 0) {
            commentOff = sec.fileOffset;
            commentLen = std::min<uint64_t>(sec.fileSize, 4096);
        }

        // Candidates for the read-only data prefix scan below. BOLT renames
        // .rodata to .bolt.org.rodata (/usr/bin/mise), hence the substring
        // match rather than an exact one; .rdata is PE and __const/__cstring
        // are Mach-O (which live in the R-X __TEXT segment, so sec.executable
        // is true on them).
        const bool isMachoRoData = (sec.name == QLatin1String("__const")
                                    || sec.name == QLatin1String("__cstring"));
        if (sec.fileSize > 0
            && (isMachoRoData
                || (!sec.executable
                    && (sec.name.contains(QLatin1String("rodata"))
                        || sec.name == QLatin1String(".rdata"))))) {
            dataWindows.append({sec.fileOffset, sec.fileSize});
        }
    }

    bool goRuntimeSymbol = false, rustMangled = false, rustRuntimeSymbol = false;
    const bool isMachO = out.format.startsWith(QLatin1String("Mach-O"));
    for (const auto &sym : out.symbols) {
        const QString rawName = isMachO ? withoutMachOUnderscore(sym.rawName) : sym.rawName;
        if (!goRuntimeSymbol
            && (rawName == QLatin1String("runtime.main")
                || rawName == QLatin1String("runtime.goexit")
                || rawName == QLatin1String("go:buildid"))) {
            goRuntimeSymbol = true;
        }
        if (!rustRuntimeSymbol
            && (rawName == QLatin1String("rust_begin_unwind")
                || rawName == QLatin1String("rust_eh_personality")
                || rawName == QLatin1String("__rust_alloc")
                || rawName == QLatin1String("__rust_probestack"))) {
            rustRuntimeSymbol = true;
        }
        if (!rustMangled && (hasLegacyRustHash(rawName) || hasRustV0Mangling(rawName)))
            rustMangled = true;
    }

    // --- .comment: one NUL-terminated banner per producer the linker saw ---
    //
    // 120 bytes in a typical Arch binary and present in 351 of the first 400
    // files in /usr/bin, which makes it the cheapest and the most specific
    // signal of the lot. What it cannot say is which producer compiled the bulk
    // of the program, only which ones contributed an object: /usr/bin/node
    // carries GCC, clang and "rustc version 1.99.0" banners at once. So a rustc
    // banner alone does not make a program Rust.
    QString gccVersion, clangVersion, rustcVersion;
    const uint64_t commentWindow = windowFor(commentOff, commentLen);
    if (commentWindow >= 8) {
        const uint8_t *c = data + commentOff;
        if (const uint8_t *hit = findSig(c, commentWindow, "rustc version "))
            rustcVersion = versionToken(hit + 14, commentWindow - static_cast<uint64_t>(hit + 14 - c));
        if (const uint8_t *hit = findSig(c, commentWindow, "clang version "))
            clangVersion = versionToken(hit + 14, commentWindow - static_cast<uint64_t>(hit + 14 - c));
        if (const uint8_t *hit = findSig(c, commentWindow, "GCC: (")) {
            // "GCC: (GNU) 16.2.1 20260810", but also "GCC: (Ubuntu 5.4.0-...)
            // 5.4.0 20160609" on /usr/bin/mise, so the version is the token
            // after the closing parenthesis, not after a fixed prefix.
            const uint64_t rest = commentWindow - static_cast<uint64_t>(hit - c);
            if (const uint8_t *close = static_cast<const uint8_t *>(
                    std::memchr(hit, ')', static_cast<size_t>(rest)))) {
                const uint8_t *v = close + 1;
                while (v < c + commentWindow && *v == ' ')
                    ++v;
                gccVersion = versionToken(v, commentWindow - static_cast<uint64_t>(v - c));
            }
        }
    }

    // --- Edge windows: UPX at both ends, PyInstaller's cookie at the tail ---
    const uint64_t headLen = std::min<uint64_t>(size, kSigEdgeWindowBytes);
    const uint64_t tailLen = std::min<uint64_t>(size, kSigEdgeWindowBytes);
    const uint8_t *head = data;
    const uint8_t *tail = data + (size - tailLen);

    // UPX packs executables, so the magic means nothing in a file that is not
    // one: a text file that mentions "UPX!" used to be reported as packed. The
    // tail search starts behind the head hit, because the two windows overlap
    // in a small file and one occurrence must not count as both.
    bool upxHead = false, upxTail = false;
    if (out.format != QLatin1String("Raw")) {
        const uint64_t window = std::min<uint64_t>(size, kUpxMagicWindowBytes);
        const uint8_t *headHit = findSig(data, window, "UPX!");
        upxHead = headHit != nullptr;
        uint64_t tailStart = size - window;
        if (headHit)
            tailStart = std::max<uint64_t>(tailStart, static_cast<uint64_t>(headHit - data) + 4);
        upxTail = findSig(data + tailStart, size - tailStart, "UPX!") != nullptr;
    }
    QString upxVersion;
    // UPX stamps "$Id: UPX 4.24 Copyright ..." into the stub it prepends. The
    // banner is not load-bearing for the verdict, only for the version.
    for (const auto &w : {std::pair<const uint8_t *, uint64_t>{head, headLen},
                          std::pair<const uint8_t *, uint64_t>{tail, tailLen}}) {
        if (const uint8_t *hit = findSig(w.first, w.second, "$Id: UPX ")) {
            upxVersion = versionToken(hit + 9, w.second - static_cast<uint64_t>(hit + 9 - w.first), 16);
            if (!upxVersion.isEmpty())
                break;
        }
    }
    const bool upxBanner = !upxVersion.isEmpty()
                        || findSig(head, headLen, "packed with the UPX") != nullptr;

    // PyInstaller appends a CArchive and ends the file with its cookie. "MEI"
    // plus those five bytes is the archive magic; the five are a version marker
    // that has not changed since PyInstaller 2.
    const bool pyiCookie = findSig(tail, tailLen, "MEI\x0c\x0b\x0a\x0b\x0e") != nullptr;

    // A Go binary small enough for the magic to fall inside an edge window is
    // worth catching even with its section headers gone. The .go.buildinfo
    // section is the normal route, below.
    const uint8_t *goEdgeMagic = findSig(head, headLen, "\xff" " Go buildinf:");
    if (!goEdgeMagic)
        goEdgeMagic = findSig(tail, tailLen, "\xff" " Go buildinf:");

    // --- Read-only data prefix: Rust's only signal in a stripped binary ---
    //
    // A stripped Rust binary has no section and no symbol of its own left; what
    // it does have is the panic machinery in core and std, which records the
    // source path of every panic site. Those records are not spread evenly:
    // in a program whose own code is Rust they land in the first few hundred
    // KiB of read-only data (measured on this machine: 0.02 MiB into .rodata
    // for eza, 0.04 for fd, 0.05 for bat, 0.11 for rustc, 0.55 for deno),
    // because the std objects are linked ahead of the bulk of the program's
    // own data. A 1 MiB prefix is therefore enough, and it is a prefix on
    // purpose: /usr/bin/node links a Rust component whose std strings sit 19
    // MiB into .rodata, and calling node a Rust program would be wrong.
    //
    // The scan is skipped outright when .comment names producers and rustc is
    // not among them. .comment is the merge of every input object's banner, so
    // if it exists and does not mention rustc then no rustc-produced object was
    // linked in and there is nothing here to find. That is what keeps libLLVM
    // (GCC only) from paying for this at all.
    bool rustStdPath = false, rustCargoPath = false, rustBacktrace = false;
    QString rustcCommitPath;
    bool pyiStrings = false;
    const bool commentRulesOutRust = !gccVersion.isEmpty() || !clangVersion.isEmpty();
    const bool mayBeRust = !rustcVersion.isEmpty() || rustMangled || rustRuntimeSymbol
                        || rustcMetadataSection || !commentRulesOutRust;
    const bool packerOrGoSettled = upxSection || (upxHead && (upxTail || upxBanner))
                                || pyiCookie || goBuildinfoSection || goEdgeMagic;
    if (!packerOrGoSettled && mayBeRust) {
        uint64_t budget = kSigDataPrefixBytes;
        for (const auto &w : dataWindows) {
            if (budget == 0)
                break;
            const uint64_t len = std::min<uint64_t>(windowFor(w.first, w.second), budget);
            if (len < 16)
                continue;
            budget -= len;
            const uint8_t *p = data + w.first;
            if (!rustStdPath)
                rustStdPath = findSig(p, len, "library/std/src/") != nullptr;
            if (!rustCargoPath)
                rustCargoPath = findSig(p, len, ".cargo/registry/") != nullptr;
            if (!rustBacktrace)
                rustBacktrace = findSig(p, len, "RUST_BACKTRACE") != nullptr;
            if (rustcCommitPath.isEmpty()) {
                if (const uint8_t *hit = findSig(p, len, "/rustc/")) {
                    // Only a 40-hex commit counts; "/rustc/" on its own is a
                    // directory name anyone could have.
                    const uint64_t avail = len - static_cast<uint64_t>(hit + 7 - p);
                    if (avail >= 40) {
                        bool allHex = true;
                        for (int i = 0; i < 40 && allHex; ++i) {
                            const uint8_t ch = hit[7 + i];
                            allHex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                        }
                        if (allHex)
                            rustcCommitPath = QString::fromLatin1(
                                reinterpret_cast<const char *>(hit + 7), 40);
                    }
                }
            }
            if (!pyiStrings)
                pyiStrings = findSig(p, len, "pyi-runtime-tmpdir") != nullptr;
        }
    }

    // --- Verdict ---
    //
    // Order matters. A packer rewrites the program it wraps, so what UPX was
    // pointed at cannot be read out of the packed file and "UPX-packed" is the
    // only honest answer. Language runtimes come next because they are specific
    // to one toolchain, and the .comment banners last because they only say
    // which producers contributed an object.
    QStringList evidence;
    const bool upxConfident = upxSection || (upxHead && (upxTail || upxBanner));
    if (upxSection)
        evidence << QStringLiteral("UPX0/UPX1 section names");
    if (upxHead)
        evidence << QStringLiteral("UPX! magic behind the file headers");
    if (upxTail)
        evidence << QStringLiteral("UPX! magic at the end of the file");
    if (upxBanner)
        evidence << QStringLiteral("UPX stub banner");

    if (upxConfident || upxHead || upxTail) {
        out.toolchain = upxVersion.isEmpty() ? QStringLiteral("UPX-packed")
                                            : QStringLiteral("UPX-packed (UPX %1)").arg(upxVersion);
        if (!upxConfident)
            out.toolchain += QStringLiteral(" (likely)");
        out.findings.append({
            upxConfident ? "warn" : "info",
            upxConfident ? QStringLiteral("Packed with UPX") : QStringLiteral("Possibly packed with UPX"),
            QStringLiteral("The real code is compressed and only unpacks at run time, so sections, "
                           "symbols, imports and strings below describe the stub, not the program. "
                           "Evidence: %1.").arg(evidence.join(QStringLiteral(", ")))
        });
        return;
    }

    if (pyiCookie || pyiStrings) {
        out.toolchain = pyiCookie ? QStringLiteral("PyInstaller (Python)")
                                  : QStringLiteral("PyInstaller (likely)");
        out.findings.append({
            "info",
            QStringLiteral("PyInstaller self-extracting bundle"),
            pyiCookie ? QStringLiteral("The file ends in a PyInstaller CArchive (MEI cookie): a Python "
                                       "interpreter and the program's modules are appended to a C "
                                       "bootloader, so the code below is the bootloader's.")
                      : QStringLiteral("pyi- runtime option strings are present but the CArchive cookie "
                                       "is not, so this is a guess.")
        });
        return;
    }

    if (goBuildinfoSection || goEdgeMagic) {
        QString version;
        const uint64_t blobLen = windowFor(goBlobOff, std::min<uint64_t>(goBlobLen, 512));
        if (goBuildinfoSection && blobLen >= kGoBuildInfoHeaderSize + 2
            && findBytes(data + goBlobOff, blobLen, "\xff" " Go buildinf:", 14) == data + goBlobOff) {
            version = goVersionFromBuildinfo(data + goBlobOff, blobLen);
        }
        if (version.isEmpty() && goEdgeMagic) {
            const uint64_t avail = static_cast<uint64_t>(data + size - goEdgeMagic);
            version = goVersionFromBuildinfo(goEdgeMagic, std::min<uint64_t>(avail, 512));
        }
        out.toolchain = version.isEmpty() ? QStringLiteral("Go") : QStringLiteral("Go %1").arg(version);
        return;
    }
    if (goPclntab || goBuildIdSection || goRuntimeSymbol) {
        out.toolchain = QStringLiteral("Go (likely)");
        return;
    }

    // Rust. Mangled names, runtime symbols and a "rustc version" banner all
    // prove the same thing: rustc-produced objects are in the image. None of
    // them proves the program's own code is Rust. /usr/bin/node exports 3293 v0
    // symbols from miniz_oxide, std and ICU4X and carries a rustc banner next
    // to 11104 Itanium-mangled C++ ones, and it is a C++ program. So when
    // .comment also names a C or C++ producer, the read-only data prefix has to
    // corroborate before the file is called Rust; when .comment is silent or
    // names rustc alone there is nothing to weigh the rustc evidence against
    // and it stands by itself.
    //
    // This does not separate a Rust program from a C++ program that links Rust
    // std early: /usr/bin/chromedriver has std's panic paths 27 KiB into
    // .rodata and is reported here as Rust 1.99.0, which overstates what
    // Chromium is. Nothing cheap distinguishes the two -- chromedriver's
    // exported symbols are 61% Rust and it has 25 C++ ones -- and a threshold
    // fitted to this one sample would not be a rule, so the limitation is left
    // standing rather than papered over.
    const int rustStrings = (rustStdPath ? 1 : 0) + (rustCargoPath ? 1 : 0) + (rustBacktrace ? 1 : 0);
    const bool rustObjects = rustMangled || rustRuntimeSymbol || rustcMetadataSection
                          || !rustcCommitPath.isEmpty() || !rustcVersion.isEmpty();
    if (rustObjects && (rustStrings > 0 || !commentRulesOutRust)) {
        out.toolchain = rustcVersion.isEmpty() ? QStringLiteral("Rust")
                                               : QStringLiteral("Rust %1").arg(rustcVersion);
        return;
    }
    if (rustStrings >= 2) {
        // No mangling, no banner, but both the std source paths and the
        // backtrace hint are there: Rust, stripped, built with remapped paths.
        out.toolchain = QStringLiteral("Rust (likely)");
        return;
    }

    for (const auto &m : out.mitigations) {
        if (m.name == QLatin1String(".NET / CLR")) {
            out.toolchain = QStringLiteral(".NET assembly (CLR)");
            return;
        }
    }

    QStringList producers;
    if (!gccVersion.isEmpty())
        producers << QStringLiteral("GCC %1").arg(gccVersion);
    if (!clangVersion.isEmpty())
        producers << QStringLiteral("Clang %1").arg(clangVersion);
    if (!rustcVersion.isEmpty())
        producers << QStringLiteral("rustc %1").arg(rustcVersion);
    if (producers.size() == 1)
        out.toolchain = producers.first();
    else if (producers.size() > 1)
        out.toolchain = QStringLiteral("Mixed objects: %1").arg(producers.join(QStringLiteral(", ")));
}

void buildDefensiveTriage(ParsedBinary &out) {
    static const QSet<QString> kPackerNames{"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".petite", ".nsp0"};

    // A Mach-O object holds all its sections in one unnamed RWX segment that the
    // linker later splits up, so W+X there says nothing about the program.
    const bool machoObject = (out.fileType == QLatin1String("Mach-O Object"));

    for (const auto &sec : out.sections) {
        if (sec.writable && sec.executable && !machoObject) {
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
        if ((seg.type == "PT_LOAD" || seg.type.startsWith("__")) && seg.writable && seg.executable) {
            out.findings.append({
                "warn",
                QString("Writable + Executable segment (%1)").arg(seg.type),
                QString("%1 at 0x%2 maps RWX memory.").arg(seg.type).arg(seg.virtualAddress, 0, 16)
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

void markRiskyImports(ParsedBinary &out) {
    const bool isMachO = out.format.startsWith(QLatin1String("Mach-O"));
    QStringList names;
    for (auto &sym : out.symbols) {
        if (sym.kind != QLatin1String("Import"))
            continue;
        const QString name = isMachO ? withoutMachOUnderscore(sym.rawName) : sym.rawName;
        sym.risk = riskOfImport(name);
        if (!sym.risk.isEmpty() && !names.contains(name) && names.size() < 64)
            names.append(name);
    }
    if (names.contains(QLatin1String("gets"))) {
        out.findings.append({"warn", "Imports gets()",
                             "gets() has no way to limit its input; any long line overflows the buffer."});
    }
    if (!names.isEmpty()) {
        out.findings.append({"info", QString("Imports worth checking: %1").arg(names.size()),
                             names.join(", ") + ". Not a bug by itself; look at how they are called."});
    }
    for (const auto &s : out.strings) {
        if (s.value == QLatin1String("/bin/sh") && s.virtualAddress != 0) {
            out.findings.append({"info", "Contains \"/bin/sh\"",
                                 QString("At 0x%1.").arg(s.virtualAddress, 0, 16)});
            break;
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

QString BinaryParser::demangleSymbol(const QString &raw) {
    uint64_t budget = kMaxDemangledLength;
    return demangleWithin(raw, &budget);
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
    const int n = static_cast<int>(std::min<size_t>(static_cast<size_t>(buckets), size));
    profile.reserve(n);
    const size_t un = static_cast<size_t>(n);
    const size_t q = size / un;
    const size_t rem = size % un;
    for (int i = 0; i < n; ++i) {
        const size_t ui = static_cast<size_t>(i);
        const size_t start = q * ui + static_cast<size_t>((static_cast<uint64_t>(rem) * ui) / un);
        const size_t end = q * (ui + 1) + static_cast<size_t>((static_cast<uint64_t>(rem) * (ui + 1)) / un);
        profile.append(shannonEntropy(data + start, end > start ? (end - start) : 1));
    }
    return profile;
}

QVector<ExtractedString> BinaryParser::extractStrings(const uint8_t *data, size_t size,
                                                      const ParsedBinary &meta,
                                                      int minLength,
                                                      int maxStrings) {
    QVector<ExtractedString> result;
    if (!data || size == 0 || minLength < 2 || maxStrings <= 0)
        return result;

    auto isPrintable = [](uint8_t b) { return (b >= 0x20 && b <= 0x7e) || b == '\t'; };

    // Budget the two passes separately. With a single shared quota the ASCII
    // pass used it all up on any real-world binary, so the UTF-16 pass below
    // never ran a single iteration and wide strings silently never appeared.
    const int utf16Reserve = std::max(1, maxStrings / 4);
    const int asciiBudget = std::max(1, maxStrings - utf16Reserve);

    size_t i = 0;
    int asciiCount = 0;
    while (i < size && asciiCount < asciiBudget) {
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
            ++asciiCount;
        }
    }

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
    linkStringReferences(data, size, meta, result);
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

    // Both Mach-O entry points have to read a header before the dispatch below
    // can name a format at all, so they are classified up front. The fat header
    // is the reason: 0xcafebabe alone does not mean universal binary, since a
    // Java class file starts with the same four bytes, and calling a .class a
    // Mach-O would be a worse answer than calling it raw. Only once the slice
    // count and the fat_arch table have checked out has the file claimed to be
    // a container, and from there a bad slice is an error and not a hint that
    // this was some other format.
    const MachOImageKind machoThin = classifyMachOMagic(data, size, 0);
    MachOFatHeader machoFat;
    const bool machoIsFat = readMachOFatHeader(data, size, &machoFat);

    // The format is set from the magic up front: a parse that bails out half
    // way through still has to report what the file claims to be. Each parser
    // overwrites it with the exact variant (ELF64, PE32+, ...) once it knows.
    if (size >= 4 && std::memcmp(data, "\x7f""ELF", 4) == 0) {
        out.format = "ELF";
        parseElf(data, size, out);
    } else if (size >= 64 && data[0] == 'M' && data[1] == 'Z') {
        out.format = "PE";
        parsePe(data, size, out);
    } else if (machoThin.valid) {
        out.format = "Mach-O";
        parseMachOImage(data, 0, size, machoThin.is64, machoThin.littleEndian, out);
    } else if (machoIsFat) {
        out.format = "Mach-O Universal";
        parseMachOFat(data, size, machoFat, out);
    } else {
        out.format = "Raw";
        out.fileType = "Unrecognized / Raw Binary";
        out.architecture = "Unknown";
        out.endianness = "Unknown";
    }

    out.valid = out.error.isEmpty();
    if (!out.valid) {
        if (out.architecture.isEmpty())
            out.architecture = "Unknown";
        if (out.endianness.isEmpty())
            out.endianness = "Unknown";
    }
    out.strings = extractStrings(data, size, out, minStringLength);
    // Before buildDefensiveTriage, so that "Packed with UPX" is the first thing
    // in the findings list rather than the last: everything the triage pass has
    // to say about a packed file is a consequence of it being packed.
    detectToolchain(data, size, out);
    markRiskyImports(out);
    buildDefensiveTriage(out);
    return out;
}
