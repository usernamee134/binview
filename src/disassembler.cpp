#include "disassembler.h"
#include "machinecode.h"

#include <algorithm>
#include <array>
#include <memory>

namespace {

constexpr int kMaxCommentChars = 80;

struct InsnDeleter {
    void operator()(cs_insn *insn) const { cs_free(insn, 1); }
};

QString hex(uint64_t value) {
    return QStringLiteral("0x%1").arg(value, 0, 16);
}

bool inGroup(csh handle, const cs_insn *insn, unsigned group) {
    return cs_insn_group(handle, insn, group);
}

} // namespace

Disassembler::Disassembler(const uint8_t *data, size_t size, const ParsedBinary &meta)
    : m_data(data), m_size(size), m_meta(&meta) {
    const bool isPe = meta.format.startsWith(QLatin1String("PE"));
    for (const auto &sym : meta.symbols) {
        if (sym.kind == QLatin1String("Import")) {
            if (sym.gotAddress != 0)
                m_slots.insert(sym.gotAddress, sym.name);
            if (isPe && sym.address != 0)
                m_slots.insert(sym.address, sym.name);
            if (sym.pltAddress != 0) {
                m_stubs.insert(sym.pltAddress);
                m_functions.insert(sym.pltAddress, isPe ? sym.name : sym.name + QLatin1String("@plt"));
            }
            continue;
        }
        if (sym.address == 0)
            continue;
        if (sym.type == QLatin1String("FUNC") || sym.type == QLatin1String("IFUNC")) {
            // Aliases: a global name says more than a local one.
            if (!m_functions.contains(sym.address) || sym.kind == QLatin1String("Export"))
                m_functions.insert(sym.address, sym.name);
            if (sym.size != 0)
                m_functionSizes.insert(sym.address, sym.size);
        } else if (sym.type == QLatin1String("OBJECT")) {
            m_objects.insert(sym.address, sym.name);
            if (sym.size != 0)
                m_objectSizes.insert(sym.address, sym.size);
        }
    }
    m_functionStarts = m_functions.keys();
    std::sort(m_functionStarts.begin(), m_functionStarts.end());
    m_objectStarts = m_objects.keys();
    std::sort(m_objectStarts.begin(), m_objectStarts.end());

    for (int i = 0; i < meta.strings.size(); ++i)
        if (meta.strings[i].virtualAddress != 0)
            m_strings.append(i);
    std::sort(m_strings.begin(), m_strings.end(), [&](int a, int b) {
        return meta.strings[a].virtualAddress < meta.strings[b].virtualAddress;
    });
}

bool Disassembler::resolve(const QString &expr, uint64_t *address) const {
    if (!m_meta)
        return false;
    const QString wanted = expr.trimmed();
    if (wanted.isEmpty())
        return false;
    // "main" has to find _main in a Mach-O file, and "ns::f" the only ns::f(int).
    const BinarySymbol *loose = nullptr;
    for (const auto &sym : m_meta->symbols) {
        const uint64_t at = sym.kind == QLatin1String("Import") ? sym.pltAddress : sym.address;
        if (at == 0 || sym.type == QLatin1String("OBJECT") || sym.type == QLatin1String("TLS"))
            continue;
        if (sym.name == wanted || sym.rawName == wanted) {
            *address = at;
            return true;
        }
        if (!loose && (sym.rawName == QLatin1Char('_') + wanted
                       || (sym.name.startsWith(wanted) && sym.name.size() > wanted.size()
                           && sym.name.at(wanted.size()) == QLatin1Char('('))))
            loose = &sym;
    }
    if (loose) {
        *address = loose->kind == QLatin1String("Import") ? loose->pltAddress : loose->address;
        return true;
    }
    QString digits = wanted;
    if (digits.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
        digits = digits.mid(2);
    if (digits.isEmpty() || !std::all_of(digits.cbegin(), digits.cend(), [](QChar c) {
            return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F');
        }))
        return false;
    bool ok = false;
    *address = digits.toULongLong(&ok, 16);
    return ok;
}

QString Disassembler::describe(uint64_t address) const {
    if (const auto it = m_slots.constFind(address); it != m_slots.constEnd())
        return *it;
    if (const auto it = m_functions.constFind(address); it != m_functions.constEnd())
        return *it;
    if (const auto it = m_objects.constFind(address); it != m_objects.constEnd())
        return *it;
    auto it = std::upper_bound(m_strings.cbegin(), m_strings.cend(), address, [&](uint64_t va, int i) {
        return va < m_meta->strings[i].virtualAddress;
    });
    if (it == m_strings.cbegin())
        return shortString(address);
    const ExtractedString &s = m_meta->strings[*--it];
    const uint64_t skip = (address - s.virtualAddress) / (s.encoding == QLatin1String("ASCII") ? 1 : 2);
    if (skip >= static_cast<uint64_t>(s.value.size()))
        return shortString(address);
    QString text = s.value.mid(static_cast<qsizetype>(skip), kMaxCommentChars + 1);
    if (text.size() > kMaxCommentChars)
        text = text.left(kMaxCommentChars) + QStringLiteral("…");
    return QLatin1Char('"') + text + QLatin1Char('"');
}

// "%s" is below the length at which strings are extracted, yet as an argument it
// is exactly what one wants to see.
QString Disassembler::shortString(uint64_t address) const {
    uint64_t offset = 0;
    if (!m_meta->vaToOffset(address, &offset) || offset >= m_size)
        return {};
    for (const auto &section : m_meta->sections)
        if (section.executable && !section.type.startsWith(QLatin1String("__"))
            && offset >= section.fileOffset && offset - section.fileOffset < section.fileSize)
            return {};
    QString text;
    for (uint64_t i = offset; i < m_size && text.size() < 32; ++i) {
        const uint8_t c = m_data[i];
        if (c == 0)
            return text.isEmpty() ? QString() : QLatin1Char('"') + text + QLatin1Char('"');
        if (c == '\n')
            text += QLatin1String("\\n");
        else if (c >= 0x20 && c <= 0x7e)
            text += QLatin1Char(static_cast<char>(c));
        else
            return {};
    }
    return {};
}

Disassembly Disassembler::disassemble(uint64_t address, int count) const {
    Disassembly out;
    out.address = address;
    if (!m_meta || !m_data) {
        out.error = QStringLiteral("No file is open.");
        return out;
    }
    const CapstoneHandle decoder(*m_meta);
    if (!decoder.valid()) {
        out.error = QStringLiteral("Disassembly is not supported for %1.").arg(m_meta->architecture);
        return out;
    }

    CodeRegion region;
    for (const CodeRegion &r : codeRegions(*m_meta, m_size))
        if (address >= r.address && address - r.address < r.size)
            region = r;
    if (region.size == 0) {
        out.error = QStringLiteral("Address %1 is not in executable code.").arg(hex(address));
        return out;
    }

    const QString name = m_functions.value(address);
    out.title = name.isEmpty() ? hex(address) : name + QLatin1String(" @ ") + hex(address);

    uint64_t end = region.address + region.size;
    const uint64_t knownSize = m_functionSizes.value(address, 0);
    const bool sized = count <= 0 && knownSize != 0 && knownSize <= end - address;
    if (sized) {
        end = address + knownSize;
    } else if (count <= 0) {
        const auto next = std::upper_bound(m_functionStarts.cbegin(), m_functionStarts.cend(), address);
        if (next != m_functionStarts.cend())
            end = std::min(end, *next);
    }
    const int limit = count > 0 ? count : kDefaultLimit;

    const csh handle = decoder.get();
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    const std::unique_ptr<cs_insn, InsnDeleter> insn(cs_malloc(handle));
    if (!insn) {
        out.error = QStringLiteral("Out of memory.");
        return out;
    }

    uint64_t at = address;
    uint64_t furthest = address; // The function reaches at least this far
    std::array<uint64_t, 32> pages{}; // ARM64: what adrp put in each register
    while (at < end) {
        if (out.lines.size() >= limit) {
            out.truncated = count <= 0;
            break;
        }
        const uint8_t *code = m_data + region.fileOffset + (at - region.address);
        size_t left = static_cast<size_t>(end - at);
        uint64_t next = at;
        DisasmLine line;
        line.address = at;
        if (at != address)
            line.label = m_functions.value(at);
        else
            line.label = name;

        const uint8_t *cursor = code;
        if (!cs_disasm_iter(handle, &cursor, &left, &next, insn.get())) {
            const uint64_t step = std::min<uint64_t>(decoder.alignment(), end - at);
            line.bytes = QByteArray(reinterpret_cast<const char *>(code), static_cast<qsizetype>(step));
            line.text = QStringLiteral("(bad)");
            out.lines.append(line);
            at += step;
            continue;
        }
        line.bytes = QByteArray(reinterpret_cast<const char *>(insn->bytes), insn->size);
        line.text = QString::fromLatin1(insn->mnemonic);
        if (insn->op_str[0] != '\0')
            line.text += QLatin1Char(' ') + QString::fromLatin1(insn->op_str);

        const bool isCall = inGroup(handle, insn.get(), CS_GRP_CALL);
        const bool isJump = inGroup(handle, insn.get(), CS_GRP_JUMP);
        bool unconditional = inGroup(handle, insn.get(), CS_GRP_RET);

        uint64_t reference = 0;
        if (decoder.isX86()) {
            const cs_x86 &x = insn->detail->x86;
            for (int i = 0; i < x.op_count; ++i) {
                const cs_x86_op &op = x.operands[i];
                if (op.type == X86_OP_IMM) {
                    const uint64_t value = static_cast<uint64_t>(op.imm);
                    if (isCall || isJump)
                        line.target = value;
                    else if (m_meta->imageBase >= 0x1000 && value >= m_meta->imageBase)
                        reference = value;
                } else if (op.type == X86_OP_MEM) {
                    if (op.mem.base == X86_REG_RIP)
                        reference = next + static_cast<uint64_t>(op.mem.disp);
                    else if (op.mem.base == X86_REG_INVALID && op.mem.index == X86_REG_INVALID
                             && op.mem.segment == X86_REG_INVALID)
                        reference = static_cast<uint64_t>(op.mem.disp);
                }
            }
            unconditional = unconditional || insn->id == X86_INS_JMP || insn->id == X86_INS_LJMP
                         || insn->id == X86_INS_HLT || insn->id == X86_INS_UD2;
        } else {
            const cs_arm64 &a = insn->detail->arm64;
            auto pageOf = [&](unsigned reg) -> uint64_t * {
                return reg >= ARM64_REG_X0 && reg <= ARM64_REG_X28 ? &pages[reg - ARM64_REG_X0] : nullptr;
            };
            if ((isCall || isJump) && a.op_count > 0 && a.operands[a.op_count - 1].type == ARM64_OP_IMM) {
                line.target = static_cast<uint64_t>(a.operands[a.op_count - 1].imm);
            } else if (insn->id == ARM64_INS_ADRP && a.op_count == 2) {
                if (uint64_t *page = pageOf(a.operands[0].reg))
                    *page = static_cast<uint64_t>(a.operands[1].imm);
            } else if (insn->id == ARM64_INS_ADR && a.op_count == 2) {
                reference = static_cast<uint64_t>(a.operands[1].imm);
            } else if (insn->id == ARM64_INS_ADD && a.op_count == 3 && a.operands[2].type == ARM64_OP_IMM) {
                const uint64_t *page = pageOf(a.operands[1].reg);
                if (page && *page != 0 && a.operands[2].shift.value == 0)
                    reference = *page + static_cast<uint64_t>(a.operands[2].imm);
                if (uint64_t *result = pageOf(a.operands[0].reg))
                    *result = 0;
            } else if (a.op_count == 2 && a.operands[1].type == ARM64_OP_MEM) {
                const uint64_t *page = pageOf(a.operands[1].mem.base);
                if (page && *page != 0 && a.operands[1].mem.index == ARM64_REG_INVALID)
                    reference = *page + static_cast<uint64_t>(static_cast<int64_t>(a.operands[1].mem.disp));
            }
            if (isCall)
                std::fill(pages.begin(), pages.begin() + 19, 0); // Caller-saved
            unconditional = unconditional || insn->id == ARM64_INS_BR || insn->id == ARM64_INS_BRK
                         || (insn->id == ARM64_INS_B && a.cc == ARM64_CC_INVALID);
        }

        if (line.target != 0)
            line.comment = m_functions.value(line.target);
        else if (reference != 0) {
            line.comment = describe(reference);
            if (line.comment.isEmpty())
                line.comment = hex(reference); // Spares the reader adding up rip + disp
        }
        out.lines.append(line);

        // Without a symbol size the function ends at the first instruction that
        // does not fall through and that no earlier branch jumps past.
        if (isJump && line.target > at && line.target < end)
            furthest = std::max(furthest, line.target);
        at = next;
        if (count <= 0 && !sized && unconditional && at > furthest)
            break;
    }
    return out;
}
