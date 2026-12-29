#include "ropgadgets.h"
#include "machinecode.h"

#include <QHash>
#include <algorithm>
#include <string>

namespace {

constexpr int kMinInstructions = 2;
constexpr int kMaxInstructions = 12;
constexpr int kMaxX86InsnBytes = 15;
constexpr uint64_t kMaxX86Lookback = 48;

// 48-byte x86 lookback plus at most a 5-byte terminator (41 ff 64 24 00).
constexpr size_t kMaxWindow = 64;
constexpr size_t kTermRingSize = 8;
constexpr size_t kTermRingMask = kTermRingSize - 1;

constexpr qsizetype kMaxGadgets = 200000;
constexpr uint64_t kMaxDecodedInstructions = 20000000ULL;

// Bounds the raw-byte cache on crafted inputs that emit many encodings of the
// same gadget text; text deduplication still enforces correctness past this.
constexpr qsizetype kMaxSeenBytes = 500000;

class CapstoneInsn {
public:
    explicit CapstoneInsn(csh handle) : m_insn(cs_malloc(handle)) {}
    ~CapstoneInsn() {
        if (m_insn)
            cs_free(m_insn, 1);
    }
    CapstoneInsn(const CapstoneInsn &) = delete;
    CapstoneInsn &operator=(const CapstoneInsn &) = delete;

    cs_insn *get() const { return m_insn; }
    explicit operator bool() const { return m_insn != nullptr; }

private:
    cs_insn *m_insn = nullptr;
};

struct WindowNode {
    bool valid = false;
    bool pcRelative = false;
    bool fromCache = false;
    uint8_t insnCount = 0;
    uint8_t nextRel = 0;
    uint32_t textOff = 0;
    uint16_t textLen = 0;
};

uint32_t readLe32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0])
         | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16)
         | (static_cast<uint32_t>(p[3]) << 24);
}

bool hasControlTransferGroup(const cs_detail *detail) {
    if (!detail)
        return false;
    const uint8_t count = std::min<uint8_t>(detail->groups_count,
                                            static_cast<uint8_t>(sizeof(detail->groups)));
    for (uint8_t i = 0; i < count; ++i) {
        switch (detail->groups[i]) {
        case CS_GRP_JUMP:
        case CS_GRP_CALL:
        case CS_GRP_RET:
        case CS_GRP_INT:
        case CS_GRP_IRET:
        case CS_GRP_BRANCH_RELATIVE:
            return true;
        default:
            break;
        }
    }
    return false;
}

bool isX86ControlTransfer(const cs_insn *insn) {
    if (hasControlTransferGroup(insn->detail))
        return true;
    // Capstone does not place every syscall/sysret variant in CS_GRP_INT or
    // CS_GRP_RET across all versions, so check the IDs as well.
    switch (insn->id) {
    case X86_INS_SYSCALL:
    case X86_INS_SYSENTER:
    case X86_INS_SYSEXIT:
    case X86_INS_SYSRET:
    case X86_INS_INT:
    case X86_INS_INT1:
    case X86_INS_INT3:
    case X86_INS_INTO:
    case X86_INS_RET:
    case X86_INS_RETF:
    case X86_INS_RETFQ:
    case X86_INS_IRET:
    case X86_INS_IRETD:
    case X86_INS_IRETQ:
    case X86_INS_JMP:
    case X86_INS_LJMP:
    case X86_INS_CALL:
    case X86_INS_LCALL:
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
        return true;
    default:
        return false;
    }
}

bool isX86Terminator(const cs_insn *insn) {
    switch (insn->id) {
    case X86_INS_RET:
    case X86_INS_SYSCALL:
    case X86_INS_SYSENTER:
        return true;
    case X86_INS_INT:
        return insn->detail
            && insn->detail->x86.op_count == 1
            && insn->detail->x86.operands[0].type == X86_OP_IMM
            && insn->detail->x86.operands[0].imm == 0x80;
    case X86_INS_JMP:
    case X86_INS_CALL: {
        if (!insn->detail || insn->detail->x86.op_count != 1)
            return false;
        const cs_x86_op &op = insn->detail->x86.operands[0];
        if (op.type == X86_OP_REG)
            return true;
        if (op.type == X86_OP_MEM) {
            return op.mem.base != X86_REG_INVALID
                && op.mem.base != X86_REG_RIP
                && op.mem.base != X86_REG_EIP
                && op.mem.index == X86_REG_INVALID
                && op.mem.disp == 0
                && op.mem.segment == X86_REG_INVALID;
        }
        return false;
    }
    default:
        return false;
    }
}

bool isX86PcRelative(const cs_insn *insn) {
    if (!insn->detail)
        return false;
    const cs_x86 &x = insn->detail->x86;
    const uint8_t count = std::min<uint8_t>(x.op_count, 8);
    for (uint8_t i = 0; i < count; ++i) {
        const cs_x86_op &op = x.operands[i];
        if (op.type == X86_OP_MEM
            && (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_EIP)) {
            return true;
        }
    }
    return false;
}

bool isArm64TerminatorWord(uint32_t w) {
    // RET/BR/BLR encode Rn in bits [9:5]; SVC encodes imm16 in bits [20:5].
    const uint32_t branch = w & 0xfffffc1fU;
    if (branch == 0xd65f0000U || branch == 0xd61f0000U || branch == 0xd63f0000U)
        return true;
    return (w & 0xffe0001fU) == 0xd4000001U;
}

bool isArm64Terminator(const cs_insn *insn) {
    switch (insn->id) {
    case ARM64_INS_RET:
    case ARM64_INS_BR:
    case ARM64_INS_BLR:
    case ARM64_INS_SVC:
        return true;
    default:
        return false;
    }
}

bool isArm64ControlTransfer(const cs_insn *insn) {
    if (hasControlTransferGroup(insn->detail))
        return true;
    switch (insn->id) {
    case ARM64_INS_B:
    case ARM64_INS_BL:
    case ARM64_INS_BR:
    case ARM64_INS_BLR:
    case ARM64_INS_RET:
    case ARM64_INS_ERET:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
    case ARM64_INS_SVC:
    case ARM64_INS_HVC:
    case ARM64_INS_SMC:
    case ARM64_INS_BRK:
    case ARM64_INS_HLT:
        return true;
    default:
        return false;
    }
}

bool isArm64PcRelative(const cs_insn *insn) {
    switch (insn->id) {
    case ARM64_INS_ADR:
    case ARM64_INS_ADRP:
        return true;
    case ARM64_INS_LDR:
    case ARM64_INS_LDRSW:
    case ARM64_INS_PRFM:
        // Literal loads take a computed PC-relative address as an immediate
        // second operand, whereas base+offset loads use ARM64_OP_MEM.
        return insn->detail
            && insn->detail->arm64.op_count >= 2
            && insn->detail->arm64.operands[1].type == ARM64_OP_IMM;
    default:
        return false;
    }
}

void appendInsnText(std::string &arena, const cs_insn *insn, uint32_t *offOut, uint16_t *lenOut) {
    const size_t start = arena.size();
    auto appendPart = [&](const char *s, bool separate) {
        bool pendingSpace = separate;
        for (const char *p = s; *p != '\0'; ++p) {
            const char ch = *p;
            if (ch == ' ' || ch == '\t') {
                if (arena.size() > start)
                    pendingSpace = true;
                continue;
            }
            if (pendingSpace && arena.size() > start) {
                arena.push_back(' ');
                pendingSpace = false;
            }
            arena.push_back(ch);
        }
    };
    appendPart(insn->mnemonic, false);
    appendPart(insn->op_str, arena.size() > start);
    *offOut = static_cast<uint32_t>(start);
    *lenOut = static_cast<uint16_t>(arena.size() - start);
}

struct SearchState {
    csh handle = 0;
    cs_insn *insn = nullptr;
    int maxInsns = 6;
    bool isX8664 = false;
    uint64_t decodedInsns = 0;

    // Non-owning slices into the caller's input buffer, destroyed before
    // findRopGadgets returns, so lookups avoid per-candidate heap allocations.
    // Value is the decoded instruction count of that byte sequence.
    QHash<QByteArray, uint8_t> seenBytes;
    QHash<QString, qsizetype> textToIndex;
    std::string textArena;
    std::string fullText;
    RopResult result;

    bool decodeOne(const uint8_t *ptr, size_t avail, uint64_t addr) {
        if (decodedInsns >= kMaxDecodedInstructions) {
            result.truncated = true;
            return false;
        }
        ++decodedInsns;
        const uint8_t *code = ptr;
        size_t rem = avail;
        uint64_t curAddr = addr;
        return cs_disasm_iter(handle, &code, &rem, &curAddr, insn);
    }

    bool recordGadget(uint64_t addr, const char *rawPtr, size_t rawLen) {
        const QString text = QString::fromLatin1(fullText.data(), static_cast<qsizetype>(fullText.size()));
        const auto it = textToIndex.constFind(text);
        if (it == textToIndex.cend()) {
            if (result.gadgets.size() >= kMaxGadgets) {
                result.truncated = true;
                return false;
            }
            textToIndex.insert(text, result.gadgets.size());
            result.gadgets.append({addr, text, QByteArray(rawPtr, static_cast<qsizetype>(rawLen))});
        } else {
            RopGadget &existing = result.gadgets[it.value()];
            if (addr < existing.address) {
                existing.address = addr;
                existing.bytes = QByteArray(rawPtr, static_cast<qsizetype>(rawLen));
            }
        }
        return true;
    }

    bool processX86Terminator(const uint8_t *regionPtr, uint64_t regionAddr,
                              uint64_t termEnd, uint64_t minTermStart, uint64_t maxTermStart) {
        const uint64_t lookback = static_cast<uint64_t>(
            std::min((maxInsns - 1) * kMaxX86InsnBytes, static_cast<int>(kMaxX86Lookback)));
        const uint64_t minStart = (minTermStart > lookback) ? (minTermStart - lookback) : 0;
        const size_t windowSize = static_cast<size_t>(termEnd - minStart);
        if (windowSize == 0 || windowSize > kMaxWindow)
            return true;
        const size_t maxStartRel = static_cast<size_t>(maxTermStart - minStart);

        WindowNode nodes[kMaxWindow]{};
        textArena.clear();

        auto materialize = [&](size_t startRel) -> bool {
            size_t cur = startRel;
            while (cur < windowSize && nodes[cur].fromCache) {
                if (!decodeOne(regionPtr + minStart + cur, windowSize - cur, regionAddr + minStart + cur))
                    return false;
                const size_t step = insn->size;
                if (step == 0 || cur + step > windowSize)
                    return false;
                appendInsnText(textArena, insn, &nodes[cur].textOff, &nodes[cur].textLen);
                nodes[cur].nextRel = static_cast<uint8_t>(cur + step);
                nodes[cur].fromCache = false;
                cur += step;
            }
            return true;
        };

        // Walking backwards lets each offset reuse the suffix already decoded
        // for higher offsets instead of re-decoding the tail up to maxInsns times.
        for (size_t rel = maxStartRel + 1; rel-- > 0;) {
            const uint64_t pos = minStart + rel;
            const size_t rawLen = windowSize - rel;
            const char *rawPtr = reinterpret_cast<const char *>(regionPtr + pos);
            const QByteArray rawKey = QByteArray::fromRawData(rawPtr, static_cast<qsizetype>(rawLen));

            // Terminators are processed in strictly increasing termEnd order, so
            // any repeat of the same raw bytes has a strictly higher address.
            const auto cached = seenBytes.constFind(rawKey);
            if (cached != seenBytes.cend()) {
                nodes[rel].valid = true;
                nodes[rel].pcRelative = false;
                nodes[rel].fromCache = true;
                nodes[rel].insnCount = cached.value();
                continue;
            }

            if (!decodeOne(regionPtr + pos, rawLen, regionAddr + pos)) {
                if (result.truncated)
                    return false;
                continue;
            }
            const size_t step = insn->size;
            if (step == 0 || rel + step > windowSize)
                continue;
            const size_t nextRel = rel + step;

            if (nextRel == windowSize) {
                if (!isX86Terminator(insn))
                    continue;
                nodes[rel].valid = true;
                nodes[rel].pcRelative = isX86PcRelative(insn);
                nodes[rel].fromCache = false;
                nodes[rel].insnCount = 1;
                nodes[rel].nextRel = static_cast<uint8_t>(windowSize);
            } else {
                if (!nodes[nextRel].valid || nodes[nextRel].insnCount >= maxInsns)
                    continue;
                if (isX86ControlTransfer(insn))
                    continue;
                nodes[rel].valid = true;
                nodes[rel].pcRelative = nodes[nextRel].pcRelative || isX86PcRelative(insn);
                nodes[rel].fromCache = false;
                nodes[rel].insnCount = static_cast<uint8_t>(nodes[nextRel].insnCount + 1);
                nodes[rel].nextRel = static_cast<uint8_t>(nextRel);
            }
            appendInsnText(textArena, insn, &nodes[rel].textOff, &nodes[rel].textLen);

            bool ok = true;
            fullText.clear();
            size_t r = rel;
            while (r < windowSize) {
                if (nodes[r].fromCache && !materialize(r)) {
                    if (result.truncated)
                        return false;
                    ok = false;
                    break;
                }
                if (!fullText.empty())
                    fullText.append(" ; ", 3);
                fullText.append(textArena.data() + nodes[r].textOff, nodes[r].textLen);
                if (nodes[r].nextRel <= r) {
                    ok = false;
                    break;
                }
                r = nodes[r].nextRel;
            }
            if (!ok)
                continue;

            if (!recordGadget(regionAddr + pos, rawPtr, rawLen))
                return false;
            if (!nodes[rel].pcRelative && seenBytes.size() < kMaxSeenBytes)
                seenBytes.insert(rawKey, nodes[rel].insnCount);
        }
        return true;
    }

    bool scanX86Region(const uint8_t *p, uint64_t regionAddr, uint64_t len) {
        // Streaming ring buffer keeps terminator tracking O(1) in memory even on
        // a file filled with 0xc3, while emitting termEnd in strictly ascending order.
        struct TermSlot {
            bool active = false;
            uint64_t end = 0;
            uint64_t minStart = 0;
            uint64_t maxStart = 0;
        };
        TermSlot ring[kTermRingSize]{};

        auto addTerm = [&](uint64_t start, uint64_t end) {
            TermSlot &slot = ring[end & kTermRingMask];
            if (!slot.active || slot.end != end) {
                slot = {true, end, start, start};
            } else {
                if (start < slot.minStart)
                    slot.minStart = start;
                if (start > slot.maxStart)
                    slot.maxStart = start;
            }
        };

        auto checkFf = [&](uint64_t termStart, uint64_t ffOff) {
            if (len - ffOff < 2 || p[ffOff] != 0xff)
                return;
            const uint8_t modrm = p[ffOff + 1];
            const uint8_t reg = (modrm >> 3) & 7;
            if (reg != 2 && reg != 4)
                return;
            const uint8_t mod = (modrm >> 6) & 3;
            const uint8_t rm = modrm & 7;
            if (mod == 3) {
                addTerm(termStart, ffOff + 2);
            } else if (mod == 0 && rm != 4 && rm != 5) {
                addTerm(termStart, ffOff + 2);
            } else if (mod == 0 && rm == 4 && len - ffOff >= 3) {
                const uint8_t sib = p[ffOff + 2];
                if ((sib & 0x38) == 0x20 && (sib & 0x07) != 5)
                    addTerm(termStart, ffOff + 3);
            } else if (mod == 1 && rm != 4 && len - ffOff >= 3 && p[ffOff + 2] == 0) {
                addTerm(termStart, ffOff + 3);
            } else if (mod == 1 && rm == 4 && len - ffOff >= 4 && p[ffOff + 3] == 0) {
                const uint8_t sib = p[ffOff + 2];
                if ((sib & 0x38) == 0x20)
                    addTerm(termStart, ffOff + 4);
            }
        };

        for (uint64_t i = 0; i < len; ++i) {
            const uint8_t b = p[i];
            if (b == 0xc3) {
                addTerm(i, i + 1);
            } else if (b == 0xc2 && len - i >= 3) {
                addTerm(i, i + 3);
            } else if (b == 0x0f && len - i >= 2 && (p[i + 1] == 0x05 || p[i + 1] == 0x34)) {
                addTerm(i, i + 2);
            } else if (b == 0xcd && len - i >= 2 && p[i + 1] == 0x80) {
                addTerm(i, i + 2);
            } else if (b == 0xff) {
                checkFf(i, i);
            } else if (isX8664 && b == 0x41) {
                checkFf(i, i + 1);
            }

            const uint64_t flushEnd = i + 1;
            TermSlot &slot = ring[flushEnd & kTermRingMask];
            if (slot.active && slot.end == flushEnd) {
                const TermSlot cur = slot;
                slot.active = false;
                if (!processX86Terminator(p, regionAddr, cur.end, cur.minStart, cur.maxStart))
                    return false;
            }
        }
        return true;
    }

    bool processArm64Terminator(const uint8_t *regionPtr, uint64_t regionAddr, uint64_t termStart) {
        const uint64_t termEnd = termStart + 4;
        const size_t maxSlots = static_cast<size_t>(
            std::min<uint64_t>(termStart / 4 + 1, static_cast<uint64_t>(maxInsns)));
        const uint64_t minStart = termEnd - static_cast<uint64_t>(maxSlots) * 4;

        WindowNode nodes[kMaxInstructions]{};
        textArena.clear();

        for (size_t s = maxSlots; s-- > 0;) {
            const uint64_t pos = minStart + static_cast<uint64_t>(s) * 4;
            const size_t rawLen = static_cast<size_t>(termEnd - pos);
            const char *rawPtr = reinterpret_cast<const char *>(regionPtr + pos);
            const QByteArray rawKey = QByteArray::fromRawData(rawPtr, static_cast<qsizetype>(rawLen));

            const auto cached = seenBytes.constFind(rawKey);
            if (cached != seenBytes.cend()) {
                nodes[s].valid = true;
                nodes[s].pcRelative = false;
                nodes[s].fromCache = true;
                nodes[s].insnCount = cached.value();
                continue;
            }

            if (!decodeOne(regionPtr + pos, 4, regionAddr + pos)) {
                if (result.truncated)
                    return false;
                break;
            }
            if (insn->size != 4)
                break;

            if (s == maxSlots - 1) {
                if (!isArm64Terminator(insn))
                    break;
                nodes[s].insnCount = 1;
                nodes[s].pcRelative = false;
            } else {
                if (isArm64ControlTransfer(insn))
                    break;
                nodes[s].insnCount = static_cast<uint8_t>(nodes[s + 1].insnCount + 1);
                nodes[s].pcRelative = nodes[s + 1].pcRelative || isArm64PcRelative(insn);
            }
            nodes[s].valid = true;
            nodes[s].fromCache = false;
            appendInsnText(textArena, insn, &nodes[s].textOff, &nodes[s].textLen);

            bool ok = true;
            fullText.clear();
            for (size_t r = s; r < maxSlots; ++r) {
                if (nodes[r].fromCache) {
                    const uint64_t rPos = minStart + static_cast<uint64_t>(r) * 4;
                    if (!decodeOne(regionPtr + rPos, 4, regionAddr + rPos)) {
                        if (result.truncated)
                            return false;
                        ok = false;
                        break;
                    }
                    appendInsnText(textArena, insn, &nodes[r].textOff, &nodes[r].textLen);
                    nodes[r].fromCache = false;
                }
                if (!fullText.empty())
                    fullText.append(" ; ", 3);
                fullText.append(textArena.data() + nodes[r].textOff, nodes[r].textLen);
            }
            if (!ok)
                continue;

            if (!recordGadget(regionAddr + pos, rawPtr, rawLen))
                return false;
            if (!nodes[s].pcRelative && seenBytes.size() < kMaxSeenBytes)
                seenBytes.insert(rawKey, nodes[s].insnCount);
        }
        return true;
    }

    bool scanArm64Region(const uint8_t *p, uint64_t regionAddr, uint64_t len) {
        for (uint64_t i = 0; len - i >= 4; i += 4) {
            if (!isArm64TerminatorWord(readLe32(p + i)))
                continue;
            if (!processArm64Terminator(p, regionAddr, i))
                return false;
        }
        return true;
    }
};

} // namespace

RopResult findRopGadgets(const uint8_t *data, size_t size, const ParsedBinary &meta,
                         int maxInstructions) {
    CapstoneHandle cs(meta);
    if (!cs.valid())
        return {};
    if (cs_option(cs.get(), CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK)
        return {};

    CapstoneInsn insn(cs.get());
    if (!insn)
        return {};

    SearchState state;
    state.handle = cs.get();
    state.insn = insn.get();
    state.maxInsns = std::clamp(maxInstructions, kMinInstructions, kMaxInstructions);
    state.isX8664 = cs.isX86() && meta.architecture == QLatin1String("x86-64");
    state.result.supported = true;
    if (!data || size == 0)
        return state.result;

    state.textArena.reserve(4096);
    state.fullText.reserve(512);

    const QVector<CodeRegion> regions = codeRegions(meta, size);
    for (const CodeRegion &r : regions) {
        if (r.size == 0 || r.fileOffset >= size || r.size > size - r.fileOffset
            || r.address > UINT64_MAX - r.size) {
            continue;
        }
        const uint8_t *regionPtr = data + r.fileOffset;
        const bool keepGoing = cs.isX86()
                                   ? state.scanX86Region(regionPtr, r.address, r.size)
                                   : state.scanArm64Region(regionPtr, r.address, r.size);
        if (!keepGoing)
            break;
    }

    std::sort(state.result.gadgets.begin(), state.result.gadgets.end(),
              [](const RopGadget &a, const RopGadget &b) { return a.text < b.text; });
    return state.result;
}
