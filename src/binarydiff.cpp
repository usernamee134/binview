#include "binarydiff.h"

#include <QHash>
#include <QHashFunctions>
#include <QSet>
#include <cstring>
#include <utility>

namespace {

constexpr qsizetype kMaxEntries = 20000;

// A hostile file can declare 4096 sections that each span the entire image,
// making full-section memcmp quadratic in the file size.
constexpr uint64_t kMaxContentCompareBytes = 1024ULL * 1024 * 1024;

QString formatHex(uint64_t v) {
    return QStringLiteral("0x%1").arg(v, 0, 16);
}

QString formatBytesHex(uint64_t v) {
    return QStringLiteral("0x%1 bytes").arg(v, 0, 16);
}

uint64_t sectionDisplaySize(const BinarySection &s) {
    // NOBITS / zerofill sections carry no file bytes, so their real size lives
    // in virtualSize.
    return s.fileSize != 0 ? s.fileSize : s.virtualSize;
}

QString formatSection(const BinarySection &s) {
    return QStringLiteral("%1, %2").arg(formatBytesHex(sectionDisplaySize(s)), s.permissions());
}

bool rangeInBounds(const uint8_t *data, size_t dataSize, uint64_t offset, uint64_t length) {
    if (!data)
        return false;
    const uint64_t limit = static_cast<uint64_t>(dataSize);
    return offset <= limit && length <= limit - offset;
}

// A made-up name follows the address, and addresses move with every build.
bool isDiffedSymbol(const BinarySymbol &sym) {
    if (sym.unnamed || sym.rawName.isEmpty())
        return false;
    const QString &kind = sym.kind;
    return kind == QLatin1String("Import")
        || kind == QLatin1String("Export")
        || kind == QLatin1String("Symbol");
}

QString symbolDisplayName(const BinarySymbol &sym) {
    return sym.name.isEmpty() ? sym.rawName : sym.name;
}

struct SymbolKey {
    QString kind;
    QString rawName;

    bool operator==(const SymbolKey &other) const {
        return kind == other.kind && rawName == other.rawName;
    }
};

size_t qHash(const SymbolKey &key, size_t seed = 0) {
    return qHashMulti(seed, key.kind, key.rawName);
}

struct SymbolBucket {
    qsizetype count = 0;
    qsizetype firstIndex = -1;
};

struct SectionBucket {
    QVector<qsizetype> indices;
    qsizetype next = 0;
};

class DiffCollector {
public:
    bool add(const QString &category, const QString &name, const QString &change,
             const QString &before, const QString &after) {
        if (m_diff.entries.size() >= kMaxEntries) {
            m_diff.truncated = true;
            return false;
        }
        m_diff.entries.append({category, name, change, before, after});
        return true;
    }

    bool truncated() const { return m_diff.truncated; }
    BinaryDiff take() { return std::move(m_diff); }

private:
    BinaryDiff m_diff;
};

void diffFileFields(const ParsedBinary &before, const ParsedBinary &after, DiffCollector &out) {
    const QString cat = QStringLiteral("File");
    auto compareText = [&](const QString &name, const QString &b, const QString &a) -> bool {
        if (b == a)
            return true;
        if (b.isEmpty())
            return out.add(cat, name, QStringLiteral("added"), {}, a);
        if (a.isEmpty())
            return out.add(cat, name, QStringLiteral("removed"), b, {});
        return out.add(cat, name, QStringLiteral("changed"), b, a);
    };

    if (!compareText(QStringLiteral("format"), before.format, after.format))
        return;
    if (!compareText(QStringLiteral("fileType"), before.fileType, after.fileType))
        return;
    if (!compareText(QStringLiteral("architecture"), before.architecture, after.architecture))
        return;
    if (before.entryPoint != after.entryPoint) {
        if (!out.add(cat, QStringLiteral("entryPoint"), QStringLiteral("changed"),
                     formatHex(before.entryPoint), formatHex(after.entryPoint)))
            return;
    }
    if (before.fileSize != after.fileSize) {
        if (!out.add(cat, QStringLiteral("fileSize"), QStringLiteral("changed"),
                     QStringLiteral("%1 bytes").arg(before.fileSize),
                     QStringLiteral("%1 bytes").arg(after.fileSize)))
            return;
    }
    if (!compareText(QStringLiteral("buildId"), before.buildId, after.buildId))
        return;
    if (!compareText(QStringLiteral("toolchain"), before.toolchain, after.toolchain))
        return;

    // `stripped` is only meaningful for ELF; non-ELF parsers leave it false.
    const bool beforeElf = before.format.startsWith(QLatin1String("ELF"));
    const bool afterElf = after.format.startsWith(QLatin1String("ELF"));
    if (beforeElf && afterElf && before.stripped != after.stripped) {
        if (!out.add(cat, QStringLiteral("stripped"), QStringLiteral("changed"),
                     before.stripped ? QStringLiteral("Yes") : QStringLiteral("No"),
                     after.stripped ? QStringLiteral("Yes") : QStringLiteral("No")))
            return;
    }

    if (!compareText(QStringLiteral("interpreter"), before.interpreter, after.interpreter))
        return;
    compareText(QStringLiteral("imphash"), before.imphash, after.imphash);
}

void diffMitigations(const ParsedBinary &before, const ParsedBinary &after, DiffCollector &out) {
    const QString cat = QStringLiteral("Mitigation");

    QHash<QString, QString> afterStatus;
    afterStatus.reserve(after.mitigations.size());
    for (const auto &m : after.mitigations) {
        if (!afterStatus.contains(m.name))
            afterStatus.insert(m.name, m.status);
    }

    QSet<QString> seenBefore;
    seenBefore.reserve(before.mitigations.size());
    for (const auto &m : before.mitigations) {
        if (seenBefore.contains(m.name))
            continue;
        seenBefore.insert(m.name);

        const auto it = afterStatus.constFind(m.name);
        if (it == afterStatus.constEnd()) {
            if (!out.add(cat, m.name, QStringLiteral("removed"), m.status, {}))
                return;
        } else if (m.status != it.value()) {
            if (!out.add(cat, m.name, QStringLiteral("changed"), m.status, it.value()))
                return;
        }
    }

    QSet<QString> seenAfter;
    seenAfter.reserve(after.mitigations.size());
    for (const auto &m : after.mitigations) {
        if (seenBefore.contains(m.name) || seenAfter.contains(m.name))
            continue;
        seenAfter.insert(m.name);
        if (!out.add(cat, m.name, QStringLiteral("added"), {}, m.status))
            return;
    }
}

void diffLibraries(const ParsedBinary &before, const ParsedBinary &after, DiffCollector &out) {
    const QString cat = QStringLiteral("Library");

    QSet<QString> afterSet;
    afterSet.reserve(after.neededLibraries.size());
    for (const QString &lib : after.neededLibraries)
        afterSet.insert(lib);

    QSet<QString> seenBefore;
    seenBefore.reserve(before.neededLibraries.size());
    for (const QString &lib : before.neededLibraries) {
        if (seenBefore.contains(lib))
            continue;
        seenBefore.insert(lib);
        if (!afterSet.contains(lib)) {
            if (!out.add(cat, lib, QStringLiteral("removed"), {}, {}))
                return;
        }
    }

    QSet<QString> seenAfter;
    seenAfter.reserve(after.neededLibraries.size());
    for (const QString &lib : after.neededLibraries) {
        if (seenBefore.contains(lib) || seenAfter.contains(lib))
            continue;
        seenAfter.insert(lib);
        if (!out.add(cat, lib, QStringLiteral("added"), {}, {}))
            return;
    }
}

void diffSections(const ParsedBinary &before, const ParsedBinary &after,
                  const uint8_t *beforeData, size_t beforeSize,
                  const uint8_t *afterData, size_t afterSize,
                  DiffCollector &out) {
    const QString cat = QStringLiteral("Section");

    QHash<QString, SectionBucket> afterByName;
    afterByName.reserve(after.sections.size());
    for (qsizetype j = 0; j < after.sections.size(); ++j)
        afterByName[after.sections[j].name].indices.append(j);

    QVector<bool> afterMatched(after.sections.size(), false);
    uint64_t compareBudget = kMaxContentCompareBytes;

    for (const auto &b : before.sections) {
        auto it = afterByName.find(b.name);
        if (it == afterByName.end() || it->next >= it->indices.size()) {
            if (!out.add(cat, b.name, QStringLiteral("removed"), formatSection(b), {}))
                return;
            continue;
        }

        const qsizetype j = it->indices[it->next++];
        afterMatched[j] = true;
        const BinarySection &a = after.sections[j];

        const uint64_t bSize = sectionDisplaySize(b);
        const uint64_t aSize = sectionDisplaySize(a);
        const QString bPerms = b.permissions();
        const QString aPerms = a.permissions();

        if (bSize != aSize || bPerms != aPerms) {
            if (!out.add(cat, b.name, QStringLiteral("changed"), formatSection(b), formatSection(a)))
                return;
            continue;
        }

        bool contentDiffers = false;
        if (b.fileSize != a.fileSize) {
            contentDiffers = true;
        } else if (b.fileSize > 0) {
            const uint64_t len = b.fileSize;
            const bool bInRange = rangeInBounds(beforeData, beforeSize, b.fileOffset, len);
            const bool aInRange = rangeInBounds(afterData, afterSize, a.fileOffset, len);
            if (bInRange && aInRange) {
                if (len <= compareBudget) {
                    compareBudget -= len;
                    contentDiffers = std::memcmp(beforeData + static_cast<size_t>(b.fileOffset),
                                                 afterData + static_cast<size_t>(a.fileOffset),
                                                 static_cast<size_t>(len)) != 0;
                }
            } else if (bInRange != aInRange && beforeData && afterData) {
                contentDiffers = true;
            }
        }

        if (contentDiffers) {
            const QString desc = formatSection(b);
            if (!out.add(cat, b.name, QStringLiteral("changed"),
                         desc, desc + QStringLiteral(", content differs")))
                return;
        }
    }

    for (qsizetype j = 0; j < after.sections.size(); ++j) {
        if (afterMatched[j])
            continue;
        const BinarySection &a = after.sections[j];
        if (!out.add(cat, a.name, QStringLiteral("added"), {}, formatSection(a)))
            return;
    }
}

void diffSymbols(const ParsedBinary &before, const ParsedBinary &after, DiffCollector &out) {
    const QString cat = QStringLiteral("Symbol");

    QHash<SymbolKey, SymbolBucket> beforeMap;
    beforeMap.reserve(before.symbols.size());
    QVector<qsizetype> beforeOrder;
    beforeOrder.reserve(before.symbols.size());
    for (qsizetype i = 0; i < before.symbols.size(); ++i) {
        const BinarySymbol &sym = before.symbols[i];
        if (!isDiffedSymbol(sym))
            continue;
        auto &bucket = beforeMap[{sym.kind, sym.rawName}];
        if (bucket.count == 0) {
            bucket.firstIndex = i;
            beforeOrder.append(i);
        }
        ++bucket.count;
    }

    QHash<SymbolKey, SymbolBucket> afterMap;
    afterMap.reserve(after.symbols.size());
    QVector<qsizetype> afterOrder;
    afterOrder.reserve(after.symbols.size());
    for (qsizetype i = 0; i < after.symbols.size(); ++i) {
        const BinarySymbol &sym = after.symbols[i];
        if (!isDiffedSymbol(sym))
            continue;
        auto &bucket = afterMap[{sym.kind, sym.rawName}];
        if (bucket.count == 0) {
            bucket.firstIndex = i;
            afterOrder.append(i);
        }
        ++bucket.count;
    }

    for (qsizetype i : beforeOrder) {
        const BinarySymbol &bSym = before.symbols[i];
        const SymbolKey key{bSym.kind, bSym.rawName};
        const qsizetype bCount = beforeMap.value(key).count;
        const auto aIt = afterMap.constFind(key);
        const qsizetype aCount = (aIt != afterMap.constEnd()) ? aIt->count : 0;

        if (bCount == 1 && aCount == 1) {
            const BinarySymbol &aSym = after.symbols[aIt->firstIndex];
            if (bSym.size != 0 && aSym.size != 0 && bSym.size != aSym.size) {
                if (!out.add(cat, symbolDisplayName(bSym), QStringLiteral("changed"),
                             formatBytesHex(bSym.size), formatBytesHex(aSym.size)))
                    return;
            }
        } else if (bCount > aCount) {
            const QString display = symbolDisplayName(bSym);
            const qsizetype removed = bCount - aCount;
            for (qsizetype k = 0; k < removed; ++k) {
                if (!out.add(cat, display, QStringLiteral("removed"), bSym.kind, {}))
                    return;
            }
        }
    }

    for (qsizetype i : afterOrder) {
        const BinarySymbol &aSym = after.symbols[i];
        const SymbolKey key{aSym.kind, aSym.rawName};
        const qsizetype aCount = afterMap.value(key).count;
        const auto bIt = beforeMap.constFind(key);
        const qsizetype bCount = (bIt != beforeMap.constEnd()) ? bIt->count : 0;

        if (aCount > bCount) {
            const QString display = symbolDisplayName(aSym);
            const qsizetype added = aCount - bCount;
            for (qsizetype k = 0; k < added; ++k) {
                if (!out.add(cat, display, QStringLiteral("added"), {}, aSym.kind))
                    return;
            }
        }
    }
}

} // namespace

BinaryDiff diffBinaries(const ParsedBinary &before, const ParsedBinary &after,
                        const uint8_t *beforeData, size_t beforeSize,
                        const uint8_t *afterData, size_t afterSize) {
    DiffCollector out;
    diffFileFields(before, after, out);
    if (!out.truncated())
        diffMitigations(before, after, out);
    if (!out.truncated())
        diffLibraries(before, after, out);
    if (!out.truncated())
        diffSections(before, after, beforeData, beforeSize, afterData, afterSize, out);
    if (!out.truncated())
        diffSymbols(before, after, out);
    return out.take();
}
