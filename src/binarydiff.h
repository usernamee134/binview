#pragma once

#include "binaryparser.h"

#include <QString>
#include <QVector>
#include <cstddef>
#include <cstdint>

struct DiffEntry {
    QString category;  // "File", "Mitigation", "Library", "Section", "Symbol"
    QString name;      // what differs, e.g. "RELRO", ".text", "main"
    QString change;    // "added", "removed", "changed"
    QString before;    // empty for "added"
    QString after;     // empty for "removed"
};

struct BinaryDiff {
    QVector<DiffEntry> entries;
    bool truncated = false;  // the entry cap was hit
};

BinaryDiff diffBinaries(const ParsedBinary &before, const ParsedBinary &after,
                        const uint8_t *beforeData, size_t beforeSize,
                        const uint8_t *afterData, size_t afterSize);
