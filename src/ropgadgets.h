#pragma once

#include "binaryparser.h"

#include <QByteArray>
#include <QString>
#include <QVector>
#include <cstddef>
#include <cstdint>

struct RopGadget {
    uint64_t address = 0;
    QString text;      // "pop rdi ; ret"
    QByteArray bytes;
};

struct RopResult {
    QVector<RopGadget> gadgets;  // unique by text, lowest address wins, sorted by text
    bool supported = false;      // false when the architecture has no decoder
    bool truncated = false;      // a cap was hit
};

RopResult findRopGadgets(const uint8_t *data, size_t size, const ParsedBinary &meta,
                         int maxInstructions = 6);
