#pragma once

#include <QString>

#include "binaryparser.h"

// Names in a binary are attacker-controlled. Printed raw, ESC and friends let a
// sample clear the screen, set the clipboard (OSC 52) or forge report lines.

inline bool isTerminalUnsafe(char16_t u) {
    return (u < 0x20 && u != '\t')
        || (u >= 0x7f && u <= 0x9f)       // DEL and the C1 controls
        || u == 0x061c || u == 0x200e || u == 0x200f
        || (u >= 0x2028 && u <= 0x202e)   // line separators, bidi overrides
        || (u >= 0x2066 && u <= 0x2069);  // bidi isolates
}

inline QString terminalSafe(const QString &text) {
    qsizetype i = 0;
    while (i < text.size() && !isTerminalUnsafe(text.at(i).unicode()))
        ++i;
    if (i == text.size())
        return text;

    QString out = text.left(i);
    for (; i < text.size(); ++i) {
        const char16_t u = text.at(i).unicode();
        if (!isTerminalUnsafe(u))
            out.append(text.at(i));
        else if (u < 0x100)
            out.append(QStringLiteral("\\x%1").arg(static_cast<uint>(u), 2, 16, QChar('0')));
        else
            out.append(QStringLiteral("\\u%1").arg(static_cast<uint>(u), 4, 16, QChar('0')));
    }
    return out;
}

// QJsonDocument escapes only C0. The rest can occur solely inside JSON strings,
// where a \u escape means the same character, so the document is unchanged.
inline QString terminalSafeJson(const QString &json) {
    QString out;
    out.reserve(json.size());
    for (const QChar ch : json) {
        const char16_t u = ch.unicode();
        if (u >= 0x7f && isTerminalUnsafe(u))
            out.append(QStringLiteral("\\u%1").arg(static_cast<uint>(u), 4, 16, QChar('0')));
        else
            out.append(ch);
    }
    return out;
}

// Cleaning the whole report once, rather than each print statement, means a
// newly printed field cannot be forgotten.
inline ParsedBinary terminalSafe(ParsedBinary p) {
    auto clean = [](QString &s) { s = terminalSafe(s); };
    for (QString *s : {&p.error, &p.filePath, &p.fileName, &p.format, &p.fileType, &p.architecture,
                       &p.endianness, &p.interpreter, &p.subsystem, &p.buildId, &p.abiTag, &p.isaLevel,
                       &p.compileTime, &p.imphash, &p.toolchain})
        clean(*s);
    for (QString &s : p.neededLibraries)
        clean(s);
    for (auto &s : p.sections) {
        clean(s.name);
        clean(s.type);
    }
    for (auto &s : p.segments)
        clean(s.type);
    for (auto &s : p.symbols) {
        for (QString *f : {&s.name, &s.rawName, &s.library, &s.kind, &s.type, &s.binding, &s.section})
            clean(*f);
    }
    for (auto &s : p.strings) {
        clean(s.section);
        clean(s.value);
    }
    for (auto &m : p.mitigations) {
        clean(m.name);
        clean(m.status);
        clean(m.detail);
    }
    for (auto &f : p.findings) {
        clean(f.title);
        clean(f.detail);
    }
    return p;
}
