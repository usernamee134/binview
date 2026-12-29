// binview — Native ELF, PE, and Mach-O binary format inspector, entropy analyzer, and mmap hex viewer.

#include <QCoreApplication>
#include <QGuiApplication>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QStringList>
#include <QTextStream>
#include <QUrl>
#include <algorithm>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <vector>
#include <sys/wait.h>
#include <unistd.h>

#include "backend.h"
#include "binarydiff.h"
#include "disassembler.h"
#include "offlinenetwork.h"
#include "portalfilepicker.h"
#include "ropgadgets.h"
#include "terminaltext.h"
#include "theme.h"
#include "translator.h"

namespace {

struct Ansi {
    bool enabled = false;
    const char *reset() const { return enabled ? "\x1b[0m" : ""; }
    const char *bold() const { return enabled ? "\x1b[1m" : ""; }
    const char *dim() const { return enabled ? "\x1b[2m" : ""; }
    const char *yellow() const { return enabled ? "\x1b[33;1m" : ""; }
    const char *green() const { return enabled ? "\x1b[32;1m" : ""; }
    const char *red() const { return enabled ? "\x1b[31;1m" : ""; }
    const char *blue() const { return enabled ? "\x1b[34;1m" : ""; }
    const char *cyan() const { return enabled ? "\x1b[36m" : ""; }

    const char *forLevel(const QString &level) const {
        if (level == "good") return green();
        if (level == "warn") return yellow();
        if (level == "bad") return red();
        return blue();
    }
};

QString entropyBar(double entropy, int width = 16) {
    const int filled = qBound(0, static_cast<int>(std::llround((entropy / 8.0) * width)), width);
    return QString(filled, QChar('#')) + QString(width - filled, QChar('.'));
}

QString formatSize(uint64_t bytes) {
    if (bytes < 1024)
        return QString("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024)
        return QString("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    return QString("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
}

void printUsage(QTextStream &out) {
    out << "Usage:\n"
        << "  binview <file> [options]        Inspect binary in the terminal (default in TTY)\n"
        << "  binview --gui [file]            Launch the graphical interface (default from desktop)\n"
        << "  binview open [file]             Alias for --gui\n\n"
        << "Terminal options:\n"
        << "  --json                          Output the report as JSON; add --symbols, --strings\n"
        << "                                  or --all to include those lists (paged in TTY)\n"
        << "  --sections                      Print only sections & segments (paged in TTY)\n"
        << "  --symbols                       Print full demangled imports / exports / symbols (paged)\n"
        << "  --strings                       Print extracted ASCII & UTF-16LE strings (paged)\n"
        << "  --all                           Include full report + symbols + strings (paged)\n"
        << "  --disasm <function|address> [n] Disassemble a function, or n instructions (x86, ARM64)\n"
        << "  --xrefs <name|address|string>   Show what calls or uses it (x86, ARM64)\n"
        << "  --gadgets                       List ROP gadgets (x86, ARM64; paged)\n"
        << "  --diff <file>                   Show what changed from <file>, the older version\n"
        << "  -f, --filter <text>             Filter symbols, strings or gadgets by substring\n"
        << "                                  (case-insensitive)\n"
        << "  --hex <offset|va> [len]         Dump hex + ASCII slice (len is decimal or 0x...,\n"
        << "                                  default 256 bytes)\n"
        << "  --min <N>                       Minimum string length (default: 4)\n"
        << "  -P, --no-pager, --stdout        Print large output directly to terminal instead of pager\n"
        << "  -p, --pager                     Force pager even for default summary output\n"
        << "  --no-color                      Disable ANSI colors\n"
        << "  -h, --help                      Print this help and exit\n"
        << "  -V, --version                   Print version and exit\n"
        << "  --                              Treat every remaining argument as a file name\n\n"
        << "Notes:\n"
        << "  Addresses and offsets are read as hex by default; 100 means 0x100.\n"
        << "  $PAGER overrides the default pager (less -R). PAGER= disables paging.\n"
        << "  $NO_COLOR disables ANSI colors.\n"
        << "  Exit codes: 0 ok, 1 file could not be read or output not written, 2 bad command line.\n";
}

// Returns true when the pager took the output (including when the user quit it
// early), false only when no pager ran, so the caller can fall back to stdout.
bool writeThroughPager(const QByteArray &data) {
    // $PAGER wins over the built-in default; PAGER= (set but empty) disables paging,
    // matching the convention git and man use.
    QString spec = QStringLiteral("less -R");
    if (qEnvironmentVariableIsSet("BINVIEW_PAGER"))
        spec = qEnvironmentVariable("BINVIEW_PAGER");
    else if (qEnvironmentVariableIsSet("PAGER"))
        spec = qEnvironmentVariable("PAGER");

    const QStringList parts = spec.split(' ', Qt::SkipEmptyParts);
    if (parts.isEmpty())
        return false;

    // The report is coloured, and a bare PAGER=less prints escapes literally.
    // Like git, speak up only when the user has no LESS of their own.
    if (!qEnvironmentVariableIsSet("LESS"))
        qputenv("LESS", "R");

    // Build argv before forking: nothing is allocated between fork and exec.
    std::vector<QByteArray> argvBytes;
    argvBytes.reserve(parts.size());
    for (const QString &part : parts)
        argvBytes.push_back(part.toLocal8Bit());
    std::vector<char *> argv;
    argv.reserve(argvBytes.size() + 1);
    for (QByteArray &b : argvBytes)
        argv.push_back(b.data());
    argv.push_back(nullptr);

    int pipefd[2];
    if (pipe(pipefd) != 0)
        return false;

    const auto prevSigInt = std::signal(SIGINT, SIG_IGN);
    const auto prevSigPipe = std::signal(SIGPIPE, SIG_IGN);

    const pid_t pid = fork();
    if (pid < 0) {
        std::signal(SIGPIPE, prevSigPipe);
        std::signal(SIGINT, prevSigInt);
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }

    if (pid == 0) {
        close(pipefd[1]);
        if (pipefd[0] != STDIN_FILENO) {
            if (dup2(pipefd[0], STDIN_FILENO) < 0)
                _exit(127);
            close(pipefd[0]);
        }
        std::signal(SIGPIPE, prevSigPipe == SIG_IGN ? SIG_IGN : SIG_DFL);
        std::signal(SIGINT, prevSigInt == SIG_IGN ? SIG_IGN : SIG_DFL);
        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(pipefd[0]);
    const char *ptr = data.constData();
    qsizetype remaining = data.size();
    while (remaining > 0) {
        const ssize_t written = write(pipefd[1], ptr, static_cast<size_t>(remaining));
        if (written < 0) {
            if (errno == EINTR)
                continue;   // a stray signal must not truncate the output
            break;          // EPIPE: the pager quit early, which is fine
        }
        if (written == 0)
            break;
        ptr += written;
        remaining -= written;
    }
    close(pipefd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    std::signal(SIGPIPE, prevSigPipe);
    std::signal(SIGINT, prevSigInt);

    // A pager killed by a signal (Ctrl-C) still showed the output; reprinting
    // the whole buffer to the terminal afterwards is far worse than nothing.
    if (WIFSIGNALED(status))
        return true;
    return WIFEXITED(status) && WEXITSTATUS(status) != 127;
}

void printSectionsTable(QTextStream &out, const ParsedBinary &p, const Ansi &c) {
    out << "\n" << c.yellow() << "Sections (" << p.sections.size() << ")" << c.reset() << "\n";
    out << c.dim()
        << QString("Name").leftJustified(22)
        << QString("Type").leftJustified(14)
        << QString("Virtual Addr").leftJustified(16)
        << QString("Offset").leftJustified(12)
        << QString("Size").leftJustified(11)
        << QString("Perms").leftJustified(7)
        << "Entropy" << c.reset() << "\n";
    for (const auto &s : p.sections) {
        const char *permColor = (s.writable && s.executable) ? c.red()
                              : (s.executable ? c.green() : c.reset());
        const char *entColor = s.entropy >= 7.2 ? c.red()
                             : (s.entropy >= 6.0 ? c.yellow() : c.green());
        out << s.name.left(21).leftJustified(22)
            << c.dim() << s.type.left(13).leftJustified(14) << c.reset()
            << c.cyan() << QString("0x%1").arg(s.virtualAddress, 0, 16).leftJustified(16) << c.reset()
            << QString("0x%1").arg(s.fileOffset, 0, 16).leftJustified(12)
            << formatSize(s.fileSize).leftJustified(11)
            << permColor << s.permissions().leftJustified(7) << c.reset()
            << entColor << QString::number(s.entropy, 'f', 2) << " [" << entropyBar(s.entropy, 10) << "]" << c.reset()
            << "\n";
    }
    if (!p.segments.isEmpty()) {
        out << "\n" << c.yellow() << "Segments (" << p.segments.size() << ")" << c.reset() << "\n";
        for (const auto &seg : p.segments) {
            const char *permColor = (seg.writable && seg.executable) ? c.red()
                                  : (seg.executable ? c.green() : c.reset());
            out << seg.type.leftJustified(18)
                << c.cyan() << QString("0x%1").arg(seg.virtualAddress, 0, 16).leftJustified(16) << c.reset()
                << QString("off=0x%1").arg(seg.fileOffset, 0, 16).leftJustified(14)
                << QString("filesz=%1").arg(formatSize(seg.fileSize)).leftJustified(18)
                << permColor << seg.permissions() << c.reset() << "\n";
        }
    }
}

QString hexAddress(uint64_t value) {
    return QString("0x%1").arg(value, 0, 16);
}

bool symbolMatches(const BinarySymbol &sym, const QString &filter) {
    return filter.isEmpty()
        || sym.name.contains(filter, Qt::CaseInsensitive)
        || sym.rawName.contains(filter, Qt::CaseInsensitive)
        || sym.library.contains(filter, Qt::CaseInsensitive)
        || sym.risk.contains(filter, Qt::CaseInsensitive)
        || sym.section.contains(filter, Qt::CaseInsensitive);
}

bool stringMatches(const ExtractedString &s, const QString &filter) {
    return filter.isEmpty()
        || s.value.contains(filter, Qt::CaseInsensitive)
        || s.section.contains(filter, Qt::CaseInsensitive);
}

QJsonArray symbolsToJson(const ParsedBinary &p, const QString &filter) {
    QJsonArray arr;
    for (const auto &sym : p.symbols) {
        if (!symbolMatches(sym, filter))
            continue;
        QJsonObject row{{"name", sym.name}, {"rawName", sym.rawName}, {"library", sym.library},
                        {"kind", sym.kind}, {"type", sym.type}, {"binding", sym.binding},
                        {"section", sym.section},
                        {"addressHex", hexAddress(sym.address)},
                        {"size", static_cast<qint64>(sym.size)}};
        if (sym.gotAddress != 0)
            row.insert("gotHex", hexAddress(sym.gotAddress));
        if (sym.pltAddress != 0)
            row.insert("pltHex", hexAddress(sym.pltAddress));
        if (!sym.risk.isEmpty())
            row.insert("risk", sym.risk);
        arr.append(row);
    }
    return arr;
}

QJsonArray stringsToJson(const ParsedBinary &p, const QString &filter) {
    QJsonArray arr;
    for (const auto &s : p.strings) {
        if (!stringMatches(s, filter))
            continue;
        QJsonArray references;
        for (uint64_t from : s.references)
            references.append(hexAddress(from));
        arr.append(QJsonObject{{"value", s.value}, {"encoding", s.encoding}, {"section", s.section},
                               {"offsetHex", hexAddress(s.fileOffset)},
                               {"references", references}, {"referenceCount", s.referenceCount}});
    }
    return arr;
}

void printSymbolsTable(QTextStream &out, const ParsedBinary &p, const Ansi &c, const QString &filter) {
    out << "\n" << c.yellow() << "Symbols / Imports / Exports" << c.reset();
    if (!filter.isEmpty())
        out << c.dim() << " [filter: " << terminalSafe(filter) << "]" << c.reset();
    out << "\n";
    int matched = 0;
    for (const auto &sym : p.symbols) {
        if (!symbolMatches(sym, filter))
            continue;
        const char *kindColor = sym.kind == "Import" ? c.cyan()
                              : (sym.kind == "Export" ? c.green() : c.dim());
        const QString source = !sym.library.isEmpty() ? sym.library : sym.section;
        out << kindColor << sym.kind.leftJustified(8) << c.reset()
            << c.cyan() << (sym.address ? QString("0x%1").arg(sym.address, 0, 16) : QString("—")).leftJustified(16) << c.reset()
            << sym.type.leftJustified(9)
            << source.left(18).leftJustified(20)
            << sym.name;
        if (sym.pltAddress != 0)
            out << c.dim() << (p.format.startsWith("PE") ? "  stub=" : "  plt=") << c.reset() << hexAddress(sym.pltAddress);
        if (sym.gotAddress != 0)
            out << c.dim() << "  got=" << c.reset() << hexAddress(sym.gotAddress);
        if (!sym.risk.isEmpty())
            out << c.yellow() << "  ! " << sym.risk << c.reset();
        out << "\n";
        ++matched;
    }
    out << c.dim() << "(" << matched << " / " << p.symbols.size() << " symbols shown)" << c.reset() << "\n";
}

void printStringsTable(QTextStream &out, const ParsedBinary &p, const Ansi &c, const QString &filter) {
    out << "\n" << c.yellow() << "Strings" << c.reset();
    if (!filter.isEmpty())
        out << c.dim() << " [filter: " << terminalSafe(filter) << "]" << c.reset();
    out << "\n";
    int matched = 0;
    for (const auto &s : p.strings) {
        if (!stringMatches(s, filter))
            continue;
        out << c.cyan() << QString("0x%1").arg(s.fileOffset, 8, 16, QChar('0')) << c.reset() << " "
            << c.dim() << QString("[%1]").arg(s.encoding).leftJustified(11)
            << (s.section.isEmpty() ? QString("—") : s.section).left(14).leftJustified(15) << c.reset()
            << s.value;
        if (s.referenceCount > 0) {
            constexpr int kShown = 3;
            QStringList from;
            for (int i = 0; i < std::min<int>(kShown, static_cast<int>(s.references.size())); ++i)
                from.append(hexAddress(s.references[i]));
            out << c.dim() << "  <- " << from.join(", ");
            if (s.referenceCount > from.size())
                out << " +" << s.referenceCount - from.size();
            out << c.reset();
        }
        out << "\n";
        ++matched;
    }
    out << c.dim() << "(" << matched << " / " << p.strings.size() << " strings shown)" << c.reset() << "\n";
}

bool parseHexAddress(const QString &expr, uint64_t *out) {
    QString s = expr.trimmed();
    if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
        s = s.mid(2);
    if (s.isEmpty())
        return false;
    for (QChar ch : s) {
        const char16_t u = ch.unicode();
        const bool isHex = (u >= '0' && u <= '9')
                        || (u >= 'a' && u <= 'f')
                        || (u >= 'A' && u <= 'F');
        if (!isHex)
            return false;
    }
    bool ok = false;
    const uint64_t val = static_cast<uint64_t>(s.toULongLong(&ok, 16));
    if (!ok)
        return false;
    *out = val;
    return true;
}

QString hexBytes(const QByteArray &bytes) {
    return QString::fromLatin1(bytes.toHex(' '));
}

void printDisassembly(QTextStream &out, const Disassembly &d, const Ansi &c) {
    out << c.yellow() << "Disassembly" << c.reset() << " " << terminalSafe(d.title) << "\n";
    int width = 0;
    for (const auto &line : d.lines)
        width = std::max(width, static_cast<int>(line.bytes.size()) * 3);
    for (const auto &line : d.lines) {
        if (!line.label.isEmpty())
            out << "\n" << c.green() << terminalSafe(line.label) << ":" << c.reset() << "\n";
        out << c.cyan() << hexAddress(line.address).leftJustified(12) << c.reset()
            << c.dim() << hexBytes(line.bytes).leftJustified(width + 1) << c.reset()
            << line.text;
        if (!line.comment.isEmpty())
            out << c.dim() << "  ; " << terminalSafe(line.comment) << c.reset();
        out << "\n";
    }
    if (d.truncated)
        out << c.dim() << "(stopped after " << d.lines.size() << " instructions)" << c.reset() << "\n";
}

QJsonObject disassemblyToJson(const Disassembly &d) {
    QJsonArray lines;
    for (const auto &line : d.lines) {
        QJsonObject row{{"addressHex", hexAddress(line.address)}, {"bytes", hexBytes(line.bytes)},
                        {"text", line.text}};
        if (!line.label.isEmpty())
            row.insert("label", line.label);
        if (!line.comment.isEmpty())
            row.insert("comment", line.comment);
        if (line.target != 0)
            row.insert("targetHex", hexAddress(line.target));
        lines.append(row);
    }
    return {{"title", d.title}, {"addressHex", hexAddress(d.address)}, {"truncated", d.truncated}, {"lines", lines}};
}

void printReferences(QTextStream &out, const ReferenceList &list, const Ansi &c) {
    out << c.yellow() << "References to" << c.reset() << " " << terminalSafe(list.title) << "\n";
    for (const auto &ref : list.references)
        out << c.cyan() << hexAddress(ref.address).leftJustified(20) << c.reset()
            << ref.kindName().leftJustified(9) << terminalSafe(ref.place) << "\n";
    out << c.dim() << "(" << list.references.size() << " found"
        << (list.truncated ? "; the search hit its limit" : "") << ")" << c.reset() << "\n";
}

QJsonObject referencesToJson(const ReferenceList &list) {
    QJsonArray rows;
    for (const auto &ref : list.references) {
        QJsonObject row{{"addressHex", hexAddress(ref.address)}, {"kind", ref.kindName()}};
        if (!ref.place.isEmpty())
            row.insert("place", ref.place);
        if (ref.function != 0)
            row.insert("functionHex", hexAddress(ref.function));
        rows.append(row);
    }
    return {{"title", list.title}, {"addressHex", hexAddress(list.address)}, {"truncated", list.truncated},
            {"references", rows}};
}

void printGadgets(QTextStream &out, const RopResult &result, const Ansi &c, const QString &filter) {
    out << c.yellow() << "ROP Gadgets" << c.reset() << "\n";
    int matched = 0;
    for (const auto &g : result.gadgets) {
        if (!g.text.contains(filter, Qt::CaseInsensitive))
            continue;
        out << c.cyan() << hexAddress(g.address).leftJustified(20) << c.reset() << g.text << "\n";
        ++matched;
    }
    out << c.dim() << "(" << matched << " / " << result.gadgets.size() << " unique gadgets shown"
        << (result.truncated ? "; the search hit its limit" : "") << ")" << c.reset() << "\n";
}

QJsonArray gadgetsToJson(const RopResult &result, const QString &filter) {
    QJsonArray arr;
    for (const auto &g : result.gadgets)
        if (g.text.contains(filter, Qt::CaseInsensitive))
            arr.append(QJsonObject{{"addressHex", hexAddress(g.address)}, {"text", g.text}, {"bytes", hexBytes(g.bytes)}});
    return arr;
}

void printDiff(QTextStream &out, const BinaryDiff &diff, const QString &before, const QString &after, const Ansi &c) {
    out << c.yellow() << "Changes" << c.reset() << " " << terminalSafe(before) << " -> " << terminalSafe(after) << "\n";
    QString category;
    for (const auto &e : diff.entries) {
        if (e.category != category) {
            category = e.category;
            out << "\n" << c.bold() << category << c.reset() << "\n";
        }
        const bool added = e.change == "added", removed = e.change == "removed";
        out << "  " << (added ? c.green() : (removed ? c.red() : c.yellow()))
            << (added ? "+ " : (removed ? "- " : "~ ")) << c.reset() << terminalSafe(e.name);
        const QString detail = added ? e.after : (removed ? e.before : e.before + " -> " + e.after);
        if (!detail.isEmpty())
            out << c.dim() << "  " << terminalSafe(detail) << c.reset();
        out << "\n";
    }
    if (diff.entries.isEmpty())
        out << "No differences found.\n";
    if (diff.truncated)
        out << c.dim() << "(more differences than can be listed)" << c.reset() << "\n";
}

QJsonObject diffToJson(const BinaryDiff &diff, const QString &before, const QString &after) {
    QJsonArray entries;
    for (const auto &e : diff.entries)
        entries.append(QJsonObject{{"category", e.category}, {"name", e.name}, {"change", e.change},
                                   {"before", e.before}, {"after", e.after}});
    return {{"before", before}, {"after", after}, {"truncated", diff.truncated}, {"entries", entries}};
}

bool printHexDump(QTextStream &out, const Backend &backend, const QString &addrExpr, uint64_t length, const Ansi &c, QString *errOut) {
    const uint8_t *data = backend.rawData();
    const size_t size = backend.rawSize();
    if (!data || size == 0)
        return false;

    uint64_t val = 0;
    if (!parseHexAddress(addrExpr, &val)) {
        if (errOut) *errOut = QString("Invalid hex offset/VA: %1").arg(addrExpr);
        return false;
    }

    // vaToOffset happily reports an offset past EOF when a section header lies
    // about its file offset, so the result has to be range-checked too.
    uint64_t off = 0;
    if (!backend.parsed().vaToOffset(val, &off) || off >= size) {
        if (val >= size) {
            if (errOut) {
                *errOut = QString("Address 0x%1 is out of range (file is 0x%2 bytes).")
                              .arg(val, 0, 16).arg(size, 0, 16);
            }
            return false;
        }
        off = val;
    }

    // off < size holds here, so neither the add nor the later end - off wraps.
    const uint64_t end = off + std::min<uint64_t>(std::max<uint64_t>(1, length), size - off);
    const QString sec = terminalSafe(backend.parsed().sectionForOffset(off));
    out << c.yellow() << "Hex Dump" << c.reset()
        << " offset=" << c.cyan() << "0x" << QString::number(off, 16) << c.reset()
        << " len=" << (end - off)
        << (sec.isEmpty() ? QString() : QString(" section=%1").arg(sec)) << "\n";

    for (uint64_t cur = off; cur < end; cur += 16) {
        const uint64_t n = std::min<uint64_t>(16, end - cur);
        out << c.cyan() << QString("%1").arg(cur, 8, 16, QChar('0')) << c.reset() << "  ";
        QString ascii;
        for (uint64_t i = 0; i < 16; ++i) {
            if (i == 8) out << " ";
            if (i < n) {
                const uint8_t b = data[cur + i];
                out << QString("%1 ").arg(b, 2, 16, QChar('0'));
                ascii.append((b >= 0x20 && b <= 0x7e) ? QChar(b) : QChar('.'));
            } else {
                out << "   ";
            }
        }
        out << " " << c.green() << "|" << ascii << "|" << c.reset() << "\n";
    }
    return true;
}

void printFullReport(QTextStream &out, const ParsedBinary &p, const Ansi &c,
                     bool showAllSymbols, bool showAllStrings, const QString &filter) {
    // A failed parse leaves format/architecture/fileType empty, which used to
    // print as "broken.elf —   ()". Skip the parts that are not known and say
    // outright what went wrong instead.
    QStringList headerBits;
    if (!p.format.isEmpty())
        headerBits << p.format;
    if (!p.architecture.isEmpty())
        headerBits << p.architecture;
    out << c.bold() << c.yellow() << p.fileName << c.reset();
    if (!headerBits.isEmpty())
        out << " — " << c.bold() << headerBits.join(QChar(' ')) << c.reset();
    if (!p.fileType.isEmpty())
        out << " (" << p.fileType << ")";
    out << "\n";
    out << c.dim() << QString(76, QChar('-')) << c.reset() << "\n";
    if (!p.valid && !p.error.isEmpty())
        out << "  " << c.red() << "Parse error:  " << c.reset() << p.error << "\n";
    out << "  " << c.dim() << "Path:         " << c.reset() << p.filePath << "\n";
    out << "  " << c.dim() << "Size:         " << c.reset() << formatSize(p.fileSize) << " (" << p.fileSize << " bytes)\n";
    out << "  " << c.dim() << "Endianness:   " << c.reset() << p.endianness << "\n";
    out << "  " << c.dim() << "Entry Point:  " << c.reset() << c.cyan() << "0x" << QString::number(p.entryPoint, 16) << c.reset() << "\n";
    out << "  " << c.dim() << "Image Base:   " << c.reset() << c.cyan() << "0x" << QString::number(p.imageBase, 16) << c.reset() << "\n";
    if (!p.interpreter.isEmpty())
        out << "  " << c.dim() << "Interpreter:  " << c.reset() << p.interpreter << "\n";
    if (!p.subsystem.isEmpty())
        out << "  " << c.dim() << "Subsystem:    " << c.reset() << p.subsystem << "\n";
    if (!p.abiTag.isEmpty())
        out << "  " << c.dim() << "ABI Tag:      " << c.reset() << p.abiTag << "\n";
    if (!p.isaLevel.isEmpty())
        out << "  " << c.dim() << "ISA Level:    " << c.reset() << p.isaLevel << "\n";
    if (!p.buildId.isEmpty())
        out << "  " << c.dim() << "Build ID:     " << c.reset() << p.buildId << "\n";
    if (!p.compileTime.isEmpty())
        out << "  " << c.dim() << "Compile Time: " << c.reset() << p.compileTime << "\n";
    if (!p.imphash.isEmpty())
        out << "  " << c.dim() << "Imphash:      " << c.reset() << p.imphash << "\n";
    if (!p.toolchain.isEmpty())
        out << "  " << c.dim() << "Toolchain:    " << c.reset() << p.toolchain << "\n";
    if (p.valid && p.format.startsWith(QLatin1String("ELF")))
        out << "  " << c.dim() << "Stripped:     " << c.reset() << (p.stripped ? "Yes" : "No") << "\n";
    out << "  " << c.dim() << "Entropy:      " << c.reset()
        << QString::number(p.overallEntropy, 'f', 2) << " / 8.00 [" << entropyBar(p.overallEntropy, 16) << "]\n";
    out << "  " << c.dim() << "SHA-256:      " << c.reset() << p.sha256 << "\n";
    out << "  " << c.dim() << "MD5:          " << c.reset() << p.md5 << "\n";

    if (!p.mitigations.isEmpty()) {
        out << "\n" << c.yellow() << "Security Mitigations" << c.reset() << "\n";
        for (const auto &m : p.mitigations) {
            out << "  " << m.name.leftJustified(15) << " "
                << c.forLevel(m.level) << m.status.leftJustified(11) << c.reset()
                << c.dim() << m.detail << c.reset() << "\n";
        }
    }

    if (!p.findings.isEmpty()) {
        out << "\n" << c.red() << "Triage Findings" << c.reset() << "\n";
        for (const auto &f : p.findings)
            out << "  " << c.yellow() << "! " << f.title << c.reset() << " — " << f.detail << "\n";
    }

    if (!p.neededLibraries.isEmpty()) {
        out << "\n" << c.yellow() << "Linked Libraries (" << p.neededLibraries.size() << ")" << c.reset() << "\n";
        out << "  " << p.neededLibraries.join(", ") << "\n";
    }

    if (!p.sections.isEmpty() || !p.segments.isEmpty())
        printSectionsTable(out, p, c);

    if (showAllSymbols) {
        printSymbolsTable(out, p, c, filter);
    } else if (!p.symbols.isEmpty()) {
        int imports = 0, exports = 0;
        for (const auto &s : p.symbols) {
            if (s.kind == "Import") ++imports;
            else if (s.kind == "Export") ++exports;
        }
        out << "\n" << c.yellow() << "Symbols" << c.reset() << ": "
            << p.symbols.size() << " total (" << imports << " imports, " << exports << " exports) "
            << c.dim() << "[--symbols to list]" << c.reset() << "\n";
    }

    if (showAllStrings) {
        printStringsTable(out, p, c, filter);
    } else {
        out << c.yellow() << "Strings" << c.reset() << ": "
            << p.strings.size() << " extracted "
            << c.dim() << "[--strings to list]" << c.reset() << "\n";
    }
}

int runCli(int argc, char *argv[]) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    qunsetenv("QT_QPA_PLATFORMTHEME");

    QCoreApplication app(argc, argv);
    app.setApplicationName("binview");
    app.setApplicationVersion("0.8.0");

    const QStringList args = app.arguments();
    QTextStream out(stdout);
    QTextStream err(stderr);

    if (args.size() <= 1 || args.value(1) == "help") {
        printUsage(out);
        return 0;
    }

    bool jsonFlag = false, allFlag = false;
    bool forcePager = false, noPager = false, noColorFlag = false;
    bool explicitSections = false, explicitSymbols = false, explicitStrings = false;
    bool helpFlag = false, versionFlag = false;

    int minLen = 4;
    QString filterText;
    bool hexFlag = false;
    QString hexAddr;
    uint64_t hexLen = 256;
    bool gadgetsFlag = false;
    QString disasmExpr, diffPath, xrefsExpr;
    int disasmCount = 0;

    QStringList positional;
    bool endOfOptions = false;
    bool firstPositionalAfterEndOfOptions = false;

    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args.at(i);

        if (endOfOptions || !a.startsWith('-') || a == "-") {
            if (positional.isEmpty() && endOfOptions)
                firstPositionalAfterEndOfOptions = true;
            positional.append(a);
            continue;
        }
        if (a == "--") { endOfOptions = true; continue; }

        if (a == "--help" || a == "-h")       { helpFlag = true; continue; }
        if (a == "--version" || a == "-V")    { versionFlag = true; continue; }
        if (a == "--json")                    { jsonFlag = true; continue; }
        if (a == "--all")                     { allFlag = true; continue; }
        if (a == "--sections")                { explicitSections = true; continue; }
        if (a == "--symbols")                 { explicitSymbols = true; continue; }
        if (a == "--strings")                 { explicitStrings = true; continue; }
        if (a == "--gadgets")                 { gadgetsFlag = true; continue; }
        if (a == "--pager" || a == "-p")      { forcePager = true; continue; }
        if (a == "--no-color")                { noColorFlag = true; continue; }
        if (a == "--gui")                     { continue; }  // consumed before runCli
        if (a == "--no-pager" || a == "-P" || a == "--stdout") { noPager = true; continue; }

        if (a == "--min") {
            if (i + 1 >= args.size()) {
                err << "Option --min requires a value (3-32).\n";
                return 2;
            }
            const QString raw = args.at(++i);
            bool okMin = false;
            const int parsed = raw.toInt(&okMin, 10);
            if (!okMin) {
                err << "Invalid value for --min: \"" << terminalSafe(raw) << "\" (expected an integer 3-32).\n";
                return 2;
            }
            if (parsed < 3 || parsed > 32) {
                err << "Value for --min is out of range: " << parsed << " (expected 3-32).\n";
                return 2;
            }
            minLen = parsed;
            continue;
        }

        if (a == "--filter" || a == "-f") {
            if (i + 1 >= args.size()) {
                err << "Option " << a << " requires a value.\n";
                return 2;
            }
            filterText = args.at(++i);
            continue;
        }

        if (a == "--disasm") {
            if (i + 1 >= args.size() || args.at(i + 1).trimmed().isEmpty()) {
                err << "Option --disasm requires a function name or an address.\n";
                return 2;
            }
            disasmExpr = args.at(++i);
            if (i + 1 < args.size() && !args.at(i + 1).startsWith('-')) {
                bool okCount = false;
                const int parsed = args.at(i + 1).toInt(&okCount, 0);
                if (okCount) {
                    if (parsed < 1 || parsed > 1000000) {
                        err << "Instruction count for --disasm must be between 1 and 1000000.\n";
                        return 2;
                    }
                    disasmCount = parsed;
                    ++i;
                }
            }
            continue;
        }

        if (a == "--xrefs") {
            if (i + 1 >= args.size() || args.at(i + 1).trimmed().isEmpty()) {
                err << "Option --xrefs requires a function, an import, a string or an address.\n";
                return 2;
            }
            xrefsExpr = args.at(++i);
            continue;
        }

        if (a == "--diff") {
            if (i + 1 >= args.size() || args.at(i + 1).isEmpty()) {
                err << "Option --diff requires a file to compare with.\n";
                return 2;
            }
            diffPath = args.at(++i);
            continue;
        }

        if (a == "--hex") {
            if (i + 1 >= args.size()) {
                err << "Option --hex requires an offset or virtual address.\n";
                return 2;
            }
            hexFlag = true;
            hexAddr = args.at(++i);
            if (i + 1 < args.size() && !args.at(i + 1).startsWith('-')) {
                bool okLen = false;
                const uint64_t parsedLen = args.at(i + 1).toULongLong(&okLen, 0);
                if (okLen) {
                    if (parsedLen == 0) {
                        err << "Length for --hex must be greater than zero.\n";
                        return 2;
                    }
                    hexLen = parsedLen;
                    ++i;
                }
            }
            continue;
        }

        err << "Unknown option: " << terminalSafe(a) << "\n";
        printUsage(err);
        return 2;
    }

    if (helpFlag) {
        printUsage(out);
        return 0;
    }
    if (versionFlag) {
        out << "binview " << app.applicationVersion() << "\n";
        return 0;
    }

    if (!qEnvironmentVariableIsEmpty("NO_COLOR"))
        noColorFlag = true;
    const bool isTty = isatty(STDOUT_FILENO) == 1;
    Ansi color;
    color.enabled = !noColorFlag && !jsonFlag && isTty;

    QString mode = "inspect";
    QString target;
    if (!positional.isEmpty()) {
        int used = 1;
        const QString first = positional.first();
        const bool hasExplicitMode = jsonFlag || allFlag || explicitSections || explicitSymbols
                                  || explicitStrings || hexFlag || gadgetsFlag
                                  || !disasmExpr.isEmpty() || !diffPath.isEmpty() || !xrefsExpr.isEmpty();
        // With a mode flag a lone "strings" is a file of that name, but
        // "symbols --json ./target" still names a subcommand and a file.
        if (!firstPositionalAfterEndOfOptions && (!hasExplicitMode || positional.size() > 1)
            && (first == "inspect" || first == "sections" || first == "symbols" || first == "strings")) {
            mode = first;
            target = positional.value(1);
            used = 2;
        } else {
            target = first;
        }
        if (positional.size() > used) {
            err << "Unexpected argument: " << terminalSafe(positional.at(used)) << " (one file at a time).\n";
            return 2;
        }
    }

    if (target.isEmpty()) {
        err << "Missing file argument.\n";
        printUsage(err);
        return 2;
    }

    Backend backend;
    backend.setRecordsRecentFiles(false);
    backend.setMinStringLength(minLen);
    if (!backend.openUrl(target)) {
        // A failed parse still leaves the file mapped, and the hex dump, hashes
        // and entropy of a malformed binary are exactly what you want in that
        // case. Only give up when there is no readable data at all.
        if (!backend.rawData() || backend.rawSize() == 0) {
            err << terminalSafe(backend.errorMessage()) << "\n";
            return 1;
        }
        err << "Warning: " << terminalSafe(backend.errorMessage()) << " — continuing with raw file data.\n";
        err.flush();
    }

    Backend older;
    if (!diffPath.isEmpty()) {
        older.setRecordsRecentFiles(false);
        if (!older.openUrl(diffPath)) {
            err << terminalSafe(older.errorMessage()) << "\n";
            return 1;
        }
    }

    // Worked out before anything is printed, so that a failure leaves no half
    // of a report behind.
    Disassembly disassembly;
    if (!disasmExpr.isEmpty()) {
        const Disassembler disassembler(backend.rawData(), backend.rawSize(), backend.parsed());
        uint64_t address = 0;
        if (!disassembler.resolve(disasmExpr, &address)) {
            err << "No function or address: " << terminalSafe(disasmExpr) << "\n";
            return 2;
        }
        disassembly = disassembler.disassemble(address, disasmCount);
        if (!disassembly.error.isEmpty()) {
            err << terminalSafe(disassembly.error) << "\n";
            return 2;
        }
    }
    ReferenceList references;
    if (!xrefsExpr.isEmpty()) {
        const Disassembler disassembler(backend.rawData(), backend.rawSize(), backend.parsed());
        uint64_t address = 0;
        if (!disassembler.resolveReferenced(xrefsExpr, &address)) {
            err << "No function, import, string or address: " << terminalSafe(xrefsExpr) << "\n";
            return 2;
        }
        references = disassembler.references(address);
        if (!references.error.isEmpty()) {
            err << terminalSafe(references.error) << "\n";
            return 2;
        }
    }
    RopResult gadgets;
    if (gadgetsFlag) {
        gadgets = findRopGadgets(backend.rawData(), backend.rawSize(), backend.parsed());
        if (!gadgets.supported) {
            err << "Gadget search is not supported for " << terminalSafe(backend.parsed().architecture) << ".\n";
            return 2;
        }
    }
    BinaryDiff diff;
    if (!diffPath.isEmpty())
        diff = diffBinaries(older.parsed(), backend.parsed(), older.rawData(), older.rawSize(),
                            backend.rawData(), backend.rawSize());

    const bool largeOutput = jsonFlag || allFlag || explicitSections || explicitSymbols || explicitStrings
                          || mode == "sections" || mode == "symbols" || mode == "strings"
                          || gadgetsFlag || disassembly.lines.size() > 32 || references.references.size() > 32 || diff.entries.size() > 32
                          || (hexFlag && hexLen > 512);
    const bool usePager = isTty && !noPager && (forcePager || largeOutput);

    QString buffer;
    QTextStream bufOut(&buffer);

    if (jsonFlag) {
        QJsonObject root = backend.toJsonObject();
        if (allFlag || explicitSymbols || mode == "symbols")
            root.insert("symbols", symbolsToJson(backend.parsed(), filterText));
        if (allFlag || explicitStrings || mode == "strings")
            root.insert("strings", stringsToJson(backend.parsed(), filterText));
        if (!disasmExpr.isEmpty())
            root.insert("disassembly", disassemblyToJson(disassembly));
        if (!xrefsExpr.isEmpty())
            root.insert("xrefs", referencesToJson(references));
        if (gadgetsFlag)
            root.insert("gadgets", gadgetsToJson(gadgets, filterText));
        if (!diffPath.isEmpty())
            root.insert("diff", diffToJson(diff, diffPath, target));
        bufOut << terminalSafeJson(QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented)));
    } else if (hexFlag) {
        QString hexErr;
        if (!printHexDump(bufOut, backend, hexAddr, hexLen, color, &hexErr)) {
            err << terminalSafe(hexErr) << "\n";
            return 2;
        }
    } else if (!disasmExpr.isEmpty() || !xrefsExpr.isEmpty() || gadgetsFlag || !diffPath.isEmpty()) {
        if (!diffPath.isEmpty())
            printDiff(bufOut, diff, diffPath, target, color);
        if (!disasmExpr.isEmpty())
            printDisassembly(bufOut, disassembly, color);
        if (!xrefsExpr.isEmpty())
            printReferences(bufOut, references, color);
        if (gadgetsFlag)
            printGadgets(bufOut, gadgets, color, filterText);
    } else {
        const ParsedBinary p = terminalSafe(backend.parsed());
        const bool wantSections = (mode == "sections") || explicitSections;
        const bool wantSymbols = (mode == "symbols") || explicitSymbols;
        const bool wantStrings = (mode == "strings") || explicitStrings;
        if (!allFlag && (wantSections || wantSymbols || wantStrings)) {
            if (wantSections)
                printSectionsTable(bufOut, p, color);
            if (wantSymbols)
                printSymbolsTable(bufOut, p, color, filterText);
            if (wantStrings)
                printStringsTable(bufOut, p, color, filterText);
        } else {
            printFullReport(bufOut, p, color, allFlag, allFlag, filterText);
        }
    }
    bufOut.flush();

    const QByteArray bytes = buffer.toUtf8();
    if (usePager && writeThroughPager(bytes))
        return 0;
    // QTextStream would swallow a full disk; a script must be able to tell.
    if (std::fwrite(bytes.constData(), 1, static_cast<size_t>(bytes.size()), stdout) != static_cast<size_t>(bytes.size())
        || std::fflush(stdout) != 0) {
        err << "Could not write the output: " << std::strerror(errno) << "\n";
        return 1;
    }
    return 0;
}

bool shouldLaunchGui(int argc, char *argv[]) {
    if (argc <= 1) {
        // Only a desktop/launcher start has no terminal on any of the three
        // standard streams. "binview | cat" or "binview > f" still has a tty on
        // stdin and stderr and must print usage instead of opening a window.
        return isatty(STDIN_FILENO) == 0
            && isatty(STDOUT_FILENO) == 0
            && isatty(STDERR_FILENO) == 0;
    }
    for (int i = 1; i < argc; ++i) {
        const QString arg = QString::fromLocal8Bit(argv[i]);
        if (arg == "--")
            break;
        if (arg == "--gui" || (i == 1 && arg == "open"))
            return true;
        if (arg == "-f" || arg == "--filter" || arg == "--min" || arg == "--hex"
            || arg == "--disasm" || arg == "--diff" || arg == "--xrefs")
            ++i;
    }
    return false;
}

} // namespace

int main(int argc, char *argv[]) {
    if (!shouldLaunchGui(argc, argv))
        return runCli(argc, argv);

    QGuiApplication app(argc, argv);
    app.setApplicationName("binview");
    app.setApplicationVersion("0.8.0");

    app.setDesktopFileName("binview");
    app.setWindowIcon(QIcon::fromTheme("binview"));

    QQuickStyle::setStyle("Material");

    Translator translator;
    app.installTranslator(&translator);

    Theme theme;
    PortalFilePicker picker;
    Backend backend(&picker);

    const QStringList args = app.arguments();
    bool endOfOptions = false;
    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args.at(i);
        if (!endOfOptions) {
            if (a == "--") {
                endOfOptions = true;
                continue;
            }
            if (a == "--gui" || (i == 1 && a == "open"))
                continue;
            if (a == "-f" || a == "--filter" || a == "--min" || a == "--hex"
                || a == "--disasm" || a == "--diff" || a == "--xrefs") {
                ++i; // its value is not the file to open
                bool isLength = false;
                if ((a == "--hex" || a == "--disasm") && i + 1 < args.size())
                    args.at(i + 1).toULongLong(&isLength, 0);
                if (isLength)
                    ++i;
                continue;
            }
            if (a.startsWith('-') && a != "-")
                continue;
        }
        backend.openUrl(a);
        break;
    }

    OfflineNetworkFactory offline;   // must outlive the engine
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&offline);
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    return app.exec();
}
