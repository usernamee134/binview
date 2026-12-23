// binview — Native ELF and PE binary format inspector, entropy analyzer, and mmap hex viewer.

#include <QCoreApplication>
#include <QGuiApplication>
#include <QIcon>
#include <QJsonDocument>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTextStream>
#include <QUrl>
#include <unistd.h>

#include "backend.h"
#include "portalfilepicker.h"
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
        << "  --json                          Output full structured report as JSON\n"
        << "  --sections                      Print only sections & segments\n"
        << "  --symbols                       Include full imports / exports / symbols table\n"
        << "  --strings                       Include extracted ASCII & UTF-16LE strings\n"
        << "  --all                           Include full report + symbols + strings\n"
        << "  --min <N>                       Minimum string length (default: 4)\n"
        << "  --no-color                      Disable ANSI colors\n";
}

void printSectionsTable(QTextStream &out, const ParsedBinary &p, const Ansi &c) {
    out << "\n" << c.yellow() << "Sections (" << p.sections.size() << ")" << c.reset() << "\n";
    out << c.dim()
        << QString("Name").leftJustified(22)
        << QString("Type").leftJustified(12)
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
            << c.dim() << s.type.left(11).leftJustified(12) << c.reset()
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

void printSymbolsTable(QTextStream &out, const ParsedBinary &p, const Ansi &c, int limit) {
    out << "\n" << c.yellow() << "Symbols / Imports / Exports (" << p.symbols.size() << ")" << c.reset() << "\n";
    int shown = 0;
    for (const auto &sym : p.symbols) {
        if (limit > 0 && shown >= limit)
            break;
        const char *kindColor = sym.kind == "Import" ? c.cyan()
                              : (sym.kind == "Export" ? c.green() : c.dim());
        const QString source = !sym.library.isEmpty() ? sym.library : sym.section;
        out << kindColor << sym.kind.leftJustified(8) << c.reset()
            << c.cyan() << (sym.address ? QString("0x%1").arg(sym.address, 0, 16) : QString("—")).leftJustified(16) << c.reset()
            << sym.type.leftJustified(9)
            << source.left(18).leftJustified(20)
            << sym.name << "\n";
        ++shown;
    }
    if (limit > 0 && p.symbols.size() > limit)
        out << c.dim() << "... " << (p.symbols.size() - limit) << " more (pass --symbols or --all to show all)" << c.reset() << "\n";
}

void printStringsTable(QTextStream &out, const ParsedBinary &p, const Ansi &c, int limit) {
    out << "\n" << c.yellow() << "Strings (" << p.strings.size() << ")" << c.reset() << "\n";
    int shown = 0;
    for (const auto &s : p.strings) {
        if (limit > 0 && shown >= limit)
            break;
        out << c.cyan() << QString("0x%1").arg(s.fileOffset, 8, 16, QChar('0')) << c.reset() << " "
            << c.dim() << QString("[%1]").arg(s.encoding).leftJustified(11)
            << (s.section.isEmpty() ? QString("—") : s.section).left(14).leftJustified(15) << c.reset()
            << s.value << "\n";
        ++shown;
    }
    if (limit > 0 && p.strings.size() > limit)
        out << c.dim() << "... " << (p.strings.size() - limit) << " more (pass --strings or --all to show all)" << c.reset() << "\n";
}

void printFullReport(QTextStream &out, const ParsedBinary &p, const Ansi &c,
                     bool showAllSymbols, bool showAllStrings) {
    out << c.bold() << c.yellow() << p.fileName << c.reset()
        << " — " << c.bold() << p.format << " " << p.architecture << c.reset()
        << " (" << p.fileType << ")\n";
    out << c.dim() << QString(76, QChar('-')) << c.reset() << "\n";
    out << "  " << c.dim() << "Path:        " << c.reset() << p.filePath << "\n";
    out << "  " << c.dim() << "Size:        " << c.reset() << formatSize(p.fileSize) << " (" << p.fileSize << " bytes)\n";
    out << "  " << c.dim() << "Endianness:  " << c.reset() << p.endianness << "\n";
    out << "  " << c.dim() << "Entry Point: " << c.reset() << c.cyan() << "0x" << QString::number(p.entryPoint, 16) << c.reset() << "\n";
    out << "  " << c.dim() << "Image Base:  " << c.reset() << c.cyan() << "0x" << QString::number(p.imageBase, 16) << c.reset() << "\n";
    if (!p.interpreter.isEmpty())
        out << "  " << c.dim() << "Interpreter: " << c.reset() << p.interpreter << "\n";
    if (!p.subsystem.isEmpty())
        out << "  " << c.dim() << "Subsystem:   " << c.reset() << p.subsystem << "\n";
    out << "  " << c.dim() << "Stripped:    " << c.reset() << (p.stripped ? "Yes" : "No") << "\n";
    out << "  " << c.dim() << "Entropy:     " << c.reset()
        << QString::number(p.overallEntropy, 'f', 2) << " / 8.00 [" << entropyBar(p.overallEntropy, 16) << "]\n";
    out << "  " << c.dim() << "SHA-256:     " << c.reset() << p.sha256 << "\n";
    out << "  " << c.dim() << "MD5:         " << c.reset() << p.md5 << "\n";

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
        printSymbolsTable(out, p, c, 0);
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
        printStringsTable(out, p, c, 0);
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
    app.setApplicationVersion("0.1.0");

    const QStringList args = app.arguments();
    QTextStream out(stdout);
    QTextStream err(stderr);

    if (args.size() <= 1 || args.contains("--help") || args.contains("-h") || args.value(1) == "help") {
        printUsage(out);
        return 0;
    }

    const bool jsonFlag = args.contains("--json");
    const bool allFlag = args.contains("--all");
    const bool noColorFlag = args.contains("--no-color") || !qEnvironmentVariableIsEmpty("NO_COLOR");
    Ansi color;
    color.enabled = !noColorFlag && !jsonFlag && isatty(STDOUT_FILENO) == 1;

    QString mode = "inspect";
    bool explicitSections = args.contains("--sections");
    bool explicitSymbols = args.contains("--symbols");
    bool explicitStrings = args.contains("--strings");

    int minLen = 4;
    const int minIdx = args.indexOf("--min");
    if (minIdx >= 0 && minIdx + 1 < args.size())
        minLen = args.value(minIdx + 1).toInt();

    // Parse positional arguments: supports both `binview <file>` and `binview <subcmd> <file>`.
    QStringList positional;
    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args.at(i);
        if (a == "--min") {
            ++i;
            continue;
        }
        if (a.startsWith('-'))
            continue;
        positional.append(a);
    }

    QString target;
    if (!positional.isEmpty()) {
        const QString first = positional.first();
        if (first == "inspect" || first == "sections" || first == "symbols" || first == "strings") {
            mode = first;
            target = positional.value(1);
        } else {
            target = first;
        }
    }

    if (target.isEmpty()) {
        err << "Missing file argument.\n";
        printUsage(err);
        return 1;
    }

    Backend backend;
    backend.setMinStringLength(minLen);
    if (!backend.openUrl(target)) {
        err << backend.errorMessage() << "\n";
        return 1;
    }

    if (jsonFlag) {
        out << QString::fromUtf8(QJsonDocument(backend.toJsonObject()).toJson(QJsonDocument::Indented));
        return 0;
    }

    const auto &p = backend.parsed();
    if (mode == "sections" || (explicitSections && !explicitSymbols && !explicitStrings && !allFlag)) {
        printSectionsTable(out, p, color);
        return 0;
    }
    if (mode == "symbols") {
        printSymbolsTable(out, p, color, 0);
        return 0;
    }
    if (mode == "strings") {
        printStringsTable(out, p, color, 0);
        return 0;
    }

    printFullReport(out, p, color, allFlag || explicitSymbols, allFlag || explicitStrings);
    return 0;
}

bool shouldLaunchGui(int argc, char *argv[]) {
    for (int i = 1; i < argc; ++i) {
        const QString arg = QString::fromLocal8Bit(argv[i]);
        if (arg == "--gui" || arg == "open")
            return true;
    }
    // With no arguments, open GUI when launched outside a terminal (e.g. desktop
    // launcher), and print CLI usage when run interactively in a shell.
    if (argc <= 1)
        return isatty(STDOUT_FILENO) == 0;

    // Any file argument or CLI flag without --gui/open runs in terminal mode,
    // so `binview <file>` and `binview <file> | less` always print to stdout.
    return false;
}

} // namespace

int main(int argc, char *argv[]) {
    if (!shouldLaunchGui(argc, argv))
        return runCli(argc, argv);

    QGuiApplication app(argc, argv);
    app.setApplicationName("binview");
    app.setApplicationVersion("0.1.0");

    // Matches the window to binview.desktop for Hyprland and the Omarchy launcher.
    app.setDesktopFileName("binview");
    app.setWindowIcon(QIcon::fromTheme("binview"));

    QQuickStyle::setStyle("Material");

    Translator translator;
    app.installTranslator(&translator);

    Theme theme;
    PortalFilePicker picker;
    Backend backend(&picker);

    const QStringList args = app.arguments();
    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args.at(i);
        if (a == "--gui" || a == "open" || a.startsWith('-'))
            continue;
        backend.openUrl(a);
        break;
    }

    QQmlApplicationEngine engine;
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    return app.exec();
}
