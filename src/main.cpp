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

#include "backend.h"
#include "portalfilepicker.h"
#include "theme.h"
#include "translator.h"

namespace {

int runCli(int argc, char *argv[]) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    qunsetenv("QT_QPA_PLATFORMTHEME");

    QCoreApplication app(argc, argv);
    app.setApplicationName("binview");
    app.setApplicationVersion("0.1.0");

    const QStringList args = app.arguments();
    const QString cmd = args.value(1);
    const bool jsonFlag = args.contains("--json");

    QTextStream out(stdout);
    QTextStream err(stderr);

    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        out << "Usage:\n"
            << "  binview [file]                         Launch GUI (optionally opening file)\n"
            << "  binview inspect <file> [--json]        Inspect headers, mitigations, sections, triage\n"
            << "  binview sections <file>                List sections with addresses, permissions, entropy\n"
            << "  binview strings <file> [--min N]       Extract ASCII & UTF-16LE strings\n";
        return 0;
    }

    const QString target = args.value(2);
    if (target.isEmpty()) {
        err << "Missing file argument.\n";
        return 1;
    }

    Backend backend;
    const int minIdx = args.indexOf("--min");
    if (minIdx >= 0 && minIdx + 1 < args.size())
        backend.setMinStringLength(args.value(minIdx + 1).toInt());

    if (!backend.openFile(target)) {
        err << backend.errorMessage() << "\n";
        return 1;
    }

    if (cmd == "inspect") {
        if (jsonFlag) {
            out << QString::fromUtf8(QJsonDocument(backend.toJsonObject()).toJson(QJsonDocument::Indented));
            return 0;
        }
        const auto &p = backend.parsed();
        out << p.fileName << " — " << p.format << " " << p.architecture << " (" << p.fileType << ")\n"
            << "Size:     " << p.fileSize << " bytes\n"
            << "Entry:    0x" << QString::number(p.entryPoint, 16) << "\n"
            << "Entropy:  " << QString::number(p.overallEntropy, 'f', 2) << " / 8.00\n"
            << "SHA-256:  " << p.sha256 << "\n";
        for (const auto &m : p.mitigations)
            out << "  " << m.name.leftJustified(14) << ": " << m.status << "\n";
        return 0;
    }

    if (cmd == "sections") {
        for (const auto &s : backend.parsed().sections) {
            out << s.name.leftJustified(20)
                << " " << s.permissions()
                << " va=0x" << QString::number(s.virtualAddress, 16).rightJustified(12, '0')
                << " off=0x" << QString::number(s.fileOffset, 16).rightJustified(8, '0')
                << " sz=" << QString::number(s.fileSize).rightJustified(9)
                << " ent=" << QString::number(s.entropy, 'f', 2) << "\n";
        }
        return 0;
    }

    if (cmd == "strings") {
        for (const auto &s : backend.parsed().strings) {
            out << "0x" << QString::number(s.fileOffset, 16).rightJustified(8, '0')
                << " [" << s.encoding.leftJustified(8) << "] "
                << s.section.leftJustified(12) << " "
                << s.value << "\n";
        }
        return 0;
    }

    err << "Unknown command: " << cmd << "\n";
    return 1;
}

} // namespace

int main(int argc, char *argv[]) {
    if (argc > 1) {
        const QString first = QString::fromLocal8Bit(argv[1]);
        if (first == "inspect" || first == "sections" || first == "strings"
            || first == "help" || first == "--help" || first == "-h") {
            return runCli(argc, argv);
        }
    }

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
        if (!args.at(i).startsWith('-')) {
            backend.openUrl(args.at(i));
            break;
        }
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
