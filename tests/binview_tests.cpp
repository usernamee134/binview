#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>
#include <cstring>

#include "backend.h"
#include "binaryparser.h"
#include "theme.h"
#include "translator.h"

namespace {

void putU16(QByteArray &buf, int off, uint16_t v) {
    buf[off] = static_cast<char>(v & 0xff);
    buf[off + 1] = static_cast<char>((v >> 8) & 0xff);
}

void putU32(QByteArray &buf, int off, uint32_t v) {
    buf[off] = static_cast<char>(v & 0xff);
    buf[off + 1] = static_cast<char>((v >> 8) & 0xff);
    buf[off + 2] = static_cast<char>((v >> 16) & 0xff);
    buf[off + 3] = static_cast<char>((v >> 24) & 0xff);
}

void putU64(QByteArray &buf, int off, uint64_t v) {
    putU32(buf, off, static_cast<uint32_t>(v & 0xffffffffULL));
    putU32(buf, off + 4, static_cast<uint32_t>(v >> 32));
}

// Build a minimal, valid PE32+ executable with 2 sections, an import, an export, and UTF-16LE string.
QByteArray buildSyntheticPe64() {
    QByteArray pe(0x800, '\0');
    pe[0] = 'M';
    pe[1] = 'Z';
    putU32(pe, 0x3c, 0x80); // e_lfanew

    // PE signature + COFF header at 0x80
    std::memcpy(pe.data() + 0x80, "PE\0\0", 4);
    putU16(pe, 0x84, 0x8664); // x86-64
    putU16(pe, 0x86, 2);      // NumberOfSections
    putU32(pe, 0x88, 1700000000u); // TimeDateStamp (2023-11-14 22:13:20 UTC)
    putU16(pe, 0x94, 0xf0);   // SizeOfOptionalHeader (240 for PE32+)
    putU16(pe, 0x96, 0x0022); // Executable | LargeAddressAware

    // Optional Header PE32+ at 0x98
    const int opt = 0x98;
    putU16(pe, opt, 0x20b);               // PE32+
    putU32(pe, opt + 16, 0x1000);         // EntryPoint RVA
    putU64(pe, opt + 24, 0x140000000ULL); // ImageBase
    putU16(pe, opt + 68, 3);              // Windows Console
    putU16(pe, opt + 70, 0x4160);         // HighEntropyVA | DynamicBase | NXCompat | GuardCF
    putU32(pe, opt + 108, 16);            // NumberOfRvaAndSizes

    // Data Directory 0 (Export) -> RVA 0x2100, size 0x60
    putU32(pe, opt + 112, 0x2100);
    putU32(pe, opt + 116, 0x60);
    // Data Directory 1 (Import) -> RVA 0x2000, size 0x40
    putU32(pe, opt + 120, 0x2000);
    putU32(pe, opt + 124, 0x40);

    // Section table at opt + 0xf0 = 0x188
    const int sec = opt + 0xf0;
    // Section 0: .text (RVA 0x1000, raw 0x200, size 0x200, RX)
    std::memcpy(pe.data() + sec, ".text\0\0\0", 8);
    putU32(pe, sec + 8, 0x200);
    putU32(pe, sec + 12, 0x1000);
    putU32(pe, sec + 16, 0x200);
    putU32(pe, sec + 20, 0x200);
    putU32(pe, sec + 36, 0x60000020); // MEM_READ | MEM_EXECUTE | CNT_CODE

    // Section 1: .rdata (RVA 0x2000, raw 0x400, size 0x400, R)
    const int sec1 = sec + 40;
    std::memcpy(pe.data() + sec1, ".rdata\0\0", 8);
    putU32(pe, sec1 + 8, 0x400);
    putU32(pe, sec1 + 12, 0x2000);
    putU32(pe, sec1 + 16, 0x400);
    putU32(pe, sec1 + 20, 0x400);
    putU32(pe, sec1 + 36, 0x40000040); // MEM_READ | CNT_INITIALIZED_DATA

    // Import descriptor at file 0x400 (RVA 0x2000)
    putU32(pe, 0x400, 0x2040);      // OriginalFirstThunk
    putU32(pe, 0x400 + 12, 0x2060); // Name RVA ("KERNEL32.dll")
    putU32(pe, 0x400 + 16, 0x2040); // FirstThunk
    putU64(pe, 0x440, 0x2080);      // Thunk -> Hint/Name RVA
    std::memcpy(pe.data() + 0x460, "KERNEL32.dll\0", 13);
    putU16(pe, 0x480, 0);
    std::memcpy(pe.data() + 0x482, "ExitProcess\0", 12);

    // Export directory at file 0x500 (RVA 0x2100)
    putU32(pe, 0x500 + 20, 1);      // NumberOfFunctions
    putU32(pe, 0x500 + 24, 1);      // NumberOfNames
    putU32(pe, 0x500 + 28, 0x2130); // AddressOfFunctions
    putU32(pe, 0x500 + 32, 0x2138); // AddressOfNames
    putU32(pe, 0x500 + 36, 0x2140); // AddressOfNameOrdinals
    putU32(pe, 0x530, 0x1010);      // Exported fn RVA
    putU32(pe, 0x538, 0x2148);      // Exported name RVA
    putU16(pe, 0x540, 0);           // Ordinal 0
    std::memcpy(pe.data() + 0x548, "HelloExport\0", 12);

    // UTF-16LE string at 0x600: "WideBanner"
    const char *wide = "WideBanner";
    for (int i = 0; wide[i]; ++i) {
        pe[0x600 + i * 2] = wide[i];
        pe[0x600 + i * 2 + 1] = '\0';
    }
    return pe;
}

} // namespace

class BinviewTests : public QObject {
    Q_OBJECT

private slots:
    void shannonEntropyMatchesTheory() {
        QByteArray zeros(512, '\0');
        QCOMPARE(BinaryParser::shannonEntropy(reinterpret_cast<const uint8_t *>(zeros.constData()), zeros.size()), 0.0);

        QByteArray uniform(256, '\0');
        for (int i = 0; i < 256; ++i)
            uniform[i] = static_cast<char>(i);
        const double h = BinaryParser::shannonEntropy(reinterpret_cast<const uint8_t *>(uniform.constData()), uniform.size());
        QVERIFY(std::abs(h - 8.0) < 0.0001);
    }

    void parsesRealSelfElf64Binary() {
        const QString selfPath = QCoreApplication::applicationFilePath();
        // A default-constructed Backend writes the recent-file list into the
        // real ~/.local/share/binview; tests must stay out of $HOME.
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(selfPath));
        QVERIFY(backend.loaded());

        const auto &p = backend.parsed();
        QCOMPARE(p.format, QString("ELF64"));
        QVERIFY(!p.architecture.isEmpty());
        QVERIFY(p.sections.size() >= 5);
        QVERIFY(p.segments.size() >= 3);
        QVERIFY(p.symbols.size() > 10);
        QVERIFY(p.strings.size() > 10);
        QCOMPARE(p.sha256.size(), 64);
        QCOMPARE(p.md5.size(), 32);

        // Verify VA <-> offset translation on entryPoint or .text.
        uint64_t textOff = 0;
        bool foundText = false;
        for (const auto &s : p.sections) {
            if (s.name == ".text" && s.virtualAddress != 0) {
                QVERIFY(p.vaToOffset(s.virtualAddress, &textOff));
                QCOMPARE(textOff, s.fileOffset);
                foundText = true;
                break;
            }
        }
        QVERIFY(foundText);

        // Verify HexModel formats slices cleanly.
        QVERIFY(backend.hexModel()->rowCount() > 0);
        QCOMPARE(backend.hexModel()->formatSlice(0, 4, "hex"), QString("7f 45 4c 46"));
        QCOMPARE(backend.hexModel()->formatSlice(0, 4, "python"), QString("b\"\\x7f\\x45\\x4c\\x46\""));
        QVERIFY(backend.hexModel()->formatSlice(0, 4, "c").contains("0x7f, 0x45, 0x4c, 0x46"));

        // Verify Intel CET (IBT + SHSTK), Build ID, ABI tag, and PIE Image Base on /usr/bin/ls.
        if (QFile::exists("/usr/bin/ls")) {
            Backend lsBackend(nullptr, dir.filePath("ls-recent.json"));
            QVERIFY(lsBackend.openFile("/usr/bin/ls"));
            QCOMPARE(lsBackend.parsed().imageBase, static_cast<uint64_t>(0));
            QVERIFY(!lsBackend.parsed().buildId.isEmpty());
            QVERIFY(lsBackend.parsed().abiTag.startsWith("Linux"));
            bool sawIbt = false, sawShstk = false;
            for (const auto &m : lsBackend.parsed().mitigations) {
                if (m.name == "CET: IBT") sawIbt = true;
                if (m.name == "CET: SHSTK") sawShstk = true;
            }
            QVERIFY(sawIbt);
            QVERIFY(sawShstk);
        }

        // Verify C++ symbol demangling.
        QCOMPARE(BinaryParser::demangleSymbol("_ZN12BinaryParser14shannonEntropyEPKhm"),
                 QString("BinaryParser::shannonEntropy(unsigned char const*, unsigned long)"));
        QCOMPARE(BinaryParser::demangleSymbol("printf"), QString("printf"));
    }

    void parsesSyntheticPe64WithImportsExportsAndUtf16() {
        QTemporaryDir dir;
        const QString pePath = dir.filePath("sample.exe");
        QFile f(pePath);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(buildSyntheticPe64());
        f.close();

        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(pePath));
        const auto &p = backend.parsed();
        QCOMPARE(p.format, QString("PE32+"));
        QCOMPARE(p.architecture, QString("x86-64"));
        QCOMPARE(p.subsystem, QString("Windows Console"));
        QVERIFY(p.compileTime.contains("2023-11-14"));
        QCOMPARE(p.imphash.size(), 32);
        QCOMPARE(p.sections.size(), 2);
        QVERIFY(p.neededLibraries.contains("KERNEL32.dll"));

        bool hasImport = false, hasExport = false;
        for (const auto &sym : p.symbols) {
            if (sym.kind == "Import" && sym.name == "ExitProcess" && sym.library == "KERNEL32.dll")
                hasImport = true;
            if (sym.kind == "Export" && sym.name == "HelloExport")
                hasExport = true;
        }
        QVERIFY(hasImport);
        QVERIFY(hasExport);

        bool foundWide = false;
        for (const auto &s : p.strings) {
            if (s.encoding == "UTF-16LE" && s.value == "WideBanner")
                foundWide = true;
        }
        QVERIFY(foundWide);

        // Jump by virtual address 0x140001000 -> file offset 0x200.
        QVERIFY(backend.jumpToAddress("0x140001000"));
        QCOMPARE(backend.hexJumpRow(), 0x200 / 16);

        // Hex wildcard search + Data Inspector + persistent recentFiles.
        QVERIFY(backend.searchHex("50 45 ?? 00", false));
        QCOMPARE(backend.lastSearchOffset(), static_cast<qulonglong>(0x80));
        const QVariantMap insp = backend.inspectOffset(0);
        QCOMPARE(insp.value("u8").toString(), QString("77")); // 'M'
        QCOMPARE(insp.value("u16LE").toString(), QString("23117")); // 0x5a4d

        Backend backend2(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend2.recentFiles().contains(pePath));
    }

    void parsesSyntheticMachO64() {
        QByteArray m(0x200, '\0');
        // MH_MAGIC_64 (LE: cf fa ed fe)
        putU32(m, 0, 0xfeedfacfu);
        putU32(m, 4, 0x0100000cu); // ARM64
        putU32(m, 12, 2);          // MH_EXECUTE
        putU32(m, 16, 2);          // ncmds = 2
        putU32(m, 24, 0x00200000u); // MH_PIE

        // Command 0 at 0x20: LC_SEGMENT_64 (__TEXT, 72 bytes, no sections)
        putU32(m, 0x20, 0x19);
        putU32(m, 0x24, 72);
        std::memcpy(m.data() + 0x28, "__TEXT", 6);
        putU64(m, 0x38, 0x100000000ULL);
        putU64(m, 0x40, 0x4000);
        putU64(m, 0x48, 0);
        putU64(m, 0x50, 0x200);
        putU32(m, 0x5c, 5); // R-X

        // Command 1 at 0x68: LC_MAIN (24 bytes, entryoff=0x100)
        putU32(m, 0x68, 0x80000028u);
        putU32(m, 0x6c, 24);
        putU64(m, 0x70, 0x100);

        const auto parsed = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(m.constData()), m.size(), "hello.macho");
        QVERIFY(parsed.valid);
        QCOMPARE(parsed.format, QString("Mach-O 64"));
        QCOMPARE(parsed.architecture, QString("ARM64"));
        QCOMPARE(parsed.imageBase, static_cast<uint64_t>(0x100000000ULL));
        QCOMPARE(parsed.entryPoint, static_cast<uint64_t>(0x100000100ULL));
        QCOMPARE(parsed.segments.size(), 1);
    }

    void handlesMalformedAndTruncatedInputsSafely() {
        const QByteArray tinyElf("\x7f""ELF\x02\x01\x01\x00", 8);
        const auto p1 = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(tinyElf.constData()), tinyElf.size());
        QVERIFY(!p1.valid);

        QByteArray badPe(64, '\0');
        badPe[0] = 'M';
        badPe[1] = 'Z';
        putU32(badPe, 0x3c, 0x7fffffff);
        const auto p2 = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(badPe.constData()), badPe.size());
        QVERIFY(!p2.valid);

        const QByteArray raw("Just some plain raw payload bytes 1234567890");
        const auto p3 = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(raw.constData()), raw.size());
        QVERIFY(p3.valid);
        QCOMPARE(p3.format, QString("Raw"));
        QVERIFY(!p3.strings.isEmpty());
    }

    void utf16StringsSurviveAsciiFlood() {
        // Regression: both extraction passes shared one 30000-string quota, so
        // the ASCII pass used it all up on any real binary and the UTF-16 pass
        // never ran a single iteration. Wide strings silently vanished.
        QByteArray buf;
        buf.reserve(260000);
        for (int i = 0; i < 40000; ++i) {
            buf.append("abcd", 4);
            buf.append('\0');
        }
        // A non-printable, non-zero byte keeps the trailing "d\0" of the flood
        // from being read as the first wide character of the needle.
        buf.append('\xff');
        const char *wide = "WideNeedle";
        for (int i = 0; wide[i]; ++i) {
            buf.append(wide[i]);
            buf.append('\0');
        }

        const ParsedBinary meta;
        const auto strings = BinaryParser::extractStrings(
            reinterpret_cast<const uint8_t *>(buf.constData()), buf.size(), meta, 4);

        int ascii = 0, utf16 = 0;
        bool foundNeedle = false;
        for (const auto &s : strings) {
            if (s.encoding == "ASCII") {
                ++ascii;
            } else if (s.encoding == "UTF-16LE") {
                ++utf16;
                if (s.value == "WideNeedle")
                    foundNeedle = true;
            }
        }
        QVERIFY(ascii > 1000);
        QVERIFY(utf16 > 0);
        QVERIFY(foundNeedle);
    }

    void themeAndTranslatorWork() {
        QTemporaryDir dir;
        Theme fallback(dir.path());
        QCOMPARE(fallback.accent(), QString("#FFD60A"));

        QFile lang(dir.filePath("language"));
        QVERIFY(lang.open(QIODevice::WriteOnly));
        lang.write("ru\n");
        lang.close();

        QFile ru(dir.filePath("ru.json"));
        QVERIFY(ru.open(QIODevice::WriteOnly));
        ru.write(R"({"Open": "Открыть", "%n sections": {"one": "%n секция", "few": "%n секции", "many": "%n секций", "other": "%n секций"}})");
        ru.close();

        Translator tr(dir.filePath("language"), dir.path());
        QCOMPARE(tr.language(), QString("ru"));
        QCOMPARE(tr.translate("Main", "Open"), QString("Открыть"));
        QCOMPARE(tr.translate("Main", "%n sections", nullptr, 3), QString("%n секции"));
    }
};

QTEST_MAIN(BinviewTests)
#include "binview_tests.moc"
