#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QNetworkReply>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickView>
#include <QRegularExpression>
#include <QTcpServer>
#include <QTemporaryDir>
#include <QtTest>
#include <chrono>
#include <cstring>
#include <limits>
#include <thread>

#include "backend.h"
#include "binarydiff.h"
#include "disassembler.h"
#include "textfilter.h"
#include "riskyimports.h"
#include "ropgadgets.h"
#include "binaryparser.h"
#include "offlinenetwork.h"
#include "synthetic_binaries.h"
#include "terminaltext.h"
#include "theme.h"
#include "translator.h"

using namespace synth;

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

        // Verify the branch protection rows, Build ID, ABI tag, and PIE Image Base on /usr/bin/ls.
        if (QFile::exists("/usr/bin/ls")) {
            Backend lsBackend(nullptr, dir.filePath("ls-recent.json"));
            QVERIFY(lsBackend.openFile("/usr/bin/ls"));
            QCOMPARE(lsBackend.parsed().imageBase, static_cast<uint64_t>(0));
            QVERIFY(!lsBackend.parsed().buildId.isEmpty());
            QVERIFY(lsBackend.parsed().abiTag.startsWith("Linux"));
            QStringList expected;
            if (lsBackend.parsed().architecture.startsWith("x86-64"))
                expected = {"CET: IBT", "CET: SHSTK"};
            else if (lsBackend.parsed().architecture.startsWith("ARM64"))
                expected = {"ARM64 BTI", "ARM64 PAC"};
            for (const auto &m : lsBackend.parsed().mitigations)
                expected.removeAll(m.name);
            QVERIFY2(expected.isEmpty(), qPrintable(expected.join(", ")));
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
        const QByteArray m = buildSyntheticMachO64();
        const auto parsed = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(m.constData()), m.size(), "hello.macho");
        QVERIFY(parsed.valid);
        QCOMPARE(parsed.format, QString("Mach-O 64"));
        QCOMPARE(parsed.architecture, QString("ARM64"));
        QCOMPARE(parsed.imageBase, static_cast<uint64_t>(0x100000000ULL));
        QCOMPARE(parsed.entryPoint, static_cast<uint64_t>(0x100000100ULL));
        QCOMPARE(parsed.segments.size(), 1);
    }

    void parsesSynthetic32BitMachO() {
        const QByteArray m = buildSyntheticMachO32();
        const auto p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(m.constData()), m.size(), "hello32.macho");
        QVERIFY2(p.valid, qPrintable(p.error));
        QCOMPARE(p.format, QString("Mach-O 32"));
        QCOMPARE(p.architecture, QString("x86"));
        QCOMPARE(p.fileType, QString("Mach-O Executable"));
        QCOMPARE(p.imageBase, static_cast<uint64_t>(0x1000));

        // Every one of these came from a struct whose layout differs from the
        // 64-bit one, so the 64-bit reader finds no load command here at all.
        QCOMPARE(p.segments.size(), 1);
        QCOMPARE(p.segments.at(0).type, QString("__TEXT"));
        QCOMPARE(p.segments.at(0).memSize, static_cast<uint64_t>(0x1000));
        QCOMPARE(p.segments.at(0).fileSize, static_cast<uint64_t>(0x200));
        QCOMPARE(p.segments.at(0).permissions(), QString("R-X"));
        QCOMPARE(p.sections.size(), 1);
        QCOMPARE(p.sections.at(0).name, QString("__text"));
        QCOMPARE(p.sections.at(0).type, QString("__TEXT"));
        QCOMPARE(p.sections.at(0).virtualAddress, static_cast<uint64_t>(0x1100));
        QCOMPARE(p.sections.at(0).virtualSize, static_cast<uint64_t>(0x80));
        QCOMPARE(p.sections.at(0).fileOffset, static_cast<uint64_t>(0x100));
    }

    void parsesFatUniversalMachOAndPrefersNativeSlice() {
        const QByteArray f = buildSyntheticMachOFat();
        const auto p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(f.constData()), f.size(), "universal.bin");
        QVERIFY2(p.valid, qPrintable(p.error));
        QCOMPARE(p.format, QString("Mach-O 64 Universal"));

        // The x86-64 slice is the second entry in the table and the ARM64 one
        // the first, so reporting x86-64 is what tells the preference order
        // apart from "the first slice wins".
        QCOMPARE(p.architecture, QString("x86-64"));
        QCOMPARE(p.fileType, QString("Mach-O Dynamic Library (.dylib)"));
        QCOMPARE(p.imageBase, static_cast<uint64_t>(0x100000000ULL));
        QCOMPARE(p.entryPoint, static_cast<uint64_t>(0x100000100ULL));
        QVERIFY(p.neededLibraries.contains("/usr/lib/libSystem.B.dylib"));

        // A slice is a copy of a thin image, so its own file offsets start from
        // zero at the slice. This one sits at 0x2000, and the report has to
        // point at where the bytes really are: the hex pane addresses the file.
        QCOMPARE(p.segments.size(), 1);
        QCOMPARE(p.segments.at(0).fileOffset, static_cast<uint64_t>(0x2000));
        QCOMPARE(p.sections.size(), 2);
        QCOMPARE(p.sections.at(0).name, QString("__text"));
        QCOMPARE(p.sections.at(0).fileOffset, static_cast<uint64_t>(0x2100));
        QCOMPARE(p.sections.at(1).name, QString("__cstring"));
        QCOMPARE(p.sections.at(1).fileOffset, static_cast<uint64_t>(0x2200));

        // The container itself only survives in the format and in this note, so
        // the note is where the architecture list has to be.
        QString note;
        for (const auto &finding : p.findings) {
            if (finding.title.startsWith("Universal binary"))
                note = finding.title + " | " + finding.detail;
        }
        QVERIFY2(!note.isEmpty(), "no universal-binary note in the report");
        QVERIFY2(note.contains("ARM64"), qPrintable(note));
        QVERIFY2(note.contains("x86-64"), qPrintable(note));
        QVERIFY2(note.contains("0x2000"), qPrintable(note));
    }

    void parsesFatArch64UniversalMachO() {
        // Same two slices as above in a FAT_MAGIC_64 container. Striding the
        // table by 20 bytes instead of 32 puts the second entry twelve bytes
        // short of where it is, so the x86-64 slice is never seen at all and
        // the report quietly falls back to the ARM64 one.
        const QByteArray f = buildSyntheticMachOFat64();
        const auto p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(f.constData()), f.size(), "universal64.bin");
        QVERIFY2(p.valid, qPrintable(p.error));
        QCOMPARE(p.format, QString("Mach-O 64 Universal"));
        QCOMPARE(p.architecture, QString("x86-64"));
        QCOMPARE(p.sections.size(), 2);
        QCOMPARE(p.sections.at(0).fileOffset, static_cast<uint64_t>(0x2100));
        QCOMPARE(p.segments.at(0).fileOffset, static_cast<uint64_t>(0x2000));
    }

    void rejectsHostileFatMachOHeaders() {
        // Four fictional slices: one a gigabyte past the end of a 256-byte
        // file, one pointing at the container's own header, one whose offset
        // and size are both in range but which holds no Mach-O magic, and one
        // that carries a real mach_header_64 at an offset inside the file but
        // declares a length sixteen times the size of the file. The second is
        // why a slice is never re-entered as a container -- at offset 0 it is
        // the fat file itself -- and the last is why the declared length is
        // checked and not just the offset.
        const QByteArray hostile = buildHostileMachOFat();
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(hostile.constData()), hostile.size(), "hostile.fat");
        QVERIFY(!p.valid);
        // The magic was the only trustworthy thing in the file, so it is the
        // only thing the report claims.
        QCOMPARE(p.format, QString("Mach-O Universal"));
        QVERIFY2(p.error.contains("universal"), qPrintable(p.error));
        QVERIFY(p.sections.isEmpty());
        QVERIFY(p.segments.isEmpty());

        // A Java class file opens with the same four bytes and is not a Mach-O.
        // Reporting it as a broken universal binary would be a worse answer
        // than reporting it as what binview cannot parse: raw bytes.
        const QByteArray klass = buildJavaClassFile();
        const auto j = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(klass.constData()), klass.size(), "Main.class");
        QVERIFY(j.valid);
        QCOMPARE(j.format, QString("Raw"));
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

    void boundsHostileStringTables() {
        // A string table that lies about its size and holds no NUL byte used to
        // make every one of up to 20000 symbols scan to EOF and keep its own
        // copy: a 533 KiB file reached 5.1 GiB of RSS. Names are now clamped,
        // so the cost no longer scales with the file.
        const QByteArray bomb = synth::buildSymbolBombElf64(8192, 500);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(bomb.constData()), bomb.size(), "bomb.so");
        QVERIFY(p.valid);
        QVERIFY(!p.symbols.isEmpty());

        qsizetype longest = 0;
        for (const auto &sym : p.symbols)
            longest = std::max(longest, sym.rawName.size());
        // The tail is 8192 NUL-free bytes, so without the clamp the names would
        // come back 8191 characters long.
        QVERIFY2(longest <= 4096, qPrintable(QString("longest name: %1").arg(longest)));
        QVERIFY(longest > 0);
    }

    void boundsSectionEntropyScanning() {
        // 200 sections that each claim the same 1 MiB payload. The entropy pass
        // is budgeted per file, so the later sections are left unscored instead
        // of costing another full scan each.
        const QByteArray bomb = synth::buildSectionEntropyBombElf64(1024 * 1024, 200);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(bomb.constData()), bomb.size(), "entbomb.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 200);

        int scored = 0, unscored = 0;
        for (const auto &s : p.sections) {
            if (s.fileSize == 0)
                continue;
            (s.entropy > 0.0 ? scored : unscored)++;
        }
        QVERIFY2(scored > 0, "no section was scored at all");
        QVERIFY2(unscored > 0, "the entropy budget never kicked in");
    }

    void resolvesExtendedSectionCount() {
        // 65536 or more sections do not fit in the 16-bit e_shnum, so such a
        // file writes 0 there and the real count in sh_size of section header 0.
        // Reading the literal 0 emptied the section table, and with it the
        // symbol list, which is walked out of the sections.
        ExtendedNumberingOptions opt;
        opt.shnumInShdr0 = true;
        const QByteArray e = buildExtendedNumberingElf64(opt);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()), e.size(), "xshnum.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 6);
        QCOMPARE(p.sections[5].name, QString(".text"));
        QVERIFY2(!p.symbols.isEmpty(), "no sections means no symbol tables either");
    }

    void resolvesExtendedSectionNameTableIndex() {
        // e_shstrndx = SHN_XINDEX puts the real index in sh_link of section
        // header 0. The old bounds test (e_shstrndx < section count) threw the
        // marker away without a word, so no section had a name to read from.
        ExtendedNumberingOptions opt;
        opt.shstrndxInShdr0 = true;
        const QByteArray e = buildExtendedNumberingElf64(opt);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()), e.size(), "xshstrndx.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 6);
        QCOMPARE(p.sections[1].name, QString(".shstrtab"));
        QCOMPARE(p.sections[3].name, QString(".symtab"));
        QCOMPARE(p.sections[5].name, QString(".text"));
    }

    void resolvesExtendedProgramHeaderCount() {
        // e_phnum = PN_XNUM puts the real count in sh_info of section header 0,
        // which is why that header has to be read before the segment loop runs.
        // Taking 0xffff literally walked on past the one real segment until the
        // next header ran off the end of the file: 26 segments, 25 invented.
        ExtendedNumberingOptions opt;
        opt.phnumInShdr0 = true;
        const QByteArray e = buildExtendedNumberingElf64(opt);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()), e.size(), "xphnum.so");
        QVERIFY(p.valid);
        QCOMPARE(p.segments.size(), 1);
        QCOMPARE(p.segments[0].type, QString("PT_LOAD"));
    }

    void namesReservedSymbolSectionIndexes() {
        // SHN_ABS, SHN_COMMON and SHN_XINDEX are markers, not section indexes,
        // but all three fell through to the raw-hex branch and were printed as
        // if they were: libstdc++.so.6 showed "0xfff1" for all 56 of its
        // GLIBCXX_* version definitions, where readelf says ABS.
        const QByteArray e = buildExtendedNumberingElf64();
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()), e.size(), "reserved.so");
        QVERIFY(p.valid);

        auto sectionOf = [](const ParsedBinary &b, const QString &raw) {
            for (const auto &s : b.symbols) {
                if (s.rawName == raw)
                    return s.section;
            }
            return QString("<symbol missing>");
        };
        QCOMPARE(sectionOf(p, "text_sym"), QString(".text"));
        QCOMPARE(sectionOf(p, "abs_marker"), QString("ABS"));
        QCOMPARE(sectionOf(p, "common_marker"), QString("COMMON"));
        // SHN_XINDEX resolves through the parallel SHT_SYMTAB_SHNDX table.
        QCOMPARE(sectionOf(p, "xindex_sym"), QString(".text"));

        // Same file without that table: the index is unknowable, and saying so
        // beats printing the marker as though it were the answer.
        ExtendedNumberingOptions bare;
        bare.withSymtabShndx = false;
        const QByteArray e2 = buildExtendedNumberingElf64(bare);
        const auto p2 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e2.constData()), e2.size(), "noshndx.so");
        QVERIFY(p2.valid);
        QCOMPARE(sectionOf(p2, "xindex_sym"), QString("UNKNOWN"));
    }

    void dropsHeaderTablesWithImpossibleStride() {
        // Both header loops step by the stride the file names, so e_shentsize 0
        // makes all 4096 iterations re-read header 0 and report it 4096 times.
        // A stride below the real header size is impossible, so the table goes.
        ExtendedNumberingOptions shortSh;
        shortSh.shentsize = 0;
        shortSh.forcedShnum = 4096;
        const QByteArray e = buildExtendedNumberingElf64(shortSh);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()), e.size(), "stride.so");
        QVERIFY(p.valid);
        QVERIFY2(p.sections.isEmpty(),
                 qPrintable(QString("section table kept with a zero stride: %1 entries")
                                .arg(p.sections.size())));

        ExtendedNumberingOptions shortPh;
        shortPh.phentsize = 0;
        shortPh.forcedPhnum = 512;
        const QByteArray e2 = buildExtendedNumberingElf64(shortPh);
        const auto p2 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e2.constData()), e2.size(), "stride2.so");
        QVERIFY(p2.valid);
        QVERIFY2(p2.segments.isEmpty(),
                 qPrintable(QString("segment table kept with a zero stride: %1 entries")
                                .arg(p2.segments.size())));
        // Only the broken table is dropped; the sections are still read.
        QCOMPARE(p2.sections.size(), 6);
    }

    // Helper for the toolchain tests: the first of these paths that exists.
    static QString firstExisting(const QStringList &paths) {
        for (const QString &p : paths) {
            if (QFile::exists(p))
                return p;
        }
        return {};
    }

    static QString toolchainOf(const QByteArray &bytes, const QString &name) {
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(bytes.constData()),
            static_cast<size_t>(bytes.size()), name);
        return p.toolchain;
    }

    void detectsGoToolchainAndVersion() {
        // Real sample first: /usr/bin/go is itself a Go binary, with
        // .go.buildinfo, .gopclntab and .note.go.buildid.
        const QString real = firstExisting({"/usr/bin/go", "/usr/bin/gofmt"});
        if (!real.isEmpty()) {
            QFile f(real);
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QByteArray bytes = f.readAll();
            const QString tc = toolchainOf(bytes, real);
            QVERIFY2(tc.startsWith("Go 1."), qPrintable(QString("%1 -> '%2'").arg(real, tc)));
        }

        // Synthetic, so the version decoder is pinned even without Go installed.
        QCOMPARE(toolchainOf(synth::buildGoElf64("go1.22.3"), "go.elf"), QString("Go 1.22.3"));
        QCOMPARE(toolchainOf(synth::buildGoElf64("go1.27.3-X:nodwarf5"), "go.elf"),
                 QString("Go 1.27.3-X:nodwarf5"));

        // Without the buildinfo section only .gopclntab and the build-id note
        // are left, which is a guess and has to say so.
        QCOMPARE(toolchainOf(synth::buildGoElf64("go1.22.3", false), "go.elf"), QString("Go (likely)"));
    }

    void detectsRustToolchain() {
        // Every Rust binary in /usr/bin here is stripped, so what identifies
        // them is the rustc banner in .comment corroborated by std's panic
        // paths in the read-only data prefix.
        const QString real = firstExisting({"/usr/bin/fd", "/usr/bin/eza", "/usr/bin/bat",
                                            "/usr/bin/rustc", "/usr/bin/cargo"});
        if (!real.isEmpty()) {
            QFile f(real);
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QString tc = toolchainOf(f.readAll(), real);
            QVERIFY2(tc.startsWith("Rust 1."), qPrintable(QString("%1 -> '%2'").arg(real, tc)));
        }

        // The mangling branches, which no stripped binary can reach.
        QCOMPARE(toolchainOf(synth::buildRustMangledElf64(false), "rust.elf"), QString("Rust"));
        QCOMPARE(toolchainOf(synth::buildRustMangledElf64(true), "rust-v0.elf"), QString("Rust"));

        // Strings alone, with no banner and no symbols: a guess, and labelled.
        QCOMPARE(toolchainOf(synth::buildRodataSignatureBombElf64(256 * 1024, 12, true), "ro.elf"),
                 QString("Rust (likely)"));
    }

    void detectsUpxPackedBinaryAndFlagsIt() {
        const QByteArray upx = synth::buildUpxPackedElf64();
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(upx.constData()), upx.size(), "packed.elf");
        QCOMPARE(p.toolchain, QString("UPX-packed (UPX 4.24)"));

        // Packing is a triage signal, not just a label, and it belongs at the
        // top of the list: everything else the triage pass reports about a
        // packed file follows from it being packed.
        QVERIFY(!p.findings.isEmpty());
        QCOMPARE(p.findings.first().title, QString("Packed with UPX"));
        QCOMPARE(p.findings.first().severity, QString("warn"));
        QVERIFY(p.findings.first().detail.contains("UPX! magic behind the file headers"));
        QVERIFY(p.findings.first().detail.contains("UPX! magic at the end of the file"));
    }

    void doesNotCallFilesMentioningUpxPacked() {
        // Both edge windows cover all of a small file, so one "UPX!" used to be
        // counted as two and a text note was reported as packed.
        auto parse = [](const QByteArray &b) {
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(b.constData()), b.size(), "f");
        };
        QCOMPARE(parse("Notes: UPX! is the magic UPX leaves, UPX! again.\n").toolchain, QString());

        QByteArray elf = synth::buildSyntheticElf32();
        std::memcpy(elf.data() + 0x3f0, "UPX!", 4);
        QCOMPARE(parse(elf).toolchain, QString("UPX-packed (likely)"));
    }

    void extendedIndexIsNotAReservedOne() {
        // Section 0xfff1 reached through SHT_SYMTAB_SHNDX is a real section
        // number; only a literal st_shndx of 0xfff1 means SHN_ABS.
        QByteArray b = synth::buildExtendedNumberingElf64();
        synth::putU32(b, 0x280 + 4 * 4, 0xfff1); // the table's entry for symbol 4
        const auto p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(b.constData()), b.size(), "x.so");
        QString section;
        for (const auto &s : p.symbols)
            if (s.rawName == "xindex_sym")
                section = s.section;
        QCOMPARE(section, QString("0xfff1"));
    }

    void machoObjectSectionsAreNotFlaggedAsWritableCode() {
        QByteArray m = synth::buildSyntheticMachO64Rich(false);
        synth::putU32(m, 0x20 + 60, 7); // initprot RWX, as clang -c writes it
        auto flagged = [&] {
            const auto p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(m.constData()), m.size(), "m");
            for (const auto &f : p.findings)
                if (f.title.startsWith("Writable + Executable section"))
                    return true;
            return false;
        };
        QVERIFY(flagged());            // a dylib with RWX sections is a finding
        synth::putU32(m, 12, 1);       // MH_OBJECT
        QVERIFY(!flagged());
    }

    void detectsPyInstallerBundle() {
        const QByteArray bundle = synth::buildPyInstallerElf64(true);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(bundle.constData()), bundle.size(), "bundle.elf");
        QCOMPARE(p.toolchain, QString("PyInstaller (Python)"));
        QVERIFY(!p.findings.isEmpty());
        QCOMPARE(p.findings.first().title, QString("PyInstaller self-extracting bundle"));

        // Without the cookie only the pyi- option strings are left.
        QCOMPARE(toolchainOf(synth::buildPyInstallerElf64(false), "nocookie.elf"),
                 QString("PyInstaller (likely)"));
    }

    void doesNotGuessToolchainForPlainBinaries() {
        // An ordinary C binary must read as its compiler and nothing else. A
        // detector that calls /usr/bin/ls Rust is worse than no detector.
        if (QFile::exists("/usr/bin/ls")) {
            QFile f("/usr/bin/ls");
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QByteArray bytes = f.readAll();
            const QString tc = toolchainOf(bytes, "/usr/bin/ls");
            // Debian strips .comment, which leaves nothing to name a compiler by.
            if (bytes.contains(".comment"))
                QVERIFY2(tc.startsWith("GCC ") || tc.startsWith("Clang "), qPrintable(tc));
            else
                QVERIFY2(tc.isEmpty(), qPrintable(tc));
            QVERIFY(!tc.contains("Rust"));
            QVERIFY(!tc.contains("Go"));
            QVERIFY(!tc.contains("UPX"));
        }

        // Nothing to go on at all: the field stays empty rather than guessing.
        QCOMPARE(toolchainOf(synth::buildSyntheticElf32(), "plain.elf"), QString());
        QCOMPARE(toolchainOf(synth::buildSyntheticMachO64(), "plain.macho"), QString());
    }

    void boundsToolchainSignatureScanning() {
        // 12 sections named .rodata, 256 KiB each, with the Rust markers in the
        // last of them. The signature scan has one 1 MiB budget for the whole
        // file, so it reaches four of the twelve and the marker is out of
        // reach. The same fixture with the marker in the first section is
        // detected (see detectsRustToolchain), which is what makes this an
        // assertion about the budget rather than about the fixture.
        const QByteArray bomb = synth::buildRodataSignatureBombElf64(256 * 1024, 12, false);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(bomb.constData()), bomb.size(), "sigbomb.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 14); // SHT_NULL + 12 x .rodata + .shstrtab
        QVERIFY2(p.toolchain.isEmpty(), qPrintable(QString("scan ran past its budget: '%1'").arg(p.toolchain)));
    }

    void exportsToolchainInJsonAndReport() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString path = dir.filePath("go.elf");
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(synth::buildGoElf64("go1.22.3"));
        f.close();

        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(path));
        QCOMPARE(backend.summary().value("toolchain").toString(), QString("Go 1.22.3"));
        QCOMPARE(backend.toJsonObject().value("toolchain").toString(), QString("Go 1.22.3"));
    }

    void toleratesInvalidElfIdentClassAndData() {
        // The kernel runs such files, so the report has to survive them.
        Elf64Builder b;
        const QByteArray good = b.build();
        for (const auto &[offset, value] : {std::pair<int, char>{4, 0}, {4, 3}, {5, 0}, {5, 3}}) {
            QByteArray bad = good;
            bad[offset] = value;
            const auto p = BinaryParser::parseMemory(
                reinterpret_cast<const uint8_t *>(bad.constData()),
                static_cast<size_t>(bad.size()), "bad-ident.elf");
            QVERIFY2(p.valid, qPrintable(p.error));
            QCOMPARE(p.format, QString("ELF64"));
            QCOMPARE(p.endianness, QString("Little-Endian"));
            QCOMPARE(p.architecture, QString("x86-64"));
        }
    }

    void boundsSelfReferencingMangledNames() {
        // Each step is a template of the previous type twice over, so the
        // demangled text doubles; 60 steps would come to 2^60 bytes.
        auto substitution = [](int n) {
            if (n == 0)
                return QString("S_");
            return QString("S%1_").arg(QString::number(n - 1, 36).toUpper());
        };
        auto nested = [&](int steps) {
            QString name = "_Z1f1AIiiE";
            for (int i = 1; i <= steps; ++i)
                name += "S_I" + substitution(i) + substitution(i) + "E";
            return name;
        };
        QCOMPARE(BinaryParser::demangleSymbol(nested(1)),
                 QString("f(A<int, int>, A<A<int, int>, A<int, int> >)"));
        const QString bomb = nested(60);
        QCOMPARE(BinaryParser::demangleSymbol(bomb), bomb);
    }

    void rejectsWrappedElfStringTableOffsets() {
        // ELF64 with .shstrtab, .dynstr and .strtab placed at 2^64 - 16 with
        // size 0x100, and offsets of 0x11 so naive uint64_t addition wraps to
        // file offset 1 ("ELF...").
        const int dynOff = 0x40;
        const int symOff = 0x80;
        const int shoff = 0x100;
        QByteArray e(0x300, '\0');
        std::memcpy(e.data(), "\x7f""ELF", 4);
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // ELFDATA2LSB
        e[6] = 1;
        putU16(e, 16, 3);    // ET_DYN
        putU16(e, 18, 0x3e); // EM_X86_64
        putU64(e, 40, static_cast<uint64_t>(shoff));
        putU16(e, 58, 64);
        putU16(e, 60, 6);    // 6 sections
        putU16(e, 62, 1);    // e_shstrndx = 1

        // Dynamic entries at 0x40: DT_NEEDED(0x11), DT_RPATH(0x11), DT_NULL
        putU64(e, dynOff, 1);
        putU64(e, dynOff + 8, 0x11);
        putU64(e, dynOff + 16, 15);
        putU64(e, dynOff + 24, 0x11);
        putU64(e, dynOff + 32, 0);
        putU64(e, dynOff + 40, 0);

        // Symbol 1 at 0x80 + 24: st_name = 0x11
        putU32(e, symOff + 24, 0x11);
        e[symOff + 24 + 4] = 0x12; // GLOBAL | FUNC
        putU16(e, symOff + 24 + 6, 4);

        auto shdr = [&](QByteArray &buf, int i, uint32_t name, uint32_t type,
                        uint64_t off, uint64_t sz, uint32_t link, uint64_t entsize) {
            const int b = shoff + i * 64;
            putU32(buf, b, name);
            putU32(buf, b + 4, type);
            putU64(buf, b + 24, off);
            putU64(buf, b + 32, sz);
            putU32(buf, b + 40, link);
            putU64(buf, b + 56, entsize);
        };
        const uint64_t wrapOff = 0xfffffffffffffff0ULL;
        shdr(e, 1, 0x11, 3, wrapOff, 0x100, 0, 0); // wrapped .shstrtab
        shdr(e, 2, 0x11, 3, wrapOff, 0x100, 0, 0); // wrapped .dynstr
        shdr(e, 3, 0x11, 6, dynOff, 48, 2, 16);    // SHT_DYNAMIC -> sh_link 2
        shdr(e, 4, 0x11, 3, wrapOff, 0x100, 0, 0); // wrapped .strtab
        shdr(e, 5, 0x11, 2, symOff, 48, 4, 24);    // SHT_SYMTAB -> sh_link 4

        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "wrap.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 6);
        QCOMPARE(p.sections[1].name, QString(".sec_1"));
        QVERIFY(p.neededLibraries.isEmpty());
        QVERIFY(p.symbols.isEmpty());
        for (const auto &m : p.mitigations)
            QVERIFY(m.name != "RPATH");

        // Also check the name-matched ".dynstr" path with a valid .shstrtab.
        QByteArray e2 = e;
        const QByteArray shstr("\0.shstrtab\0.dynstr\0", 19);
        std::memcpy(e2.data() + 0x280, shstr.constData(), static_cast<size_t>(shstr.size()));
        shdr(e2, 1, 1, 3, 0x280, static_cast<uint64_t>(shstr.size()), 0, 0);
        shdr(e2, 2, 11, 3, wrapOff, 0x100, 0, 0);
        const auto p2 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e2.constData()),
            static_cast<size_t>(e2.size()), "wrap-dynstr.so");
        QVERIFY(p2.valid);
        QCOMPARE(p2.sections[2].name, QString(".dynstr"));
        QVERIFY(p2.neededLibraries.isEmpty());
        for (const auto &m : p2.mitigations)
            QVERIFY(m.name != "RPATH");
    }

    void ignoresZeroHeaderTableOffsetsAndUnresolvablePnXnum() {
        // e_shoff == 0 means no section header table even if e_shnum > 0;
        // e_phoff == 0 means no program header table even if e_phnum > 0.
        QByteArray e = buildExtendedNumberingElf64();
        putU64(e, 32, 0); // e_phoff = 0 (with e_phnum = 1, e_phentsize = 56)
        putU64(e, 40, 0); // e_shoff = 0 (with e_shnum = 6, e_shentsize = 64)
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "zero-off.so");
        QVERIFY(p.valid);
        QVERIFY(p.segments.isEmpty());
        QVERIFY(p.sections.isEmpty());

        // ELF32 with e_shoff == 0 and e_phnum == PN_XNUM (0xffff): section
        // header 0 does not exist, so offset 0 must not be read as shdr0 (where
        // sh_info overlaps e_phoff = 52) and PN_XNUM must not invent segments.
        QByteArray e32 = buildSyntheticElf32();
        putU32(e32, 32, 0);      // e_shoff = 0
        putU16(e32, 44, 0xffff); // e_phnum = PN_XNUM
        const auto p32 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e32.constData()),
            static_cast<size_t>(e32.size()), "xnum-noshdr.elf");
        QVERIFY(p32.valid);
        QVERIFY(p32.segments.isEmpty());
        QVERIFY(p32.sections.isEmpty());
    }

    void extendedShdr0SizeDoesNotLeakIntoNullSectionOrStringTables() {
        ExtendedNumberingOptions opt;
        opt.shnumInShdr0 = true;
        QByteArray e = buildExtendedNumberingElf64(opt);
        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "xnull.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 6);
        QCOMPARE(p.sections[0].name, QString("(null)"));
        QCOMPARE(p.sections[0].fileSize, static_cast<uint64_t>(0));
        QCOMPARE(p.sections[0].virtualSize, static_cast<uint64_t>(0));
        QCOMPARE(p.sections[0].permissions(), QString("---"));
        QCOMPARE(p.sections[0].entropy, 0.0);
        QVERIFY(p.sectionForOffset(0).isEmpty());

        // With e_shstrndx = SHN_UNDEF (0) and .symtab sh_link = SHN_UNDEF (0),
        // header 0's sh_size (the section count) must not be read as a string
        // table at file offset 0.
        putU16(e, 62, 0);                  // e_shstrndx = SHN_UNDEF
        putU32(e, 0x400 + 3 * 64 + 40, 0); // .symtab sh_link = SHN_UNDEF
        const auto p2 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "xundef.so");
        QVERIFY(p2.valid);
        QCOMPARE(p2.sections[1].name, QString(".sec_1"));
        QVERIFY(p2.symbols.isEmpty());
    }

    void resolvesShstrtabBeyondSectionTableCap() {
        // Real files that need SHN_XINDEX put .shstrtab at the end of the
        // section table, past the 4096-section display cap. Reading the target
        // header directly must still name the loaded sections.
        const uint32_t nsec = 4098;
        const uint32_t shstrIdx = nsec - 1;
        const QByteArray shstr("\0.text\0.shstrtab\0", 17);
        const int shstrOff = 0x40;
        const int shoff = 0x80;
        QByteArray e(shoff + static_cast<int>(nsec) * 64, '\0');
        std::memcpy(e.data(), "\x7f""ELF", 4);
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // ELFDATA2LSB
        e[6] = 1;
        putU16(e, 16, 3);      // ET_DYN
        putU16(e, 18, 0x3e);   // EM_X86_64
        putU64(e, 40, static_cast<uint64_t>(shoff));
        putU16(e, 58, 64);     // e_shentsize
        putU16(e, 60, 0);      // e_shnum = 0 -> shdr0.sh_size
        putU16(e, 62, 0xffff); // e_shstrndx = SHN_XINDEX -> shdr0.sh_link

        std::memcpy(e.data() + shstrOff, shstr.constData(), static_cast<size_t>(shstr.size()));

        // Section 0: extended count & extended shstrndx
        putU64(e, shoff + 32, nsec);
        putU32(e, shoff + 40, shstrIdx);

        // Section 1: .text
        const int s1 = shoff + 64;
        putU32(e, s1, 1);     // ".text"
        putU32(e, s1 + 4, 1); // SHT_PROGBITS

        // Section 4097: .shstrtab
        const int sLast = shoff + static_cast<int>(shstrIdx) * 64;
        putU32(e, sLast, 7);     // ".shstrtab"
        putU32(e, sLast + 4, 3); // SHT_STRTAB
        putU64(e, sLast + 24, static_cast<uint64_t>(shstrOff));
        putU64(e, sLast + 32, static_cast<uint64_t>(shstr.size()));

        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "many-sec.so");
        QVERIFY(p.valid);
        QCOMPARE(p.sections.size(), 4096);
        QCOMPARE(p.sections[1].name, QString(".text"));
    }

    void boundsElfNoteScanning() {
        // Many SHT_NOTE sections pointing at a zero-filled region (where every
        // 12 bytes is an empty note) must hit the per-file note budget rather
        // than scanning quadratically across all sections.
        auto buildNoteBomb = [](int zeroNoteSections) {
            Elf64Builder b;
            const uint32_t noteName = b.addName(".note.bomb");
            const uint32_t idName = b.addName(".note.gnu.build-id");

            // 1200 zero bytes = 100 empty 12-byte notes per section.
            const int zeroOff = b.addPayload(QByteArray(1200, '\0'));

            QByteArray buildIdNote(20, '\0');
            putU32(buildIdNote, 0, 4);
            putU32(buildIdNote, 4, 4);
            putU32(buildIdNote, 8, 3); // NT_GNU_BUILD_ID
            std::memcpy(buildIdNote.data() + 12, "GNU\0", 4);
            buildIdNote[16] = static_cast<char>(0xde);
            buildIdNote[17] = static_cast<char>(0xad);
            buildIdNote[18] = static_cast<char>(0xbe);
            buildIdNote[19] = static_cast<char>(0xef);
            const int idOff = b.addPayload(buildIdNote);

            for (int i = 0; i < zeroNoteSections; ++i)
                b.sections.append({noteName, 7, 0, static_cast<uint64_t>(zeroOff), 1200, 0, 0});
            b.sections.append({idName, 7, 0, static_cast<uint64_t>(idOff),
                               static_cast<uint64_t>(buildIdNote.size()), 0, 0});
            return b.build();
        };

        const QByteArray small = buildNoteBomb(1);
        const auto pSmall = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(small.constData()),
            static_cast<size_t>(small.size()), "note-small.so");
        QVERIFY(pSmall.valid);
        QCOMPARE(pSmall.buildId, QString("deadbeef"));

        const QByteArray bomb = buildNoteBomb(50);
        const auto pBomb = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(bomb.constData()),
            static_cast<size_t>(bomb.size()), "note-bomb.so");
        QVERIFY(pBomb.valid);
        QVERIFY(pBomb.buildId.isEmpty());
    }

    void respectsElfNoteAlignmentAndMachineSpecificProperties() {
        QByteArray propNote(48, '\0');
        putU32(propNote, 0, 4);            // namesz
        putU32(propNote, 4, 32);           // descsz (2 x 16-byte padded ELF64 properties)
        putU32(propNote, 8, 5);            // NT_GNU_PROPERTY_TYPE_0
        std::memcpy(propNote.data() + 12, "GNU\0", 4);
        putU32(propNote, 16, 0xc0008002u); // GNU_PROPERTY_X86_ISA_1_NEEDED
        putU32(propNote, 20, 4);
        putU32(propNote, 24, 0x4u);        // x86-64-v3 (bytes 28..31 are 8-byte pad)
        putU32(propNote, 32, 0xc0000002u); // GNU_PROPERTY_X86_FEATURE_1_AND
        putU32(propNote, 36, 4);
        putU32(propNote, 40, 0x3u);        // IBT | SHSTK

        // 1) x86-64 ELF64 where the SHT_NOTE has sh_addralign = 4: GNU property
        //    items inside NT_GNU_PROPERTY_TYPE_0 are still 8-byte aligned.
        Elf64Builder bx;
        const int pOff = bx.addPayload(propNote);
        bx.sections.append({bx.addName(".note.gnu.property"), 7, 2,
                            static_cast<uint64_t>(pOff), static_cast<uint64_t>(propNote.size()), 0, 0});
        QByteArray x64 = bx.build();
        putU64(x64, 0x40 + 64 + 48, 4); // sh_addralign = 4
        const auto px = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(x64.constData()),
            static_cast<size_t>(x64.size()), "prop-x64.so");
        QVERIFY(px.valid);
        QCOMPARE(px.isaLevel, QString("x86-64-v3"));
        bool ibtEnabled = false, shstkEnabled = false;
        for (const auto &m : px.mitigations) {
            if (m.name == "CET: IBT" && m.status == "Enabled") ibtEnabled = true;
            if (m.name == "CET: SHSTK" && m.status == "Enabled") shstkEnabled = true;
        }
        QVERIFY(ibtEnabled);
        QVERIFY(shstkEnabled);

        // 2) Same note on ARM64 (EM_AARCH64 = 183): processor-specific
        //    0xc0008002 must not report an x86-64 ISA level.
        QByteArray arm64 = x64;
        putU16(arm64, 18, 183);
        const auto pa = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(arm64.constData()),
            static_cast<size_t>(arm64.size()), "prop-arm64.so");
        QVERIFY(pa.valid);
        QVERIFY(pa.isaLevel.isEmpty());

        // 3) ELF32 SHT_NOTE with sh_addralign = 8 holding a 20-byte SHA-1
        //    NT_GNU_BUILD_ID (36 bytes total) followed at +36 by NT_GNU_ABI_TAG.
        QByteArray e32 = buildSyntheticElf32();
        e32.append(QByteArray(0x100, '\0'));
        putU16(e32, 48, 5); // e_shnum = 5
        const int sh4 = 0x200 + 4 * 40;
        putU32(e32, sh4 + 4, 7);      // SHT_NOTE
        putU32(e32, sh4 + 16, 0x400); // sh_offset
        putU32(e32, sh4 + 20, 68);    // 36 + 32 bytes
        putU32(e32, sh4 + 32, 8);     // sh_addralign = 8
        putU32(e32, 0x400, 4);
        putU32(e32, 0x404, 20);
        putU32(e32, 0x408, 3);        // NT_GNU_BUILD_ID
        std::memcpy(e32.data() + 0x40c, "GNU\0", 4);
        std::memset(e32.data() + 0x410, 0xab, 20);
        putU32(e32, 0x424, 4);
        putU32(e32, 0x428, 16);
        putU32(e32, 0x42c, 1);        // NT_GNU_ABI_TAG
        std::memcpy(e32.data() + 0x430, "GNU\0", 4);
        putU32(e32, 0x434, 0);        // Linux
        putU32(e32, 0x438, 5);
        putU32(e32, 0x43c, 10);
        putU32(e32, 0x440, 0);

        const auto p32 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e32.constData()),
            static_cast<size_t>(e32.size()), "note-elf32");
        QVERIFY(p32.valid);
        QCOMPARE(p32.buildId.size(), 40);
        QCOMPARE(p32.abiTag, QString("Linux 5.10.0"));
    }

    void parsesDynamicStringsWithoutSectionHeadersAndReportsBothRpathAndRunpath() {
        QByteArray e(0x300, '\0');
        std::memcpy(e.data(), "\x7f""ELF", 4);
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // ELFDATA2LSB
        e[6] = 1;
        putU16(e, 16, 3);    // ET_DYN
        putU16(e, 18, 0x3e); // EM_X86_64
        putU64(e, 32, 0x40); // e_phoff
        putU64(e, 40, 0);    // e_shoff = 0 (stripped section headers)
        putU16(e, 54, 56);   // e_phentsize
        putU16(e, 56, 2);    // e_phnum

        // PHDR 0 at 0x40: PT_LOAD covering [0, 0x300) at vaddr 0x400000
        putU32(e, 0x40, 1);
        putU32(e, 0x44, 5);
        putU64(e, 0x48, 0);
        putU64(e, 0x50, 0x400000ULL);
        putU64(e, 0x60, 0x300);
        putU64(e, 0x68, 0x300);

        // PHDR 1 at 0x78: PT_DYNAMIC at file 0x100 (6 entries x 16 = 96 bytes)
        putU32(e, 0x78, 2);
        putU32(e, 0x7c, 6);
        putU64(e, 0x80, 0x100);
        putU64(e, 0x88, 0x400100ULL);
        putU64(e, 0x98, 96);
        putU64(e, 0xa0, 96);

        const QByteArray dynstr("\0libc.so.6\0/old/rpath\0/new/runpath\0", 35);
        std::memcpy(e.data() + 0x200, dynstr.constData(), static_cast<size_t>(dynstr.size()));

        putU64(e, 0x100, 1);  putU64(e, 0x108, 1);          // DT_NEEDED
        putU64(e, 0x110, 15); putU64(e, 0x118, 11);         // DT_RPATH
        putU64(e, 0x120, 29); putU64(e, 0x128, 22);         // DT_RUNPATH
        putU64(e, 0x130, 5);  putU64(e, 0x138, 0x400200ULL); // DT_STRTAB
        putU64(e, 0x140, 10); putU64(e, 0x148, static_cast<uint64_t>(dynstr.size())); // DT_STRSZ
        putU64(e, 0x150, 0);  putU64(e, 0x158, 0);          // DT_NULL

        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "stripped-dyn.so");
        QVERIFY(p.valid);
        QVERIFY(p.sections.isEmpty());
        QCOMPARE(p.neededLibraries, QStringList{"libc.so.6"});

        QString seenRpath, seenRunpath;
        for (const auto &m : p.mitigations) {
            if (m.name == "RPATH") seenRpath = m.detail;
            if (m.name == "RUNPATH") seenRunpath = m.detail;
        }
        QCOMPARE(seenRpath, QString("/old/rpath"));
        QCOMPARE(seenRunpath, QString("/new/runpath"));
    }

    void checksElfHardeningTruthfulnessAndProcessorSectionTypes() {
        auto mitigationStatus = [](const ParsedBinary &p, const QString &name) {
            for (const auto &m : p.mitigations) {
                if (m.name == name)
                    return m.status;
            }
            return QString();
        };

        auto buildFortifyTest = [](const char *symName, uint16_t shndx) {
            Elf64Builder b;
            QByteArray dynstr(1, '\0');
            dynstr.append(symName, static_cast<qsizetype>(std::strlen(symName)));
            dynstr.append('\0');
            const int strOff = b.addPayload(dynstr);

            QByteArray dynsym(2 * 24, '\0');
            putU32(dynsym, 24, 1);
            dynsym[24 + 4] = 0x12; // GLOBAL | FUNC
            putU16(dynsym, 24 + 6, shndx);
            const int symOff = b.addPayload(dynsym);

            b.sections.append({b.addName(".dynstr"), 3, 2,
                               static_cast<uint64_t>(strOff), static_cast<uint64_t>(dynstr.size()), 0, 0});
            b.sections.append({b.addName(".dynsym"), 11, 2,
                               static_cast<uint64_t>(symOff), static_cast<uint64_t>(dynsym.size()), 1, 24});
            return b.build();
        };

        const QByteArray expChk = buildFortifyTest("__memcpy_chk", 1);
        const auto pExp = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(expChk.constData()),
            static_cast<size_t>(expChk.size()), "export-chk.so");
        QCOMPARE(mitigationStatus(pExp, "FORTIFY"), QString("Not Found"));

        const QByteArray impPlain = buildFortifyTest("health_chk", 0);
        const auto pPlain = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(impPlain.constData()),
            static_cast<size_t>(impPlain.size()), "plain-chk.so");
        QCOMPARE(mitigationStatus(pPlain, "FORTIFY"), QString("Not Found"));

        const QByteArray impFort = buildFortifyTest("__printf_chk", 0);
        const auto pFort = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(impFort.constData()),
            static_cast<size_t>(impFort.size()), "fortified.so");
        QCOMPARE(mitigationStatus(pFort, "FORTIFY"), QString("Enabled"));

        Elf64Builder relBuilder;
        relBuilder.eType = 1; // ET_REL
        const QByteArray rel = relBuilder.build();
        const auto pRel = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(rel.constData()),
            static_cast<size_t>(rel.size()), "obj.o");
        QCOMPARE(pRel.fileType, QString("Relocatable Object"));
        QCOMPARE(mitigationStatus(pRel, "PIE"), QString("N/A"));
        QCOMPARE(mitigationStatus(pRel, "NX"), QString("N/A"));
        QCOMPARE(mitigationStatus(pRel, "RELRO"), QString("N/A"));

        QByteArray stk(0x100, '\0');
        std::memcpy(stk.data(), "\x7f""ELF", 4);
        stk[4] = 2;
        stk[5] = 1;
        stk[6] = 1;
        putU16(stk, 16, 3);    // ET_DYN
        putU16(stk, 18, 0x3e); // EM_X86_64
        putU64(stk, 32, 0x40); // e_phoff
        putU16(stk, 54, 56);
        putU16(stk, 56, 2);
        putU32(stk, 0x40, 0x6474e551u); // PT_GNU_STACK #1: RWE
        putU32(stk, 0x44, 7);
        putU32(stk, 0x78, 0x6474e551u); // PT_GNU_STACK #2: RW-
        putU32(stk, 0x7c, 6);
        const auto pStk = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(stk.constData()),
            static_cast<size_t>(stk.size()), "dup-stack.so");
        QCOMPARE(mitigationStatus(pStk, "NX"), QString("Enabled"));

        Elf64Builder procSec;
        procSec.sections.append({procSec.addName(".unwind"), 0x70000001u, 2, 0, 0, 0, 0});
        QByteArray secBytes = procSec.build();
        const auto pX64 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(secBytes.constData()),
            static_cast<size_t>(secBytes.size()), "x64.so");
        QCOMPARE(pX64.sections[1].type, QString("X86_64_UNWIND"));

        putU16(secBytes, 18, 40); // EM_ARM
        const auto pArm = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(secBytes.constData()),
            static_cast<size_t>(secBytes.size()), "arm.so");
        QCOMPARE(pArm.sections[1].type, QString("ARM_EXIDX"));

        putU16(secBytes, 18, 183); // EM_AARCH64
        const auto pA64 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(secBytes.constData()),
            static_cast<size_t>(secBytes.size()), "a64.so");
        QCOMPARE(pA64.sections[1].type, QString("0x70000001"));
    }

    void boundsDemangledSymbolMemory() {
        QByteArray mangled("_ZN12BinaryParser14shannonEntropyE");
        mangled.append(300, 'y');

        Elf64Builder b;
        QByteArray strtab(1, '\0');
        strtab.append(mangled);
        strtab.append('\0');
        const int strOff = b.addPayload(strtab);

        constexpr int kCount = 3000;
        QByteArray symtab((kCount + 1) * 24, '\0');
        for (int i = 1; i <= kCount; ++i) {
            const int o = i * 24;
            putU32(symtab, o, 1);
            symtab[o + 4] = 0x12; // GLOBAL | FUNC
            putU16(symtab, o + 6, 1);
            putU64(symtab, o + 8, 0x400000ULL + static_cast<uint64_t>(i));
        }
        const int symOff = b.addPayload(symtab);

        b.sections.append({b.addName(".strtab"), 3, 0,
                           static_cast<uint64_t>(strOff), static_cast<uint64_t>(strtab.size()), 0, 0});
        b.sections.append({b.addName(".symtab"), 2, 0,
                           static_cast<uint64_t>(symOff), static_cast<uint64_t>(symtab.size()), 1, 24});
        const QByteArray e = b.build();

        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(e.constData()),
            static_cast<size_t>(e.size()), "demangle-bomb.so");
        QVERIFY(p.valid);
        QCOMPARE(p.symbols.size(), kCount);

        int demangledCount = 0, rawFallbackCount = 0;
        for (const auto &sym : p.symbols) {
            if (sym.name != sym.rawName)
                ++demangledCount;
            else
                ++rawFallbackCount;
        }
        QVERIFY2(demangledCount > 0, "no symbols were demangled");
        QVERIFY2(rawFallbackCount > 0, "demangled-name budget never kicked in");
    }

    void rejectsTruncatedPeOptionalHeaderAndBoundsDataDirectories() {
        // File truncated immediately after the 2-byte PE32+ optional magic.
        QByteArray trunc = synth::buildSyntheticPe64();
        trunc.truncate(0x9a);
        const auto p1 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(trunc.constData()), static_cast<size_t>(trunc.size()), "trunc.exe");
        QVERIFY(!p1.valid);
        QCOMPARE(p1.format, QString("PE32+"));
        QVERIFY(!p1.error.isEmpty());

        // SizeOfOptionalHeader smaller than the fixed PE32+ optional header.
        QByteArray shortOpt = synth::buildSyntheticPe64();
        synth::putU16(shortOpt, 0x94, 0x40);
        const auto p2 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(shortOpt.constData()), static_cast<size_t>(shortOpt.size()), "shortopt.exe");
        QVERIFY(!p2.valid);
        QVERIFY(!p2.error.isEmpty());

        // SizeOfOptionalHeader covers only 2 data directories (112 + 16 = 128),
        // while NumberOfRvaAndSizes still claims 16. Data directories 4 and 14
        // must not read past SizeOfOptionalHeader into the section table.
        QByteArray pe = synth::buildSyntheticPe64();
        synth::putU16(pe, 0x94, 0x80); // optOff (0x98) + 0x80 = 0x118
        char *raw = pe.data();
        std::memcpy(raw + 0x118, raw + 0x188, 80);
        // Non-zero bytes where directory 14 (CLR) would sit if optSize were ignored.
        synth::putU32(pe, 0x98 + 112 + 14 * 8, 0x2000);
        synth::putU32(pe, 0x98 + 112 + 14 * 8 + 4, 0x48);
        const auto p3 = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(pe.constData()), static_cast<size_t>(pe.size()), "shortdd.exe");
        QVERIFY2(p3.valid, qPrintable(p3.error));
        QCOMPARE(p3.sections.size(), 2);
        QVERIFY(!p3.imphash.isEmpty());
        for (const auto &m : p3.mitigations) {
            QVERIFY2(m.name != "Authenticode", "read Certificate directory past SizeOfOptionalHeader");
            QVERIFY2(m.name != ".NET / CLR", "read CLR directory past SizeOfOptionalHeader");
        }
        QVERIFY(p3.toolchain.isEmpty());
    }

    void boundsPeImportBombAndStreamsImphash() {
        // 200 descriptors sharing one 1000-entry thunk table (200,000 logical
        // imports) with 255-byte names in a < 10 KiB PE32 file.
        QByteArray pe(0x2600, '\0');
        pe[0] = 'M';
        pe[1] = 'Z';
        synth::putU32(pe, 0x3c, 0x80);
        std::memcpy(pe.data() + 0x80, "PE\0\0", 4);
        synth::putU16(pe, 0x84, 0x014c); // i386
        synth::putU16(pe, 0x86, 1);      // NumberOfSections
        synth::putU16(pe, 0x94, 0xe0);   // SizeOfOptionalHeader (224 for PE32)
        synth::putU16(pe, 0x96, 0x0102); // Executable | 32BitMachine

        const int opt = 0x98;
        synth::putU16(pe, opt, 0x10b);         // PE32
        synth::putU32(pe, opt + 28, 0x400000u);
        synth::putU16(pe, opt + 68, 3);        // Windows Console
        synth::putU32(pe, opt + 92, 16);       // NumberOfRvaAndSizes
        synth::putU32(pe, opt + 96 + 8, 0x1000);       // Import RVA
        synth::putU32(pe, opt + 96 + 12, 201 * 20);    // Import Size

        const int sec = opt + 0xe0;
        std::memcpy(pe.data() + sec, ".rdata\0\0", 8);
        synth::putU32(pe, sec + 8, 0x2400);
        synth::putU32(pe, sec + 12, 0x1000);
        synth::putU32(pe, sec + 16, 0x2400);
        synth::putU32(pe, sec + 20, 0x200);
        synth::putU32(pe, sec + 36, 0x40000040);

        for (int d = 0; d < 200; ++d) {
            synth::putU32(pe, 0x200 + d * 20, 0x2000);      // OriginalFirstThunk
            synth::putU32(pe, 0x200 + d * 20 + 12, 0x3000); // Name
            synth::putU32(pe, 0x200 + d * 20 + 16, 0x2000); // FirstThunk
        }
        for (int t = 0; t < 1000; ++t)
            synth::putU32(pe, 0x1200 + t * 4, 0x3200); // Hint/Name RVA

        std::memset(pe.data() + 0x2200, 'a', 250);
        std::memcpy(pe.data() + 0x2200 + 250, ".dll\0", 5);
        std::memset(pe.data() + 0x2402, 'b', 255);

        const auto p = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(pe.constData()), static_cast<size_t>(pe.size()), "impbomb.exe");
        QVERIFY2(p.valid, qPrintable(p.error));
        QVERIFY(!p.symbols.isEmpty());
        QVERIFY(p.symbols.size() < 200 * 1000);
        QVERIFY(p.imphash.isEmpty());

        // An import descriptor whose DLL name is empty must be skipped.
        QByteArray emptyDll = synth::buildSyntheticPe64();
        emptyDll[0x460] = '\0';
        const auto pEmpty = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(emptyDll.constData()), static_cast<size_t>(emptyDll.size()), "emptydll.exe");
        QVERIFY(pEmpty.valid);
        QVERIFY(pEmpty.imphash.isEmpty());
        for (const auto &sym : pEmpty.symbols)
            QVERIFY(sym.kind != "Import");
    }

    void peFixesCetZeroRawPtrZeroEntryPointAndForwardedExports() {
        auto cetStatus = [](const ParsedBinary &p) {
            for (const auto &m : p.mitigations)
                if (m.name == "CET: SHSTK")
                    return m.status;
            return QString();
        };

        // PE32 with a valid EX_DLLCHARACTERISTICS entry enables CET.
        QByteArray pe32 = synth::buildSyntheticPe32();
        const auto pValidCet = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(pe32.constData()), static_cast<size_t>(pe32.size()), "cet.dll");
        QVERIFY(pValidCet.valid);
        QCOMPARE(cetStatus(pValidCet), QString("Enabled"));

        // PointerToRawData == 0 must not read file offset 0 ("MZ", bit 0 == 1).
        // AddressOfEntryPoint == 0 must report entryPoint == 0, not imageBase.
        synth::putU32(pe32, 0x400 + 24, 0);
        synth::putU32(pe32, 0x500, 0);
        synth::putU32(pe32, 0x98 + 16, 0);
        const auto pNoCet = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(pe32.constData()), static_cast<size_t>(pe32.size()), "nocet.dll");
        QVERIFY(pNoCet.valid);
        QCOMPARE(cetStatus(pNoCet), QString("Disabled"));
        QCOMPARE(pNoCet.entryPoint, static_cast<uint64_t>(0));

        // Export Address Table entry inside [expRva, expRva + expSize) is a
        // forwarder RVA, not a code function address.
        QByteArray peFwd = synth::buildSyntheticPe64();
        std::memcpy(peFwd.data() + 0x554, "NTDLL.RtlExit\0", 14);
        synth::putU32(peFwd, 0x530, 0x2154); // inside export dir [0x2100, 0x2160)
        const auto pFwd = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(peFwd.constData()), static_cast<size_t>(peFwd.size()), "fwd.dll");
        QVERIFY(pFwd.valid);
        bool sawForward = false;
        for (const auto &sym : pFwd.symbols) {
            if (sym.kind == "Export" && sym.rawName == "HelloExport") {
                sawForward = true;
                QCOMPARE(sym.type, QString("FORWARD"));
                QCOMPARE(sym.address, static_cast<uint64_t>(0));
            }
        }
        QVERIFY(sawForward);

        // High ImageBase where imageBase + vaddr wraps uint64_t must still
        // recover the original RVA in peRvaToOffset.
        QByteArray peWrap = synth::buildSyntheticPe64();
        synth::putU64(peWrap, 0x98 + 24, 0xfffffffffffff000ULL);
        const auto pWrap = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(peWrap.constData()), static_cast<size_t>(peWrap.size()), "wrap.exe");
        QVERIFY(pWrap.valid);
        QVERIFY(pWrap.neededLibraries.contains("KERNEL32.dll"));
        QVERIFY(!pWrap.imphash.isEmpty());

        // Null RVA 0 must not map to file offset 0 when a section sits at RVA 0.
        QByteArray peNullRva = synth::buildSyntheticPe64();
        synth::putU32(peNullRva, 0x188 + 12, 0); // .text vaddr = 0
        synth::putU32(peNullRva, 0x188 + 20, 0); // .text rawPtr = 0
        synth::putU32(peNullRva, 0x400, 0);      // OriginalFirstThunk = 0
        synth::putU32(peNullRva, 0x400 + 16, 0); // FirstThunk = 0
        const auto pNullRva = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(peNullRva.constData()), static_cast<size_t>(peNullRva.size()), "nullrva.exe");
        QVERIFY(pNullRva.valid);
        QVERIFY(pNullRva.imphash.isEmpty());
        for (const auto &sym : pNullRva.symbols)
            QVERIFY(sym.kind != "Import");
    }

    void machoBoundsOffsetsSectionsAndDylibNames() {
        // Fat Mach-O slice at 0x2000 (size 0x400): wrapping segment fileoff,
        // out-of-slice section offset, and zerofill section (offset 0).
        QByteArray fat = synth::buildSyntheticMachOFat();
        synth::putU64(fat, 0x2020 + 40, 0xffffffffffffe000ULL); // wraps 0x2000 + fileoff -> 0
        synth::putU32(fat, 0x2020 + 72 + 48, 0x500);            // __text sOff past sliceSize
        synth::putU32(fat, 0x2020 + 72 + 80 + 48, 0);           // __cstring sOff = 0 (zerofill)
        const auto pFat = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(fat.constData()), static_cast<size_t>(fat.size()), "wrap.fat");
        QVERIFY(pFat.valid);
        QCOMPARE(pFat.segments.size(), 1);
        QCOMPARE(pFat.segments.at(0).fileOffset, static_cast<uint64_t>(0));
        QCOMPARE(pFat.segments.at(0).fileSize, static_cast<uint64_t>(0));
        uint64_t mapped = 0;
        QVERIFY(!pFat.vaToOffset(0x100000000ULL, &mapped));
        QCOMPARE(pFat.sections.size(), 2);
        QCOMPARE(pFat.sections.at(0).fileOffset, static_cast<uint64_t>(0));
        QCOMPARE(pFat.sections.at(0).fileSize, static_cast<uint64_t>(0));
        QCOMPARE(pFat.sections.at(1).fileOffset, static_cast<uint64_t>(0));
        QCOMPARE(pFat.sections.at(1).fileSize, static_cast<uint64_t>(0));

        // S_ZEROFILL section flag clears file backing even if offset is non-zero.
        QByteArray zf = synth::buildSyntheticMachO64Rich(false);
        synth::putU32(zf, 0x20 + 72 + 80 + 64, 0x1u); // S_ZEROFILL on __cstring
        const auto pZf = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(zf.constData()), static_cast<size_t>(zf.size()), "zf.dylib");
        QVERIFY(pZf.valid);
        QCOMPARE(pZf.sections.at(1).fileOffset, static_cast<uint64_t>(0));
        QCOMPARE(pZf.sections.at(1).fileSize, static_cast<uint64_t>(0));

        // Whole-file Mach-O section cap (4096) across 20 segments x 256 sections.
        const int segSize = 56 + 256 * 68;
        QByteArray manySecs(28 + 20 * segSize, '\0');
        synth::putU32(manySecs, 0, 0xfeedfaceu);
        synth::putU32(manySecs, 4, 7);
        synth::putU32(manySecs, 12, 2);
        synth::putU32(manySecs, 16, 20);
        synth::putU32(manySecs, 20, static_cast<uint32_t>(20 * segSize));
        for (int i = 0; i < 20; ++i) {
            const int base = 28 + i * segSize;
            synth::putU32(manySecs, base, 0x1u);
            synth::putU32(manySecs, base + 4, static_cast<uint32_t>(segSize));
            std::memcpy(manySecs.data() + base + 8, "__DATA", 6);
            synth::putU32(manySecs, base + 48, 256);
        }
        const auto pCap = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(manySecs.constData()), static_cast<size_t>(manySecs.size()), "many.macho");
        QVERIFY(pCap.valid);
        QCOMPARE(pCap.segments.size(), 20);
        QCOMPARE(pCap.sections.size(), 4096);

        // LC_LOAD_DYLIB with strOff < 24 must not read command header bytes.
        QByteArray badDyl = synth::buildSyntheticMachO64Rich(false);
        synth::putU32(badDyl, 0x20 + 232 + 8, 0);
        const auto pBadDyl = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(badDyl.constData()), static_cast<size_t>(badDyl.size()), "baddyl.dylib");
        QVERIFY(pBadDyl.valid);
        QVERIFY(pBadDyl.neededLibraries.isEmpty());

        // Oversized NUL-free LC_LOAD_DYLIB name is clamped to kMaxNameLength (4096).
        QByteArray longDyl(32 + 24 + 8192, '\0');
        synth::putU32(longDyl, 0, 0xfeedfacfu);
        synth::putU32(longDyl, 4, 0x01000007u);
        synth::putU32(longDyl, 12, 6);
        synth::putU32(longDyl, 16, 1);
        synth::putU32(longDyl, 32, 0x0cu);
        synth::putU32(longDyl, 36, 24 + 8192);
        synth::putU32(longDyl, 40, 24);
        std::memset(longDyl.data() + 56, 'A', 8192);
        const auto pLongDyl = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(longDyl.constData()), static_cast<size_t>(longDyl.size()), "longdyl.dylib");
        QVERIFY(pLongDyl.valid);
        QCOMPARE(pLongDyl.neededLibraries.size(), 1);
        QCOMPARE(pLongDyl.neededLibraries.at(0).size(), 4096);
    }

    void detectsMachORustStringsAndRejectsOverflowingGoVarint() {
        // In Mach-O, __cstring lives inside the R-X __TEXT segment, so
        // sec.executable is true; toolchain scanning must still inspect it.
        QByteArray m = synth::buildSyntheticMachO64Rich(false);
        const char *markers = "library/std/src/panicking.rs\0.cargo/registry/src/x.rs";
        std::memcpy(m.data() + 0x200, markers, 54);
        const auto pMacho = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(m.constData()), static_cast<size_t>(m.size()), "rust.dylib");
        QVERIFY(pMacho.valid);
        QCOMPARE(pMacho.toolchain, QString("Rust (likely)"));

        // 10-byte uvarint with byte 9 == 0x02 encodes 2^65 + 8 (overflows
        // uint64_t) and must be rejected instead of wrapping to 8.
        synth::Elf64Builder b;
        QByteArray blob("\xff" " Go buildinf:", 14);
        blob.append('\x08');
        blob.append('\x02');
        blob.append(16, '\0');
        blob.append(QByteArray::fromHex("88808080808080808002"));
        blob.append("go1.22.3", 8);
        blob.append('\0');
        const int off = b.addPayload(blob);
        b.sections.append({b.addName(".go.buildinfo"), 1, 2,
                           static_cast<uint64_t>(off), static_cast<uint64_t>(blob.size()), 0, 0});
        const QByteArray elf = b.build();
        const auto pGo = BinaryParser::parseMemory(
            reinterpret_cast<const uint8_t *>(elf.constData()), static_cast<size_t>(elf.size()), "badvarint.elf");
        QVERIFY(pGo.valid);
        QCOMPARE(pGo.toolchain, QString("Go"));
    }

    void extractStringsHonorsNonPositiveMaxStrings() {
        const QByteArray buf("hello world\0wide\0", 17);
        const ParsedBinary meta;
        QVERIFY(BinaryParser::extractStrings(
                    reinterpret_cast<const uint8_t *>(buf.constData()),
                    static_cast<size_t>(buf.size()), meta, 4, 0)
                    .isEmpty());
        QVERIFY(BinaryParser::extractStrings(
                    reinterpret_cast<const uint8_t *>(buf.constData()),
                    static_cast<size_t>(buf.size()), meta, 4, -5)
                    .isEmpty());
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

    void searchHexWrapsFromEndOfFileAndTreatsSignedTextLiterally() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        const QString wrapPath = dir.filePath("wrap.bin");
        QFile wf(wrapPath);
        QVERIFY(wf.open(QIODevice::WriteOnly));
        wf.write(QByteArray("\xde\xad\xbe\xef\xde\xad\xbe\xef", 8));
        wf.close();

        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(wrapPath));
        QVERIFY(backend.searchHex("de ad be ef", false));
        QCOMPARE(backend.lastSearchOffset(), static_cast<qulonglong>(0));
        QVERIFY(backend.searchHex("de ad be ef", false));
        QCOMPARE(backend.lastSearchOffset(), static_cast<qulonglong>(4));
        // Match at maxStart must wrap back to 0 instead of sticking at 4.
        QVERIFY(backend.searchHex("de ad be ef", false));
        QCOMPARE(backend.lastSearchOffset(), static_cast<qulonglong>(0));

        const QString signedPath = dir.filePath("signed.bin");
        QFile sf(signedPath);
        QVERIFY(sf.open(QIODevice::WriteOnly));
        sf.write(QByteArray("\x00\x01\x02\x03+1-0", 8));
        sf.close();

        QVERIFY(backend.openFile(signedPath));
        QVERIFY(backend.searchHex("+1", false));
        QCOMPARE(backend.lastSearchOffset(), static_cast<qulonglong>(4));
        QVERIFY(backend.searchHex("-0", false));
        QCOMPARE(backend.lastSearchOffset(), static_cast<qulonglong>(6));
    }

    void jumpToAddressRejectsOverflowAndOutOfRangeSectionOffsets() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        // Craft a PE whose .text section maps VA 0x140001000 to a bogus fileOffset past EOF.
        QByteArray pe = buildSyntheticPe64();
        putU32(pe, 0x188 + 20, 0x100000u);
        const QString pePath = dir.filePath("badsec.exe");
        QFile pf(pePath);
        QVERIFY(pf.open(QIODevice::WriteOnly));
        pf.write(pe);
        pf.close();

        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(pePath));
        QVERIFY(!backend.jumpToAddress("0x140001000"));
        QVERIFY(!backend.jumpToAddress("10000000000000000"));
        QVERIFY(!backend.jumpToAddress("0x+10"));
        QVERIFY(!backend.jumpToAddress("+10"));
        backend.jumpToOffset(0x100000);
        QVERIFY(!backend.errorMessage().isEmpty());

        // Craft an ELF whose .text section maps VA 0x200 to fileOffset 0x100000 past EOF:
        // jumpToAddress("0x200") must reject the out-of-range section mapping and fall back
        // to real file offset 0x200 (row 32), not clamp to EOF.
        QByteArray elf = buildExtendedNumberingElf64();
        putU64(elf, 0x400 + 5 * 64 + 16, 0x200);
        putU64(elf, 0x400 + 5 * 64 + 24, 0x100000);
        const QString elfPath = dir.filePath("badsec.so");
        QFile ef(elfPath);
        QVERIFY(ef.open(QIODevice::WriteOnly));
        ef.write(elf);
        ef.close();

        QVERIFY(backend.openFile(elfPath));
        QVERIFY(backend.jumpToAddress("0x200"));
        QCOMPARE(backend.hexJumpRow(), 0x200 / 16);

        if constexpr (sizeof(size_t) >= 8) {
            const uint8_t dummy = 0;
            HexModel model;
            const size_t hugeSize = (static_cast<size_t>(std::numeric_limits<int>::max()) + 2ULL) * 16ULL;
            model.setDataSource(&dummy, hugeSize, nullptr);
            QCOMPARE(model.rowCount(), 20000000);
            model.setHighlightOffset(20000000ULL * 16ULL);
            QCOMPARE(model.highlightRow(), -1);
            model.setHighlightOffset((static_cast<uint64_t>(std::numeric_limits<int>::max()) + 1ULL) * 16ULL);
            QCOMPARE(model.highlightRow(), -1);
            model.setHighlightOffset(32);
            QCOMPARE(model.highlightRow(), 2);
            model.setDataSource(nullptr, 0, nullptr);
        }
    }

    void failedOpenAndEmptyReloadKeepBackendStateConsistent() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        const QByteArray pe = buildSyntheticPe64();
        const QString goodPath = dir.filePath("good.exe");
        QFile gf(goodPath);
        QVERIFY(gf.open(QIODevice::WriteOnly));
        gf.write(pe);
        gf.close();

        const QString emptyPath = dir.filePath("empty.bin");
        QFile ef(emptyPath);
        QVERIFY(ef.open(QIODevice::WriteOnly));
        ef.close();

        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(goodPath));
        QVERIFY(backend.loaded());
        QVERIFY(backend.rawData() != nullptr);
        QCOMPARE(backend.rawSize(), static_cast<size_t>(pe.size()));
        QVERIFY(backend.hexModel()->rowCount() > 0);

        // Trying to open a different empty file must leave the loaded file intact.
        QVERIFY(!backend.openFile(emptyPath));
        QVERIFY(backend.loaded());
        QVERIFY(backend.rawData() != nullptr);
        QCOMPARE(backend.rawSize(), static_cast<size_t>(pe.size()));
        QVERIFY(backend.hexModel()->rowCount() > 0);
        QCOMPARE(backend.summary().value("fileName").toString(), QString("good.exe"));

        // Truncating the currently loaded file and reloading must cleanly unload it.
        QVERIFY(QFile::resize(goodPath, 0));
        QVERIFY(!backend.reload());
        QVERIFY(!backend.loaded());
        QVERIFY(backend.rawData() == nullptr);
        QCOMPARE(backend.rawSize(), static_cast<size_t>(0));
        QCOMPARE(backend.hexModel()->rowCount(), 0);
        QVERIFY(backend.sections().isEmpty());
        QVERIFY(backend.filteredSymbols().isEmpty());

        // Writing it again, as a linker does, must load it without help.
        QVERIFY(gf.open(QIODevice::WriteOnly));
        gf.write(pe);
        gf.close();
        QTRY_VERIFY_WITH_TIMEOUT(backend.loaded(), 5000);
        QCOMPARE(backend.rawSize(), static_cast<size_t>(pe.size()));
    }

    void strippedMetadataOnlyReportedForElf() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        auto writeFile = [&](const QString &name, const QByteArray &data) -> QString {
            const QString p = dir.filePath(name);
            QFile f(p);
            if (!f.open(QIODevice::WriteOnly))
                return {};
            f.write(data);
            f.close();
            return p;
        };

        Backend backend(nullptr, dir.filePath("recent.json"));

        QVERIFY(backend.openFile(writeFile("sample.exe", buildSyntheticPe64())));
        QVERIFY(backend.summary().value("stripped").isNull());
        QVERIFY(backend.toJsonObject().value("stripped").isNull());

        QVERIFY(backend.openFile(writeFile("sample.macho", buildSyntheticMachO64())));
        QVERIFY(backend.summary().value("stripped").isNull());
        QVERIFY(backend.toJsonObject().value("stripped").isNull());

        QVERIFY(backend.openFile(writeFile("sample.raw", QByteArray("plain raw data"))));
        QVERIFY(backend.summary().value("stripped").isNull());
        QVERIFY(backend.toJsonObject().value("stripped").isNull());

        QVERIFY(backend.openFile(writeFile("sample.elf", buildSyntheticElf32())));
        QVERIFY(!backend.summary().value("stripped").isNull());
        QCOMPARE(backend.summary().value("stripped").toBool(), false);
        QVERIFY(backend.toJsonObject().value("stripped").isBool());
    }

    void pluralCategoryHandlesLlongMinAndThemeDestructorDoesNotEmitChanged() {
        const long long minVal = std::numeric_limits<long long>::min();
        QCOMPARE(Translator::pluralCategory("fr", minVal), QString("other"));
        QCOMPARE(Translator::pluralCategory("ar", minVal), QString("few"));
        QCOMPARE(Translator::pluralCategory("ru", minVal), QString("many"));

        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString scriptPath = dir.filePath("fake_hyprctl.sh");
        QFile sf(scriptPath);
        QVERIFY(sf.open(QIODevice::WriteOnly));
        sf.write("#!/bin/sh\nprintf '{\"int\":12}\\n'\n");
        sf.close();
        QVERIFY(sf.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

        int changedDuringDtor = 0;
        bool destroying = false;
        {
            Theme theme(dir.path(), nullptr, scriptPath);
            QObject::connect(&theme, &Theme::changed, [&] {
                if (destroying)
                    ++changedDuringDtor;
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            destroying = true;
        }
        QCOMPARE(changedDuringDtor, 0);
    }

    void escapesControlCharactersForTheTerminal() {
        QCOMPARE(terminalSafe(QString("plain имя\tx")), QString("plain имя\tx"));
        QCOMPARE(terminalSafe(QString("\x1b]52;c;eA==\x07")), QString("\\x1b]52;c;eA==\\x07"));
        QCOMPARE(terminalSafe(QString("a\nb\rc\x7f")), QString("a\\x0ab\\x0dc\\x7f"));
        QCOMPARE(terminalSafe(QString(QChar(0x9b))), QString("\\x9b"));
        QCOMPARE(terminalSafe(QString(QChar(0x202e))), QString("\\u202e"));

        ParsedBinary p;
        const QString evil = QStringLiteral("\x1b[2J");
        p.interpreter = p.fileName = evil;
        p.neededLibraries << evil;
        p.sections.append(BinarySection{});
        p.sections[0].name = evil;
        p.symbols.append(BinarySymbol{});
        p.symbols[0].name = evil;
        const ParsedBinary safe = terminalSafe(p);
        for (const QString &s : {safe.interpreter, safe.fileName, safe.neededLibraries.at(0),
                                 safe.sections.at(0).name, safe.symbols.at(0).name})
            QCOMPARE(s, QString("\\x1b[2J"));

        // Escaping for JSON must not change the value a consumer reads.
        const QJsonObject obj{{"k", QString(QChar(0x9b)) + QChar(0x202e) + QStringLiteral("ж")}};
        const QString json = terminalSafeJson(QString::fromUtf8(QJsonDocument(obj).toJson()));
        QVERIFY(!json.contains(QChar(0x9b)) && !json.contains(QChar(0x202e)));
        QCOMPARE(QJsonDocument::fromJson(json.toUtf8()).object(), obj);
    }

    void qmlNeverRendersFileTextAsHtml() {
        const QString srcDir = QFINDTESTDATA("../src");
        QVERIFY(!srcDir.isEmpty());
        const QStringList files = QDir(srcDir).entryList({"*.qml"});
        QVERIFY(files.size() >= 7);
        static const QRegularExpression text(R"(\b(Label|Text) \{(?!\s*textFormat: Text\.PlainText))");
        for (const QString &name : files) {
            QFile f(srcDir + "/" + name);
            QVERIFY(f.open(QIODevice::ReadOnly));
            QVERIFY2(!text.match(QString::fromUtf8(f.readAll())).hasMatch(), qPrintable(name));
        }
    }

    // The stock Material field is taller than the toolbars and gets cut off.
    void toolbarsUseTheCompactField() {
        const QString srcDir = QFINDTESTDATA("../src");
        QVERIFY(!srcDir.isEmpty());
        static const QRegularExpression stock(R"(\bTextField \{)");
        for (const QString &name : QDir(srcDir).entryList({"*Pane.qml"})) {
            QFile f(srcDir + "/" + name);
            QVERIFY(f.open(QIODevice::ReadOnly));
            QVERIFY2(!stock.match(QString::fromUtf8(f.readAll())).hasMatch(), qPrintable(name));
        }
    }

    void qmlNetworkRequestsNeverLeaveTheProcess() {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost));
        OfflineNetworkFactory factory;
        QObject parent;
        QNetworkAccessManager *nam = factory.create(&parent);
        QNetworkReply *reply = nam->get(QNetworkRequest(QUrl(QString("http://127.0.0.1:%1/x.png").arg(server.serverPort()))));
        QTRY_VERIFY(reply->isFinished());
        QVERIFY(reply->error() != QNetworkReply::NoError);
        QVERIFY(!server.waitForNewConnection(200));
    }

    void helpOverlayReopensAfterBackdropClick() {
        const QString srcDir = QFINDTESTDATA("../src");
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        QFile f(dir.filePath("Host.qml"));
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(QString("import QtQuick\nimport \"file://%1\"\nItem { width: 900; height: 700; property bool help: true\n"
                        "HelpOverlay { objectName: \"overlay\"; visible: parent.help; onCloseRequested: parent.help = false } }\n")
                    .arg(QDir(srcDir).absolutePath()).toUtf8());
        f.close();

        QQuickStyle::setStyle("Material");
        Theme theme(dir.path());
        QQuickView view;
        view.engine()->rootContext()->setContextProperty("theme", &theme);
        view.setSource(QUrl::fromLocalFile(f.fileName()));
        QVERIFY2(view.status() == QQuickView::Ready, qPrintable(view.errors().value(0).toString()));
        view.show();
        QVERIFY(QTest::qWaitForWindowExposed(&view));
        auto *overlay = view.rootObject()->findChild<QQuickItem *>("overlay");
        QVERIFY(overlay && overlay->isVisible());
        QTest::mouseClick(&view, Qt::LeftButton, Qt::NoModifier, QPoint(5, 5));
        QTRY_VERIFY(!overlay->isVisible());
        QCOMPARE(view.rootObject()->property("help").toBool(), false);
        view.rootObject()->setProperty("help", true);
        QVERIFY(overlay->isVisible());
    }

    void survivesTruncationAndRebuildOfTheOpenFile() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString path = dir.filePath("target.bin");
        auto write = [&](const QByteArray &data) {
            QFile f(path);
            return f.open(QIODevice::WriteOnly) && f.write(data) == data.size();
        };
        QVERIFY(write(QByteArray(1 << 20, 'A')));
        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(path));

        // Through a mapping this read raised SIGBUS.
        QVERIFY(QFile::resize(path, 100));
        QCOMPARE(backend.hexModel()->formatSlice((1 << 20) - 1, 1, "hex"), QString("41"));

        // make clean && make: the file is gone for longer than the debounce.
        QVERIFY(QFile::remove(path));
        QTest::qWait(900);
        QVERIFY(write(QByteArray(5000, 'B')));
        QTRY_COMPARE_WITH_TIMEOUT(backend.rawSize(), static_cast<size_t>(5000), 5000);

        // The watch must be live again on the new inode.
        QVERIFY(write(QByteArray(6000, 'C')));
        QTRY_COMPARE_WITH_TIMEOUT(backend.rawSize(), static_cast<size_t>(6000), 5000);
    }

    void recentFilesCanBeTurnedOff() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString recent = dir.filePath("recent.json");
        Backend backend(nullptr, recent);
        backend.setRecordsRecentFiles(false);
        QVERIFY(backend.openFile(QCoreApplication::applicationFilePath()));
        QVERIFY(!QFile::exists(recent));
        QVERIFY(backend.recentFiles().isEmpty());
    }

    void hardeningVerdictsMatchWhatTheFormatDefines() {
        auto parse = [](const QByteArray &d) {
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(d.constData()), d.size());
        };
        auto status = [](const ParsedBinary &p, const QString &name) {
            for (const auto &m : p.mitigations)
                if (m.name == name) return m.status;
            return QString();
        };

        // MH_PIE means something only on MH_EXECUTE.
        QByteArray dylib = buildSyntheticMachO64Rich();
        putU32(dylib, 24, 0x80);
        QCOMPARE(status(parse(dylib), "PIE"), QString("N/A"));
        QByteArray exe = buildSyntheticMachO64();
        QCOMPARE(status(parse(exe), "PIE"), QString("Enabled"));
        putU32(exe, 24, 0);
        QCOMPARE(status(parse(exe), "PIE"), QString("Disabled"));

        QByteArray pe = buildSyntheticPe64();
        QCOMPARE(status(parse(pe), "ASLR"), QString("Enabled"));
        QCOMPARE(status(parse(pe), "HighEntropyVA"), QString("Enabled"));
        putU16(pe, 0x96, 0x0023); // + RELOCS_STRIPPED
        QCOMPARE(status(parse(pe), "ASLR"), QString("Disabled"));
        QCOMPARE(status(parse(pe), "HighEntropyVA"), QString("Disabled"));

        QByteArray repro = buildSyntheticPe64();
        putU32(repro, 0x98 + 112 + 6 * 8, 0x2300); // Debug directory, file 0x700
        putU32(repro, 0x98 + 116 + 6 * 8, 28);
        putU32(repro, 0x700 + 12, 2);
        QVERIFY(!parse(repro).compileTime.isEmpty());
        putU32(repro, 0x700 + 12, 16); // IMAGE_DEBUG_TYPE_REPRO
        QVERIFY(parse(repro).compileTime.isEmpty());

        const QString libc = "/usr/lib/libc.so.6";
        QFile f(libc);
        if (f.open(QIODevice::ReadOnly))
            QCOMPARE(parse(f.readAll()).fileType, QString("Shared Object (.so)"));

        // Neither section nor program headers, hence no symbols to judge by.
        QFile self(QCoreApplication::applicationFilePath());
        QVERIFY(self.open(QIODevice::ReadOnly));
        QByteArray elf = self.readAll();
        if (elf.at(4) == 2 && elf.at(5) == 1) {
            putU64(elf, 0x28, 0);  // e_shoff
            putU16(elf, 0x3c, 0);  // e_shnum
            putU16(elf, 0x3e, 0);  // e_shstrndx
            putU16(elf, 0x38, 0);  // e_phnum
            QCOMPARE(status(parse(elf), "Stack Canary"), QString("Unknown"));
            QCOMPARE(status(parse(elf), "FORTIFY"), QString("Unknown"));
        }
    }

    void withholdsImphashOfCappedImportList() {
        auto build = [](int count) {
            QByteArray pe = buildSyntheticPe64();
            pe.resize(0x800 + (count + 1) * 8, '\0');
            putU32(pe, 0x188 + 40 + 8, pe.size() - 0x400);  // .rdata VirtualSize
            putU32(pe, 0x188 + 40 + 16, pe.size() - 0x400); // .rdata SizeOfRawData
            putU32(pe, 0x400, 0x2400);                      // thunks at file 0x800
            for (int i = 0; i < count; ++i)
                putU64(pe, 0x800 + i * 8, (1ULL << 63) | static_cast<uint64_t>(i + 1));
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(pe.constData()), pe.size());
        };
        auto truncated = [](const ParsedBinary &p) {
            for (const auto &f : p.findings)
                if (f.title == "Import list truncated") return true;
            return false;
        };
        const ParsedBinary full = build(4096);
        QCOMPARE(full.imphash.size(), 32);
        QVERIFY(!truncated(full));
        const ParsedBinary capped = build(4097);
        QVERIFY(capped.imphash.isEmpty());
        QVERIFY(truncated(capped));
    }

    void resolvesKnownImportOrdinalsForImphash() {
        QByteArray pe = buildSyntheticPe64();
        std::memcpy(pe.data() + 0x460, "WS2_32.dll\0\0\0", 13);
        putU64(pe, 0x440, (1ULL << 63) | 115);
        putU64(pe, 0x448, (1ULL << 63) | 3);
        putU64(pe, 0x450, (1ULL << 63) | 9999);
        const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(pe.constData()), pe.size());
        const QByteArray expected = QCryptographicHash::hash("ws2_32.wsastartup,ws2_32.closesocket,ws2_32.ord9999",
                                                             QCryptographicHash::Md5).toHex();
        QCOMPARE(p.imphash, QString::fromLatin1(expected));
        QCOMPARE(p.symbols.at(0).name, QString("WSAStartup (#115)"));
        QCOMPARE(p.symbols.at(2).name, QString("Ordinal #9999"));
    }

    void listsPeExportsWithoutNames() {
        QByteArray pe = buildSyntheticPe64();
        putU32(pe, 0x500 + 16, 10);     // Base
        putU32(pe, 0x500 + 20, 4);      // NumberOfFunctions
        putU32(pe, 0x500 + 28, 0x2160); // AddressOfFunctions, file 0x560
        putU32(pe, 0x560, 0x1010);      // named HelloExport
        putU32(pe, 0x564, 0x1020);
        putU32(pe, 0x568, 0);           // gap
        putU32(pe, 0x56c, 0x1030);
        auto exports = [](const QByteArray &d) {
            QStringList out;
            const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(d.constData()), d.size());
            for (const auto &s : p.symbols)
                if (s.kind == "Export")
                    out << QString("%1@%2").arg(s.rawName).arg(s.address - p.imageBase, 0, 16);
            return out;
        };
        QCOMPARE(exports(pe), QStringList({"HelloExport@1010", "ord11@1020", "ord13@1030"}));
        putU32(pe, 0x500 + 24, 0); // no names at all
        putU32(pe, 0x500 + 32, 0);
        putU32(pe, 0x500 + 36, 0);
        QCOMPARE(exports(pe), QStringList({"ord10@1010", "ord11@1020", "ord13@1030"}));
    }

    void catalogsCoverEverySourceString() {
        const QString srcDir = QFINDTESTDATA("../src");
        static const QRegularExpression call("\\b(?:qsTr|tr)\\(\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
        QSet<QString> keys;
        for (const QString &name : QDir(srcDir).entryList({"*.qml", "*.cpp"})) {
            QFile f(srcDir + "/" + name);
            QVERIFY(f.open(QIODevice::ReadOnly));
            auto it = call.globalMatch(QString::fromUtf8(f.readAll()));
            while (it.hasNext())
                keys.insert(it.next().captured(1).replace("\\\"", "\""));
        }
        QVERIFY(keys.size() > 80);
        for (const QString &lang : {QString("ru"), QString("da")}) {
            QFile f(srcDir + "/i18n/" + lang + ".json");
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QJsonObject catalog = QJsonDocument::fromJson(f.readAll()).object();
            for (const QString &key : keys) {
                QVERIFY2(catalog.contains(key), qPrintable(lang + ": " + key));
                for (const char *arg : {"%1", "%2", "%3"})
                    QCOMPARE(catalog.value(key).toString().contains(arg), key.contains(arg));
            }
        }
    }

    void openFileKeepsSpacesInTheName() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        for (const QString &name : {QString("a"), QString("a ")}) {
            QFile f(dir.filePath(name));
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(QByteArray(name.size() * 100, 'x'));
        }
        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(backend.openFile(dir.filePath("a ")));
        QCOMPARE(backend.rawSize(), static_cast<size_t>(200));
    }

    void linksImportsStringsAndCode() {
        synth::SectionlessOptions opt;
        opt.relocations = true;
        opt.code = true;
        QByteArray elf = synth::buildSectionlessElf64(opt);
        auto parse = [&elf] {
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
        };
        auto stringNamed = [](const ParsedBinary &p, const QString &value) {
            for (const auto &s : p.strings)
                if (s.value == value)
                    return s;
            return ExtractedString{};
        };
        const ParsedBinary p = parse();
        QCOMPARE(p.symbols.size(), 3);
        QCOMPARE(p.symbols[0].gotAddress, uint64_t(0));
        QCOMPARE(p.symbols[1].gotAddress, uint64_t(0x4003f0));
        QCOMPARE(p.symbols[1].pltAddress, uint64_t(0x4003c0));
        QCOMPARE(stringNamed(p, "puts").references, QVector<uint64_t>{0x4003a0});
        QCOMPARE(stringNamed(p, "exported_fn").referenceCount, 0);

        const Disassembler dis(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), p);
        uint64_t address = 0;
        QVERIFY(dis.resolve("__stack_chk_fail", &address));
        QCOMPARE(address, uint64_t(0x4003c0));
        QVERIFY(dis.resolve("0x4003A0", &address));
        QCOMPARE(address, uint64_t(0x4003a0));
        QVERIFY(!dis.resolve("nosuch", &address));
        QVERIFY(!dis.resolve("", &address));
        const Disassembly d = dis.disassemble(0x4003a0);
        QVERIFY2(d.error.isEmpty(), qPrintable(d.error));
        QCOMPARE(d.lines.size(), 3); // stops at ret
        QCOMPARE(d.lines[0].comment, QString("\"puts\""));
        QCOMPARE(d.lines[1].target, uint64_t(0x4003c0));
        QCOMPARE(d.lines[1].comment, QString("__stack_chk_fail@plt"));
        QCOMPARE(dis.disassemble(0x4003a0, 1).lines.size(), 1);
        QVERIFY(!dis.disassemble(0x500000).error.isEmpty());

        // mov esi, imm32 after a byte that only looks like a REX prefix.
        const QByteArray mov = QByteArray::fromHex("48be8102400090909090");
        std::memcpy(elf.data() + 0x3a0, mov.constData(), static_cast<size_t>(mov.size()));
        QCOMPARE(stringNamed(parse(), "puts").references, QVector<uint64_t>{0x4003a1});

        putU16(elf, 18, 183); // adrp x0, page ; add x0, x0, #0x281
        putU32(elf, 0x3a0, 0x90000000u);
        putU32(elf, 0x3a4, 0x91000000u | (0x281u << 10));
        const ParsedBinary arm = parse();
        QCOMPARE(stringNamed(arm, "puts").references, QVector<uint64_t>{0x4003a4});
        QCOMPARE(Disassembler(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), arm)
                     .disassemble(0x4003a0, 2).lines.last().comment, QString("\"puts\""));

        putU16(elf, 18, 8); // MIPS
        const ParsedBinary mips = parse();
        QVERIFY(!Disassembler(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), mips)
                     .disassemble(0x4003a0).error.isEmpty());
    }

    void filterTakesARegularExpression() {
        QVERIFY(TextFilter().isEmpty());
        QVERIFY(TextFilter("  ").isEmpty());
        QVERIFY(TextFilter("").matches("anything"));

        const TextFilter alt("gets|system");
        QVERIFY(alt.matches("system"));
        QVERIFY(alt.matches("fgets"));
        QVERIFY(!alt.matches("printf"));

        // Case-insensitive, and an unanchored partial match.
        QVERIFY(TextFilter("STR").matches("strcpy"));
        QVERIFY(TextFilter("str(cpy|cmp)").matches("strcmp"));
        QVERIFY(!TextFilter("str(cpy|cmp)").matches("strlen"));
        QVERIFY(TextFilter("^str").matches("strlen"));
        QVERIFY(!TextFilter("^str").matches("__strlen"));

        // An invalid pattern is matched literally instead of vanishing.
        const TextFilter broken("a(b");
        QVERIFY(broken.matches("xa(by"));
        QVERIFY(!broken.matches("ab"));

        QVERIFY(TextFilter("x").matchesAny({"", "box"}));
        QVERIFY(!TextFilter("x").matchesAny({"a", "b"}));
        QVERIFY(TextFilter("").matchesAny({"a"}));
        QCOMPARE(TextFilter("Foo|Bar").pattern(), QString("Foo|Bar"));
    }

    void listsWhatRefersToAnAddress() {
        synth::SectionlessOptions opt;
        opt.code = true;
        opt.relocations = true;
        QByteArray elf = synth::buildSectionlessElf64(opt);
        auto make = [&elf] {
            const ParsedBinary p = BinaryParser::parseMemory(
                reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
            return std::make_pair(p, elf);
        };
        const ParsedBinary p = make().first;
        const Disassembler dis(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), p);

        // The import's stub, by name and by address, and who calls it.
        uint64_t stub = 0;
        QVERIFY(dis.resolveReferenced("__stack_chk_fail", &stub));
        QCOMPARE(stub, uint64_t(0x4003c0));
        const ReferenceList calls = dis.references(stub);
        QVERIFY2(calls.error.isEmpty(), qPrintable(calls.error));
        QCOMPARE(calls.references.size(), 1);
        QCOMPARE(calls.references[0].address, uint64_t(0x4003a7));
        QCOMPARE(calls.references[0].kind, CodeReference::Call);

        // Code that forms the address of the "puts" string.
        uint64_t strAddr = 0;
        QVERIFY(dis.resolveReferenced("0x400281", &strAddr));
        const ReferenceList loads = dis.references(strAddr);
        QCOMPARE(loads.references.size(), 1);
        QCOMPARE(loads.references[0].address, uint64_t(0x4003a0));
        QCOMPARE(loads.references[0].kind, CodeReference::Address);

        // An exact symbol name wins over reading it as hexadecimal.
        uint64_t addr = 0;
        QVERIFY(dis.resolveReferenced("exported_fn", &addr));
        QCOMPARE(addr, uint64_t(0x400010));
        QVERIFY(!dis.resolveReferenced("nosuch", &addr));

        // An indexed call through a table, call *0x4003c0(,reg,scale), is a
        // reference to the table even though it is not a direct call.
        const QByteArray indexed = QByteArray::fromHex("ff1425c0034000"); // call *0x4003c0
        std::memcpy(elf.data() + 0x3a0, indexed.constData(), static_cast<size_t>(indexed.size()));
        const ParsedBinary withTable = make().first;
        const ReferenceList viaTable =
            Disassembler(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), withTable)
                .references(0x4003c0);
        bool sawIndexed = false;
        for (const auto &ref : viaTable.references)
            if (ref.address == 0x4003a0 && ref.kind == CodeReference::Call)
                sawIndexed = true;
        QVERIFY(sawIndexed);

        // The architecture without a decoder reports instead of guessing.
        putU16(elf, 18, 8); // MIPS
        const ParsedBinary mips = make().first;
        QVERIFY(!Disassembler(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), mips)
                     .references(0x4003c0).error.isEmpty());
    }

    void namesFunctionsInWindowsFiles() {
        QByteArray pe = synth::buildPe64WithFunctions();
        auto parse = [&pe] {
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(pe.constData()), pe.size());
        };
        auto list = [](const ParsedBinary &p) {
            QStringList out;
            for (const auto &s : p.symbols)
                out.append(QStringList{s.kind, s.type, s.rawName, QString::number(s.address, 16),
                                       QString::number(s.size, 16), QString::number(s.pltAddress, 16)}.join(' '));
            return out;
        };
        const ParsedBinary p = parse();
        QCOMPARE(list(p), (QStringList{
            "Import FUNC ExitProcess 140002040 0 140001040", // not the jump at 0x1025
            "Export FUNC HelloExport 140001010 8 0",
            "Symbol FUNC helper 140001080 10 0",
            "Symbol OBJECT a_long_global_name 140002010 0 0",
            "Symbol FUNC sub_140001020 140001020 b 0"}));

        const Disassembler dis(reinterpret_cast<const uint8_t *>(pe.constData()), pe.size(), p);
        uint64_t address = 0;
        QVERIFY(dis.resolve("sub_140001020", &address));
        const Disassembly d = dis.disassemble(address);
        QCOMPARE(d.lines.size(), 2);
        QCOMPARE(d.lines[0].comment, QString("ExitProcess"));
        QCOMPARE(d.lines[1].comment, QString("ExitProcess"));

        // Made-up names move with the code and are no change.
        ParsedBinary moved = p;
        moved.symbols.last().rawName = "sub_140001030";
        const auto *bytes = reinterpret_cast<const uint8_t *>(pe.constData());
        QVERIFY(diffBinaries(p, moved, bytes, pe.size(), bytes, pe.size()).entries.isEmpty());

        // Same layout on ARM64: 8-byte entries, stub through x16, bl.
        putU16(pe, 0x84, 0xaa64);
        putU32(pe, 0x220, 0x94000008u);  // bl 0x1040
        putU32(pe, 0x224, 0xd65f03c0u);  // ret
        putU32(pe, 0x240, 0xb0000010u);  // adrp x16, 0x2000
        putU32(pe, 0x244, 0xf9402210u);  // ldr x16, [x16, #0x40]
        putU32(pe, 0x248, 0xd61f0200u);  // br x16
        putU32(pe, 0x98 + 116 + 3 * 8, 16);
        putU32(pe, 0x680, 0x1020);
        putU32(pe, 0x684, (2u << 2) | 1u); // packed, 2 instructions
        putU32(pe, 0x688, 0x1060);
        putU32(pe, 0x68c, 0x22c8);         // unwind record, 4 instructions
        putU32(pe, 0x6c8, 4);
        const QStringList arm = list(parse());
        QVERIFY(arm.contains("Import FUNC ExitProcess 140002040 0 140001040"));
        QVERIFY(arm.contains("Symbol FUNC sub_140001020 140001020 8 0"));
        QVERIFY(arm.contains("Symbol FUNC sub_140001060 140001060 10 0"));

        // Counts far past the end of the file.
        putU32(pe, 0x90, 0xffffffffu);
        putU32(pe, 0x98 + 116 + 3 * 8, 0xffffffffu);
        QVERIFY(parse().valid);
    }

    void marksRiskyImports() {
        QVERIFY(!riskOfImport("gets").isEmpty());
        QCOMPARE(riskOfImport("__isoc23_scanf"), riskOfImport("scanf"));
        QVERIFY(riskOfImport("fgets").isEmpty());
        QVERIFY(riskOfImport("puts").isEmpty());

        QByteArray elf = synth::buildSectionlessElf64();
        std::memcpy(elf.data() + 0x281, "gets", 4);
        const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
        QCOMPARE(p.symbols[0].rawName, QString("gets"));
        QVERIFY(!p.symbols[0].risk.isEmpty());
        QVERIFY(std::any_of(p.findings.begin(), p.findings.end(),
                            [](const TriageFinding &f) { return f.title == "Imports gets()"; }));
    }

    void disassemblyTabKeepsHistory() {
        QTemporaryDir dir;
        synth::SectionlessOptions opt;
        opt.relocations = true;
        opt.code = true;
        QFile f(dir.filePath("code.elf"));
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(synth::buildSectionlessElf64(opt));
        f.close();
        Backend backend(nullptr, dir.filePath("recent.json"));
        QVERIFY(!backend.disassemble("4003a0"));
        QVERIFY(backend.openFile(f.fileName()));
        QVERIFY(backend.disassemble("4003a0"));
        QCOMPARE(backend.activeTab(), 5);
        QVERIFY(!backend.canDisassembleBack());
        QVERIFY(backend.disassemble("__stack_chk_fail"));
        QVERIFY(backend.canDisassembleBack());
        QVERIFY(!backend.disassemble("nosuch"));
        backend.setMinStringLength(6); // the strings the comments point to are replaced
        backend.disassembleBack();
        QCOMPARE(backend.disassembly().size(), 3);
        QVERIFY(!backend.canDisassembleBack());
        QVERIFY(backend.reload());
        QVERIFY(backend.disassembly().isEmpty());
    }

    void diffsBinaries() {
        auto parse = [](const QByteArray &b) {
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(b.constData()), b.size());
        };
        auto diff = [&](const QByteArray &a, const QByteArray &b) {
            const BinaryDiff d = diffBinaries(parse(a), parse(b), reinterpret_cast<const uint8_t *>(a.constData()), a.size(),
                                              reinterpret_cast<const uint8_t *>(b.constData()), b.size());
            QStringList out;
            for (const auto &e : d.entries)
                out.append(QStringList{e.category, e.name, e.change, e.before, e.after}.join('|'));
            return out;
        };
        const QByteArray before = synth::buildMachOWithSymbols();
        QVERIFY(diff(before, before).isEmpty());
        QByteArray after = before;
        after.data()[0x420] = '\x90';                 // inside __text
        after.replace("__stack_chk_fail", "__stack_chk_fxxl");
        QCOMPARE(diff(before, after), (QStringList{
            "Mitigation|Stack Canary|changed|Enabled|Not Found",
            "Section|__text|changed|0x100 bytes, R-X|0x100 bytes, R-X, content differs",
            "Symbol|___stack_chk_fail|removed|Import|",
            "Symbol|___stack_chk_fxxl|added||Import"}));
    }

    void findsRopGadgets() {
        QByteArray elf = synth::buildSectionlessElf64();
        auto find = [&elf] {
            const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
            QHash<QString, uint64_t> out;
            for (const auto &g : findRopGadgets(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), p).gadgets)
                out.insert(g.text, g.address);
            return out;
        };
        // pop r15 ; ret hides pop rdi ; ret one byte in.
        const QByteArray code = QByteArray::fromHex("415fc3" "eb005ec3" "0f05");
        std::memcpy(elf.data() + 0x3a0, code.constData(), static_cast<size_t>(code.size()));
        const auto gadgets = find();
        QCOMPARE(gadgets.value("pop r15 ; ret"), uint64_t(0x4003a0));
        QCOMPARE(gadgets.value("pop rdi ; ret"), uint64_t(0x4003a1));
        QCOMPARE(gadgets.value("pop rsi ; ret"), uint64_t(0x4003a5));
        QCOMPARE(gadgets.value("syscall"), uint64_t(0x4003a7));
        for (auto it = gadgets.cbegin(); it != gadgets.cend(); ++it)
            QVERIFY2(!it.key().contains("jmp 0x"), qPrintable(it.key())); // control never gets past it

        putU16(elf, 18, 183);
        putU32(elf, 0x3a0, 0xa8c17bfdu); // ldp x29, x30, [sp], #0x10
        putU32(elf, 0x3a4, 0xd65f03c0u); // ret
        QCOMPARE(find().value("ldp x29, x30, [sp], #0x10 ; ret"), uint64_t(0x4003a0));

        putU16(elf, 18, 8); // MIPS
        const ParsedBinary mips = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
        QVERIFY(!findRopGadgets(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size(), mips).supported);
    }

    void readsMachOSymbols_data() {
        QTest::addColumn<bool>("is64");
        QTest::addColumn<bool>("bigEndian");
        QTest::newRow("64 LE") << true << false;
        QTest::newRow("64 BE") << true << true;
        QTest::newRow("32 LE") << false << false;
        QTest::newRow("32 BE") << false << true;
    }

    void readsMachOSymbols() {
        QFETCH(bool, is64);
        QFETCH(bool, bigEndian);
        const QByteArray m = synth::buildMachOWithSymbols(is64, bigEndian);
        const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(m.constData()), m.size());
        QStringList seen;
        for (const auto &s : p.symbols)
            seen.append(QStringList{s.kind, s.binding, s.type, s.section, s.library, s.name,
                                    QString::number(s.address, 16)}.join(' '));
        QCOMPARE(seen, (QStringList{
            "Export GLOBAL FUNC __text  _main 1420",
            "Symbol LOCAL FUNC __text  _helper 1430",
            "Import GLOBAL NOTYPE UND libSystem.B.dylib ___stack_chk_fail 0",
            "Import WEAK NOTYPE UND libc++.1.dylib foo::bar() 0",
            "Import GLOBAL NOTYPE UND  ___strcpy_chk 0",
            "Export GLOBAL NOTYPE ABS  _version 77"}));
        QCOMPARE(p.neededLibraries.size(), 2);
        QCOMPARE(p.entryPoint, uint64_t(0x1420));
        QMap<QString, QString> status;
        for (const auto &mit : p.mitigations)
            status.insert(mit.name, mit.status);
        QCOMPARE(status.value("Stack Canary"), QString("Enabled"));
        QCOMPARE(status.value("FORTIFY"), QString("Enabled"));
    }

    void boundsHostileMachOSymbolTables() {
        auto parse = [](const QByteArray &m) {
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(m.constData()), m.size());
        };
        // The count runs past the end of the file: what is there is still read.
        QVERIFY(parse(synth::buildMachOWithSymbols(true, false, 0xffffffff)).symbols.size() >= 6);

        QByteArray outside = synth::buildMachOWithSymbols();
        const int symtab = 32 + 152 + 3 * 56 + 184;
        QCOMPARE(int(outside.at(symtab)), 2);
        putU32(outside, symtab + 8, 0xfffffff0u); // symoff
        const ParsedBinary p = parse(outside);
        QVERIFY(p.valid);
        QVERIFY(p.symbols.isEmpty());
        for (const auto &mit : p.mitigations)
            if (mit.name == "Stack Canary")
                QCOMPARE(mit.status, QString("Unknown"));
    }

    void readsDynamicSymbolsWithoutSectionHeaders() {
        auto parse = [](const synth::SectionlessOptions &opt) {
            const QByteArray elf = synth::buildSectionlessElf64(opt);
            return BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
        };
        auto names = [](const ParsedBinary &p) {
            QStringList out;
            for (const auto &s : p.symbols)
                out.append(s.kind + ' ' + s.rawName);
            return out;
        };
        auto canary = [](const ParsedBinary &p) {
            for (const auto &m : p.mitigations)
                if (m.name == "Stack Canary")
                    return m.status;
            return QString();
        };
        const QStringList imports{"Import puts", "Import __stack_chk_fail"};
        const QStringList all = imports + QStringList{"Export exported_fn"};

        synth::SectionlessOptions gnu;
        ParsedBinary p = parse(gnu);
        QVERIFY(p.sections.isEmpty());
        QCOMPARE(names(p), all);
        QCOMPARE(canary(p), QString("Enabled"));
        QCOMPARE(p.symbols.last().address, uint64_t(0x400010));

        synth::SectionlessOptions sysv;
        sysv.gnuHash = false;
        sysv.sysvHash = true;
        QCOMPARE(names(parse(sysv)), all);

        // The stub names no imports; only the relocations do.
        synth::SectionlessOptions stub;
        stub.gnuHashStub = true;
        p = parse(stub);
        QVERIFY(p.symbols.isEmpty());
        QCOMPARE(canary(p), QString("Unknown"));
        stub.relocations = true;
        QCOMPARE(names(parse(stub)), imports);

        // Damaged counts are dropped, not believed.
        synth::SectionlessOptions endless;
        endless.unterminatedChain = true;
        QVERIFY(parse(endless).symbols.isEmpty());
        sysv.sysvChains = 0xffffffff;
        QVERIFY(parse(sysv).symbols.isEmpty());
        sysv.relocations = true;
        sysv.relocatedSymbol = 0xfffffff0;
        QVERIFY(parse(sysv).symbols.isEmpty());
    }

    void sectionHeadersDoNotChangeTheDynamicSymbols() {
        QFile self(QCoreApplication::applicationFilePath());
        QVERIFY(self.open(QIODevice::ReadOnly));
        QByteArray elf = self.readAll();
        if (elf.size() < 64 || elf[4] != 2)
            QSKIP("needs an ELF64 test binary");
        auto imports = [&elf] {
            const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
            QSet<QString> out;
            for (const auto &s : p.symbols)
                if (s.kind == "Import")
                    out.insert(s.rawName);
            return out;
        };
        const QSet<QString> before = imports();
        QVERIFY(!before.isEmpty());
        std::memset(elf.data() + 40, 0, 8); // e_shoff
        std::memset(elf.data() + 60, 0, 4); // e_shnum, e_shstrndx
        QCOMPARE(imports(), before);
    }

    void stripsSymbolVersionsFromSymtabNames() {
        QFile self(QCoreApplication::applicationFilePath());
        QVERIFY(self.open(QIODevice::ReadOnly));
        const QByteArray elf = self.readAll();
        const ParsedBinary p = BinaryParser::parseMemory(reinterpret_cast<const uint8_t *>(elf.constData()), elf.size());
        QSet<QString> imports;
        for (const auto &s : p.symbols) {
            QVERIFY2(!s.rawName.contains(QChar('@')), qPrintable(s.rawName));
            if (s.kind != "Import")
                continue;
            QVERIFY2(!imports.contains(s.rawName), qPrintable(s.rawName));
            imports.insert(s.rawName);
        }
        QVERIFY(!imports.isEmpty());
    }
};

QTEST_MAIN(BinviewTests)
#include "binview_tests.moc"
