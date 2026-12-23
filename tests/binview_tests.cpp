#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>
#include <cstring>

#include "backend.h"
#include "binaryparser.h"
#include "synthetic_binaries.h"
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
            const QString tc = toolchainOf(f.readAll(), "/usr/bin/ls");
            QVERIFY2(tc.startsWith("GCC ") || tc.startsWith("Clang "), qPrintable(tc));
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
