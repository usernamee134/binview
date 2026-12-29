// Writes the synthetic PE, Mach-O and ELF seeds into the fuzzing corpus and
// checks that each one still parses, plus two the parser has to turn away. Run
// by ./bin/fuzz; see tests/synthetic_binaries.h for why these seeds are needed
// at all.

#include "binaryparser.h"
#include "synthetic_binaries.h"

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QString>
#include <cstdio>

namespace {

bool writeSeed(const QString &dir, const QString &name, const QByteArray &bytes) {
    QFile f(dir + QLatin1Char('/') + name);
    if (!f.open(QIODevice::WriteOnly)) {
        std::fprintf(stderr, "    cannot write %s\n", qPrintable(f.fileName()));
        return false;
    }
    f.write(bytes);
    f.close();

    const ParsedBinary p = BinaryParser::parseMemory(
        reinterpret_cast<const uint8_t *>(bytes.constData()),
        static_cast<size_t>(bytes.size()), name);

    std::printf("    %-24s %5lld B  %-10s %s\n", qPrintable(name),
                static_cast<long long>(bytes.size()),
                qPrintable(p.format.isEmpty() ? QStringLiteral("-") : p.format),
                p.valid ? "ok" : qPrintable(QStringLiteral("INVALID: ") + p.error));
    return p.valid;
}

} // namespace

int main(int argc, char *argv[]) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <corpus-dir>\n", argv[0]);
        return 2;
    }
    const QString dir = QString::fromLocal8Bit(argv[1]);
    if (!QDir().mkpath(dir)) {
        std::fprintf(stderr, "cannot create %s\n", qPrintable(dir));
        return 1;
    }

    int bad = 0;
    bad += !writeSeed(dir, QStringLiteral("synth-pe32plus.exe"), synth::buildSyntheticPe64());
    bad += !writeSeed(dir, QStringLiteral("synth-pe32plus-functions.exe"), synth::buildPe64WithFunctions());
    bad += !writeSeed(dir, QStringLiteral("synth-pe32.dll"), synth::buildSyntheticPe32());
    bad += !writeSeed(dir, QStringLiteral("synth-macho64.bin"), synth::buildSyntheticMachO64());
    bad += !writeSeed(dir, QStringLiteral("synth-macho64-rich.dylib"), synth::buildSyntheticMachO64Rich(false));
    bad += !writeSeed(dir, QStringLiteral("synth-macho64-be.bin"), synth::buildSyntheticMachO64Rich(true));
    bad += !writeSeed(dir, QStringLiteral("synth-macho32.bin"), synth::buildSyntheticMachO32());
    bad += !writeSeed(dir, QStringLiteral("synth-macho-fat.bin"), synth::buildSyntheticMachOFat());
    bad += !writeSeed(dir, QStringLiteral("synth-macho-fat64.bin"), synth::buildSyntheticMachOFat64());
    bad += !writeSeed(dir, QStringLiteral("synth-elf32"), synth::buildSyntheticElf32());
    // Toolchain and packer seeds. A corpus scraped from /usr/bin holds Go and
    // Rust binaries but no UPX-packed or PyInstaller file at all, and no
    // mutation is going to invent a 14-byte Go magic or an 8-byte MEI cookie.
    bad += !writeSeed(dir, QStringLiteral("synth-go"), synth::buildGoElf64());
    bad += !writeSeed(dir, QStringLiteral("synth-go-stripped"), synth::buildGoElf64("go1.22.3", false));
    bad += !writeSeed(dir, QStringLiteral("synth-rust-legacy"), synth::buildRustMangledElf64(false));
    bad += !writeSeed(dir, QStringLiteral("synth-rust-v0"), synth::buildRustMangledElf64(true));
    bad += !writeSeed(dir, QStringLiteral("synth-upx-packed"), synth::buildUpxPackedElf64());
    bad += !writeSeed(dir, QStringLiteral("synth-pyinstaller"), synth::buildPyInstallerElf64());

    // Extended numbering is unreachable by mutation: it needs e_shnum 0 against
    // a non-zero e_shoff, 0xffff in e_shstrndx and in e_phnum, and a section
    // header 0 whose sh_size, sh_link and sh_info all agree with the rest of
    // the file. This seed hands the fuzzer that shape to mutate from.
    synth::ExtendedNumberingOptions ext;
    ext.shnumInShdr0 = true;
    ext.shstrndxInShdr0 = true;
    ext.phnumInShdr0 = true;
    bad += !writeSeed(dir, QStringLiteral("synth-elf64-xindex.so"),
                      synth::buildExtendedNumberingElf64(ext));

    bad += !writeSeed(dir, QStringLiteral("synth-macho64-symbols"), synth::buildMachOWithSymbols());
    bad += !writeSeed(dir, QStringLiteral("synth-macho32-be-symbols"), synth::buildMachOWithSymbols(false, true));

    // Section headers gone, symbols reachable only through the dynamic segment.
    synth::SectionlessOptions sectionless;
    bad += !writeSeed(dir, QStringLiteral("synth-elf64-nosections.so"),
                      synth::buildSectionlessElf64(sectionless));
    sectionless.relocations = true;
    sectionless.code = true;
    bad += !writeSeed(dir, QStringLiteral("synth-elf64-code.so"), synth::buildSectionlessElf64(sectionless));
    sectionless.gnuHash = false;
    sectionless.sysvHash = true;
    sectionless.relocations = true;
    bad += !writeSeed(dir, QStringLiteral("synth-elf64-nosections-sysv.so"),
                      synth::buildSectionlessElf64(sectionless));

    // Two seeds whose result is deliberately not counted. The hostile fat
    // header has to be refused outright, so it can never satisfy writeSeed, and
    // the class file has to come back as raw bytes rather than as a universal
    // binary, which writeSeed cannot tell apart from a real parse. Both are
    // here because the code that turns them away is unreachable without a seed
    // of this shape.
    writeSeed(dir, QStringLiteral("hostile-macho-fat.bin"), synth::buildHostileMachOFat());
    writeSeed(dir, QStringLiteral("java-class.class"), synth::buildJavaClassFile());

    if (bad > 0) {
        std::fprintf(stderr, "    %d seed(s) no longer parse\n", bad);
        return 1;
    }
    return 0;
}
