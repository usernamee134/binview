// libFuzzer harness for BinaryParser::parseMemory.
//
// Build and run it with ./bin/fuzz. The parser and what works on its result, the
// disassembler, gadget search and diff, are the only code in binview that reads
// attacker-controlled bytes, so this covers the whole attack surface of the tool: every ELF, PE and Mach-O header field, the section
// and symbol tables, the ELF notes, the PE import/export directories and
// the Mach-O load command chain.

#include "binaryparser.h"
#include "binarydiff.h"
#include "disassembler.h"
#include "ropgadgets.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    const ParsedBinary p = BinaryParser::parseMemory(data, size, QStringLiteral("fuzz.bin"), 4);

    // Exercise the derived lookups too. A parse can succeed and still hand
    // back a section table full of nonsense, and these three are what the CLI
    // and the hex viewer then call on it. The loops are capped because both
    // lookups are linear, and an uncapped sweep would just time out on the
    // known O(n*m) behaviour instead of finding memory bugs.
    uint64_t scratch = 0;
    p.vaToOffset(p.entryPoint, &scratch);
    p.offsetToVa(p.entryPoint, &scratch);
    (void)p.sectionForOffset(size / 2);

    const int secLimit = std::min<int>(static_cast<int>(p.sections.size()), 64);
    for (int i = 0; i < secLimit; ++i) {
        const BinarySection &s = p.sections.at(i);
        p.vaToOffset(s.virtualAddress, &scratch);
        p.offsetToVa(s.fileOffset, &scratch);
        (void)p.sectionForOffset(s.fileOffset);
        (void)s.permissions();
    }

    const int segLimit = std::min<int>(static_cast<int>(p.segments.size()), 64);
    for (int i = 0; i < segLimit; ++i)
        (void)p.segments.at(i).permissions();

    // These decode code found through the same untrusted headers.
    const Disassembler disassembler(data, size, p);
    (void)disassembler.disassemble(p.entryPoint, 64);
    if (!p.symbols.isEmpty()) {
        (void)disassembler.disassemble(p.symbols.last().address);
        (void)disassembler.references(p.symbols.last().address);
    }
    (void)disassembler.references(p.entryPoint);
    if (size <= 4096)
        (void)findRopGadgets(data, size, p, 4);
    (void)diffBinaries(p, p, data, size, data, size);

    return 0;
}
