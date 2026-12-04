#include "nyxstone.h"

#include "ELFStreamerWrapper.h"
#include "StructuredBuilder.h"
#include "Target/AArch64/MCTargetDesc/AArch64FixupKinds.h"
#include "Target/ARM/MCTargetDesc/ARMFixupKinds.h"

#include <llvm/Config/llvm-config.h>
#if LLVM_VERSION_MAJOR < 21
// In LLVM 21 the per-target AArch64MCExpr was replaced by the generic
// MCSpecifierExpr (in <llvm/MC/MCExpr.h>); the vendored header only matches the
// pre-21 class layout.
#include "Target/AArch64/MCTargetDesc/AArch64MCExpr.h"
#endif

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/BinaryFormat/ELF.h>
#include <llvm/MC/MCAsmBackend.h>
#if LLVM_VERSION_MAJOR < 19
// MCAsmLayout was removed in LLVM 19; in 19+ the relaxation API takes
// MCAssembler directly.
#include <llvm/MC/MCAsmLayout.h>
#endif
#include <llvm/MC/MCAssembler.h>
#include <llvm/MC/MCCodeEmitter.h>
#include <llvm/MC/MCDisassembler/MCDisassembler.h>
#include <llvm/MC/MCExpr.h>
#if LLVM_VERSION_MAJOR < 21
// In LLVM 21 the standalone header was removed; MCFixupKindInfo now lives in
// MCAsmBackend.h (already included above).
#include <llvm/MC/MCFixupKindInfo.h>
// Likewise, the MCFragment classes moved into MCSection.h in LLVM 21.
#include <llvm/MC/MCFragment.h>
#endif
#include <llvm/MC/MCInstPrinter.h>
#include <llvm/MC/MCObjectFileInfo.h>
#include <llvm/MC/MCObjectWriter.h>
#include <llvm/MC/MCParser/MCAsmParser.h>
#include <llvm/MC/MCParser/MCTargetAsmParser.h>
#include <llvm/MC/MCSectionELF.h>
#include <llvm/MC/MCStreamer.h>
#include <llvm/MC/MCSymbol.h>
#include <llvm/MC/MCTargetOptions.h>
#include <llvm/MC/MCValue.h>
#include <llvm/MC/TargetRegistry.h>
#include <llvm/Object/ELFObjectFile.h>
#include <llvm/Object/ObjectFile.h>
#include <llvm/Support/Casting.h>
#include <llvm/Support/LEB128.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>
#pragma GCC diagnostic pop

#include <algorithm>
#include <array>
#include <iostream>
#include <mutex>
#include <numeric>
#include <sstream>

namespace nyxstone {
NyxstoneBuilder& NyxstoneBuilder::with_cpu(std::string&& cpu) noexcept
{
    m_cpu = std::move(cpu);
    return *this;
}

NyxstoneBuilder& NyxstoneBuilder::with_features(std::string&& features) noexcept
{
    m_features = std::move(features);
    return *this;
}

NyxstoneBuilder& NyxstoneBuilder::with_immediate_style(NyxstoneBuilder::IntegerBase style) noexcept
{
    m_imm_style = style;
    return *this;
}

tl::expected<std::unique_ptr<Nyxstone>, std::string> NyxstoneBuilder::build()
{
    // # Note
    // We observed that the initialization of LLVM (in build()) is not thread
    // safe as deadlocks appear for repeated assemble and disassmble tests in
    // Rust. Thus, we guard the initialization with a static mutex so that each
    // function call to build() is thread-safe.
    static std::mutex build_common_mutex;
    const std::lock_guard<std::mutex> lock(build_common_mutex);

    llvm::InitializeAllTargetInfos();
    llvm::InitializeAllTargetMCs();
    llvm::InitializeAllAsmParsers();
    llvm::InitializeAllAsmPrinters();
    llvm::InitializeAllDisassemblers();

    // Resolve architecture from user-supplied target triple name
    auto triple = llvm::Triple(llvm::Triple::normalize(m_triple));
    if (triple.getArch() == llvm::Triple::UnknownArch) {
        return tl::unexpected("Invalid architecture / LLVM target triple");
    }

    // LLVM 22 deprecated the triple-string overloads of these factory functions
    // in favour of ones taking llvm::Triple directly, and LLVM 23 removed the
    // string form. Older releases only have the string form; passing the right
    // type selects a working overload everywhere.
#if LLVM_VERSION_MAJOR >= 22
    const llvm::Triple& triple_arg = triple;
#else
    const std::string triple_arg = triple.getTriple();
#endif

    std::string lookup_target_error;
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple_arg, lookup_target_error);
    if (target == nullptr) {
        return tl::unexpected(lookup_target_error);
    }

    // Init reusable llvm info objects
    auto register_info = std::unique_ptr<llvm::MCRegisterInfo>(target->createMCRegInfo(triple_arg));
    if (!register_info) {
        return tl::unexpected("Could not create LLVM object (= MCRegisterInfo )");
    }

    // The options live on the heap and move into the Nyxstone instance at the
    // end of this function: the assembler info (and through it, on LLVM 23,
    // every assembler context) keeps a reference to them for the whole life of
    // the instance.
    auto target_options = std::make_unique<llvm::MCTargetOptions>();
    auto assembler_info
        = std::unique_ptr<llvm::MCAsmInfo>(target->createMCAsmInfo(*register_info, triple_arg, *target_options));
    if (!assembler_info) {
        return tl::unexpected("Could not create LLVM object (= MCAsmInfo )");
    }

    auto instruction_info = std::unique_ptr<llvm::MCInstrInfo>(target->createMCInstrInfo());
    if (!instruction_info) {
        return tl::unexpected("Could not create LLVM object (= MCInstrInfo )");
    }

    auto subtarget_info
        = std::unique_ptr<llvm::MCSubtargetInfo>(target->createMCSubtargetInfo(triple_arg, m_cpu, m_features));
    if (!subtarget_info) {
        return tl::unexpected("Could not create LLVM object (= MCSubtargetInfo )");
    }

    // Create instruction printer
    // For x86 and x86_64 switch to intel assembler dialect
    auto syntax_variant = assembler_info->getAssemblerDialect();
    if (triple.getArch() == llvm::Triple::x86 || triple.getArch() == llvm::Triple::x86_64) {
        syntax_variant = 1;
    }
    auto instruction_printer = std::unique_ptr<llvm::MCInstPrinter>(
        target->createMCInstPrinter(triple, syntax_variant, *assembler_info, *instruction_info, *register_info));
    if (!instruction_printer) {
        return tl::unexpected("Could not create LLVM object (= MCInstPrinter )");
    }

    switch (m_imm_style) {
    case IntegerBase::HexSuffix:
        instruction_printer->setPrintHexStyle(llvm::HexStyle::Style::Asm);
        [[fallthrough]];
    case IntegerBase::HexPrefix:
        instruction_printer->setPrintImmHex(true);
        break;

    case IntegerBase::Dec:
    default:
        break;
    }

    auto asm_backend = std::unique_ptr<llvm::MCAsmBackend>(
        target->createMCAsmBackend(*subtarget_info, *register_info, *target_options));
    if (!asm_backend) {
        return tl::unexpected("Could not create LLVM object (= MCAsmBackend )");
    }

#if LLVM_VERSION_MAJOR >= 23
    // LLVM 23 takes the info objects by reference and dropped the target
    // options from the context.
    auto disasm_context
        = std::make_unique<llvm::MCContext>(triple, *assembler_info, *register_info, *subtarget_info, nullptr);
#else
    auto disasm_context = std::make_unique<llvm::MCContext>(
        triple, assembler_info.get(), register_info.get(), subtarget_info.get(), nullptr, target_options.get());
#endif
    // Validate at build time that the target can produce a disassembler, but
    // don't cache it, because it keeps mutable ITSTATE on ARM/Thumb that would
    // leak across disassemble() calls.
    auto disassembler
        = std::unique_ptr<llvm::MCDisassembler>(target->createMCDisassembler(*subtarget_info, *disasm_context));
    if (!disassembler) {
        return tl::unexpected("Could not create LLVM object (= MCDisassembler )");
    }

    if (!triple.isOSBinFormatELF()) {
        std::stringstream error_stream;
        error_stream << "ELF does not support target triple '" << triple.getTriple() << "'.";
        return tl::unexpected(error_stream.str());
    }
    return std::make_unique<Nyxstone>(std::move(triple), *target, std::move(target_options), std::move(register_info),
        std::move(assembler_info), std::move(instruction_info), std::move(subtarget_info),
        std::move(instruction_printer), std::move(asm_backend), std::move(disasm_context));
}

namespace {
    // The instruction details must cover the assembled bytes exactly, or a byte got lost between them.
    tl::expected<void, std::string> check_instruction_byte_length(
        const std::vector<Nyxstone::Instruction>& instructions, const std::vector<u8>& output_bytes)
    {
        const size_t insn_byte_length
            = std::accumulate(instructions.begin(), instructions.end(), static_cast<size_t>(0),
                [](size_t acc, const Nyxstone::Instruction& insn) { return acc + insn.bytes.size(); });
        if (insn_byte_length != output_bytes.size()) {
            std::stringstream error_stream;
            error_stream << "Internal error (= insn_byte_length '" << insn_byte_length << "' != output_bytes.size "
                         << output_bytes.size() << ")";
            return tl::unexpected(error_stream.str());
        }
        return {};
    }
} // namespace

tl::expected<std::vector<u8>, std::string> Nyxstone::assemble(
    const std::string& assembly, uint64_t address, const std::vector<LabelDefinition>& labels) const
{
    std::vector<u8> bytes;
    std::vector<Relocation> relocations;
    return assemble_impl(assembly, address, labels, bytes, nullptr, {}, relocations).transform([&bytes]() {
        return std::move(bytes);
    });
}

tl::expected<std::vector<Nyxstone::Instruction>, std::string> Nyxstone::assemble_to_instructions(
    const std::string& assembly, uint64_t address, const std::vector<LabelDefinition>& labels) const
{
    std::vector<Instruction> instructions;
    std::vector<u8> output_bytes;
    std::vector<Relocation> relocations;
    return assemble_impl(assembly, address, labels, output_bytes, &instructions, {}, relocations)
        .and_then([&]() { return check_instruction_byte_length(instructions, output_bytes); })
        .transform([&instructions]() { return std::move(instructions); });
}

tl::expected<Nyxstone::AssemblyResult, std::string> Nyxstone::assemble_to_instructions_with_relocations(
    const std::string& assembly, uint64_t address, const std::vector<LabelDefinition>& labels,
    const std::vector<std::string>& externs) const
{
    AssemblyResult result;
    std::vector<u8> output_bytes;
    return assemble_impl(assembly, address, labels, output_bytes, &result.instructions, externs, result.relocations)
        .and_then([&]() { return check_instruction_byte_length(result.instructions, output_bytes); })
        .transform([&result]() { return std::move(result); });
}

tl::expected<std::string, std::string> Nyxstone::disassemble(
    const std::vector<uint8_t>& bytes, uint64_t address, size_t count) const
{
    std::string disassembly;
    return disassemble_impl(bytes, address, count, &disassembly, nullptr).transform([&disassembly]() {
        return std::move(disassembly);
    });
}

tl::expected<std::vector<Nyxstone::Instruction>, std::string> Nyxstone::disassemble_to_instructions(
    const std::vector<uint8_t>& bytes, uint64_t address, size_t count) const
{
    std::vector<Nyxstone::Instruction> instructions;
    return disassemble_impl(bytes, address, count, nullptr, &instructions).transform([&instructions]() {
        return std::move(instructions);
    });
}

// cppcheck-suppress unusedFunction // public API, called by the bindings
tl::expected<std::vector<StructuredInstruction>, std::string> Nyxstone::disassemble_to_structured(
    const std::vector<uint8_t>& bytes, uint64_t address, size_t count) const
{
    std::vector<StructuredInstruction> structured;
    return disassemble_impl(bytes, address, count, nullptr, nullptr, &structured).transform([&structured]() {
        return std::move(structured);
    });
}

namespace {
    // --- LLVM version-compatibility shims -----------------------------------
    // LLVM 21 reworked several MC interfaces nyxstone reaches into directly:
    //   * MCFixup::getTargetKind() was removed; getKind() now returns the raw
    //     kind (target fixups included), which is what the vendored fixup kind
    //     enums already hold (they count from FirstTargetFixupKind).
    //   * MCExpr::evaluateAsRelocatable() dropped its trailing MCFixup*
    //     argument and gained an MCAssembler* in its place.
    //   * MCValue::getSymA()/getSymB() (returning MCSymbolRefExpr*) became
    //     getAddSym()/getSubSym() (returning MCSymbol* directly).

    inline unsigned fixup_kind(const llvm::MCFixup& fixup)
    {
#if LLVM_VERSION_MAJOR < 21
        return fixup.getTargetKind();
#else
        return fixup.getKind();
#endif
    }

    inline bool eval_relocatable(const llvm::MCExpr& expr, llvm::MCValue& value, const llvm::MCFixup& fixup,
#if LLVM_VERSION_MAJOR >= 21
        const llvm::MCAssembler& assembler
#else
        const llvm::MCAssembler& /*assembler*/
#endif
    )
    {
#if LLVM_VERSION_MAJOR < 21
        return expr.evaluateAsRelocatable(value, nullptr, &fixup);
#else
        // The assembler carries the context needed to resolve relocation
        // specifiers (e.g. an AArch64 `adr`/`adrp` modifier or a RISC-V
        // `%pcrel_hi`).
        (void)fixup;
        return expr.evaluateAsRelocatable(value, &assembler);
#endif
    }

    inline const llvm::MCSymbol* value_add_sym(const llvm::MCValue& value)
    {
#if LLVM_VERSION_MAJOR < 21
        const auto* ref = value.getSymA();
        return ref != nullptr ? &ref->getSymbol() : nullptr;
#else
        return value.getAddSym();
#endif
    }

    inline const llvm::MCSymbol* value_sub_sym(const llvm::MCValue& value)
    {
#if LLVM_VERSION_MAJOR < 21
        const auto* ref = value.getSymB();
        return ref != nullptr ? &ref->getSymbol() : nullptr;
#else
        return value.getSubSym();
#endif
    }

    /// Validates an ARM Thumb fixup: range and alignment checks LLVM is missing
    /// for some kinds, producing wrong bytes instead of an error. Alignment
    /// and range checks operate on the runtime addresses (`address +
    /// target_offset`, `address + fixup_offset + 4`-aligned) so that
    /// 2-byte-aligned-but-not-4-byte-aligned start addresses validate
    /// correctly.
    void validate_arm_thumb_fixup(const llvm::MCFixup& fixup, uint64_t address, uint64_t target_offset,
        uint64_t fixup_offset, llvm::MCContext& context)
    {
        if (fixup.getValue() == nullptr || fixup.getValue()->getKind() != llvm::MCExpr::SymbolRef) {
            return;
        }

        const auto kind = fixup_kind(fixup);
        const uint64_t target_addr = address + target_offset;
        // Thumb PC-relative reference point for ADR/LDR (literal) and similar
        // fixups: `Align(instr_addr + 4, 4)`.
        const uint64_t pc_aligned = (address + fixup_offset + 4) & ~uint64_t { 3 };

        if (kind == llvm::ARM::fixup_thumb_adr_pcrel_10 || kind == llvm::ARM::fixup_arm_thumb_cp) {
            if ((target_addr & 3U) != 0) {
                context.reportError(fixup.getLoc(), "misaligned label address (reported by nyxstone)");
            }
        }

        if (kind == llvm::ARM::fixup_t2_adr_pcrel_12) {
            const auto offset = static_cast<int64_t>(target_addr) - static_cast<int64_t>(pc_aligned);
            if (offset <= -4096 || offset >= 4096) {
                context.reportError(fixup.getLoc(), "out of range pc-relative fixup value (reported by Nyxstone)");
            }
        }

        if (kind == llvm::ARM::fixup_arm_thumb_br || kind == llvm::ARM::fixup_arm_thumb_bl
            || kind == llvm::ARM::fixup_arm_thumb_bcc || kind == llvm::ARM::fixup_t2_uncondbranch
            || kind == llvm::ARM::fixup_t2_condbranch) {
            if ((target_addr & 1U) != 0) {
                context.reportError(fixup.getLoc(), "misaligned label address (reported by nyxstone)");
            }
        }

        if (kind == llvm::ARM::fixup_t2_pcrel_10) {
            const auto offset = static_cast<int64_t>(target_addr) - static_cast<int64_t>(pc_aligned);
            if (offset < -1020 || offset > 1020) {
                context.reportError(fixup.getLoc(), "out of range pc-relative fixup value (reported by Nyxstone)");
            }
            if ((target_addr & 3U) != 0) {
                context.reportError(fixup.getLoc(), "misaligned label address (reported by Nyxstone)");
            }
        }
    }

    /// Validates an AArch64 ADR fixup: range check LLVM is missing.
    void validate_aarch64_fixup(const llvm::MCFixup& fixup, uint64_t target_offset, llvm::MCContext& context)
    {
        if (fixup_kind(fixup) != llvm::AArch64::fixup_aarch64_pcrel_adr_imm21) {
            return;
        }
        const llvm::MCExpr* value = fixup.getValue();
        if (value == nullptr) {
            return;
        }
        // The relocation specifier ("modifier") wraps the symbol reference. In
        // LLVM 21 this is a generic MCSpecifierExpr (MCExpr::Specifier); before
        // that it was the target-specific AArch64MCExpr (MCExpr::Target).
#if LLVM_VERSION_MAJOR < 21
        if (value->getKind() != llvm::MCExpr::Target) {
            return;
        }
        const llvm::MCExpr* sub_expr = llvm::cast<llvm::AArch64MCExpr>(value)->getSubExpr();
#else
        if (value->getKind() != llvm::MCExpr::Specifier) {
            return;
        }
        const llvm::MCExpr* sub_expr = llvm::cast<llvm::MCSpecifierExpr>(value)->getSubExpr();
#endif
        if (sub_expr == nullptr || sub_expr->getKind() != llvm::MCExpr::SymbolRef) {
            return;
        }

        const auto offset = static_cast<int64_t>(target_offset);
        if (offset < -0x100000 || offset >= 0x100000) {
            context.reportError(fixup.getLoc(), "fixup value out of range (reported by Nyxstone)");
        }
    }

    // ARM Thumb mixes 2- and 4-byte instructions and aligns the PC down to the
    // last 4-byte boundary (`base = Align(PC, 4)`) for PC-relative loads/ADR.
    // LLVM lays the section out from offset 0, so when the real start `address`
    // is 2- but not 4-byte aligned the layout parity is wrong: LLVM then relaxes
    // to the wrong encoding size or rejects the fixup outright — and that
    // happens during layout, before any post-pass can intervene. Prepending a
    // single 2-byte `bkpt #0x42` for `address % 4 == 2` restores the parity; it
    // is stripped from the output bytes and instruction list afterwards. `bkpt`
    // is used because it has a 2-byte encoding on ARMv6/7/8-M and is unusual.
    const char* const PREPENDED_BKPT_ASSEMBLY { "bkpt #0x42\n" };
    constexpr std::array<uint8_t, 2> PREPENDED_BKPT_BYTES { 0x42, 0xbe };

    // Strips the prepended bkpt (2 bytes + leading instruction entry) added for
    // Thumb alignment. Returns false (with an error in `context`) if it is not
    // present where expected.
    bool strip_prepended_bkpt(
        std::vector<uint8_t>& bytes, std::vector<Nyxstone::Instruction>* instructions, llvm::MCContext& context)
    {
        if (instructions != nullptr) {
            if (instructions->empty() || instructions->front().bytes.size() != 2
                || !std::equal(instructions->front().bytes.begin(), instructions->front().bytes.end(),
                    PREPENDED_BKPT_BYTES.begin())) {
                context.reportError(llvm::SMLoc(), "Did not find prepended bkpt at first instruction (Nyxstone)");
                return false;
            }
            instructions->erase(instructions->begin());
        }
        if (bytes.size() < 2 || bytes[0] != PREPENDED_BKPT_BYTES[0] || bytes[1] != PREPENDED_BKPT_BYTES[1]) {
            context.reportError(llvm::SMLoc(), "Did not find prepended bkpt at first two bytes (Nyxstone)");
            return false;
        }
        bytes.erase(bytes.begin(), bytes.begin() + 2);
        return true;
    }

    bool is_extern(llvm::StringRef name, const std::vector<std::string>& externs)
    {
        return std::any_of(externs.begin(), externs.end(), [&name](const std::string& ext) { return name == ext; });
    }

    // Gives whether a fixup refers to one of the external symbols. The linker resolves such a fixup, so it is
    // neither an undefined label nor subject to the label validators.
    bool refers_to_extern(const llvm::MCFixup& fixup, const llvm::MCAssembler& assembler,
        const std::vector<std::string>& externs)
    {
        if (externs.empty() || fixup.getValue() == nullptr) {
            return false;
        }
        llvm::MCValue value;
        if (!eval_relocatable(*fixup.getValue(), value, fixup, assembler)) {
            return false;
        }
        const auto* sym_a = value_add_sym(value);
        if (sym_a == nullptr || sym_a->isDefined()) {
            return false;
        }
        // A defined `B`, f. i. `.` in `ext - .`, is fine: the writer turns the difference into a PC-relative
        // relocation.
        const auto* sym_b = value_sub_sym(value);
        if (sym_b != nullptr && !sym_b->isDefined()) {
            return false;
        }
        return is_extern(sym_a->getName(), externs);
    }

    // Gives whether a RISC-V relocation is the `%pcrel_lo` half of a PC-relative pair. Its symbol is the label of
    // the `auipc` that holds the `%pcrel_hi` half, not the symbol that the pair refers to.
    bool is_riscv_pcrel_lo(const llvm::object::ObjectFile& object, uint64_t type)
    {
        const auto arch = object.getArch();
        return (arch == llvm::Triple::riscv32 || arch == llvm::Triple::riscv64)
            && (type == llvm::ELF::R_RISCV_PCREL_LO12_I || type == llvm::ELF::R_RISCV_PCREL_LO12_S);
    }

    // Reads the relocations against the external symbols from the object file that LLVM wrote for `.text`.
    // LLVM records a relocation for every fixup that it cannot resolve, so the object holds all of them.
    // Relocations against other symbols are skipped, f. i. the one LLVM keeps for a label used as an absolute
    // value, so that the assembled bytes stay as they are without relocations. A RISC-V `%pcrel_lo` that pairs
    // with the `%pcrel_hi` of an external symbol is an error: its relocation names a label of the assembly, which
    // means nothing to the caller, and without it the linker leaves the low 12 bits at 0.
    tl::expected<void, std::string> read_extern_relocations(llvm::StringRef object_bytes, uint64_t base,
        const std::vector<std::string>& externs, std::vector<Nyxstone::Relocation>& relocations)
    {
        auto object = llvm::object::ObjectFile::createObjectFile(llvm::MemoryBufferRef(object_bytes, "nyxstone"));
        if (!object) {
            return tl::unexpected("Cannot read the assembled object (= " + llvm::toString(object.takeError()) + " )");
        }

        // A `%pcrel_lo` and the label that it names, checked once the relocations of the external symbols are known
        struct PcrelLo {
            uint64_t offset;
            uint64_t label_offset;
        };
        std::vector<PcrelLo> pcrel_lo_labels;

        for (const llvm::object::SectionRef& section : (*object)->sections()) {
            auto relocated_section = section.getRelocatedSection();
            if (!relocated_section) {
                return tl::unexpected(
                    "Cannot read a relocated section (= " + llvm::toString(relocated_section.takeError()) + " )");
            }
            if (*relocated_section == (*object)->section_end()) {
                continue;
            }
            auto relocated_name = (*relocated_section)->getName();
            if (!relocated_name) {
                return tl::unexpected(
                    "Cannot read a section name (= " + llvm::toString(relocated_name.takeError()) + " )");
            }
            if (*relocated_name != ".text") {
                continue;
            }

            const bool is_rela = llvm::object::ELFSectionRef(section).getType() == llvm::ELF::SHT_RELA;
            for (const llvm::object::RelocationRef& relocation : section.relocations()) {
                const auto symbol = relocation.getSymbol();
                if (symbol == (*object)->symbol_end()) {
                    continue;
                }
                auto symbol_name = symbol->getName();
                if (!symbol_name) {
                    return tl::unexpected(
                        "Cannot read a symbol name (= " + llvm::toString(symbol_name.takeError()) + " )");
                }
                if (!is_extern(*symbol_name, externs)) {
                    if (is_riscv_pcrel_lo(**object, relocation.getType())) {
                        auto label_offset = symbol->getValue();
                        if (!label_offset) {
                            return tl::unexpected(
                                "Cannot read a label offset (= " + llvm::toString(label_offset.takeError()) + " )");
                        }
                        pcrel_lo_labels.push_back(PcrelLo { relocation.getOffset(), *label_offset });
                    }
                    continue;
                }

                Nyxstone::Relocation extern_relocation { base + relocation.getOffset(),
                    static_cast<uint32_t>(relocation.getType()), symbol_name->str(), is_rela, 0 };
                if (is_rela) {
                    auto addend = llvm::object::ELFRelocationRef(relocation).getAddend();
                    if (!addend) {
                        return tl::unexpected("Cannot read an addend (= " + llvm::toString(addend.takeError()) + " )");
                    }
                    extern_relocation.addend = *addend;
                }
                relocations.push_back(std::move(extern_relocation));
            }
        }

        std::sort(relocations.begin(), relocations.end(),
            [](const Nyxstone::Relocation& lhs, const Nyxstone::Relocation& rhs) { return lhs.address < rhs.address; });

        for (const PcrelLo& pcrel_lo : pcrel_lo_labels) {
            const uint64_t label_address = base + pcrel_lo.label_offset;
            const auto pair = std::find_if(
                relocations.begin(), relocations.end(), [label_address](const Nyxstone::Relocation& relocation) {
                    return relocation.address == label_address;
                });
            if (pair != relocations.end()) {
                std::ostringstream error_stream;
                error_stream << "The %pcrel_lo at 0x" << std::hex << base + pcrel_lo.offset
                             << " pairs with the %pcrel_hi of the external symbol '" << pair->symbol << "' at 0x"
                             << pair->address << ", and its relocation names a label (reported by Nyxstone)";
                return tl::unexpected(error_stream.str());
            }
        }
        return {};
    }
} // namespace

tl::expected<void, std::string> Nyxstone::assemble_impl(const std::string& assembly, uint64_t address,
    const std::vector<LabelDefinition>& labels, std::vector<uint8_t>& bytes, std::vector<Instruction>* instructions,
    const std::vector<std::string>& externs, std::vector<Relocation>& relocations) const
{
    bytes.clear();
    if (instructions != nullptr) {
        instructions->clear();
    }
    relocations.clear();

    if (assembly.empty()) {
        return {};
    }

    // See PREPENDED_BKPT_ASSEMBLY: for ARM Thumb with a 2-but-not-4-byte-aligned
    // start address, prepend a 2-byte bkpt so LLVM's section-base-0 layout has
    // the right alignment parity. The extra bytes are compensated in label
    // offsets (below) and stripped from the output (at the end).
    const bool needs_prepend = is_ArmT16_or_ArmT32(triple) && (address % 4 == 2);
    const std::string input_assembly = needs_prepend ? (PREPENDED_BKPT_ASSEMBLY + assembly) : assembly;
    // The runtime address of a byte at section offset O is `effective_base + O`;
    // the prepended bkpt shifts every section offset up by its 2 bytes.
    const uint64_t prepend_bytes = needs_prepend ? PREPENDED_BKPT_BYTES.size() : 0;
    const uint64_t effective_base = address - prepend_bytes;

    llvm::SourceMgr source_manager;
    source_manager.AddNewSourceBuffer(llvm::MemoryBuffer::getMemBuffer(input_assembly), llvm::SMLoc());

    std::string extended_error;

#if LLVM_VERSION_MAJOR >= 23
    // See the matching guard in NyxstoneBuilder::build for the LLVM 23 shape.
    llvm::MCContext context(triple, *assembler_info, *register_info, *subtarget_info, &source_manager);
#else
    llvm::MCContext context(
        triple, assembler_info.get(), register_info.get(), subtarget_info.get(), &source_manager,
        target_options.get());
#endif
    context.setDiagnosticHandler(
        [&extended_error](const llvm::SMDiagnostic& SMD, bool /*IsInlineAsm*/, const llvm::SourceMgr& /*SrcMgr*/,
            std::vector<const llvm::MDNode*> const& /*LocInfos*/) {
            llvm::SmallString<128> error_msg;
            llvm::raw_svector_ostream error_stream(error_msg);
            SMD.print(nullptr, error_stream, /* ShowColors */ false);
            extended_error += error_msg.c_str();
        });

    if (!triple.isOSBinFormatELF()) {
        std::stringstream error_stream;
        error_stream << "ELF does not support target triple '" << triple.getTriple() << "'.";
        return tl::unexpected(error_stream.str());
    }

    // A `.text`-only object file info: skipping the setup/bookkeeping of the
    // other ELF sections is the single largest performance win over LLVM's full
    // MCObjectFileInfo, while still letting the real MCELFStreamer pipeline run.
    TextOnlyObjectFileInfo object_file_info;
    object_file_info.initTextOnly(context);
    context.setObjectFileInfo(&object_file_info);
    auto* text_section = object_file_info.getTextSection();

    // The streamer must own its backend/emitter/writer (LLVM takes unique_ptrs),
    // so these are created per call; the version-independent `*_info` objects and
    // the instruction printer remain cached on the Nyxstone instance.
    auto code_emitter = std::unique_ptr<llvm::MCCodeEmitter>(target.createMCCodeEmitter(*instruction_info, context));
    if (!code_emitter) {
        return tl::unexpected("Could not create LLVM object (= MCCodeEmitter )");
    }
    auto assembler_backend = std::unique_ptr<llvm::MCAsmBackend>(
        target.createMCAsmBackend(*subtarget_info, *register_info, *target_options));
    if (!assembler_backend) {
        return tl::unexpected("Could not create LLVM object (= MCAsmBackend )");
    }
#if LLVM_VERSION_MAJOR < 21
    // The cached, MCContext-independent backend is reused for the post-layout
    // adrp re-application below; the streamer owns its own per-call backend
    // (LLVM requires unique_ptr ownership) for the layout itself. In LLVM 21
    // and later applyFixup is tied to a real MCFragment and can no longer be
    // driven standalone, so the adrp immediate is encoded directly there and
    // no cached backend is needed.
    auto* backend = asm_backend.get();
#endif

    // The full ELF object is written into this throwaway buffer by finish(); we
    // extract `.text` ourselves via MCAssembler::writeSectionData afterwards.
    llvm::SmallVector<char, 128> object_buffer;
    llvm::raw_svector_ostream object_stream(object_buffer);
    auto object_writer = assembler_backend->createObjectWriter(object_stream);
    if (!object_writer) {
        return tl::unexpected("Could not create LLVM object (= MCObjectWriter )");
    }

    auto streamer = std::make_unique<ELFStreamerWrapper>(context, std::move(assembler_backend),
        std::move(object_writer), std::move(code_emitter), instructions, extended_error, *instruction_printer);
    streamer->setUseAssemblerInfoForParsing(true);
    // Attach the target's streamer so the `ldr rX, =const` pseudo works: the ARM
    // and AArch64 parsers route its literal pool through this object (without one
    // they dereference a null target streamer and crash). It registers itself as
    // the streamer's owned target streamer, so the return value is discarded.
    target.createNullTargetStreamer(*streamer);

    auto parser
        = std::unique_ptr<llvm::MCAsmParser>(createMCAsmParser(source_manager, context, *streamer, *assembler_info));
    if (!parser) {
        return tl::unexpected("Could not create LLVM object (= MCAsmParser )");
    }
#if LLVM_VERSION_MAJOR >= 23
    // LLVM 23 dropped the target options from the target parser factory.
    auto target_parser
        = std::unique_ptr<llvm::MCTargetAsmParser>(target.createMCAsmParser(*subtarget_info, *parser, *instruction_info));
#else
    auto target_parser = std::unique_ptr<llvm::MCTargetAsmParser>(
        target.createMCAsmParser(*subtarget_info, *parser, *instruction_info, *target_options));
#endif
    if (!target_parser) {
        return tl::unexpected("Could not create LLVM object (= MCTargetAsmParser )");
    }
    parser->setAssemblerDialect(1);
    parser->setTargetParser(*target_parser);

    // Set up `.text` and grab its initial data fragment so externally supplied
    // labels can be anchored (MCSymbol::isDefined() must hold during parsing).
    // LLVM lays the section out from offset 0; the runtime `address` is applied
    // only to the label offsets here and to the address-sensitive fixups below.
#if LLVM_VERSION_MAJOR >= 23
    // LLVM 23 dropped the NoExecStack parameter.
    streamer->initSections(parser->getTargetParser().getSTI());
#else
    streamer->initSections(false, parser->getTargetParser().getSTI());
#endif
    auto* current_section = streamer->getCurrentSectionOnly();
    if (current_section == nullptr) {
        return tl::unexpected("Could not set up the .text section.");
    }
    llvm::MCFragment* anchor_fragment = nullptr;
    for (llvm::MCFragment& fragment : *current_section) {
        if (fragment.getKind() == llvm::MCFragment::FT_Data) {
            anchor_fragment = &fragment;
            break;
        }
    }
    if (anchor_fragment == nullptr) {
        return tl::unexpected("Could not find initial data fragment.");
    }
    for (const auto& label : labels) {
        auto* inj_symbol = context.getOrCreateSymbol(label.name);
        inj_symbol->setOffset(label.address - effective_base);
        inj_symbol->setFragment(anchor_fragment);
    }

    // Parse + finalize. LLVM lays out the section, relaxes, and resolves every
    // fixup/relocation it can — including target-specific ones such as RISC-V
    // %pcrel_hi/%pcrel_lo (the `la` pseudo). That automatic, complete relocation
    // handling for all architectures is the reason this path uses MCELFStreamer.
    const bool parse_error = parser->Run(/* NoInitialTextSection= */ true);
    if (parse_error || !extended_error.empty()) {
        std::ostringstream error_stream;
        error_stream << "Error during assembly";
        if (!extended_error.empty()) {
            error_stream << ": " << extended_error;
        }
        return tl::unexpected(error_stream.str());
    }

    auto& assembler = streamer->getAssembler();
#if LLVM_VERSION_MAJOR < 19
    // MCAsmLayout was removed in LLVM 19; before that the offset/section-data
    // queries live on the layout rather than directly on the assembler.
    llvm::MCAsmLayout layout(assembler);
#endif
    auto symbol_offset = [&](const llvm::MCSymbol& symbol) -> uint64_t {
#if LLVM_VERSION_MAJOR < 19
        return layout.getSymbolOffset(symbol);
#else
        return assembler.getSymbolOffset(symbol);
#endif
    };
    auto fragment_offset = [&](const llvm::MCFragment& fragment) -> uint64_t {
#if LLVM_VERSION_MAJOR < 19
        return layout.getFragmentOffset(&fragment);
#else
        return assembler.getFragmentOffset(fragment);
#endif
    };

    // Resolves a fixup's value expression to a section-relative offset
    // (`A - B + constant`). Returns false on an undefined symbol reference.
    auto target_section_offset = [&](const llvm::MCFixup& fixup, int64_t& out) -> bool {
        const llvm::MCExpr* expr = fixup.getValue();
        llvm::MCValue value;
        if (expr == nullptr || !eval_relocatable(*expr, value, fixup, assembler)) {
            return false;
        }
        int64_t result = value.getConstant();
        if (const auto* sym_a = value_add_sym(value)) {
            if (!sym_a->isDefined()) {
                return false;
            }
            result += static_cast<int64_t>(symbol_offset(*sym_a));
        }
        if (const auto* sym_b = value_sub_sym(value)) {
            if (!sym_b->isDefined()) {
                return false;
            }
            result -= static_cast<int64_t>(symbol_offset(*sym_b));
        }
        out = result;
        return true;
    };

    // Re-run the Nyxstone-specific validators on the final layout, and resolve
    // the one fixup family LLVM defers to link time and that depends on the
    // runtime base: AArch64 `adrp` (page-of-target minus page-of-pc). Everything
    // else is either translation-invariant or already handled (Thumb alignment
    // via the bkpt prepend), so it is left exactly as LLVM resolved it.
    const bool is_thumb = is_ArmT16_or_ArmT32(triple);

    // Process one contiguous (contents, fixups) region of a fragment. A fixup's
    // `getOffset()` is relative to the fragment start; `content_base` is the
    // offset of `region_contents` within the fragment (0 for the fixed part,
    // FixedSize for the LLVM 22 variable tail), so the byte index into
    // `region_contents` is `getOffset() - content_base`.
    auto process_region = [&](llvm::MutableArrayRef<char> region_contents, llvm::ArrayRef<llvm::MCFixup> region_fixups,
        uint64_t frag_offset, uint64_t content_base) {
        for (const llvm::MCFixup& fixup : region_fixups) {
            int64_t target_offset = 0;
            if (!target_section_offset(fixup, target_offset)) {
                if (!refers_to_extern(fixup, assembler, externs)) {
                    context.reportError(fixup.getLoc(), "Label undefined (reported by Nyxstone)");
                }
                continue;
            }
            const uint64_t fixup_offset = frag_offset + fixup.getOffset();

            if (is_thumb) {
                validate_arm_thumb_fixup(
                    fixup, effective_base, static_cast<uint64_t>(target_offset), fixup_offset, context);
            }
            if (triple.isAArch64()) {
                validate_aarch64_fixup(fixup, static_cast<uint64_t>(target_offset), context);
            }

            // AArch64 `adrp` is page-relative and deferred to link time by LLVM,
            // so resolve it here against the runtime base. (Thumb's Align(PC,4)
            // sensitivity is handled by the bkpt prepend, which makes LLVM's
            // layout-time computation correct, so it needs nothing here.)
            if (triple.isAArch64() && fixup_kind(fixup) == llvm::AArch64::fixup_aarch64_pcrel_adrp_imm21) {
                constexpr uint64_t ADRP_PAGE_SIZE { 0x1000 };
                const uint64_t local_addr = effective_base + fixup_offset;
                const uint64_t target_addr = effective_base + static_cast<uint64_t>(target_offset);
                const uint64_t value = (target_addr & ~(ADRP_PAGE_SIZE - 1)) - (local_addr & ~(ADRP_PAGE_SIZE - 1));
#if LLVM_VERSION_MAJOR < 21
                llvm::MCValue mc_value;
                eval_relocatable(*fixup.getValue(), mc_value, fixup, assembler);
                backend->applyFixup(
                    assembler, fixup, mc_value, region_contents, value, /*IsResolved=*/true, subtarget_info.get());
#else
                // LLVM 21's applyFixup is tied to the fragment the fixup lives
                // in and cannot be driven with a bare byte array: for a
                // symbol-bearing ADRP fixup it routes through the ELF object
                // writer and rejects the bare symbol ("invalid symbol kind for
                // ADRP relocation") instead of writing the immediate. Since
                // `adrp` has a fixed encoding and the page difference is
                // already resolved here, encode the 21-bit immediate
                // (immhi:immlo) directly into the instruction word.
                const uint64_t fix_at = fixup.getOffset() - content_base;
                if (fix_at + 4 <= region_contents.size()) {
                    const int64_t imm = static_cast<int64_t>(value) >> 12;
                    const auto immlo = static_cast<uint32_t>(imm) & 0x3U;
                    const auto immhi = (static_cast<uint32_t>(imm) >> 2) & 0x7ffffU;
                    auto byte = [&](size_t i) {
                        return static_cast<uint32_t>(static_cast<uint8_t>(region_contents[fix_at + i]));
                    };
                    uint32_t insn = byte(0) | (byte(1) << 8U) | (byte(2) << 16U) | (byte(3) << 24U);
                    insn &= ~((0x3U << 29U) | (0x7ffffU << 5U));
                    insn |= (immlo << 29U) | (immhi << 5U);
                    region_contents[fix_at + 0] = static_cast<char>(insn & 0xffU);
                    region_contents[fix_at + 1] = static_cast<char>((insn >> 8U) & 0xffU);
                    region_contents[fix_at + 2] = static_cast<char>((insn >> 16U) & 0xffU);
                    region_contents[fix_at + 3] = static_cast<char>((insn >> 24U) & 0xffU);
                }
#endif
            }
#if LLVM_VERSION_MAJOR >= 23
            // LLVM 23 defers the fixups that resolve to a relocation against a
            // defined symbol of the same section: a PC-relative branch arrives
            // as a generic FK_Data fixup with the PCRel flag set, and an
            // absolute reference arrives as a plain FK_Data fixup, both with
            // the field left zeroed. Earlier releases baked the field value
            // during the layout and kept the relocation next to it. Nyxstone
            // reports only the relocations for external symbols, so the field
            // has to carry the resolved value here. Where LLVM did bake the
            // value already, this writes the same bytes again.
            {
                const unsigned kind = fixup_kind(fixup);
                size_t width = 0;
                if (kind == static_cast<unsigned>(llvm::FK_Data_1)) {
                    width = 1;
                } else if (kind == static_cast<unsigned>(llvm::FK_Data_2)) {
                    width = 2;
                } else if (kind == static_cast<unsigned>(llvm::FK_Data_4)) {
                    width = 4;
                } else if (kind == static_cast<unsigned>(llvm::FK_Data_8)) {
                    width = 8;
                }
                if (width != 0 && !refers_to_extern(fixup, assembler, externs)) {
                    const uint64_t fix_at = fixup.getOffset() - content_base;
                    if (fix_at + width <= region_contents.size()) {
                        // A PC-relative field counts from the end of the field
                        // (ELF PCn semantics); an absolute field holds the
                        // section-relative target. Both are relative to the
                        // section, like the value resolved above.
                        int64_t field = static_cast<int64_t>(target_offset);
                        if (fixup.isPCRel()) {
                            field -= static_cast<int64_t>(fixup_offset + width);
                        }
                        const auto ufield = static_cast<uint64_t>(field)
                            & (static_cast<uint64_t>(-1) >> (64U - 8U * width));
                        for (size_t i = 0; i < width; i++) {
                            const size_t shift = assembler_info->isLittleEndian() ? 8U * i : 8U * (width - 1U - i);
                            region_contents[fix_at + i] = static_cast<char>((ufield >> shift) & 0xffU);
                        }
                    }
                }
            }
#endif
            if (!extended_error.empty()) {
                return;
            }
        }
    };

    for (llvm::MCFragment& fragment : *text_section) {
        const uint64_t frag_offset = fragment_offset(fragment);
#if LLVM_VERSION_MAJOR < 22
        llvm::MutableArrayRef<char> contents;
        // ArrayRef is constructible from both the pre-21 SmallVectorImpl& and
        // the LLVM 21 MutableArrayRef returned by getFixups().
        llvm::ArrayRef<llvm::MCFixup> fixups;
        if (fragment.getKind() == llvm::MCFragment::FT_Data) {
            auto& data_fragment = llvm::cast<llvm::MCDataFragment>(fragment);
            contents = data_fragment.getContents();
            fixups = data_fragment.getFixups();
        } else if (fragment.getKind() == llvm::MCFragment::FT_Relaxable) {
            auto& relaxable_fragment = llvm::cast<llvm::MCRelaxableFragment>(fragment);
            contents = relaxable_fragment.getContents();
            fixups = relaxable_fragment.getFixups();
        } else {
            continue;
        }
        process_region(contents, fixups, frag_offset, 0);
#else
        // LLVM 22 merged the per-kind fragment classes into a single
        // MCFragment with a fixed part plus an optional variable tail;
        // relaxable instructions (and their fixups) live in the tail.
        process_region(fragment.getContents(), fragment.getFixups(), frag_offset, 0);
        process_region(fragment.getVarContents(), fragment.getVarFixups(), frag_offset, fragment.getFixedSize());
#endif
        if (!extended_error.empty()) {
            break;
        }
    }
    if (!extended_error.empty()) {
        std::ostringstream error_stream;
        error_stream << "Error during assembly: " << extended_error;
        return tl::unexpected(error_stream.str());
    }

    // `parser->Run` finished the streamer, so the object in `object_buffer` holds the relocations. The offsets
    // count from `effective_base`, which also takes out the prepended Thumb bkpt.
    if (!externs.empty()) {
        auto read_result = read_extern_relocations(
            llvm::StringRef(object_buffer.data(), object_buffer.size()), effective_base, externs, relocations);
        if (!read_result) {
            return tl::unexpected("Error during assembly: " + read_result.error());
        }
    }

    // Extract the final `.text` bytes (fixups applied, including our re-applied
    // address-sensitive ones above).
    llvm::SmallVector<char, 128> text_bytes;
    llvm::raw_svector_ostream text_stream(text_bytes);
#if LLVM_VERSION_MAJOR < 19
    assembler.writeSectionData(text_stream, text_section, layout);
#else
    assembler.writeSectionData(text_stream, text_section);
#endif
    bytes.assign(text_bytes.begin(), text_bytes.end());

    // Replace the tentative per-instruction bytes captured during emission with
    // the final post-layout bytes, walking the fragments in order. Data
    // directives (`.byte`/`.word`/…) are not recorded as instructions, so this
    // only fills the recorded instruction entries.
    if (instructions != nullptr) {
        // Pack consecutive recorded instructions into the fixed contents of a
        // fragment, by their (post-relaxation-stable) lengths.
        auto fill_fixed = [&](size_t& curr_insn, llvm::ArrayRef<char> contents) {
            size_t pos = 0;
            while (curr_insn < instructions->size()) {
                auto& insn_bytes = instructions->at(curr_insn).bytes;
                const size_t insn_len = insn_bytes.size();
                if (pos + insn_len > contents.size()) {
                    break;
                }
                insn_bytes.assign(contents.begin() + pos, contents.begin() + pos + insn_len);
                pos += insn_len;
                curr_insn++;
            }
        };

        size_t curr_insn = 0;
        for (llvm::MCFragment& fragment : *text_section) {
            if (curr_insn >= instructions->size()) {
                break;
            }
#if LLVM_VERSION_MAJOR < 22
            if (fragment.getKind() == llvm::MCFragment::FT_Data) {
                fill_fixed(curr_insn, llvm::cast<llvm::MCDataFragment>(fragment).getContents());
            } else if (fragment.getKind() == llvm::MCFragment::FT_Relaxable) {
                const llvm::ArrayRef<char> contents = llvm::cast<llvm::MCRelaxableFragment>(fragment).getContents();
                instructions->at(curr_insn).bytes.assign(contents.begin(), contents.end());
                curr_insn++;
            }
#else
            // Only the two fragment kinds that instructions are recorded into
            // carry them: data directives and non-relaxable instructions share
            // the fixed part, one relaxable instruction sits in the variable
            // tail. Fragments of the other kinds (alignment padding, `.org`,
            // ...) hold no recorded instructions and must not be consumed.
            const auto kind = fragment.getKind();
            if (kind != llvm::MCFragment::FT_Data && kind != llvm::MCFragment::FT_Relaxable) {
                continue;
            }
            fill_fixed(curr_insn, fragment.getContents());
            const llvm::ArrayRef<char> var = fragment.getVarContents();
            if (kind == llvm::MCFragment::FT_Relaxable && !var.empty() && curr_insn < instructions->size()) {
                instructions->at(curr_insn).bytes.assign(var.begin(), var.end());
                curr_insn++;
            }
#endif
        }
    }

    // Strip the alignment bkpt we prepended for Thumb (if any) from both the
    // bytes and the instruction list, so the result reflects the real input.
    if (needs_prepend && !strip_prepended_bkpt(bytes, instructions, context)) {
        std::ostringstream error_stream;
        error_stream << "Error during assembly: " << extended_error;
        return tl::unexpected(error_stream.str());
    }

    if (instructions != nullptr) {
        uint64_t current_address = address;
        for (Nyxstone::Instruction& insn : *instructions) {
            insn.address = current_address;
            current_address += insn.bytes.size();
        }
    }

    return {};
}

tl::expected<void, std::string> Nyxstone::disassemble_impl(const std::vector<uint8_t>& bytes, uint64_t address,
    size_t count, std::string* disassembly, std::vector<Instruction>* instructions,
    std::vector<StructuredInstruction>* structured) const
{
    if (disassembly == nullptr && instructions == nullptr && structured == nullptr) {
        return {};
    }
    if (structured != nullptr) {
        structured->clear();
    }

    if (disassembly != nullptr) {
        disassembly->clear();
    }
    if (instructions != nullptr) {
        instructions->clear();
    }

    if (bytes.empty()) {
        return {};
    }

    // Create a fresh disassembler per call. The ARM/Thumb disassembler carries
    // mutable ITSTATE that would otherwise leak across disassemble() calls.
    auto disassembler
        = std::unique_ptr<llvm::MCDisassembler>(target.createMCDisassembler(*subtarget_info, *disasm_context));
    if (!disassembler) {
        return tl::unexpected("Could not create LLVM object (= MCDisassembler )");
    }

    llvm::SmallString<128> error_msg;
    disasm_context->setDiagnosticHandler(
        [&error_msg](const llvm::SMDiagnostic& SMD, bool /*IsInlineAsm*/, const llvm::SourceMgr& /*SrcMgr*/,
            std::vector<const llvm::MDNode*> const& /*LocInfos*/) {
            llvm::raw_svector_ostream error_stream(error_msg);
            SMD.print(nullptr, error_stream, /* ShowColors */ false);
        });

    const llvm::ArrayRef<u8> data(bytes.data(), bytes.size());
    uint64_t pos = 0;
    uint64_t insn_count = 0;
    // Reused across iterations: avoids a heap allocation per disassembled
    // instruction. The printer appends to the string; we clear it each round.
    llvm::SmallString<64> insn_buf;
    // The structured decoder carries IT-block and delay-slot state from one instruction to the next, so one builder
    // serves the whole call.
    std::unique_ptr<structured::StructuredBuilder> structured_builder;
    if (structured != nullptr) {
        if (!structured_tables) {
            structured_tables = std::make_shared<structured::SharedTables>(
                target, triple, *register_info, *instruction_info, *instruction_printer);
        }
        structured_builder = std::make_unique<structured::StructuredBuilder>(
            *structured_tables, *register_info, *instruction_info, *subtarget_info);
    }
    while (true) {
        llvm::MCInst insn;
        uint64_t insn_size = 0;
        auto res = disassembler->getInstruction(insn, insn_size, data.slice(pos), address + pos, llvm::nulls());
        if (res == llvm::MCDisassembler::Fail || res == llvm::MCDisassembler::SoftFail || !error_msg.empty()) {
            std::stringstream error_stream;
            error_stream << "Could not disassemble at position " << pos << " / address " << std::hex << address + pos;
            if (!error_msg.empty()) {
                error_stream << "(= " << error_msg.c_str() << " )";
            }
            return tl::unexpected(error_stream.str());
        }

        insn_buf.clear();
        llvm::raw_svector_ostream str_stream(insn_buf);
        instruction_printer->printInst(&insn,
            /* Address */ address + pos,
            /* Annot */ "", *subtarget_info, str_stream);

        // Trim leading whitespace and replace tabs with spaces in-place.
        size_t start = 0;
        while (start < insn_buf.size()
            && (insn_buf[start] == ' ' || insn_buf[start] == '\t' || insn_buf[start] == '\n'
                || insn_buf[start] == '\r')) {
            ++start;
        }
        for (size_t i = start; i < insn_buf.size(); ++i) {
            if (insn_buf[i] == '\t') {
                insn_buf[i] = ' ';
            }
        }
        const llvm::StringRef insn_view(insn_buf.data() + start, insn_buf.size() - start);

        if (disassembly != nullptr) {
            disassembly->append(insn_view.data(), insn_view.size());
            disassembly->push_back('\n');
        }
        if (instructions != nullptr) {
            Nyxstone::Instruction new_insn;
            new_insn.address = address + pos;
            new_insn.assembly.assign(insn_view.data(), insn_view.size());
            new_insn.bytes.assign(data.begin() + pos, data.begin() + pos + insn_size);
            instructions->push_back(std::move(new_insn));
        }

        if (structured != nullptr) {
            structured->push_back(structured_builder->build(
                insn, address + pos, llvm::ArrayRef<u8>(data.data() + pos, static_cast<size_t>(insn_size)), insn_view));
        }

        insn_count += 1;
        if (count != 0 && insn_count >= count) {
            break;
        }

        pos += insn_size;
        if (pos >= data.size()) {
            break;
        }
    }

    return {};
}

bool Nyxstone::Instruction::operator==(const Instruction& other) const
{
    return address == other.address && assembly == other.assembly && bytes == other.bytes;
}

bool Nyxstone::Relocation::operator==(const Relocation& other) const
{
    return address == other.address && type == other.type && symbol == other.symbol && has_addend == other.has_addend
        && addend == other.addend;
}

/// Detects all ARM Thumb architectures. LLVM doesn't seem to have a short way to check this.
bool is_ArmT16_or_ArmT32(const llvm::Triple& triple)
{
    return (triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v6m
        || triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v6t2
        || triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v7m
        || triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v7em
        || triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v8m_baseline
        || triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v8m_mainline
        || triple.getSubArch() == llvm::Triple::SubArchType::ARMSubArch_v8_1m_mainline);
}
} // namespace nyxstone
