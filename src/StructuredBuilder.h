#pragma once

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstPrinter.h>
#include <llvm/MC/MCInstrAnalysis.h>
#include <llvm/MC/TargetRegistry.h>
#pragma GCC diagnostic pop

#include <memory>

namespace nyxstone::structured {

/// What the structured decoder keeps for the lifetime of one `Nyxstone` instance: LLVM's instruction analysis and the
/// register table, which computes the name, family and width of each register once. Building the table walks every
/// register and register class of the target, which costs far more than decoding a short run of instructions.
///
/// Not safe for concurrent use, like the `Nyxstone` instance that owns it.
struct SharedTables {
    SharedTables(const llvm::Target& target, const llvm::Triple& triple, const llvm::MCRegisterInfo& register_info,
        const llvm::MCInstrInfo& instr_info, llvm::MCInstPrinter& printer);

    // A copy, so that the tables do not depend on where the owning instance keeps its triple.
    const llvm::Triple triple;
    const std::unique_ptr<llvm::MCInstrAnalysis> analysis;
    RegisterTable regs;
};

/// Turns each decoded `MCInst` of a run into a `StructuredInstruction`. One builder serves one disassembly call:
/// it carries the Thumb IT-block and MIPS delay-slot state from instruction to instruction.
class StructuredBuilder {
public:
    StructuredBuilder(SharedTables& tables, const llvm::MCRegisterInfo& register_info,
        const llvm::MCInstrInfo& instr_info, const llvm::MCSubtargetInfo& sti);

    /// @param inst The decoded instruction.
    /// @param address The address of the instruction.
    /// @param bytes The bytes of the instruction, as many as it is long.
    /// @param text The printed instruction, without leading white space.
    StructuredInstruction build(
        const llvm::MCInst& inst, uint64_t address, llvm::ArrayRef<uint8_t> bytes, llvm::StringRef text);

private:
    const llvm::Triple& m_triple;
    const llvm::MCInstrInfo& m_instr_info;
    const llvm::MCSubtargetInfo& m_sti;
    const llvm::MCRegisterInfo& m_register_info;
    const llvm::MCInstrAnalysis* m_analysis;
    RegisterTable& m_regs;
    StreamState m_state;
};

} // namespace nyxstone::structured
