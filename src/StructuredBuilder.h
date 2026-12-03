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

/// Turns each decoded `MCInst` of a run into a `StructuredInstruction`. One builder serves one disassembly call:
/// it carries the Thumb IT-block and MIPS delay-slot state from instruction to instruction.
class StructuredBuilder {
public:
    StructuredBuilder(const llvm::Target& target, const llvm::Triple& triple, const llvm::MCRegisterInfo& register_info,
        const llvm::MCInstrInfo& instr_info, const llvm::MCSubtargetInfo& sti, llvm::MCInstPrinter& printer);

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
    std::unique_ptr<llvm::MCInstrAnalysis> m_analysis;
    RegisterTable m_regs;
    StreamState m_state;
};

} // namespace nyxstone::structured
