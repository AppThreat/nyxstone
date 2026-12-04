#pragma once

// Internal interface between the architecture-independent part of the structured instruction decoder
// (StructuredInstruction.cpp) and the per-architecture parts (Structured<Arch>.cpp). Each per-architecture file
// fills in what the LLVM MC layer leaves open: how the operands of a load or store form an address, how many bytes
// the access touches, and the architecture's own control-flow and condition details.

#include "nyxstone_structured.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/ADT/StringRef.h>
#include <llvm/Config/llvm-config.h>
#include <llvm/MC/MCInst.h>
#include <llvm/MC/MCInstrDesc.h>
#include <llvm/MC/MCInstrInfo.h>
#include <llvm/MC/MCRegisterInfo.h>
#include <llvm/MC/MCSubtargetInfo.h>
#if LLVM_VERSION_MAJOR >= 16
#include <llvm/TargetParser/Triple.h>
#else
#include <llvm/ADT/Triple.h>
#endif
#pragma GCC diagnostic pop

#include <initializer_list>
#include <string>
#include <unordered_map>

namespace llvm {
class MCInstPrinter;
class MCInstrAnalysis;
} // namespace llvm

namespace nyxstone::structured {

// Helpers for what changed between the LLVM releases this library builds against (15 to 20). LLVM 15 has no
// StringRef::starts_with and ends_with (only startswith and endswith, which later releases deprecate), and its
// MCInstrDesc::operands() is an iterator range without size() and operator[].
inline bool starts_with(llvm::StringRef text, llvm::StringRef prefix)
{
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

inline bool ends_with(llvm::StringRef text, llvm::StringRef suffix)
{
    return text.size() >= suffix.size() && text.substr(text.size() - suffix.size()) == suffix;
}

inline const llvm::MCOperandInfo& operand_info_at(const llvm::MCInstrDesc& desc, unsigned index)
{
    return desc.operands().begin()[index];
}

/// Builds `RegisterRef`s and caches them, so the family search and the printer run once per register.
class RegisterTable {
public:
    RegisterTable(const llvm::MCRegisterInfo& register_info, llvm::MCInstPrinter& printer, const llvm::Triple& triple)
        : m_register_info(register_info)
        , m_printer(printer)
        , m_triple(triple)
    {
    }

    /// The reference for an LLVM register number. Register 0 gives an empty `RegisterRef`.
    const RegisterRef& get(unsigned id);

    /// The LLVM register number for a register name in LLVM's table, 0 if the target has none of that name.
    unsigned find(llvm::StringRef llvm_name);

    const llvm::MCRegisterInfo& info() const { return m_register_info; }

private:
    bool is_tuple(unsigned id);
    unsigned family_root(unsigned id);
    uint32_t width_bits(unsigned id);

    const llvm::MCRegisterInfo& m_register_info;
    llvm::MCInstPrinter& m_printer;
    const llvm::Triple& m_triple;
    std::unordered_map<unsigned, RegisterRef> m_cache;
    std::unordered_map<std::string, unsigned> m_by_name;
};

/// State that carries from one instruction of a run to the next.
struct StreamState {
    /// Thumb: instructions left in the current IT block, and the length the block started with.
    uint32_t it_remaining = 0;
    uint32_t it_length = 0;
    /// MIPS: the previous instruction has a delay slot, so this one fills it.
    bool delay_slot_pending = false;
};

/// What a per-architecture decoder sees of the instruction.
struct Context {
    const llvm::MCInst& inst;
    const llvm::MCInstrDesc& desc;
    const llvm::MCInstrInfo& instr_info;
    const llvm::MCSubtargetInfo& sti;
    const llvm::MCInstrAnalysis* analysis; // may be null
    const llvm::Triple& triple;
    RegisterTable& regs;
    StreamState& state;
    uint64_t address;
    uint32_t size;
    /// LLVM's opcode name.
    llvm::StringRef name;
    /// The text of the instruction as the printer wrote it.
    llvm::StringRef text;

    /// The operand description for operand `index`, null if the operand is variadic or out of range.
    const llvm::MCOperandInfo* operand_info(unsigned index) const
    {
        return index < desc.getNumOperands() ? &operand_info_at(desc, index) : nullptr;
    }
    bool is_reg(unsigned index) const { return index < inst.getNumOperands() && inst.getOperand(index).isReg(); }
    bool is_imm(unsigned index) const { return index < inst.getNumOperands() && inst.getOperand(index).isImm(); }
    unsigned reg_id(unsigned index) const
    {
        // `getReg()` gives an `unsigned` before LLVM 19 and an `MCRegister` after, so the value goes through a
        // variable.
        if (!is_reg(index)) {
            return 0;
        }
        const unsigned reg = inst.getOperand(index).getReg();
        return reg;
    }
    int64_t imm(unsigned index) const { return is_imm(index) ? inst.getOperand(index).getImm() : 0; }
    /// Whether the operand's description gives it the memory operand type.
    bool is_memory_operand(unsigned index) const;
};

/// Gives operand `operand` the role `role` in access `memory_index` (-1 for an operand of no access). An operand
/// index past the end of the operand list is ignored.
void set_operand_role(StructuredInstruction& out, unsigned operand, const char* role, int memory_index);

/// Records that architecture-specific code contributed `what`, once.
void note_target_code(StructuredInstruction& out, const char* what);

/// Whether the instruction carries the load and store flags only to stay ordered with other memory instructions
/// (fences, barriers, hints) and touches no address. Such an instruction has side effects LLVM does not model, no
/// memory-typed operand and no register operand besides the predicate.
bool is_ordering_only(const Context& ctx);

/// Whether the opcode name is one of `names`.
bool name_in(llvm::StringRef name, std::initializer_list<const char*> names);

/// The direction an instruction's own `mayLoad` and `mayStore` flags give.
AccessDirection direction_from_flags(const llvm::MCInstrDesc& desc);

// One decoder per architecture. Each fills `out.memory` and the operand roles, clears `out.memory_incomplete`
// where it has handled the opcode, and may resolve PC-relative operands.
void decode_x86(Context& ctx, StructuredInstruction& out);
void decode_aarch64(Context& ctx, StructuredInstruction& out);
void decode_arm(Context& ctx, StructuredInstruction& out);
void decode_riscv(Context& ctx, StructuredInstruction& out);
void decode_mips(Context& ctx, StructuredInstruction& out);
void decode_ppc(Context& ctx, StructuredInstruction& out);

} // namespace nyxstone::structured
