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
#include <llvm/TargetParser/Triple.h>
#pragma GCC diagnostic pop

#include <initializer_list>
#include <string>
#include <unordered_map>

namespace llvm {
class MCInstPrinter;
class MCInstrAnalysis;
} // namespace llvm

namespace nyxstone::structured {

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

    /// The members of a register tuple whose name joins theirs (`Q0_Q1`, `X0_X1`), none for any other register.
    void tuple_members(unsigned id, llvm::SmallVectorImpl<unsigned>& members);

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
        return index < desc.getNumOperands() ? &desc.operands()[index] : nullptr;
    }
    bool is_reg(unsigned index) const { return index < inst.getNumOperands() && inst.getOperand(index).isReg(); }
    bool is_imm(unsigned index) const { return index < inst.getNumOperands() && inst.getOperand(index).isImm(); }
    unsigned reg_id(unsigned index) const { return is_reg(index) ? inst.getOperand(index).getReg().id() : 0; }
    int64_t imm(unsigned index) const { return is_imm(index) ? inst.getOperand(index).getImm() : 0; }
    /// Whether the operand's description gives it the memory operand type.
    bool is_memory_operand(unsigned index) const;
};

/// Gives operand `operand` the role `role` in access `memory_index` (-1 for an operand of no access). An operand
/// index past the end of the operand list is ignored.
void set_operand_role(StructuredInstruction& out, unsigned operand, const char* role, int memory_index);

/// Records that architecture-specific code contributed `what`, once.
void note_target_code(StructuredInstruction& out, const char* what);

/// Adds `reg` to a register list unless it is there already; an explicit mention wins over an implicit one.
void add_register(std::vector<RegisterAccess>& list, const RegisterRef& reg, bool implicit);

/// Removes every implicit entry of `reg` from a register list.
void remove_implicit_register(std::vector<RegisterAccess>& list, unsigned reg);

/// Whether the instruction carries the load and store flags only to stay ordered with other memory instructions
/// (fences, barriers, hints) and touches no address. Such an instruction has side effects LLVM does not model, no
/// memory-typed operand and no register operand besides the predicate.
bool is_ordering_only(const Context& ctx);

/// VFPExpandImm of the Arm ARM: the 8-bit floating-point immediate of `vmov` and `fmov` as the bit pattern of a number
/// with `exponent_bits` and `fraction_bits` (5 and 10 for half, 8 and 23 for single, 11 and 52 for double precision).
uint64_t vfp_expand_immediate(uint64_t imm8, unsigned exponent_bits, unsigned fraction_bits);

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
