// RISC-V memory accesses.
//
// LLVM marks the base register of every RISC-V load, store and atomic with the memory operand type, and the
// displacement is the operand after it. The access size is in the opcode name (`LW`, `C_SD`, `AMOADD_D`).

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

#include <algorithm>
#include <iterator>

namespace nyxstone::structured {

namespace {
    struct Entry {
        const char* name;
        uint32_t width;
        AccessDirection direction;
    };

    const Entry TABLE[] = { { "LB", 1, AccessDirection::Read }, { "LBU", 1, AccessDirection::Read },
        { "LH", 2, AccessDirection::Read }, { "LHU", 2, AccessDirection::Read }, { "LW", 4, AccessDirection::Read },
        { "LWU", 4, AccessDirection::Read }, { "LD", 8, AccessDirection::Read }, { "SB", 1, AccessDirection::Write },
        { "SH", 2, AccessDirection::Write }, { "SW", 4, AccessDirection::Write }, { "SD", 8, AccessDirection::Write },
        { "FLH", 2, AccessDirection::Read }, { "FLW", 4, AccessDirection::Read }, { "FLD", 8, AccessDirection::Read },
        { "FLQ", 16, AccessDirection::Read }, { "FSH", 2, AccessDirection::Write },
        { "FSW", 4, AccessDirection::Write }, { "FSD", 8, AccessDirection::Write },
        { "FSQ", 16, AccessDirection::Write },
        // Compressed forms
        { "C_LW", 4, AccessDirection::Read }, { "C_LD", 8, AccessDirection::Read },
        { "C_LQ", 16, AccessDirection::Read }, { "C_LWSP", 4, AccessDirection::Read },
        { "C_LDSP", 8, AccessDirection::Read }, { "C_LQSP", 16, AccessDirection::Read },
        { "C_FLW", 4, AccessDirection::Read }, { "C_FLD", 8, AccessDirection::Read },
        { "C_FLWSP", 4, AccessDirection::Read }, { "C_FLDSP", 8, AccessDirection::Read },
        { "C_LBU", 1, AccessDirection::Read }, { "C_LH", 2, AccessDirection::Read },
        { "C_LHU", 2, AccessDirection::Read }, { "C_SW", 4, AccessDirection::Write },
        { "C_SD", 8, AccessDirection::Write }, { "C_SQ", 16, AccessDirection::Write },
        { "C_SWSP", 4, AccessDirection::Write }, { "C_SDSP", 8, AccessDirection::Write },
        { "C_SQSP", 16, AccessDirection::Write }, { "C_FSW", 4, AccessDirection::Write },
        { "C_FSD", 8, AccessDirection::Write }, { "C_FSWSP", 4, AccessDirection::Write },
        { "C_FSDSP", 8, AccessDirection::Write }, { "C_SB", 1, AccessDirection::Write },
        { "C_SH", 2, AccessDirection::Write } };

    struct Atomic {
        const char* stem;
        AccessDirection direction;
    };
    const Atomic ATOMICS[] = { { "LR_", AccessDirection::Read }, { "SC_", AccessDirection::Write },
        { "AMOSWAP_", AccessDirection::ReadWrite }, { "AMOADD_", AccessDirection::ReadWrite },
        { "AMOAND_", AccessDirection::ReadWrite }, { "AMOOR_", AccessDirection::ReadWrite },
        { "AMOXOR_", AccessDirection::ReadWrite }, { "AMOMAX_", AccessDirection::ReadWrite },
        { "AMOMAXU_", AccessDirection::ReadWrite }, { "AMOMIN_", AccessDirection::ReadWrite },
        { "AMOMINU_", AccessDirection::ReadWrite }, { "AMOCAS_", AccessDirection::ReadWrite } };

    // `AMOADD_D_AQ_RL` and `LR_W`: the size letter follows the stem and may be followed by ordering bits.
    uint32_t atomic_width(llvm::StringRef rest)
    {
        if (rest.empty()) {
            return 0;
        }
        switch (rest[0]) {
        case 'B':
            return 1;
        case 'H':
            return 2;
        case 'W':
            return 4;
        case 'D':
            return 8;
        case 'Q':
            return 16;
        default:
            return 0;
        }
    }
} // namespace

void decode_riscv(Context& ctx, StructuredInstruction& out)
{
    const llvm::StringRef name = ctx.name;

    if (name_in(name, { "EBREAK", "C_EBREAK", "UNIMP", "C_UNIMP" })) {
        out.is_trap = true;
        note_target_code(out, "flag:trap");
    }
    if (name == "ECALL") {
        out.is_syscall = true;
        note_target_code(out, "flag:syscall");
    }

    // Returns and calls through a register, by the rule LLVM's own tables follow: a jump that links a register is a
    // call, and a jump to ra or t0 that links nothing is a return. Stating it here keeps the flags fixed even where
    // the tables disagree, and the target code records any such disagreement.
    const auto link_register = [&](unsigned index) {
        const llvm::StringRef reg = ctx.is_reg(index) ? ctx.regs.info().getName(ctx.reg_id(index)) : "";
        return reg == "X1" || reg == "X5";
    };
    const unsigned zero = ctx.regs.find("X0");
    if (name == "JALR" || name == "C_JR" || name == "C_JALR") {
        bool jump_return = false;
        bool jump_call = false;
        if (name == "JALR") {
            jump_call = ctx.is_reg(0) && ctx.reg_id(0) != zero;
            jump_return = !jump_call && link_register(1);
        } else if (name == "C_JR") {
            jump_return = link_register(0);
        } else {
            jump_call = true;
        }
        if (out.is_return != jump_return) {
            note_target_code(out, "flag:return");
        }
        if (out.is_call != jump_call) {
            note_target_code(out, "flag:call");
        }
        out.is_return = jump_return;
        out.is_call = jump_call;
        out.is_indirect_branch = !jump_return && !jump_call;
        out.is_branch = out.is_indirect_branch;
        // The destination is a register: LLVM types the immediate of `jalr` PC-relative and its analysis resolves it
        // into a direct target, but the address is rs1 + imm and no target is in the instruction.
        out.has_branch_target = false;
        for (StructuredOperand& operand : out.operands) {
            if (operand.kind == OperandKind::PcRelative) {
                operand.has_target = false;
                operand.target = 0;
            }
        }
    }
    // `jalr` with rs1 = x0 jumps to (0 + imm) & ~1, a fixed address: it is a direct jump, or a direct call when it
    // links a register (RISC-V Unprivileged ISA, JALR: the target is (rs1 + offset) with the lowest bit cleared).
    if (name == "JALR" && ctx.is_reg(1) && ctx.reg_id(1) == zero && ctx.is_imm(2)) {
        uint64_t target = static_cast<uint64_t>(ctx.imm(2)) & ~uint64_t { 1 };
        if (!ctx.triple.isArch64Bit()) {
            target &= 0xffffffffu;
        }
        out.has_branch_target = true;
        out.branch_target = target;
        out.is_indirect_branch = false;
        out.is_return = false;
        out.is_branch = !out.is_call;
        out.operands[2].has_target = true;
        out.operands[2].target = target;
        note_target_code(out, "absolute_target");
    }
    // Floating-point arithmetic, conversions and comparisons can raise exceptions and accrue them in fflags, and an
    // instruction whose rounding-mode field is 7 (dynamic) rounds by frm (RISC-V Unprivileged ISA, F extension:
    // "Floating-Point Control and Status Register", "Rounding Modes"). LLVM leaves both out of the opcode tables.
    {
        const llvm::StringRef bare = name.substr(0, name.find('_'));
        const bool raises = name_in(bare.str().c_str(),
            { "FADD", "FSUB", "FMUL", "FDIV", "FSQRT", "FMADD", "FMSUB", "FNMADD", "FNMSUB", "FMIN", "FMAX", "FEQ",
                "FLT", "FLE", "FCVT", "FCVTMOD", "FROUND", "FROUNDNX", "FMINM", "FMAXM", "FLTQ", "FLEQ" });
        // Converting a 32-bit integer to double, or any integer up to 64 bits to quad, is exact: it raises no flag, and
        // the rounding mode does not matter (RISC-V Unprivileged ISA, D extension, FCVT.D.W, FCVT.D.WU; Q extension,
        // FCVT.Q.W, FCVT.Q.WU, FCVT.Q.L, FCVT.Q.LU). The conversions from a floating-point format, which can see a
        // signalling NaN, and the other integer conversions keep both.
        const bool exact = name.starts_with("FCVT_D_W") || name.starts_with("FCVT_Q_W") || name.starts_with("FCVT_Q_L");
        if (raises && !exact) {
            const unsigned flags = ctx.regs.find("FFLAGS");
            if (flags != 0) {
                add_register(out.regs_written, ctx.regs.get(flags), true);
            }
            const unsigned last = ctx.inst.getNumOperands() == 0 ? 0 : ctx.inst.getNumOperands() - 1;
            const unsigned frm = ctx.regs.find("FRM");
            if (frm != 0 && ctx.inst.getNumOperands() > 0 && ctx.is_imm(last) && ctx.imm(last) == 7) {
                add_register(out.regs_read, ctx.regs.get(frm), true);
            }
            note_target_code(out, "fp_state");
        }
    }
    // The same for direct jumps: `j` (JAL that links x0) is a branch, not a call.
    if (name == "JAL" || name == "C_J" || name == "C_JAL") {
        const bool jump_call = name == "C_JAL" || (name == "JAL" && ctx.is_reg(0) && ctx.reg_id(0) != zero);
        if (out.is_call != jump_call) {
            note_target_code(out, "flag:call");
        }
        out.is_call = jump_call;
        out.is_branch = !jump_call;
    }

    // AUIPC adds its immediate, shifted into the upper 20 bits, to its own address.
    if (name == "AUIPC" && ctx.inst.getNumOperands() >= 2 && ctx.is_imm(1)) {
        const int64_t imm20 = ctx.imm(1) & 0xfffff;
        const int64_t signed_imm = (imm20 & 0x80000) != 0 ? imm20 - 0x100000 : imm20;
        out.operands[1].kind = OperandKind::PcRelative;
        out.operands[1].has_target = true;
        uint64_t target = ctx.address + static_cast<uint64_t>(signed_imm * 4096);
        if (!ctx.triple.isArch64Bit()) {
            target &= 0xffffffffu; // RV32 computes addresses modulo 2^32
        }
        out.operands[1].target = target;
        note_target_code(out, "pc_relative_target");
    }

    if (!out.may_load && !out.may_store) {
        return;
    }

    if (is_ordering_only(ctx)) {
        out.memory_incomplete = false;
        return;
    }

    MemoryAccess access;
    bool known = false;
    const Entry* const entry = std::find_if(
        std::begin(TABLE), std::end(TABLE), [&](const Entry& candidate) { return name == candidate.name; });
    if (entry != std::end(TABLE)) {
        access.direction = entry->direction;
        access.width_bytes = entry->width;
        access.width_source = "opcode";
        known = true;
    }
    // The Zicbop prefetches are hints: they name an address and access no memory architecturally (Zicbop, PREFETCH.I,
    // PREFETCH.R, PREFETCH.W).
    if (!known && name.starts_with("PREFETCH_")) {
        access.direction = AccessDirection::None;
        known = true;
    }
    if (!known) {
        const Atomic* const atomic = std::find_if(std::begin(ATOMICS), std::end(ATOMICS),
            [&](const Atomic& candidate) { return name.starts_with(candidate.stem); });
        if (atomic != std::end(ATOMICS)) {
            const uint32_t width = atomic_width(name.drop_front(llvm::StringRef(atomic->stem).size()));
            if (width != 0) {
                access.direction = atomic->direction;
                access.width_bytes = width;
                access.width_source = "opcode";
                known = true;
            }
        }
    }
    const bool vector = name.starts_with("VL") || name.starts_with("VS");
    if (!known && vector) {
        // Vector loads and stores move as many elements as the vector length gives, which is a run-time value.
        access.direction = direction_from_flags(ctx.desc);
        known = true;
    }
    if (!known) {
        access.direction = direction_from_flags(ctx.desc);
    }

    // The base register is the operand with the memory type, and a displacement follows it when there is one.
    const unsigned fixed = ctx.desc.getNumOperands();
    for (unsigned index = 0; index < fixed; ++index) {
        if (ctx.is_memory_operand(index) && ctx.is_reg(index)) {
            access.base = ctx.regs.get(ctx.reg_id(index));
            access.first_operand = static_cast<int32_t>(index);
            access.operand_count = 1;
            set_operand_role(out, index, "base", 0);
            const bool has_offset
                = !vector && index + 1 < fixed && ctx.is_imm(index + 1) && !ctx.is_memory_operand(index + 2);
            if (has_offset) {
                access.displacement = ctx.imm(index + 1);
                access.operand_count = 2;
                set_operand_role(out, index + 1, "displacement", 0);
            }
            access.decomposed = known;
            break;
        }
    }
    // When no operand has the memory type, the fixed layouts decide: a scalar load or store ends in
    // the base register and the offset, and an atomic or a vector load or store takes the address in its second
    // operand.
    if (!access.base.valid() && known) {
        const unsigned count = ctx.inst.getNumOperands();
        unsigned base = count;
        if (!vector && count >= 2 && ctx.is_imm(count - 1) && ctx.is_reg(count - 2)) {
            base = count - 2;
            access.displacement = ctx.imm(count - 1);
            access.operand_count = 2;
            set_operand_role(out, count - 1, "displacement", 0);
        } else if (count >= 2 && ctx.is_reg(1)) {
            base = 1;
            access.operand_count = 1;
        }
        if (base < count) {
            access.base = ctx.regs.get(ctx.reg_id(base));
            access.first_operand = static_cast<int32_t>(base);
            access.decomposed = true;
            set_operand_role(out, base, "base", 0);
            note_target_code(out, "memory");
        }
    }
    out.memory.push_back(std::move(access));
}

} // namespace nyxstone::structured
