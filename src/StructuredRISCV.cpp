// RISC-V memory accesses.
//
// LLVM marks the base register of every RISC-V load, store and atomic with the memory operand type, and the
// displacement is the operand after it. The access size is in the opcode name (`LW`, `C_SD`, `AMOADD_D`).

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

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

    // AUIPC adds its immediate, shifted into the upper 20 bits, to its own address.
    if (name == "AUIPC" && ctx.inst.getNumOperands() >= 2 && ctx.is_imm(1)) {
        const int64_t imm20 = ctx.imm(1) & 0xfffff;
        const int64_t signed_imm = (imm20 & 0x80000) != 0 ? imm20 - 0x100000 : imm20;
        out.operands[1].kind = OperandKind::PcRelative;
        out.operands[1].has_target = true;
        out.operands[1].target = ctx.address + static_cast<uint64_t>(signed_imm * 4096);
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
    for (const Entry& entry : TABLE) {
        if (name == entry.name) {
            access.direction = entry.direction;
            access.width_bytes = entry.width;
            access.width_source = "opcode";
            known = true;
            break;
        }
    }
    if (!known) {
        for (const Atomic& atomic : ATOMICS) {
            if (name.starts_with(atomic.stem)) {
                const uint32_t width = atomic_width(name.drop_front(llvm::StringRef(atomic.stem).size()));
                if (width != 0) {
                    access.direction = atomic.direction;
                    access.width_bytes = width;
                    access.width_source = "opcode";
                    known = true;
                }
                break;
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
    const unsigned fixed = static_cast<unsigned>(ctx.desc.operands().size());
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
    out.memory.push_back(std::move(access));
}

} // namespace nyxstone::structured
