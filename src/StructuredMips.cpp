// MIPS memory accesses and delay slots.
//
// LLVM marks the base register and the offset of a MIPS address with the memory operand type, or the base and
// index registers of the indexed floating-point forms. The access size is in the opcode name, whose stem is the
// assembler mnemonic with the encoding family as a suffix (`LW_MM`, `LW64`, `LwRxSpImmX16`).

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

#include <cctype>
#include <string>
#include <unordered_map>

namespace nyxstone::structured {

namespace {

    // True for the floating-point opcode families that can raise an IEEE exception (names as LLVM spells them, with the
    // microMIPS and R6 suffixes removed). The suffix keeps the DSP and MSA opcodes of the same stems out.
    bool is_fp_exception_opcode(llvm::StringRef name)
    {
        for (const char* suffix : { "_MMR6", "_MM", "_MM64" }) {
            if (name.ends_with(suffix)) {
                name = name.drop_back(llvm::StringRef(suffix).size());
                break;
            }
        }
        static const char* const ANY_FORMAT[] = { "CVT_", "TRUNC_", "ROUND_", "CEIL_", "FLOOR_" };
        for (const char* prefix : ANY_FORMAT) {
            if (name.starts_with(prefix)) {
                return true;
            }
        }
        static const char* const FP_FORMATS[] = { "_S", "_D", "_S32", "_D32", "_D64", "_PS", "_PS64" };
        const bool fp_format = std::any_of(std::begin(FP_FORMATS), std::end(FP_FORMATS),
            [&](const char* suffix) { return name.ends_with(suffix) && !name.ends_with("_DSP"); });
        if (!fp_format) {
            return false;
        }
        static const char* const ARITHMETIC[] = { "FADD", "FSUB", "FMUL", "FDIV", "FSQRT", "ADD_", "SUB_", "MUL_",
            "DIV_", "SQRT_", "C_", "MADD_", "MSUB_", "NMADD_", "NMSUB_", "MADDF_", "MSUBF_", "RECIP_", "RSQRT_",
            "FCMP_", "CMP_", "MIN_", "MAX_", "MINA_", "MAXA_", "RINT_", "ADDR_", "MULR_" };
        return std::any_of(
            std::begin(ARITHMETIC), std::end(ARITHMETIC), [&](const char* prefix) { return name.starts_with(prefix); });
    }

    struct Stem {
        const char* name;
        uint32_t width;
        AccessDirection direction;
    };

    const std::unordered_map<std::string, Stem>& stems()
    {
        static const std::unordered_map<std::string, Stem> TABLE = [] {
            std::unordered_map<std::string, Stem> table;
            const Stem entries[] = { { "LB", 1, AccessDirection::Read }, { "LBu", 1, AccessDirection::Read },
                { "LH", 2, AccessDirection::Read }, { "LHu", 2, AccessDirection::Read },
                { "LW", 4, AccessDirection::Read }, { "LWu", 4, AccessDirection::Read },
                { "LD", 8, AccessDirection::Read }, { "LL", 4, AccessDirection::Read },
                { "LLD", 8, AccessDirection::Read }, { "LWL", 4, AccessDirection::Read },
                { "LWR", 4, AccessDirection::Read }, { "LDL", 8, AccessDirection::Read },
                { "LDR", 8, AccessDirection::Read }, { "LWPC", 4, AccessDirection::Read },
                { "LWUPC", 4, AccessDirection::Read }, { "LDPC", 8, AccessDirection::Read },
                { "LWSP", 4, AccessDirection::Read }, { "LWGP", 4, AccessDirection::Read },
                { "LBU", 1, AccessDirection::Read }, { "LHU", 2, AccessDirection::Read },
                { "SB", 1, AccessDirection::Write }, { "SH", 2, AccessDirection::Write },
                { "SW", 4, AccessDirection::Write }, { "SD", 8, AccessDirection::Write },
                { "SC", 4, AccessDirection::Write }, { "SCD", 8, AccessDirection::Write },
                { "SWL", 4, AccessDirection::Write }, { "SWR", 4, AccessDirection::Write },
                { "SDL", 8, AccessDirection::Write }, { "SDR", 8, AccessDirection::Write },
                { "SWSP", 4, AccessDirection::Write }, { "LWC1", 4, AccessDirection::Read },
                { "LDC1", 8, AccessDirection::Read }, { "SWC1", 4, AccessDirection::Write },
                { "SDC1", 8, AccessDirection::Write }, { "LWC2", 4, AccessDirection::Read },
                { "LDC2", 8, AccessDirection::Read }, { "SWC2", 4, AccessDirection::Write },
                { "SDC2", 8, AccessDirection::Write }, { "LWXC1", 4, AccessDirection::Read },
                { "LDXC1", 8, AccessDirection::Read }, { "LUXC1", 8, AccessDirection::Read },
                { "SWXC1", 4, AccessDirection::Write }, { "SDXC1", 8, AccessDirection::Write },
                { "SUXC1", 8, AccessDirection::Write }, { "LBX", 1, AccessDirection::Read },
                { "LBUX", 1, AccessDirection::Read }, { "LHX", 2, AccessDirection::Read },
                { "LHUX", 2, AccessDirection::Read }, { "LWX", 4, AccessDirection::Read },
                // MIPS16 spells the stem in mixed case before the operand description
                { "Lb", 1, AccessDirection::Read }, { "Lbu", 1, AccessDirection::Read },
                { "Lh", 2, AccessDirection::Read }, { "Lhu", 2, AccessDirection::Read },
                { "Lw", 4, AccessDirection::Read }, { "Sb", 1, AccessDirection::Write },
                { "Sh", 2, AccessDirection::Write }, { "Sw", 4, AccessDirection::Write } };
            for (const Stem& entry : entries) {
                table.emplace(entry.name, entry);
            }
            return table;
        }();
        return TABLE;
    }

    // Takes the stem out of an opcode name: `LW_MM` and `LW16_MM` give `LW`, `LwRxSpImmX16` gives `Lw`.
    const Stem* find_stem(llvm::StringRef name)
    {
        if ((name.starts_with("LD_") || name.starts_with("ST_")) && name.size() == 4) {
            static const Stem MSA_LOAD { "LD_", 16, AccessDirection::Read };
            static const Stem MSA_STORE { "ST_", 16, AccessDirection::Write };
            return name[0] == 'L' ? &MSA_LOAD : &MSA_STORE;
        }
        std::string text = name.str();
        if (text.size() > 3 && text.compare(text.size() - 3, 3, "X16") == 0) {
            // MIPS16: the stem is the first one or two letters after L or S: Lw, Lb, Lbu, Sw ...
            for (size_t length : { size_t { 3 }, size_t { 2 } }) {
                const auto found = stems().find(text.substr(0, length));
                if (found != stems().end() && text.size() > length
                    && std::isupper(static_cast<unsigned char>(text[length])) != 0) {
                    return &found->second;
                }
            }
            return nullptr;
        }
        const size_t underscore = text.find('_');
        if (underscore != std::string::npos) {
            text.resize(underscore);
        }
        for (const char* suffix : { "64", "16", "R6" }) {
            const size_t length = std::char_traits<char>::length(suffix);
            if (text.size() > length && text.compare(text.size() - length, length, suffix) == 0
                && stems().find(text) == stems().end()) {
                text.resize(text.size() - length);
            }
        }
        const auto found = stems().find(text);
        return found == stems().end() ? nullptr : &found->second;
    }
} // namespace

void decode_mips(Context& ctx, StructuredInstruction& out)
{
    const llvm::StringRef name = ctx.name;
    if (name.starts_with("BREAK") || name.starts_with("SDBBP") || name.starts_with("TEQ") || name.starts_with("TNE")
        || name.starts_with("TGE") || name.starts_with("TLT") || name.starts_with("Break")) {
        out.is_trap = true;
        note_target_code(out, "flag:trap");
    }
    if (name.starts_with("SYSCALL")) {
        out.is_syscall = true;
        note_target_code(out, "flag:syscall");
    }
    // `j`, `jal` and `jalx` replace the low 28 bits of the address of the delay slot, PC + 4, with the field shifted
    // left by two, so the target is in the 256 MiB region of the delay slot and not of the jump (MIPS32 Architecture, J
    // and JAL: PC(GPRLEN-1..28) || instr_index || 0b00).
    if (out.has_branch_target && name_in(name, { "J", "JAL", "JALX" })) {
        uint64_t target = (ctx.address + 4) & ~uint64_t { 0x0fffffff };
        target |= out.branch_target & 0x0fffffff;
        if (!ctx.triple.isArch64Bit()) {
            target &= 0xffffffffULL;
        }
        out.branch_target = target;
        for (StructuredOperand& operand : out.operands) {
            if (operand.has_target) {
                operand.target = target;
            }
        }
        note_target_code(out, "jump_region");
    }
    // LLVM's tables give branches and jumps an implicit definition of $at because the assembler may expand them
    // through it. The instruction itself writes no $at.
    remove_implicit_register(out.regs_written, ctx.regs.find("AT"));
    remove_implicit_register(out.regs_written, ctx.regs.find("AT_64"));

    // `b` is the assembler's unconditional branch; the ISA encodes it as `beq $zero, $zero`, which the decoder
    // makes, so the encoded operands decide: two zero registers read nothing and branch always.
    if (name.starts_with("BEQ") && out.is_conditional_branch && ctx.inst.getNumOperands() >= 2) {
        const unsigned zero32 = ctx.regs.find("ZERO");
        const unsigned zero64 = ctx.regs.find("ZERO_64");
        bool both_zero = true;
        for (unsigned index = 0; index < 2; ++index) {
            const unsigned id = ctx.is_reg(index) ? ctx.reg_id(index) : 0;
            both_zero = both_zero && id != 0 && (id == zero32 || id == zero64);
        }
        if (both_zero) {
            out.is_conditional_branch = false;
            out.is_branch = true;
        }
    }
    // `dins`, `dinsm` and `dinsu` replace a field of rt and keep the other bits, so they read rt (MIPS64 manual,
    // DINS). LLVM's descriptor of INS carries a tied source operand for that, and the descriptors of these do not.
    if (name_in(name, { "DINS", "DINSM", "DINSU" }) && ctx.is_reg(0)) {
        add_register(out.regs_read, ctx.regs.get(ctx.reg_id(0)), false);
    }
    // `jalr rd, rs` writes the return address to its explicit rd, and to nothing else (MIPS32 manual, JALR): LLVM's
    // implicit definition of $ra is wrong whenever rd is some other register, and with rd = $zero the instruction is
    // a plain indirect jump, `jr rs` (on release 6 `jr` is this encoding).
    if (name.starts_with("JALR") && ctx.desc.getNumDefs() == 1 && ctx.is_reg(0)) {
        remove_implicit_register(out.regs_written, ctx.regs.find("RA"));
        remove_implicit_register(out.regs_written, ctx.regs.find("RA_64"));
        const llvm::StringRef rd = ctx.regs.info().getName(ctx.reg_id(0));
        if (rd == "ZERO" || rd == "ZERO_64") {
            out.is_call = false;
            out.is_branch = true;
            out.is_indirect_branch = true;
            note_target_code(out, "flag:call");
        } else if (!out.is_call) {
            // The `.hb` forms (hazard barrier) link too, but LLVM's tables do not flag them as calls (MIPS32 manual,
            // JALR.HB: GPR[rd] receives the return address).
            out.is_call = true;
            note_target_code(out, "flag:call");
        }
    }
    // `jr $ra` is the return, and LLVM has a separate pseudo-instruction for it that the disassembler never makes.
    if (!out.is_return && (name.starts_with("JR") || name.starts_with("JALR")) && !name.starts_with("JRADD")) {
        bool reads_ra = false;
        for (const RegisterAccess& read : out.regs_read) {
            reads_ra = reads_ra || (!read.implicit && (read.reg.name == "RA" || read.reg.name == "RA_64"));
        }
        bool links = false;
        for (const RegisterAccess& written : out.regs_written) {
            links = links || (!written.implicit && written.reg.name != "ZERO" && written.reg.name != "ZERO_64");
        }
        if (reads_ra && !links) {
            out.is_return = true;
            out.is_indirect_branch = false;
            note_target_code(out, "flag:return");
        }
    }

    // The instruction after a branch or jump with a delay slot executes before the branch takes effect.
    out.in_delay_slot = ctx.state.delay_slot_pending;
    if (out.in_delay_slot) {
        note_target_code(out, "delay_slot");
    }
    ctx.state.delay_slot_pending = out.has_delay_slot;

    // Floating-point arithmetic, conversions, truncations, roundings and compares can raise an IEEE exception, which
    // sets the Cause and Flags fields of FCSR (MIPS32 Architecture, Floating Point Exceptions of ADD.fmt, SQRT.fmt,
    // CVT.fmt, TRUNC.fmt, C.cond.fmt, CMP.cond.fmt and the others). FCR31 is written, implicit, whether or not the
    // instruction reads it for the rounding mode: the conversions to integer round toward a fixed direction and read
    // none. `abs`, `neg`, `mov`, `sel` and `class` raise no exception, and the MSA instructions write MSACSR instead.
    if (is_fp_exception_opcode(name)) {
        const unsigned fcsr = ctx.regs.find("FCR31");
        const bool msa = std::any_of(out.regs_written.begin(), out.regs_written.end(), [](const RegisterAccess& entry) {
            return llvm::StringRef(entry.reg.asm_name).starts_with("$w");
        }) || std::any_of(out.regs_read.begin(), out.regs_read.end(), [](const RegisterAccess& entry) {
            return llvm::StringRef(entry.reg.asm_name).starts_with("$w");
        });
        if (fcsr != 0 && !msa) {
            add_register(out.regs_written, ctx.regs.get(fcsr), true);
            note_target_code(out, "fcsr_flags");
        }
    }

    // `pref hint, offset(base)` names an address that it never accesses architecturally and cannot fault on (MIPS32
    // ISA manual, PREF). LLVM's tables mark it neither a load nor a store.
    if (name.starts_with("PREF") && ctx.inst.getNumOperands() == 3 && ctx.is_reg(0) && ctx.is_imm(1) && ctx.is_imm(2)) {
        MemoryAccess hint;
        hint.direction = AccessDirection::None;
        hint.base = ctx.regs.get(ctx.reg_id(0));
        hint.displacement = ctx.imm(1);
        hint.first_operand = 0;
        hint.operand_count = 2;
        hint.decomposed = true;
        set_operand_role(out, 0, "base", 0);
        set_operand_role(out, 1, "displacement", 0);
        set_operand_role(out, 2, "hint", -1);
        out.memory.push_back(std::move(hint));
        return;
    }

    if (!out.may_load && !out.may_store) {
        return;
    }

    MemoryAccess access;
    const Stem* stem = find_stem(ctx.name);
    if (stem != nullptr) {
        access.direction = stem->direction;
        access.width_bytes = stem->width;
        access.width_source = "opcode";
    } else {
        access.direction = direction_from_flags(ctx.desc);
    }

    const unsigned operand_total = ctx.inst.getNumOperands();
    if (ctx.name.find("WM") != llvm::StringRef::npos && operand_total >= 3 && ctx.is_reg(operand_total - 2)
        && ctx.is_imm(operand_total - 1)) {
        // microMIPS LWM and SWM: the registers to move first, then the base and the offset, and none of it is typed.
        const unsigned base = operand_total - 2;
        const uint32_t registers = base - ctx.desc.getNumDefs();
        access.base = ctx.regs.get(ctx.reg_id(base));
        access.displacement = ctx.imm(base + 1);
        access.width_bytes = registers * 4;
        access.width_source = "list";
        access.first_operand = static_cast<int32_t>(base);
        access.operand_count = 2;
        access.decomposed = true;
        set_operand_role(out, base, "base", 0);
        set_operand_role(out, base + 1, "displacement", 0);
        out.memory.push_back(std::move(access));
        return;
    }
    if (ctx.name.find("XC1") != llvm::StringRef::npos && operand_total == 3 && ctx.is_reg(1) && ctx.is_reg(2)) {
        // Indexed floating-point loads and stores: the data register, the base and the index, none of them typed.
        access.base = ctx.regs.get(ctx.reg_id(1));
        access.index = ctx.regs.get(ctx.reg_id(2));
        access.first_operand = 1;
        access.operand_count = 2;
        access.decomposed = stem != nullptr;
        set_operand_role(out, 1, "base", 0);
        set_operand_role(out, 2, "index", 0);
        out.memory.push_back(std::move(access));
        return;
    }

    // The memory-typed operands: `[base, offset]` or `[base, index]`.
    const unsigned fixed = ctx.desc.getNumOperands();
    int last = -1;
    unsigned memory_operands = 0;
    for (unsigned index = 0; index < fixed; ++index) {
        if (ctx.is_memory_operand(index)) {
            last = static_cast<int>(index);
            ++memory_operands;
        }
    }
    if (last >= 1 && ctx.is_imm(last) && ctx.is_reg(last - 1)) {
        const unsigned base = static_cast<unsigned>(last - 1);
        access.base = ctx.regs.get(ctx.reg_id(base));
        access.displacement = ctx.imm(last);
        access.first_operand = static_cast<int32_t>(base);
        access.operand_count = 2;
        access.decomposed = stem != nullptr;
        set_operand_role(out, base, "base", 0);
        set_operand_role(out, last, "displacement", 0);
    } else if (last >= 1 && ctx.is_reg(last) && ctx.is_reg(last - 1)) {
        access.base = ctx.regs.get(ctx.reg_id(last - 1));
        access.index = ctx.regs.get(ctx.reg_id(last));
        access.first_operand = last - 1;
        access.operand_count = 2;
        access.decomposed = stem != nullptr;
        set_operand_role(out, last - 1, "base", 0);
        set_operand_role(out, last, "index", 0);
    } else if (last == 0 && ctx.is_imm(0) && stem != nullptr) {
        // No register-based address: a PC-relative load (`LWPC`) has an offset only.
        access.pc_relative = true;
        access.displacement = ctx.imm(0);
        access.first_operand = 0;
        access.operand_count = 1;
        access.decomposed = true;
        set_operand_role(out, 0, "displacement", 0);
    } else if (memory_operands == 0 && is_ordering_only(ctx)) {
        out.memory_incomplete = false;
        return;
    }
    out.memory.push_back(std::move(access));
}

} // namespace nyxstone::structured
