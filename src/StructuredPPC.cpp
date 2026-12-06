// PowerPC memory accesses.
//
// LLVM marks the address operands of PowerPC loads and stores with the memory operand type: a displacement and a
// base register for the D and DS forms, two registers for the indexed X forms. The base register is `ZERO` when
// the instruction means the value 0. The access size is the opcode name's, and the update forms (`LWZU`, `STDUX`)
// write the computed address back to the base register.

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

#include <string>
#include <unordered_map>

namespace nyxstone::structured {

namespace {
    // Each entry names a base opcode. The update form adds `U` for the D forms (`LWZ` to `LWZU`) and `UX` for the X
    // forms (`LWZX` to `LWZUX`). The G8RC variants end in `8` (`LWZ8`).
    const std::unordered_map<std::string, uint32_t>& widths()
    {
        static const std::unordered_map<std::string, uint32_t> TABLE = { // D and DS forms
            { "LBZ", 1 }, { "LHZ", 2 }, { "LHA", 2 }, { "LWZ", 4 }, { "LWA", 4 }, { "LD", 8 }, { "LQ", 16 },
            { "LFS", 4 }, { "LFD", 8 }, { "LXV", 16 }, { "LXVP", 32 }, { "LXSD", 8 }, { "LXSSP", 4 }, { "STB", 1 },
            { "STH", 2 }, { "STW", 4 }, { "STD", 8 }, { "STQ", 16 }, { "STFS", 4 }, { "STFD", 8 }, { "STXV", 16 },
            { "STXVP", 32 }, { "STXSD", 8 }, { "STXSSP", 4 },
            // X forms
            { "LBZX", 1 }, { "LHZX", 2 }, { "LHAX", 2 }, { "LWZX", 4 }, { "LWAX", 4 }, { "LDX", 8 }, { "LFSX", 4 },
            { "LFDX", 8 }, { "LXSDX", 8 }, { "LXSSPX", 4 }, { "LXVX", 16 }, { "LXVD2X", 16 }, { "LXVW4X", 16 },
            { "LXVH8X", 16 }, { "LXVB16X", 16 }, { "LXVDSX", 8 }, { "LVX", 16 }, { "LVXL", 16 }, { "LVEBX", 1 },
            { "LVEHX", 2 }, { "LVEWX", 4 }, { "LDBRX", 8 }, { "LWBRX", 4 }, { "LHBRX", 2 }, { "LDARX", 8 },
            { "LWARX", 4 }, { "LHARX", 2 }, { "LBARX", 1 }, { "LQARX", 16 }, { "LFIWAX", 4 }, { "LFIWZX", 4 },
            { "STBX", 1 }, { "STHX", 2 }, { "STWX", 4 }, { "STDX", 8 }, { "STFSX", 4 }, { "STFDX", 8 }, { "STXSDX", 8 },
            { "STXSSPX", 4 }, { "STXVX", 16 }, { "STXVD2X", 16 }, { "STXVW4X", 16 }, { "STXVH8X", 16 },
            { "STXVB16X", 16 }, { "STVX", 16 }, { "STVXL", 16 }, { "STVEBX", 1 }, { "STVEHX", 2 }, { "STVEWX", 4 },
            { "STDBRX", 8 }, { "STWBRX", 4 }, { "STHBRX", 2 }, { "STDCX", 8 }, { "STWCX", 4 }, { "STHCX", 2 },
            { "STBCX", 1 }, { "STFIWX", 4 },
            // VSX scalar integer loads and stores (Power ISA 2.07 and 3.0, Load VSX Scalar Integer Word Algebraic
            // Indexed and its relatives) and the POWER10 element forms
            { "LXSIWZX", 4 }, { "LXSIWAX", 4 }, { "STXSIWX", 4 }, { "LXSIBZX", 1 }, { "LXSIHZX", 2 }, { "STXSIBX", 1 },
            { "STXSIHX", 2 }, { "LXVRBX", 1 }, { "LXVRHX", 2 }, { "LXVRWX", 4 }, { "LXVRDX", 8 }, { "STXVRBX", 1 },
            { "STXVRHX", 2 }, { "STXVRWX", 4 }, { "STXVRDX", 8 },
            // update X forms that are not the plain name plus `UX`
            { "LBZUX", 1 }, { "LHZUX", 2 }, { "LHAUX", 2 }, { "LWZUX", 4 }, { "LWAUX", 4 }, { "LDUX", 8 },
            { "LFSUX", 4 }, { "LFDUX", 8 }, { "STBUX", 1 }, { "STHUX", 2 }, { "STWUX", 4 }, { "STDUX", 8 },
            { "STFSUX", 4 }, { "STFDUX", 8 }
        };
        return TABLE;
    }

    struct Resolved {
        uint32_t width = 0;
        bool update = false;
    };

    Resolved resolve(llvm::StringRef name)
    {
        std::string text = name.str();
        if (!text.empty() && text.back() == '8') {
            text.pop_back();
        }
        const auto& table = widths();
        auto found = table.find(text);
        if (found != table.end()) {
            return { found->second, text.size() > 2 && llvm::StringRef(text).ends_with("UX") };
        }
        // D-form update: LWZU, STDU, LFDU
        if (text.size() > 2 && text.back() == 'U') {
            found = table.find(text.substr(0, text.size() - 1));
            if (found != table.end()) {
                return { found->second, true };
            }
        }
        return {};
    }
} // namespace

void decode_ppc(Context& ctx, StructuredInstruction& out)
{
    if (name_in(ctx.name, { "TRAP", "TW", "TWI", "TD", "TDI" })) {
        out.is_trap = true;
        if (!ctx.desc.isTrap()) {
            note_target_code(out, "flag:trap");
        }
    }
    if (ctx.name == "SC") {
        out.is_syscall = true;
        note_target_code(out, "flag:syscall");
    }

    // The absolute branches `ba`, `bla`, `bdnza` and the conditional absolute forms (`bca`, `bta`) go to the address
    // LI or BD shifted left by two and sign-extended (Power ISA, Branch Instructions, AA = 1). LLVM has no target for
    // them, so they look like indirect branches. The operand is that field, and it is the last one.
    if ((out.is_branch || out.is_call) && !out.has_branch_target && ctx.inst.getNumOperands() > 0) {
        llvm::StringRef bare = ctx.name;
        if (bare.ends_with("m") || bare.ends_with("p")) {
            bare = bare.drop_back();
        }
        const unsigned last = ctx.inst.getNumOperands() - 1;
        if (bare.ends_with("A") && ctx.is_imm(last)) {
            uint64_t target = static_cast<uint64_t>(ctx.imm(last) * 4);
            if (!ctx.triple.isArch64Bit()) {
                target &= 0xffffffffU;
            }
            out.has_branch_target = true;
            out.branch_target = target;
            out.is_indirect_branch = false;
            out.operands[last].has_target = true;
            out.operands[last].target = target;
            note_target_code(out, "absolute_target");
        }
    }

    // The SPR field of `mfspr` and `mtspr` (and so of `mfxer 3`, which LLVM prints as `mfspr`) is an operand, and the
    // opcodes that fix the register (`mflr`, `mtlr`, `mfctr`, `mtctr`) have none: their register is the implicit LR or
    // CTR of the register lists. The field is the SPR number (Power ISA, Move From Special Purpose Register).
    if (name_in(ctx.name, { "MFSPR", "MFSPR8", "MTSPR", "MTSPR8" })) {
        const unsigned operand = ctx.name.starts_with("MF") ? 1 : 0;
        if (operand < out.operands.size() && ctx.is_imm(operand)) {
            out.operands[operand].has_value = true;
            out.operands[operand].value = ctx.imm(operand);
            out.operands[operand].value_meaning = "special_purpose_register";
        }
    }

    // A branch reads the floating-point rounding mode of no instruction (LLVM lists RM as a use of the conditional
    // branch classes). The BO field decides what a conditional branch reads and writes (Power ISA, Branch Conditional):
    // the CTR is decremented and tested only when BO bit 2 (0x04) is 0, and the condition register bit is read only
    // when BO bit 0 (0x10) is 0. The `+` and `-` hint forms change bits 3 and 4 of BO only. `bclr` and `bcctr` read LR
    // and CTR as their target, `bcctr` never decrements the CTR (the form with BO bit 2 clear is invalid), and `bcctrl`
    // and `bclrl` write LR.
    if (ctx.desc.isBranch() || ctx.desc.isCall() || ctx.desc.isReturn()) {
        remove_implicit_register(out.regs_read, ctx.regs.find("RM"));
        const bool is_ctr_target = ctx.name.contains("BCCTR");
        if (is_ctr_target) {
            remove_implicit_register(out.regs_read, ctx.regs.find("LR"));
            remove_implicit_register(out.regs_read, ctx.regs.find("LR8"));
        }
        const bool has_bo = (ctx.name.starts_with("BC") || ctx.name.starts_with("gBC")) && ctx.is_imm(0)
            && ctx.inst.getNumOperands() > 1 && ctx.is_reg(1);
        if (has_bo) {
            const int64_t bo = ctx.imm(0);
            if (is_ctr_target && (bo & 4) == 0) {
                out.unpredictable = true;
                note_target_code(out, "unpredictable");
            }
            if ((bo & 4) != 0 || is_ctr_target) {
                if (!is_ctr_target) {
                    remove_implicit_register(out.regs_read, ctx.regs.find("CTR"));
                    remove_implicit_register(out.regs_read, ctx.regs.find("CTR8"));
                }
                if (!(is_ctr_target && (bo & 4) == 0)) {
                    remove_implicit_register(out.regs_written, ctx.regs.find("CTR"));
                    remove_implicit_register(out.regs_written, ctx.regs.find("CTR8"));
                }
            }
            if ((bo & 0x10) != 0 && ctx.reg_id(1) != 0) {
                const RegisterRef& condition = ctx.regs.get(ctx.reg_id(1));
                out.regs_read.erase(std::remove_if(out.regs_read.begin(), out.regs_read.end(),
                                        [&](const RegisterAccess& entry) { return entry.reg == condition; }),
                    out.regs_read.end());
                out.operands[1].is_use = false;
            }
            note_target_code(out, "branch_bo");
        }
    }

    if (!out.may_load && !out.may_store) {
        return;
    }

    MemoryAccess access;
    access.direction = direction_from_flags(ctx.desc);
    // A store-conditional stores only if the reservation still holds and does not read memory (Power ISA Book II,
    // Store Word Conditional Indexed); LLVM flags it as both a load and a store.
    if (ctx.name.starts_with("STBCX") || ctx.name.starts_with("STHCX") || ctx.name.starts_with("STWCX")
        || ctx.name.starts_with("STDCX")) {
        access.direction = AccessDirection::Write;
    }
    // A load-and-reserve loads and sets a reservation, it does not write memory (Power ISA Book II, Load Word And
    // Reserve Indexed); LLVM flags it as both a load and a store.
    if (ctx.name.starts_with("LBARX") || ctx.name.starts_with("LHARX") || ctx.name.starts_with("LWARX")
        || ctx.name.starts_with("LDARX") || ctx.name.starts_with("LQARX")) {
        access.direction = AccessDirection::Read;
    }
    const Resolved resolved = resolve(ctx.name);
    if (resolved.width != 0) {
        access.width_bytes = resolved.width;
        access.width_source = "opcode";
        access.writeback = resolved.update ? Writeback::PreIndex : Writeback::None;
    }

    // The run of memory-typed operands: [displacement, base] or [base, index].
    const unsigned fixed = ctx.desc.getNumOperands();
    unsigned start = fixed;
    unsigned length = 0;
    for (unsigned index = 0; index < fixed; ++index) {
        if (ctx.is_memory_operand(index)) {
            if (length == 0) {
                start = index;
            }
            ++length;
        } else if (length != 0) {
            break;
        }
    }
    auto register_or_none = [&](unsigned index) -> RegisterRef {
        const unsigned reg = ctx.reg_id(index);
        const llvm::StringRef reg_name = ctx.regs.info().getName(reg);
        if (reg == 0 || reg_name == "ZERO" || reg_name == "ZERO8") {
            return RegisterRef {};
        }
        return ctx.regs.get(reg);
    };
    // MFSPR and MTSPR carry the load flag in LLVM's tables and touch no address.
    if (length == 0 && (is_ordering_only(ctx) || name_in(ctx.name, { "MFSPR", "MTSPR", "MFSPR8", "MTSPR8" }))) {
        out.memory_incomplete = false;
        return;
    }
    if (length == 2 && ctx.is_imm(start) && ctx.is_reg(start + 1)) {
        // D-form displacements arrive as unsigned 16-bit values, DS-form ones already signed.
        int64_t displacement = ctx.imm(start);
        if (displacement >= 0x8000 && displacement <= 0xffff) {
            displacement -= 0x10000;
        }
        access.displacement = displacement;
        access.base = register_or_none(start + 1);
        access.first_operand = static_cast<int32_t>(start);
        access.operand_count = 2;
        access.decomposed = resolved.width != 0;
        set_operand_role(out, start, "displacement", 0);
        set_operand_role(out, start + 1, "base", 0);
        if (!access.base.valid()) {
            access.has_address = true;
            access.address = static_cast<uint64_t>(access.displacement);
        }
    } else if (length == 2 && ctx.is_reg(start) && ctx.is_reg(start + 1)) {
        access.base = register_or_none(start);
        access.index = register_or_none(start + 1);
        access.first_operand = static_cast<int32_t>(start);
        access.operand_count = 2;
        access.decomposed = resolved.width != 0;
        set_operand_role(out, start, "base", 0);
        set_operand_role(out, start + 1, "index", 0);
    }
    // `lmw` and `stmw` move the registers from RT to R31, one word each (Power ISA, Book I, Load/Store Multiple
    // Word).
    unsigned first = 0;
    if (name_in(ctx.name, { "LMW", "STMW" }) && ctx.is_reg(0) && access.operand_count == 2
        && !llvm::StringRef(ctx.regs.info().getName(ctx.reg_id(0))).drop_front(1).getAsInteger(10, first)
        && first < 32) {
        access.width_bytes = (32 - first) * 4;
        access.width_source = "opcode";
        access.decomposed = true;
        std::vector<RegisterAccess>& moved = ctx.name == "LMW" ? out.regs_written : out.regs_read;
        for (unsigned reg = first + 1; reg < 32; ++reg) {
            add_register(moved, ctx.regs.get(ctx.regs.find("R" + std::to_string(reg))), true);
        }
        note_target_code(out, "move_multiple");
    }
    out.memory.push_back(std::move(access));
}

} // namespace nyxstone::structured
