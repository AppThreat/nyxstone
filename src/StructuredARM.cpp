// 32-bit ARM and Thumb: memory accesses, condition codes and IT blocks.
//
// LLVM marks the address operands of ARM loads and stores with the memory operand type, but the number of operands
// and their meaning change with the addressing mode: a plain immediate, a register with a packed shift, a packed
// add/sub immediate (modes 2, 3 and 5), or a register list. The opcode name carries the mode and the access size,
// and the packed encodings follow the layouts of ARMAddressingModes.h, which this file restates.

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iterator>
#include <string>

namespace nyxstone::structured {

namespace {
    const char* const CONDITIONS[]
        = { "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al" };
    constexpr int64_t ALWAYS = 14;

    struct Stem {
        const char* text;
        uint32_t width;
        AccessDirection direction;
    };

    // Longest first: each entry is tried as a prefix of the name without its Thumb prefix.
    const Stem STEMS[] = { { "LDAEXB", 1, AccessDirection::Read }, { "LDAEXH", 2, AccessDirection::Read },
        { "LDAEXD", 8, AccessDirection::Read }, { "LDAEX", 4, AccessDirection::Read },
        { "LDREXB", 1, AccessDirection::Read }, { "LDREXH", 2, AccessDirection::Read },
        { "LDREXD", 8, AccessDirection::Read }, { "LDREX", 4, AccessDirection::Read },
        { "STLEXB", 1, AccessDirection::Write }, { "STLEXH", 2, AccessDirection::Write },
        { "STLEXD", 8, AccessDirection::Write }, { "STLEX", 4, AccessDirection::Write },
        { "STREXB", 1, AccessDirection::Write }, { "STREXH", 2, AccessDirection::Write },
        { "STREXD", 8, AccessDirection::Write }, { "STREX", 4, AccessDirection::Write },
        { "LDRSB", 1, AccessDirection::Read }, { "LDRSH", 2, AccessDirection::Read },
        { "LDRBT", 1, AccessDirection::Read }, { "LDRHT", 2, AccessDirection::Read },
        { "LDRB", 1, AccessDirection::Read }, { "LDRH", 2, AccessDirection::Read },
        { "LDRD", 8, AccessDirection::Read }, { "LDRT", 4, AccessDirection::Read }, { "LDR", 4, AccessDirection::Read },
        { "STRBT", 1, AccessDirection::Write }, { "STRB", 1, AccessDirection::Write },
        { "STRH", 2, AccessDirection::Write }, { "STRD", 8, AccessDirection::Write },
        { "STRT", 4, AccessDirection::Write }, { "STR", 4, AccessDirection::Write },
        { "LDAB", 1, AccessDirection::Read }, { "LDAH", 2, AccessDirection::Read }, { "LDA", 4, AccessDirection::Read },
        { "STLB", 1, AccessDirection::Write }, { "STLH", 2, AccessDirection::Write },
        { "STL", 4, AccessDirection::Write }, { "SWPB", 1, AccessDirection::ReadWrite },
        { "SWP", 4, AccessDirection::ReadWrite }, { "VLDRD", 8, AccessDirection::Read },
        { "VLDRS", 4, AccessDirection::Read }, { "VLDRH", 2, AccessDirection::Read },
        { "VSTRD", 8, AccessDirection::Write }, { "VSTRS", 4, AccessDirection::Write },
        { "VSTRH", 2, AccessDirection::Write }, { "PLDW", 0, AccessDirection::None },
        { "PLD", 0, AccessDirection::None }, { "PLI", 0, AccessDirection::None } };

    llvm::StringRef without_thumb_prefix(llvm::StringRef name)
    {
        if (name.starts_with("t2")) {
            return name.drop_front(2);
        }
        if (name.starts_with("sys")) {
            return name.drop_front(3);
        }
        if (name.size() > 1 && name[0] == 't' && std::isupper(static_cast<unsigned char>(name[1])) != 0) {
            return name.drop_front(1);
        }
        return name;
    }

    bool is_thumb_opcode(llvm::StringRef name)
    {
        return name.size() > 1 && name[0] == 't'
            && (name[1] == '2' || std::isupper(static_cast<unsigned char>(name[1])) != 0);
    }

    // Modes 2 and 3 pack an add/sub flag and an offset, and mode 5 an add/sub flag and a word count.
    struct Packed {
        bool subtract;
        int64_t amount;
    };
    Packed unpack_mode2(int64_t value) { return { ((value >> 12) & 1) != 0, value & 0xfff }; }
    Packed unpack_mode3(int64_t value) { return { ((value >> 8) & 1) != 0, value & 0xff }; }
    Packed unpack_mode5(int64_t value) { return { ((value >> 8) & 1) != 0, value & 0xff }; }

    const char* shift_name(int64_t opcode)
    {
        switch (opcode) {
        case 1:
            return "asr";
        case 2:
            return "lsl";
        case 3:
            return "lsr";
        case 4:
            return "ror";
        case 5:
            return "rrx";
        default:
            return "";
        }
    }

    int64_t sign_extend_32(int64_t value)
    {
        return static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(value)));
    }

    // An immediate address offset. LLVM encodes `#-0` (a subtraction of zero, which the encoding can express) as
    // INT32_MIN, and the address is the base itself.
    int64_t offset_immediate(int64_t raw)
    {
        const int64_t value = sign_extend_32(raw);
        return value == static_cast<int64_t>(INT32_MIN) ? 0 : value;
    }

    bool name_is(const Context& ctx, const char* name) { return ctx.name == name; }

    void set_writeback_offset(MemoryAccess& access, int64_t offset)
    {
        access.has_writeback_offset = true;
        access.writeback_offset = offset;
    }

    // Load- and store-multiple, push and pop: base register and a list of registers.
    bool decode_block_transfer(Context& ctx, StructuredInstruction& out, llvm::StringRef bare)
    {
        const bool is_push = bare == "PUSH";
        const bool is_pop = bare == "POP";
        const bool is_ldm = bare.starts_with("LDM") || bare.starts_with("VLDM");
        const bool is_stm = bare.starts_with("STM") || bare.starts_with("VSTM");
        if (!is_push && !is_pop && !is_ldm && !is_stm) {
            return false;
        }
        const unsigned fixed = ctx.desc.getNumOperands();
        const unsigned total = ctx.inst.getNumOperands();
        // The register list follows the predicate operands. LLVM describes its first register as an operand and the
        // rest as variadic operands, so the count comes from the operand list and not from the descriptor.
        unsigned list_start = 0;
        for (unsigned index = 0; index < fixed && index < total; ++index) {
            const llvm::MCOperandInfo* info = ctx.operand_info(index);
            if (info != nullptr && info->isPredicate()) {
                list_start = index + 1;
            }
        }
        if (total < list_start) {
            return false;
        }
        const uint32_t registers = total - list_start;
        const bool doubles = bare.starts_with("VLDMD") || bare.starts_with("VSTMD");
        // VLDMQ moves two doubles per Q register.
        const uint32_t unit = bare.starts_with("VLDMQ") || bare.starts_with("VSTMQ") ? 16 : doubles ? 8 : 4;
        const uint32_t width = registers * unit;

        MemoryAccess access;
        access.direction = (is_pop || is_ldm) ? AccessDirection::Read : AccessDirection::Write;
        access.width_bytes = width;
        access.width_source = width != 0 ? "list" : "";
        access.decomposed = width != 0;
        access.operand_count = static_cast<int32_t>(registers);
        access.first_operand = registers != 0 ? static_cast<int32_t>(list_start) : -1;

        unsigned base = 0;
        if (is_push || is_pop) {
            base = ctx.regs.find("SP");
            access.implicit = true;
        } else {
            // The base is the first register source operand after the definitions.
            for (unsigned index = ctx.desc.getNumDefs(); index < fixed; ++index) {
                if (ctx.is_reg(index) && ctx.reg_id(index) != 0) {
                    base = ctx.reg_id(index);
                    set_operand_role(out, index, "base", 0);
                    break;
                }
            }
        }
        access.base = ctx.regs.get(base);

        // Where the block starts, relative to the base register's value before any update: IA at the base, IB one
        // word above, DA so that the last word is at the base, DB below the base.
        const bool before = is_push || bare.find("DB") != llvm::StringRef::npos;
        const bool after = bare.find("IB") != llvm::StringRef::npos;
        int64_t start = 0;
        if (before) {
            start = -static_cast<int64_t>(width);
        } else if (bare.find("DA") != llvm::StringRef::npos) {
            start = -static_cast<int64_t>(width) + 4;
        } else if (after) {
            start = 4;
        }
        access.displacement = start;
        // IB and DB step the address before each word, IA and DA after it. With writeback the base moves by the size
        // of the block in the same direction.
        const bool updates = ctx.name.ends_with("_UPD") || is_push || is_pop;
        if (updates) {
            access.writeback = (before || after) ? Writeback::PreIndex : Writeback::PostIndex;
            // The base moves by the size of the block, down for the decrementing forms and `push`.
            const bool decrements
                = is_push || bare.find("DB") != llvm::StringRef::npos || bare.find("DA") != llvm::StringRef::npos;
            if (width != 0) {
                set_writeback_offset(access, decrements ? -static_cast<int64_t>(width) : static_cast<int64_t>(width));
            }
        }
        for (uint32_t index = 0; index < registers; ++index) {
            set_operand_role(out, list_start + index, "register_list", 0);
        }
        // LLVM describes the first register of the list as an ordinary operand, so it counts as a use even in a load.
        // The registers of the list are written by a load and read by a store.
        const bool loads = access.direction == AccessDirection::Read;
        for (uint32_t index = 0; index < registers; ++index) {
            StructuredOperand& operand = out.operands[list_start + index];
            if (operand.kind != OperandKind::Register) {
                continue;
            }
            operand.is_def = loads;
            operand.is_use = !loads;
            auto same = [&](const RegisterAccess& entry) { return entry.reg == operand.reg && !entry.implicit; };
            // A register that is also the base stays a read, as the address. A load writes it as well.
            if (operand.reg == access.base) {
                if (loads && std::none_of(out.regs_written.begin(), out.regs_written.end(), same)) {
                    out.regs_written.push_back(RegisterAccess { operand.reg, false, false });
                }
                continue;
            }
            out.regs_read.erase(std::remove_if(out.regs_read.begin(), out.regs_read.end(), same), out.regs_read.end());
            out.regs_written.erase(
                std::remove_if(out.regs_written.begin(), out.regs_written.end(), same), out.regs_written.end());
            (loads ? out.regs_written : out.regs_read).push_back(RegisterAccess { operand.reg, false, false });
        }
        // Thumb-1 `ldm r0!, {...}` has no separate writeback operand: the base is updated unless it is in the list.
        if (name_is(ctx, "tLDMIA")) {
            bool in_list = false;
            for (uint32_t index = 0; index < registers; ++index) {
                in_list = in_list || ctx.reg_id(list_start + index) == base;
            }
            access.writeback = in_list ? Writeback::None : Writeback::PostIndex;
            if (!in_list) {
                set_writeback_offset(access, static_cast<int64_t>(width));
                add_register(out.regs_written, ctx.regs.get(base), false);
            }
        }
        out.memory.push_back(std::move(access));
        return true;
    }

    void set_value(
        StructuredInstruction& out, unsigned operand, int64_t value, const char* meaning, const char* shift = "")
    {
        if (operand < out.operands.size()) {
            out.operands[operand].has_value = true;
            out.operands[operand].value = value;
            out.operands[operand].value_meaning = meaning;
            out.operands[operand].shift = shift;
        }
    }

    // The D register `offset` places after the D register `first`, 0 when `first` is no D register.
    unsigned d_register_after(Context& ctx, unsigned first, unsigned offset)
    {
        const llvm::StringRef name = ctx.regs.info().getName(first);
        unsigned number = 0;
        if (!name.starts_with("D") || name.drop_front(1).getAsInteger(10, number)) {
            return 0;
        }
        return ctx.regs.find("D" + std::to_string(number + offset));
    }

    // NEON register lists of three or four D registers have one operand in LLVM's MCInst, the first register. The
    // others are the registers that follow it.
    void expand_d_list(Context& ctx, StructuredInstruction& out, unsigned operand, unsigned count, bool loads)
    {
        if (!ctx.is_reg(operand)) {
            return;
        }
        set_operand_role(out, operand, "register_list", out.operands[operand].memory_index);
        // A list that runs past d31 is UNPREDICTABLE (Arm ARM, VLD1 to VLD4, VST1 to VST4, VTBL and VTBX: "d + regs >
        // 32", "n + length > 32"); the registers beyond d31 do not exist.
        const llvm::StringRef first_name = ctx.regs.info().getName(ctx.reg_id(operand));
        unsigned first_number = 0;
        if (first_name.starts_with("D") && !first_name.drop_front(1).getAsInteger(10, first_number)
            && first_number + count > 32) {
            out.unpredictable = true;
            note_target_code(out, "unpredictable");
        }
        for (unsigned index = 1; index < count; ++index) {
            const unsigned next = d_register_after(ctx, ctx.reg_id(operand), index);
            if (next != 0) {
                add_register(loads ? out.regs_written : out.regs_read, ctx.regs.get(next), false);
            }
        }
    }

    // The position of an operand that carries an ARM immediate in the packed `so_reg_imm` form (shift opcode in the
    // low three bits, amount above them), or -1. These are the register data-processing instructions whose second
    // source is shifted by an immediate.
    int shifted_register_operand(const Context& ctx, llvm::StringRef bare, bool thumb)
    {
        const bool shifted_name = bare.ends_with("rsi") || name_in(bare, { "MOVsi", "MVNsi", "MOVSsi" })
            || (thumb && ctx.name.starts_with("t2")
                && (bare.ends_with("rs") || name_in(bare, { "MVNs", "MOVsi", "MOVSsi", "MOVSsi" })));
        if (!shifted_name) {
            return -1;
        }
        for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
            const llvm::MCOperandInfo* info = ctx.operand_info(index);
            if (ctx.is_imm(index) && (info == nullptr || !info->isPredicate())) {
                return static_cast<int>(index);
            }
        }
        return -1;
    }

    // The immediate operand of the data-processing instructions with a modified immediate: eight bits rotated right
    // by twice a four-bit field, packed above the value (ARMAddressingModes.h, getSOImmVal).
    int modified_immediate_operand(const Context& ctx, llvm::StringRef bare)
    {
        if (!name_in(bare,
                { "ADCri", "ADDri", "ANDri", "BICri", "CMNri", "CMPri", "EORri", "ORRri", "RSBri", "RSCri", "SBCri",
                    "SUBri", "TEQri", "TSTri", "MOVi", "MVNi", "MSRi" })
            || ctx.name.starts_with("t2")) {
            return -1;
        }
        for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
            const llvm::MCOperandInfo* info = ctx.operand_info(index);
            if (ctx.is_imm(index) && (info == nullptr || !info->isPredicate())) {
                // MSRi has the mask first and the packed immediate second.
                if (bare == "MSRi" && index == 0) {
                    continue;
                }
                return static_cast<int>(index);
            }
        }
        return -1;
    }

    // The status-register facts that LLVM's tables leave out or get wrong, and the decoded values of packed
    // immediates.
    bool starts_with_any(llvm::StringRef name, std::initializer_list<const char*> prefixes)
    {
        return std::any_of(
            prefixes.begin(), prefixes.end(), [&](const char* prefix) { return name.starts_with(prefix); });
    }

    void decode_field_values(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb);

    void decode_registers_and_values(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        const unsigned cpsr = ctx.regs.find("CPSR");
        const unsigned spsr = ctx.regs.find("SPSR");

        // `mrs r0, apsr` reads the status register and `mrs r0, spsr` the saved one (Arm ARM, MRS).
        if (name_in(bare, { "MRS", "MRS_AR" }) && cpsr != 0) {
            add_register(out.regs_read, ctx.regs.get(cpsr), true);
            note_target_code(out, "status_register");
        } else if (name_in(bare, { "MRSsys", "MRSsys_AR" }) && spsr != 0) {
            add_register(out.regs_read, ctx.regs.get(spsr), true);
            note_target_code(out, "status_register");
        }
        // `msr` writes the CPSR or, with the R bit (bit 4 of its mask operand) set, the SPSR (Arm ARM, MSR). LLVM
        // lists a CPSR definition for both.
        if (name_in(bare, { "MSR", "MSRi" }) && ctx.is_imm(0) && spsr != 0) {
            if ((ctx.imm(0) & 0x10) != 0) {
                remove_implicit_register(out.regs_written, cpsr);
                add_register(out.regs_written, ctx.regs.get(spsr), true);
                note_target_code(out, "status_register");
            }
        }
        // The exception-return form of `ldm` (a `^` after the list, PC in it) restores the CPSR from the SPSR (Arm
        // ARM, LDM (exception return)).
        if (ctx.name.starts_with("sysLDM") || ctx.name.starts_with("t2sysLDM")) {
            bool loads_pc = false;
            for (const RegisterAccess& written : out.regs_written) {
                loads_pc = loads_pc || (!written.implicit && (written.reg.name == "PC" || written.reg.name == "R15"));
            }
            if (loads_pc && cpsr != 0 && spsr != 0) {
                add_register(out.regs_written, ctx.regs.get(cpsr), true);
                add_register(out.regs_read, ctx.regs.get(spsr), true);
                note_target_code(out, "status_register");
            }
        }

        // A data-processing instruction with the S bit and the PC as destination (`subs pc, lr, #4`, `movs pc, lr`) is
        // an exception return: it copies the SPSR to the CPSR as it writes the PC (Arm ARM, SUBS PC, LR and related
        // instructions, A32: ADC, ADD, AND, BIC, EOR, MOV, MVN, ORR, RSB, RSC, SBC and SUB).
        const bool writes_pc
            = std::any_of(out.operands.begin(), out.operands.end(), [](const StructuredOperand& operand) {
                  return operand.kind == OperandKind::Register && operand.is_def && operand.reg.name == "PC";
              });
        const bool sets_cpsr
            = std::any_of(out.operands.begin(), out.operands.end(), [](const StructuredOperand& operand) {
                  return operand.kind == OperandKind::Register && operand.is_def && operand.reg.name == "CPSR";
              });
        if (!thumb && writes_pc && sets_cpsr && cpsr != 0 && spsr != 0
            && starts_with_any(
                bare, { "ADC", "ADD", "AND", "BIC", "EOR", "MOV", "MVN", "ORR", "RSB", "RSC", "SBC", "SUB" })) {
            add_register(out.regs_read, ctx.regs.get(spsr), true);
            out.is_return = true;
            note_target_code(out, "status_register");
            note_target_code(out, "flag:return");
        } else if (!thumb && writes_pc
            && starts_with_any(bare,
                { "MUL", "MLA", "MLS", "UMULL", "SMULL", "UMLAL", "SMLAL", "UMAAL", "SMUA", "SMLA", "SMUL", "SMMLA",
                    "SMMUL", "SMLS", "SMMLS" })) {
            // A multiply with the PC as a destination is UNPREDICTABLE (Arm ARM, MUL, MLA, UMULL, SMLAL and the
            // others).
            out.unpredictable = true;
            note_target_code(out, "unpredictable");
        }

        const int rotated = modified_immediate_operand(ctx, bare);
        if (rotated >= 0) {
            const int64_t packed = ctx.imm(static_cast<unsigned>(rotated));
            const uint32_t byte = static_cast<uint32_t>(packed & 0xff);
            const unsigned rotation = static_cast<unsigned>(((packed >> 8) & 0xf) * 2);
            const uint32_t value = rotation == 0 ? byte : (byte >> rotation) | (byte << (32 - rotation));
            set_value(out, static_cast<unsigned>(rotated), value, "rotated_immediate");
        }
        const int shifted = shifted_register_operand(ctx, bare, thumb);
        if (shifted >= 0) {
            const int64_t packed = ctx.imm(static_cast<unsigned>(shifted));
            const char* shift = shift_name(packed & 7);
            int64_t amount = packed >> 3;
            if (llvm::StringRef(shift) == "rrx") {
                amount = 1;
                // The carry flag shifts in at the top (Arm ARM, RRX).
                add_register(out.regs_read, ctx.regs.get(cpsr), true);
                note_target_code(out, "status_register");
            } else if (amount == 0 && llvm::StringRef(shift) == "ror") {
                amount = 1;
                shift = "rrx";
                add_register(out.regs_read, ctx.regs.get(cpsr), true);
                note_target_code(out, "status_register");
            } else if (amount == 0 && (llvm::StringRef(shift) == "lsr" || llvm::StringRef(shift) == "asr")) {
                amount = 32;
            }
            set_value(out, static_cast<unsigned>(shifted), amount, "shift_amount", shift);
        }
        decode_field_values(ctx, out, bare, thumb);
    }

    // The index of the last immediate operand that is no predicate, -1 for none.
    int last_value_immediate(const Context& ctx)
    {
        int found = -1;
        for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
            const llvm::MCOperandInfo* info = ctx.operand_info(index);
            if (ctx.is_imm(index) && (info == nullptr || !info->isPredicate())) {
                found = static_cast<int>(index);
            }
        }
        return found;
    }

    // The immediates that are no predicate, in operand order.
    std::vector<unsigned> value_immediates(const Context& ctx)
    {
        std::vector<unsigned> found;
        for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
            const llvm::MCOperandInfo* info = ctx.operand_info(index);
            if (ctx.is_imm(index) && (info == nullptr || !info->isPredicate())) {
                found.push_back(index);
            }
        }
        return found;
    }

    // AdvSIMDExpandImm of the Arm ARM for the packed `op:cmode:imm8` operand of the NEON modified immediates, as the
    // assembler writes it: the element of 8, 16 or 32 bits, or the 64 bits of `vmov.i64`. A `cmode` of 0xf is the
    // single-precision value of VFPExpandImm, as its bit pattern.
    int64_t neon_modified_immediate(int64_t packed, bool& is_float)
    {
        const uint64_t imm8 = static_cast<uint64_t>(packed) & 0xff;
        const unsigned cmode = static_cast<unsigned>(packed >> 8) & 0xf;
        const bool op = ((packed >> 12) & 1) != 0;
        is_float = false;
        switch (cmode >> 1) {
        case 0:
            return static_cast<int64_t>(imm8);
        case 1:
            return static_cast<int64_t>(imm8 << 8);
        case 2:
            return static_cast<int64_t>(imm8 << 16);
        case 3:
            return static_cast<int64_t>(imm8 << 24);
        case 4:
            return static_cast<int64_t>(imm8);
        case 5:
            return static_cast<int64_t>(imm8 << 8);
        case 6:
            return (cmode & 1) == 0 ? static_cast<int64_t>((imm8 << 8) | 0xff)
                                    : static_cast<int64_t>((imm8 << 16) | 0xffff);
        default:
            break;
        }
        if ((cmode & 1) == 0) {
            if (!op) {
                return static_cast<int64_t>(imm8);
            }
            uint64_t bytes = 0;
            for (unsigned bit = 0; bit < 8; ++bit) {
                bytes |= ((imm8 >> bit) & 1) != 0 ? (0xffULL << (bit * 8)) : 0;
            }
            return static_cast<int64_t>(bytes);
        }
        is_float = true;
        return static_cast<int64_t>(vfp_expand_immediate(imm8, 8, 23));
    }

    // The immediate fields that LLVM keeps as plain or packed numbers: shifts of zero that mean 32, the scaled stack
    // offsets, saturation widths, bit fields, rotations, coprocessor fields, NEON modified immediates and the number of
    // fraction bits (Arm ARM, descriptions of the instructions).
    void decode_field_values(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        const std::vector<unsigned> immediates = value_immediates(ctx);
        const int last = last_value_immediate(ctx);

        // LSR #0 and ASR #0 of the 16-bit and the wide Thumb encodings stand for a shift by 32 (Arm ARM, ASR and LSR
        // (immediate), imm5 of zero).
        if (name_in(ctx.name, { "tASRri", "tLSRri", "t2ASRri", "t2LSRri" }) && last >= 0) {
            const bool asr = ctx.name.contains("ASR");
            const int64_t amount = ctx.imm(static_cast<unsigned>(last));
            set_value(out, static_cast<unsigned>(last), amount == 0 ? 32 : amount, "shift_amount", asr ? "asr" : "lsr");
        } else if (name_in(ctx.name, { "tLSLri", "t2LSLri", "t2RORri" }) && last >= 0) {
            set_value(out, static_cast<unsigned>(last), ctx.imm(static_cast<unsigned>(last)), "shift_amount",
                ctx.name.contains("LSL") ? "lsl" : "ror");
        }
        // `add r0, sp, #imm` and `add sp, #imm`, `sub sp, #imm` count words (Arm ARM, ADD (SP plus immediate), T1 and
        // T2, and SUB (SP minus immediate), T1).
        if (name_in(ctx.name, { "tADDrSPi", "tADDspi", "tSUBspi" }) && last >= 0) {
            set_value(out, static_cast<unsigned>(last), ctx.imm(static_cast<unsigned>(last)) * 4, "byte_offset");
        }
        // SSAT saturates to imm5 + 1 bits and USAT to imm5 bits (Arm ARM, SSAT and USAT). The optional shift of the
        // register has the kind in bit 5.
        const bool signed_saturate = name_in(bare, { "SSAT", "SSAT16" });
        if ((signed_saturate || name_in(bare, { "USAT", "USAT16" })) && immediates.size() >= 1) {
            set_value(out, immediates[0], ctx.imm(immediates[0]) + (signed_saturate ? 1 : 0), "saturate_width");
            if (immediates.size() >= 2 && !bare.ends_with("16")) {
                const int64_t packed = ctx.imm(immediates[1]);
                const bool asr = (packed & 32) != 0;
                int64_t amount = packed & 31;
                if (asr && amount == 0) {
                    amount = 32;
                }
                set_value(out, immediates[1], amount, "shift_amount", asr ? "asr" : "lsl");
            }
        }
        // BFC and BFI keep the inverted mask of the field in one operand, and SBFX and UBFX the lsb and the width
        // less one in two (Arm ARM, BFC, BFI, SBFX, UBFX).
        if (name_in(bare, { "BFC", "BFI" }) && last >= 0) {
            const uint32_t mask = static_cast<uint32_t>(ctx.imm(static_cast<unsigned>(last)));
            if (mask != UINT32_MAX) {
                const uint32_t inverted = ~mask;
                const unsigned lsb = static_cast<unsigned>(llvm::countr_zero(inverted));
                set_value(out, static_cast<unsigned>(last), lsb, "bitfield_lsb");
                out.operands[static_cast<unsigned>(last)].value_width = static_cast<unsigned>(llvm::popcount(inverted));
            }
        } else if (name_in(bare, { "SBFX", "UBFX" }) && immediates.size() >= 2) {
            const int64_t lsb = ctx.imm(immediates[0]);
            const int64_t width = ctx.imm(immediates[1]) + 1;
            set_value(out, immediates[0], lsb, "bitfield_lsb");
            out.operands[immediates[0]].value_width = width;
            set_value(out, immediates[1], width, "bitfield_width");
        }
        // PKHBT shifts the second register left and PKHTB right, a right shift by zero meaning 32 (Arm ARM, PKHBT,
        // PKHTB).
        if (name_in(bare, { "PKHBT", "PKHTB" }) && last >= 0) {
            const bool tb = bare == "PKHTB";
            int64_t amount = ctx.imm(static_cast<unsigned>(last));
            if (tb && amount == 0) {
                amount = 32;
            }
            set_value(out, static_cast<unsigned>(last), amount, "shift_amount", tb ? "asr" : "lsl");
        }
        // The extension instructions rotate the register by 0, 8, 16 or 24 bits before they extend (Arm ARM, SXTB,
        // SXTAB, UXTH and the others). The 16-bit Thumb forms have no rotation operand.
        if (!ctx.name.starts_with("tSXT") && !ctx.name.starts_with("tUXT") && bare.size() >= 4
            && (bare.starts_with("SXT") || bare.starts_with("UXT")) && last >= 0
            && (bare.ends_with("B") || bare.ends_with("H") || bare.ends_with("B16"))) {
            set_value(out, static_cast<unsigned>(last), ctx.imm(static_cast<unsigned>(last)) * 8, "rotation", "ror");
        }
        // Coprocessor instructions: the coprocessor number, the opcodes and the coprocessor registers (Arm ARM, MCR,
        // MRC, CDP, MCRR, MRRC).
        {
            const llvm::StringRef cp = bare.rtrim('2');
            const char* const* roles = nullptr;
            static const char* const MCR_ROLES[] = { "coprocessor", "coprocessor_opcode", "coprocessor_register",
                "coprocessor_register", "coprocessor_opcode" };
            static const char* const CDP_ROLES[] = { "coprocessor", "coprocessor_opcode", "coprocessor_register",
                "coprocessor_register", "coprocessor_register", "coprocessor_opcode" };
            static const char* const MCRR_ROLES[] = { "coprocessor", "coprocessor_opcode", "coprocessor_register" };
            size_t count = 0;
            if (name_in(cp, { "MCR", "MRC" })) {
                roles = MCR_ROLES;
                count = 5;
            } else if (cp == "CDP") {
                roles = CDP_ROLES;
                count = 6;
            } else if (name_in(cp, { "MCRR", "MRRC" })) {
                roles = MCRR_ROLES;
                count = 3;
            }
            for (size_t index = 0; roles != nullptr && index < count && index < immediates.size(); ++index) {
                set_value(out, immediates[index], ctx.imm(immediates[index]), roles[index]);
            }
        }
        // The NEON modified immediates pack `op:cmode:imm8`.
        if ((ctx.name.starts_with("VMOVv") || ctx.name.starts_with("VMVNv") || ctx.name.starts_with("VORRi")
                || ctx.name.starts_with("VBICi"))
            && last >= 0) {
            bool is_float = false;
            const int64_t value = neon_modified_immediate(ctx.imm(static_cast<unsigned>(last)), is_float);
            set_value(out, static_cast<unsigned>(last), value, is_float ? "float_bits" : "modified_immediate");
        }
        // `vmov.f32 s0, #1.5` has an 8-bit floating-point immediate (Arm ARM, VMOV (immediate), VFPExpandImm).
        if (name_in(ctx.name, { "FCONSTS", "FCONSTD", "FCONSTH" }) && last >= 0) {
            const uint64_t imm8 = static_cast<uint64_t>(ctx.imm(static_cast<unsigned>(last))) & 0xff;
            set_value(out, static_cast<unsigned>(last),
                static_cast<int64_t>(ctx.name == "FCONSTD" ? vfp_expand_immediate(imm8, 11, 52)
                        : ctx.name == "FCONSTH"            ? vfp_expand_immediate(imm8, 5, 10)
                                                           : vfp_expand_immediate(imm8, 8, 23)),
                "float_bits");
        }
        // The conversions between floating point and fixed point. NEON gives the number of fraction bits, the VFP forms
        // the field `size - fraction bits` (Arm ARM, VCVT (between floating-point and fixed-point)).
        if (last >= 0) {
            const llvm::StringRef name = ctx.name;
            if (name.starts_with("VCVTxs2f") || name.starts_with("VCVTxu2f") || name.starts_with("VCVTf2xs")
                || name.starts_with("VCVTf2xu") || name.starts_with("VCVTh2x") || name.starts_with("VCVTxs2h")
                || name.starts_with("VCVTxu2h")) {
                set_value(out, static_cast<unsigned>(last), ctx.imm(static_cast<unsigned>(last)), "fraction_bits");
            } else if ((name.starts_with("VSHTO") || name.starts_with("VSLTO") || name.starts_with("VUHTO")
                           || name.starts_with("VULTO"))
                || (name.size() > 5 && name.starts_with("VTO") && (name[3] == 'S' || name[3] == 'U')
                    && (name[4] == 'H' || name[4] == 'L'))) {
                const char size_letter = name.starts_with("VTO") ? name[4] : name[2];
                const int64_t size = size_letter == 'H' ? 16 : 32;
                set_value(
                    out, static_cast<unsigned>(last), size - ctx.imm(static_cast<unsigned>(last)), "fraction_bits");
            }
        }
        (void)thumb;
    }

    // `adr`, the table branches and the table lookups, which have no memory operand LLVM describes.
    void decode_special_forms(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        // `adr rd, #imm`: Thumb `tADR` counts words and `t2ADR` bytes, from Align(PC, 4) with PC the address plus 4
        // (Arm ARM, ADR). LLVM gives the first as a PC-relative operand and the second as a plain one, with no target.
        if ((ctx.name == "tADR" || ctx.name == "t2ADR") && ctx.inst.getNumOperands() >= 2 && ctx.is_imm(1)) {
            const int64_t offset = ctx.name == "tADR" ? ctx.imm(1) * 4 : sign_extend_32(ctx.imm(1));
            const uint64_t target = ((ctx.address + 4) & ~uint64_t { 3 }) + static_cast<uint64_t>(offset);
            out.operands[1].kind = OperandKind::PcRelative;
            out.operands[1].has_target = true;
            out.operands[1].target = target & 0xffffffffU;
            note_target_code(out, "pc_relative_target");
        }
        // `tbb [rn, rm]` and `tbh [rn, rm, lsl #1]` read a byte or halfword table entry at rn + rm or rn + 2 * rm and
        // branch forward by twice its value (Arm ARM, TBB, TBH).
        if ((ctx.name == "t2TBB" || ctx.name == "t2TBH") && ctx.is_reg(0) && ctx.is_reg(1)) {
            const bool halfwords = ctx.name == "t2TBH";
            MemoryAccess access;
            access.direction = AccessDirection::Read;
            access.base = ctx.regs.get(ctx.reg_id(0));
            access.index = ctx.regs.get(ctx.reg_id(1));
            access.scale = halfwords ? 2 : 1;
            access.index_extend = halfwords ? "lsl" : "";
            access.index_shift = halfwords ? 1 : 0;
            access.width_bytes = halfwords ? 2 : 1;
            access.width_source = "opcode";
            access.first_operand = 0;
            access.operand_count = 2;
            access.decomposed = true;
            // The PC reads as the address of the instruction plus 4; the entry's address also depends on the index.
            access.pc_relative = access.base.name == "PC" || access.base.name == "R15";
            set_operand_role(out, 0, "base", 0);
            set_operand_role(out, 1, "index", 0);
            out.memory.push_back(std::move(access));
            out.memory_incomplete = false;
        }
        // `subs pc, lr, #imm` has no register operands in LLVM's description. It is the exception return: PC is LR
        // minus the immediate and the CPSR is restored from the SPSR (Arm ARM, SUBS PC, LR and related instructions).
        if (ctx.name == "t2SUBS_PC_LR") {
            add_register(out.regs_read, ctx.regs.get(ctx.regs.find("LR")), true);
            add_register(out.regs_read, ctx.regs.get(ctx.regs.find("SPSR")), true);
            add_register(out.regs_written, ctx.regs.get(ctx.regs.find("PC")), true);
            add_register(out.regs_written, ctx.regs.get(ctx.regs.find("CPSR")), true);
            out.is_return = true;
            note_target_code(out, "status_register");
        }
        // The table lookups with three or four table registers name only the first of them.
        if (bare.starts_with("VTBL") || bare.starts_with("VTBX")) {
            const bool lookup = bare.starts_with("VTBL");
            const unsigned registers = bare.ends_with("1") ? 1
                : bare.ends_with("2")                      ? 2
                : bare.ends_with("3")                      ? 3
                : bare.ends_with("4")                      ? 4
                                                           : 0;
            const unsigned list = ctx.desc.getNumDefs() + (lookup ? 0 : 1);
            if (registers != 0) {
                expand_d_list(ctx, out, list, registers, false);
            }
        }
        (void)thumb;
    }

    // The base of the access is the program counter.
    void resolve_pc_relative(const Context& ctx, MemoryAccess& access, bool thumb)
    {
        if (access.base.name != "PC" && access.base.name != "R15") {
            return;
        }
        access.pc_relative = true;
        // The PC reads as the address of the instruction plus 8 in ARM state and plus 4 in Thumb state, and loads
        // use it with the low two bits cleared.
        const uint64_t pc = thumb ? ((ctx.address + 4) & ~uint64_t { 3 }) : ctx.address + 8;
        access.has_address = true;
        access.address = pc + static_cast<uint64_t>(access.displacement);
    }
} // namespace

namespace {
    bool is_pc(const RegisterRef& reg) { return reg.name == "PC" || reg.name == "R15"; }

    // The number of a core register, or -1 for any other register.
    int core_register_number(const RegisterRef& reg)
    {
        if (reg.name == "SP") {
            return 13;
        }
        if (reg.name == "LR") {
            return 14;
        }
        if (reg.name == "PC") {
            return 15;
        }
        if (reg.name.size() >= 2 && reg.name[0] == 'R') {
            int number = 0;
            for (size_t index = 1; index < reg.name.size(); ++index) {
                if (reg.name[index] < '0' || reg.name[index] > '9') {
                    return -1;
                }
                number = number * 10 + (reg.name[index] - '0');
            }
            return number;
        }
        return -1;
    }

    void mark_unpredictable(StructuredInstruction& out)
    {
        out.unpredictable = true;
        note_target_code(out, "unpredictable");
    }

    // The encodings of the load and store instructions that the Arm ARM calls UNPREDICTABLE, by class. The literal
    // forms (a PC base without a base update) are defined for LDR, LDRB, LDRH, LDRD, LDC, VLDR, PLD and the other
    // loads that have a literal encoding, and so are not marked.
    // - LDM and STM with the PC as base register (n == 15), and T32 LDM with LR and PC both in the list (P == 1 && M ==
    //   1);
    // - the structure loads and stores VLD1 to VLD4 and VST1 to VST4 with the PC as base register (n == 15);
    // - LDC, STC, VLDM and VSTM with the PC as base and a base update (n == 15 && wback);
    // - LDREX and STREX with the PC as register or base (t == 15, n == 15);
    // - a register offset that is the PC (m == 15) in LDR, LDRB, STR, STRB, LDRH and the like;
    // - STREX, STLEX and the byte, halfword and doubleword forms with the status register the same as the data or the
    //   base register (d == t, d == n);
    // - a base update with the PC as base or with the base the same as a transferred register (wback && (n == 15 ||
    //   n == t));
    // - A32 LDRD and STRD with an odd first register (Rt<0> == 1) or the PC as second register (t2 == 15), and T32
    //   LDRD with the two registers the same (t == t2) or either of them the PC;
    // - BLX (register) with the PC (m == 15).
    void mark_unpredictable_memory_forms(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        const auto explicit_registers = [&](const std::vector<RegisterAccess>& list) {
            std::vector<RegisterRef> found;
            for (const RegisterAccess& entry : list) {
                if (!entry.implicit) {
                    found.push_back(entry.reg);
                }
            }
            return found;
        };
        const MemoryAccess* access = out.memory.empty() ? nullptr : &out.memory.front();
        const bool base_is_pc = access != nullptr && access->base.valid() && is_pc(access->base);
        const bool multiple = bare.starts_with("LDM") || bare.starts_with("sysLDM") || bare.starts_with("STM")
            || bare.starts_with("sysSTM");
        const bool structure = bare.size() > 3 && (bare.starts_with("VLD") || bare.starts_with("VST")) && bare[3] >= '1'
            && bare[3] <= '4';
        const bool neon_load = bare.starts_with("VLD") && structure;
        const bool exclusive_load = bare.starts_with("LDREX") || bare.starts_with("LDAEX");
        const bool exclusive_store = bare.starts_with("STREX") || bare.starts_with("STLEX");
        const bool coprocessor_or_vfp_multiple = bare.starts_with("LDC") || bare.starts_with("STC")
            || bare.starts_with("VLDM") || bare.starts_with("VSTM");

        if ((multiple || structure || exclusive_load || exclusive_store) && base_is_pc) {
            mark_unpredictable(out);
        }
        if (coprocessor_or_vfp_multiple && base_is_pc && access->writeback != Writeback::None) {
            mark_unpredictable(out);
        }
        if (neon_load && base_is_pc && access->writeback != Writeback::None) {
            // The access is kept but not described as complete.
            for (MemoryAccess& each : out.memory) {
                each.decomposed = false;
            }
        }
        if (ctx.name.starts_with("t2LDM") || ctx.name.starts_with("t2sysLDM")) {
            bool has_lr = false;
            bool has_pc = false;
            for (const RegisterRef& reg : explicit_registers(out.regs_written)) {
                has_lr = has_lr || reg.name == "LR" || reg.name == "R14";
                has_pc = has_pc || is_pc(reg);
            }
            if (has_lr && has_pc) {
                mark_unpredictable(out);
            }
        }
        if (exclusive_load) {
            for (const RegisterRef& reg : explicit_registers(out.regs_written)) {
                if (is_pc(reg)) {
                    mark_unpredictable(out);
                }
            }
        }
        if (exclusive_store && ctx.is_reg(0)) {
            // The status register is the first operand; the data register follows, then the base register.
            const unsigned status = ctx.reg_id(0);
            for (unsigned index = 1; index < ctx.inst.getNumOperands(); ++index) {
                const llvm::MCOperandInfo* info = ctx.operand_info(index);
                if (ctx.is_reg(index) && (info == nullptr || !info->isPredicate()) && ctx.reg_id(index) == status
                    && status != 0) {
                    mark_unpredictable(out);
                    break;
                }
            }
            if (is_pc(ctx.regs.get(status))) {
                mark_unpredictable(out);
            }
        }
        if (access != nullptr && access->index.valid() && is_pc(access->index)
            && (bare.starts_with("LDR") || bare.starts_with("STR"))) {
            mark_unpredictable(out);
        }
        if (access != nullptr && access->writeback != Writeback::None
            && (bare.starts_with("LDR") || bare.starts_with("STR")) && access->base.valid()) {
            const auto same = std::count_if(
                out.operands.begin(), out.operands.end(), [&](const StructuredOperand& operand) {
                    return operand.kind == OperandKind::Register && operand.role.empty() && operand.reg == access->base;
                });
            if (base_is_pc || same >= 2) {
                mark_unpredictable(out);
            }
        }
        // The pre-indexed and post-indexed A32 STRD list the updated base register before the two transfer registers.
        const unsigned skip = bare.starts_with("STRD") && (bare.ends_with("_PRE") || bare.ends_with("_POST")) ? 1 : 0;
        if ((bare.starts_with("LDRD") || bare.starts_with("STRD")) && access != nullptr && ctx.is_reg(skip)
            && ctx.is_reg(skip + 1)) {
            const RegisterRef& first = ctx.regs.get(ctx.reg_id(skip));
            const RegisterRef& second = ctx.regs.get(ctx.reg_id(skip + 1));
            if (thumb) {
                if (bare.starts_with("LDRD") && (first == second || is_pc(first) || is_pc(second))) {
                    mark_unpredictable(out);
                }
            } else if ((core_register_number(first) & 1) == 1 || is_pc(second)) {
                mark_unpredictable(out);
            }
        }
        // BLX (register) with the PC as the register: in Thumb the predicate operands come first.
        if (bare == "BLX" || bare == "BLXr" || bare == "tBLXr") {
            for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
                const llvm::MCOperandInfo* info = ctx.operand_info(index);
                if (ctx.is_reg(index) && (info == nullptr || !info->isPredicate()) && ctx.reg_id(index) != 0) {
                    if (is_pc(ctx.regs.get(ctx.reg_id(index)))) {
                        mark_unpredictable(out);
                    }
                    break;
                }
            }
        }
    }
} // namespace

namespace {
    void decode_arm_memory(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb);
}

void decode_arm(Context& ctx, StructuredInstruction& out)
{
    const llvm::StringRef name = ctx.name;
    // The VFP and NEON opcodes are shared by both states, so the opcode name alone does not tell Thumb code.
    const bool thumb = is_thumb_opcode(name) || ctx.triple.isThumb() || ctx.sti.checkFeatures("+thumb-mode");
    const llvm::StringRef bare = without_thumb_prefix(name);

    if (name_in(name, { "BKPT", "tBKPT", "UDF", "tUDF", "t2UDF", "t__brkdiv0" })) {
        out.is_trap = true;
        note_target_code(out, "flag:trap");
    }
    if (name_in(name, { "SVC", "tSVC" })) {
        // LLVM flags `svc` as a call, with no target. It enters the kernel and returns to the next instruction.
        out.is_syscall = true;
        out.is_call = false;
        note_target_code(out, "flag:syscall");
        note_target_code(out, "flag:call");
    }

    // Condition code: the predicate operand, which the disassembler fills from the IT state in Thumb code.
    for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
        const llvm::MCOperandInfo* info = ctx.operand_info(index);
        if (info != nullptr && info->isPredicate() && ctx.is_imm(index)) {
            const int64_t condition = ctx.imm(index);
            if (condition >= 0 && condition <= ALWAYS) {
                out.condition = CONDITIONS[condition];
                out.has_condition = condition != ALWAYS;
                if (out.has_condition) {
                    note_target_code(out, "condition");
                }
            }
            break;
        }
    }

    // IT blocks: the `it` instruction announces how many instructions follow, and each of them counts down.
    if (name == "t2IT" && ctx.inst.getNumOperands() >= 2) {
        const int64_t mask = ctx.imm(1) & 0xf;
        uint32_t position = 0;
        while (position < 4 && ((mask >> position) & 1) == 0) {
            ++position;
        }
        out.is_it = true;
        note_target_code(out, "it_block");
        ctx.state.it_length = position < 4 ? 4 - position : 0;
        ctx.state.it_remaining = ctx.state.it_length;
    } else if (ctx.state.it_remaining > 0) {
        out.it_length = ctx.state.it_length;
        out.it_position = ctx.state.it_length - ctx.state.it_remaining + 1;
        note_target_code(out, "it_block");
        --ctx.state.it_remaining;
    }

    decode_arm_memory(ctx, out, bare, thumb);
    // An instruction with an optional flag-setting definition (the `cc_out` operand of `adc.w`) writes the CPSR only
    // when that operand names it; with no register there the implicit CPSR definition of the opcode does not happen
    // (Arm ARM, ADC: the flags change only with the S suffix).
    for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
        const llvm::MCOperandInfo* info = ctx.operand_info(index);
        if (info != nullptr && info->isOptionalDef() && ctx.reg_id(index) == 0) {
            const unsigned status = ctx.regs.find("CPSR");
            if (status != 0) {
                remove_implicit_register(out.regs_written, status);
            }
        }
    }
    // `bl`, `blx` and `svc` read no stack pointer (Arm ARM, BL, BLX (immediate), BLX (register), SVC): LLVM adds the
    // use only to model the calling convention.
    if (ctx.desc.isCall() || bare.starts_with("SVC") || bare.starts_with("tSVC")) {
        remove_implicit_register(out.regs_read, ctx.regs.find("SP"));
    }
    // These instructions set the sticky Q flag of the APSR on saturation or overflow (Arm ARM, QADD, QDADD, QDSUB,
    // QSUB, SMLABB, SMLAD, SMLAWB, SMLSD, SMUAD, SSAT, SSAT16, USAT, USAT16).
    if (name_in(bare,
            { "QADD", "QSUB", "QDADD", "QDSUB", "SMLABB", "SMLABT", "SMLATB", "SMLATT", "SMLAWB", "SMLAWT", "SMLAD",
                "SMLADX", "SMLSD", "SMLSDX", "SMUAD", "SMUADX", "SSAT", "SSAT16", "USAT", "USAT16" })) {
        const unsigned status = ctx.regs.find("CPSR");
        if (status != 0) {
            add_register(out.regs_written, ctx.regs.get(status), true);
            note_target_code(out, "q_flag");
        }
    }
    mark_unpredictable_memory_forms(ctx, out, bare, thumb);
    decode_registers_and_values(ctx, out, bare, thumb);
    decode_special_forms(ctx, out, bare, thumb);

    // `mov pc, lr` decodes to MOVPCLR, whose only operands are the predicate.
    if (bare == "MOVPCLR") {
        add_register(out.regs_read, ctx.regs.get(ctx.regs.find("LR")), false);
        add_register(out.regs_written, ctx.regs.get(ctx.regs.find("PC")), false);
        note_target_code(out, "mov_pc_lr");
    }
    // ARM-state `blx #imm` links like `bl` (Arm ARM, BLX (immediate)), but LLVM's BLXi lists no LR definition.
    if (name == "BLXi") {
        add_register(out.regs_written, ctx.regs.get(ctx.regs.find("LR")), true);
        note_target_code(out, "link_register");
    }

    // `bx lr` in ARM state decodes to BX_RET, whose printer writes the `lr` that no operand carries.
    if (bare == "BX_RET") {
        add_register(out.regs_read, ctx.regs.get(ctx.regs.find("LR")), false);
        note_target_code(out, "bx_lr");
    }

    // MCInstrAnalysis marks `bx lr` in ARM state only. The Thumb form, `pop {..., pc}`, `ldr pc, [sp], #4` and
    // `mov pc, lr` return too. They are recognised by what they write and where they read from.
    if (!out.is_return) {
        bool writes_pc = false;
        for (const RegisterAccess& written : out.regs_written) {
            writes_pc = writes_pc || (!written.implicit && (written.reg.name == "PC" || written.reg.name == "R15"));
        }
        bool reads_lr = false;
        for (const RegisterAccess& read : out.regs_read) {
            reads_lr = reads_lr || (!read.implicit && read.reg.name == "LR");
        }
        bool reads_stack = false;
        for (const MemoryAccess& access : out.memory) {
            reads_stack = reads_stack || (access.direction == AccessDirection::Read && access.base.name == "SP");
        }
        const bool branch_to_lr = (bare == "BX" || bare == "BX_RET") && reads_lr;
        const bool moves_lr_to_pc = bare == "MOVr" && writes_pc && reads_lr;
        if (branch_to_lr || moves_lr_to_pc || (writes_pc && reads_stack)) {
            out.is_return = true;
            out.is_indirect_branch = false;
            note_target_code(out, "flag:return");
        }
    }
}

namespace {
    llvm::StringRef register_name(const Context& ctx, unsigned operand)
    {
        return ctx.is_reg(operand) ? llvm::StringRef(ctx.regs.info().getName(ctx.reg_id(operand))) : llvm::StringRef();
    }

    // `vld1`..`vld4` and `vst1`..`vst4`. The name gives the structure count, the register layout and, for the lane and
    // replicating forms, the element size; those give the width (Arm ARM, VLD1 to VLD4, VST1 to VST4). A multiple-
    // structure access moves one to four D registers whole, a lane or replicating one moves one element for each of
    // the registers in the structure. The three- and four-register `vld1` and `vst1` forms name only the first of
    // their registers in the MCInst.
    void decode_neon_structure(
        Context& ctx, StructuredInstruction& out, MemoryAccess& access, llvm::StringRef bare, unsigned base_operand)
    {
        const bool loads = bare.starts_with("VLD");
        const unsigned count = bare.size() > 3 ? static_cast<unsigned>(bare[3] - '0') : 0;
        if (count < 1 || count > 4) {
            return;
        }
        llvm::StringRef rest = bare.drop_front(4);
        const bool lane = rest.starts_with("LN");
        const bool replicate = rest.starts_with("DUP");
        uint32_t width = 0;
        unsigned d_registers = 0;
        if (lane || replicate) {
            rest = rest.drop_front(lane ? 2 : 3);
            // `d8`, `q16`, `d32`: the element size in bits follows the register kind.
            unsigned bits = 0;
            if (rest.size() > 1
                && !rest.drop_front(1).take_while([](char c) { return std::isdigit(c) != 0; }).getAsInteger(10, bits)) {
                width = count * (bits / 8);
            }
        } else if (!rest.empty()) {
            const char kind = rest[0];
            const llvm::StringRef after_size
                = rest.drop_front(1).drop_while([](char c) { return std::isdigit(c) != 0; });
            if (count == 1) {
                d_registers = kind == 'q' ? 2 : after_size.starts_with("T") ? 3 : after_size.starts_with("Q") ? 4 : 1;
            } else if (count == 2) {
                d_registers = kind == 'q' ? 4 : 2;
            } else {
                d_registers = count;
            }
            width = d_registers * 8;
        }
        if (width != 0) {
            access.width_bytes = width;
            access.width_source = (lane || replicate) ? "element" : "list";
        }
        // `vld1` of three or four registers and `vld2` of four name only the first D register.
        const bool first_only = !(lane || replicate) && !rest.empty()
            && ((count == 1 && d_registers > 2) || (count == 2 && rest[0] == 'q'));
        if (first_only) {
            for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
                if (index != base_operand && ctx.is_reg(index) && !ctx.is_memory_operand(index)
                    && register_name(ctx, index).starts_with("D")) {
                    expand_d_list(ctx, out, index, d_registers, loads);
                    break;
                }
            }
        }
        // A list that LLVM writes as a Q register (`vld2.8 {d0, d1}` is `q0`) also names its two D registers.
        for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
            const llvm::StringRef reg = register_name(ctx, index);
            unsigned number = 0;
            if (index == base_operand || !reg.starts_with("Q") || reg.drop_front(1).getAsInteger(10, number)) {
                continue;
            }
            for (unsigned half = 0; half < 2; ++half) {
                const unsigned d_register = ctx.regs.find("D" + std::to_string(number * 2 + half));
                if (d_register != 0) {
                    add_register(loads ? out.regs_written : out.regs_read, ctx.regs.get(d_register), false);
                }
            }
        }
        // Post-indexing: `wb_fixed` and `_UPD` with no register step the base by the size of the transfer, the
        // register forms by Rm.
        const llvm::StringRef name = ctx.name;
        const bool updates = name.contains("wb_") || name.ends_with("_UPD");
        if (updates) {
            access.writeback = Writeback::PostIndex;
            bool register_step = name.ends_with("wb_register");
            if (name.ends_with("_UPD")) {
                for (unsigned index = base_operand + 1; index < ctx.desc.getNumOperands(); ++index) {
                    if (ctx.is_reg(index) && ctx.reg_id(index) != 0 && out.operands[index].role.empty()
                        && !register_name(ctx, index).starts_with("D") && !register_name(ctx, index).starts_with("Q")) {
                        out.operands[index].role = "writeback_offset";
                        register_step = true;
                        break;
                    }
                }
            } else if (register_step) {
                for (unsigned index = base_operand + 1; index < ctx.inst.getNumOperands(); ++index) {
                    // The step register is any general register, `lr` included.
                    if (ctx.is_reg(index) && ctx.reg_id(index) != 0 && out.operands[index].role.empty()
                        && !register_name(ctx, index).starts_with("D") && !register_name(ctx, index).starts_with("Q")
                        && !register_name(ctx, index).starts_with("CPSR")) {
                        out.operands[index].role = "writeback_offset";
                        break;
                    }
                }
            }
            if (!register_step && width != 0) {
                set_writeback_offset(access, static_cast<int64_t>(width));
            }
        }
    }
} // namespace

namespace {
    // `ldc` and `stc` and their `l`, `2` and `2l` variants: coprocessor number, coprocessor register, base register and
    // a word offset. The coprocessor decides how many words move, so the width is that of the first word.
    bool decode_coprocessor_transfer(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        const bool loads = bare.starts_with("LDC");
        if (!loads && !bare.starts_with("STC")) {
            return false;
        }
        if (ctx.inst.getNumOperands() < 4 || !ctx.is_imm(0) || !ctx.is_imm(1) || !ctx.is_reg(2) || !ctx.is_imm(3)) {
            return false;
        }
        MemoryAccess access;
        access.direction = loads ? AccessDirection::Read : AccessDirection::Write;
        access.width_bytes = 4;
        access.width_source = "first_word";
        access.decomposed = true;
        access.first_operand = 2;
        access.operand_count = 2;
        access.base = ctx.regs.get(ctx.reg_id(2));
        const int64_t raw = ctx.imm(3);
        set_value(out, 0, ctx.imm(0), "coprocessor");
        set_value(out, 1, ctx.imm(1), "coprocessor_register");
        set_operand_role(out, 2, "base", 0);
        if (bare.ends_with("_PRE") || bare.ends_with("_OFFSET")) {
            // Addressing mode 5: bit 8 set subtracts, the low eight bits count words.
            const Packed packed = unpack_mode5(raw);
            access.displacement = (packed.subtract ? -1 : 1) * packed.amount * 4;
            set_operand_role(out, 3, "displacement", 0);
            if (bare.ends_with("_PRE")) {
                access.writeback = Writeback::PreIndex;
                set_writeback_offset(access, access.displacement);
            }
        } else if (bare.ends_with("_POST")) {
            // `postidx_imm8s4`: bit 8 set adds, the low eight bits count words. The access is at the base itself.
            set_writeback_offset(access, ((raw >> 8) & 1) != 0 ? (raw & 0xff) * 4 : -(raw & 0xff) * 4);
            access.writeback = Writeback::PostIndex;
            set_operand_role(out, 3, "writeback_offset", 0);
        } else {
            // The unindexed form `[rn], {option}`: the option is a coprocessor field and the address is the base.
            set_value(out, 3, raw, "coprocessor_option");
        }
        if (access.writeback != Writeback::None) {
            add_register(out.regs_written, access.base, false);
        }
        resolve_pc_relative(ctx, access, thumb);
        out.memory.push_back(std::move(access));
        return true;
    }
} // namespace

namespace {
    void decode_arm_memory(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        const llvm::StringRef name = ctx.name;
        // LLVM leaves the load flag off the Thumb-2 unprivileged loads (`ldrt`, `ldrbt`, `ldrht`, `ldrsht`,
        // `ldrsbt`), though they read memory like their stores do (Arm ARM, LDRT).
        if (name_in(name, { "t2LDRT", "t2LDRBT", "t2LDRHT", "t2LDRSHT", "t2LDRSBT" })) {
            out.may_load = true;
        }
        if (!out.may_load && !out.may_store) {
            return;
        }

        if (decode_block_transfer(ctx, out, bare) || decode_coprocessor_transfer(ctx, out, bare, thumb)) {
            return;
        }
        // Coprocessor register moves carry the load and store flags and touch no address.
        if (is_ordering_only(ctx) || bare.starts_with("MCR") || bare.starts_with("MRC")) {
            out.memory_incomplete = false;
            return;
        }

        const Stem* const found = std::find_if(std::begin(STEMS), std::end(STEMS),
            [&](const Stem& candidate) { return bare.starts_with(candidate.text); });
        const Stem* stem = found != std::end(STEMS) ? found : nullptr;
        MemoryAccess access;
        if (stem == nullptr) {
            const bool structure = bare.starts_with("VLD") || bare.starts_with("VST");
            // VLD1..VLD4 and VST1..VST4: the address register is the memory operand.
            const unsigned fixed = ctx.desc.getNumOperands();
            unsigned base_operand = fixed;
            for (unsigned index = 0; index < fixed; ++index) {
                if (ctx.is_memory_operand(index) && ctx.is_reg(index)) {
                    base_operand = index;
                    access.direction = direction_from_flags(ctx.desc);
                    access.base = ctx.regs.get(ctx.reg_id(index));
                    access.first_operand = static_cast<int32_t>(index);
                    access.operand_count = 1;
                    access.decomposed = structure;
                    set_operand_role(out, index, "base", 0);
                    break;
                }
            }
            if (base_operand == fixed) {
                // Instructions that carry the load or store flag in LLVM's tables and name no address, such as the
                // parallel additions (`sadd8`), `sel`, `vmsr` and `vmrs`.
                out.memory_incomplete = false;
                note_target_code(out, "no_address");
                return;
            }
            if (structure) {
                decode_neon_structure(ctx, out, access, bare, base_operand);
            }
            out.memory.push_back(std::move(access));
            return;
        }

        access.direction = stem->direction;
        access.width_bytes = stem->width;
        access.width_source = stem->width != 0 ? "opcode" : "";
        if (name.find("_PRE") != llvm::StringRef::npos) {
            access.writeback = Writeback::PreIndex;
        } else if (name.find("_POST") != llvm::StringRef::npos
            || name_in(name, { "LDRHTi", "LDRHTr", "LDRSHTi", "LDRSHTr", "LDRSBTi", "LDRSBTr", "STRHTi", "STRHTr" })) {
            // The unprivileged halfword and signed-byte forms are post-indexed only (Arm ARM, LDRHT), though their
            // opcode names do not say so.
            access.writeback = Writeback::PostIndex;
        }

        // The memory-typed operands form one run.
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
        if (length == 0) {
            out.memory.push_back(std::move(access));
            return;
        }

        const bool reg0 = ctx.is_reg(start);
        const bool reg1 = length > 1 && ctx.is_reg(start + 1);
        const bool imm_last = ctx.is_imm(start + length - 1);
        const bool vfp = stem->text[0] == 'V';
        const bool mode3 = bare.starts_with("LDRH") || bare.starts_with("LDRSH") || bare.starts_with("LDRSB")
            || bare.starts_with("LDRD") || bare.starts_with("STRH") || bare.starts_with("STRD");
        access.first_operand = static_cast<int32_t>(start);
        access.operand_count = static_cast<int32_t>(length);
        access.decomposed = true;
        const int memory_index = 0;

        if (length == 1 && !reg0 && imm_last) {
            // `ldr rN, [pc, #imm]`: only the offset is an operand.
            access.base = ctx.regs.get(ctx.regs.find("PC"));
            access.displacement = offset_immediate(ctx.imm(start));
            set_operand_role(out, start, "displacement", memory_index);
        } else if (length == 1 && reg0) {
            access.base = ctx.regs.get(ctx.reg_id(start));
            set_operand_role(out, start, "base", memory_index);
        } else if (length == 2 && reg0 && reg1) {
            // tLDRr and tSTRr: base and index register
            access.base = ctx.regs.get(ctx.reg_id(start));
            access.index = ctx.regs.get(ctx.reg_id(start + 1));
            set_operand_role(out, start, "base", memory_index);
            set_operand_role(out, start + 1, "index", memory_index);
        } else if (length == 2 && reg0 && imm_last) {
            access.base = ctx.regs.get(ctx.reg_id(start));
            const int64_t raw = ctx.imm(start + 1);
            int64_t displacement = offset_immediate(raw);
            if (vfp) {
                const Packed packed = unpack_mode5(raw);
                displacement = (packed.subtract ? -1 : 1) * packed.amount * (stem->width == 2 ? 2 : 4);
            } else if (name == "tLDRi" || name == "tSTRi" || name == "tLDRspi" || name == "tSTRspi") {
                displacement = raw * 4;
            } else if (name == "tLDRHi" || name == "tSTRHi") {
                displacement = raw * 2;
            } else if (name.starts_with("t2LDREX") || name.starts_with("t2STREX") || name.starts_with("t2LDAEX")) {
                displacement = raw * 4;
            } else if (name_in(name, { "LDRHTi", "LDRSHTi", "LDRSBTi", "STRHTi" })) {
                // `postidx_imm8`: bit 8 set adds the eight-bit immediate (Arm ARM, LDRHT, encoding A2).
                displacement = (((raw >> 8) & 1) != 0 ? 1 : -1) * (raw & 0xff);
            }
            access.displacement = displacement;
            set_operand_role(out, start, "base", memory_index);
            set_operand_role(out, start + 1, "displacement", memory_index);
        } else if (length == 3 && reg0 && reg1 && imm_last) {
            access.base = ctx.regs.get(ctx.reg_id(start));
            const int64_t raw = ctx.imm(start + 2);
            const unsigned offset_reg = ctx.reg_id(start + 1);
            set_operand_role(out, start, "base", memory_index);
            if (name.starts_with("t2")) {
                // t2LDRs: [Rn, Rm, lsl #n]
                access.index = ctx.regs.get(offset_reg);
                access.index_extend = "lsl";
                access.index_shift = static_cast<uint32_t>(raw & 3);
                access.scale = int64_t { 1 } << access.index_shift;
                set_operand_role(out, start + 1, "index", memory_index);
                set_operand_role(out, start + 2, "shift", memory_index);
            } else if (mode3) {
                Packed packed = unpack_mode3(raw);
                // The unprivileged halfword and signed-byte forms use the post-index operands of the Thumb and
                // addressing-mode-3 encodings instead: bit 8 set adds the immediate, and the register form has a
                // separate add flag of 1 or 0.
                if (name.ends_with("Ti")) {
                    packed.subtract = ((raw >> 8) & 1) == 0;
                } else if (name.ends_with("Tr")) {
                    packed.subtract = raw == 0;
                }
                if (offset_reg != 0) {
                    access.index = ctx.regs.get(offset_reg);
                    access.index_subtract = packed.subtract;
                    access.scale = packed.subtract ? -1 : 1;
                    set_operand_role(out, start + 1, "index", memory_index);
                } else {
                    access.displacement = (packed.subtract ? -1 : 1) * packed.amount;
                    set_operand_role(out, start + 2, "displacement", memory_index);
                }
            } else {
                const Packed packed = unpack_mode2(raw);
                if (offset_reg != 0) {
                    access.index = ctx.regs.get(offset_reg);
                    access.index_subtract = packed.subtract;
                    access.scale = packed.subtract ? -1 : 1;
                    access.index_extend = shift_name((raw >> 13) & 7);
                    access.index_shift = static_cast<uint32_t>(packed.amount);
                    // A shift field of zero means a shift by 32 for `lsr` and `asr`, and the rotate through the carry
                    // flag by one place (`rrx`) is coded as `ror #0` (Arm ARM, DecodeImmShift).
                    if (access.index_shift == 0 && (access.index_extend == "lsr" || access.index_extend == "asr")) {
                        access.index_shift = 32;
                    } else if (access.index_extend == "rrx") {
                        access.index_shift = 1;
                        add_register(out.regs_read, ctx.regs.get(ctx.regs.find("CPSR")), true);
                    }
                    set_value(out, start + 2, access.index_shift, "shift_amount", access.index_extend.c_str());
                    if (access.index_shift != 0 && access.scale > 0 && access.index_extend == "lsl") {
                        access.scale = int64_t { 1 } << access.index_shift;
                    }
                    set_operand_role(out, start + 1, "index", memory_index);
                    set_operand_role(out, start + 2, "shift", memory_index);
                } else {
                    access.displacement = (packed.subtract ? -1 : 1) * packed.amount;
                    set_operand_role(out, start + 2, "displacement", memory_index);
                }
            }
        } else {
            access.decomposed = false;
        }

        // A post-indexed access reaches the base itself, and the offset is the update that follows. A register
        // offset is then no index of the access and stays on as the operand of the update.
        if (access.writeback == Writeback::PreIndex && !access.index.valid() && access.decomposed
            && !access.has_writeback_offset) {
            set_writeback_offset(access, access.displacement);
        }
        if (access.writeback == Writeback::PostIndex) {
            if (!access.index.valid() && access.decomposed) {
                set_writeback_offset(access, access.displacement);
            }
            access.displacement = 0;
            if (access.index.valid()) {
                for (unsigned operand = start; operand < start + length; ++operand) {
                    if (out.operands[operand].role == "index") {
                        out.operands[operand].role = "writeback_offset";
                    }
                }
                access.index = RegisterRef {};
                access.scale = 1;
                access.index_extend.clear();
                access.index_shift = 0;
            }
        }
        if (access.decomposed && !access.index.valid()) {
            resolve_pc_relative(ctx, access, thumb);
        }
        out.memory.push_back(std::move(access));
    }
} // namespace

} // namespace nyxstone::structured
