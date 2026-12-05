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
                add_register(out.regs_written, ctx.regs.get(base), false);
            }
        }
        out.memory.push_back(std::move(access));
        return true;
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
    void decode_arm_memory(Context& ctx, StructuredInstruction& out, llvm::StringRef bare, bool thumb)
    {
        const llvm::StringRef name = ctx.name;
        if (!out.may_load && !out.may_store) {
            return;
        }

        if (decode_block_transfer(ctx, out, bare)) {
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
            // VLD1..VLD4, VST1..VST4 and coprocessor transfers: address register known, size left open.
            const unsigned fixed = ctx.desc.getNumOperands();
            for (unsigned index = 0; index < fixed; ++index) {
                if (ctx.is_memory_operand(index) && ctx.is_reg(index)) {
                    access.direction = direction_from_flags(ctx.desc);
                    access.base = ctx.regs.get(ctx.reg_id(index));
                    access.first_operand = static_cast<int32_t>(index);
                    access.operand_count = 1;
                    access.decomposed = bare.starts_with("VLD") || bare.starts_with("VST");
                    access.writeback
                        = ctx.name.find("wb") != llvm::StringRef::npos ? Writeback::PostIndex : Writeback::None;
                    set_operand_role(out, index, "base", 0);
                    break;
                }
            }
            // VLD1 and VST1 without a lane move whole vector registers, so the register's size is the access size. The
            // other structure forms de-interleave, and the opcode name does not give the element count: their size
            // stays open.
            if ((bare.starts_with("VLD1") || bare.starts_with("VST1")) && bare.find("LN") == llvm::StringRef::npos
                && bare.find("DUP") == llvm::StringRef::npos) {
                for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
                    if (!ctx.is_reg(index) || ctx.is_memory_operand(index)) {
                        continue;
                    }
                    const RegisterRef& vector = ctx.regs.get(ctx.reg_id(index));
                    if (vector.valid() && vector.width_bits >= 64 && (vector.name[0] == 'D' || vector.name[0] == 'Q')) {
                        access.width_bytes = vector.width_bits / 8;
                        access.width_source = "operand";
                        break;
                    }
                }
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
                const Packed packed = unpack_mode3(raw);
                if (offset_reg != 0) {
                    access.index = ctx.regs.get(offset_reg);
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
                    access.scale = packed.subtract ? -1 : 1;
                    access.index_extend = shift_name((raw >> 13) & 7);
                    access.index_shift = static_cast<uint32_t>(packed.amount);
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
        if (access.writeback == Writeback::PostIndex) {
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
