// x86 and x86-64 memory accesses.
//
// LLVM marks the five operands of an x86 address (base, scale, index, displacement, segment) with the operand type
// `OPERAND_MEMORY`, so the layout needs no per-opcode table. The access size is not in LLVM's descriptors. It is
// the size keyword that the Intel-syntax printer writes in front of the address (`dword ptr [...]`), which this file
// reads from the printed instruction. Stack and string instructions have no address operand, so their accesses are
// derived from the opcode name.

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

namespace nyxstone::structured {

namespace {
    constexpr unsigned ADDRESS_OPERANDS = 5;

    // The width that the printer's size keyword names, 0 for none or an opaque one.
    uint32_t width_from_printed_text(llvm::StringRef text)
    {
        const size_t ptr = text.find(" ptr ");
        if (ptr == llvm::StringRef::npos) {
            return 0;
        }
        const llvm::StringRef before = text.substr(0, ptr);
        const size_t space = before.find_last_of(" \t");
        const llvm::StringRef keyword = space == llvm::StringRef::npos ? before : before.substr(space + 1);
        if (keyword == "byte") {
            return 1;
        }
        if (keyword == "word") {
            return 2;
        }
        if (keyword == "dword") {
            return 4;
        }
        if (keyword == "qword") {
            return 8;
        }
        if (keyword == "fword") {
            return 6;
        }
        if (keyword == "tbyte") {
            return 10;
        }
        if (keyword == "xmmword") {
            return 16;
        }
        if (keyword == "ymmword") {
            return 32;
        }
        if (keyword == "zmmword") {
            return 64;
        }
        return 0;
    }

    // The first of 16, 32 and 64 in an opcode name gives the operand size of stack instructions (`PUSH64r`).
    uint32_t operand_size_from_name(llvm::StringRef name, uint32_t fallback)
    {
        size_t best = llvm::StringRef::npos;
        uint32_t bytes = fallback;
        const struct {
            const char* digits;
            uint32_t bytes;
        } sizes[] = { { "16", 2 }, { "32", 4 }, { "64", 8 } };
        for (const auto& size : sizes) {
            const size_t position = name.find(size.digits);
            if (position != llvm::StringRef::npos && (best == llvm::StringRef::npos || position < best)) {
                best = position;
                bytes = size.bytes;
            }
        }
        return bytes;
    }

    bool starts_with_any(llvm::StringRef name, std::initializer_list<const char*> prefixes)
    {
        for (const char* prefix : prefixes) {
            if (name.starts_with(prefix)) {
                return true;
            }
        }
        return false;
    }

    // `MOVSB`, `STOSQ`: the stem and the width of a string instruction, or an empty stem.
    llvm::StringRef string_instruction(llvm::StringRef name, uint32_t& width)
    {
        static const char* const STEMS[] = { "MOVS", "CMPS", "LODS", "STOS", "SCAS", "INS", "OUTS" };
        for (const char* stem : STEMS) {
            const llvm::StringRef prefix(stem);
            if (name.size() == prefix.size() + 1 && name.starts_with(prefix)) {
                switch (name.back()) {
                case 'B':
                    width = 1;
                    return prefix;
                case 'W':
                    width = 2;
                    return prefix;
                case 'L':
                    width = 4;
                    return prefix;
                case 'Q':
                    width = 8;
                    return prefix;
                default:
                    break;
                }
            }
        }
        return {};
    }

    unsigned operand_register_ending(Context& ctx, llvm::StringRef suffix)
    {
        for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
            const unsigned reg = ctx.reg_id(index);
            if (reg != 0 && llvm::StringRef(ctx.regs.info().getName(reg)).ends_with(suffix)) {
                return reg;
            }
        }
        return 0;
    }

    MemoryAccess implicit_access(Context& ctx, AccessDirection direction, unsigned base, int64_t displacement,
        uint32_t width)
    {
        MemoryAccess access;
        access.direction = direction;
        access.base = ctx.regs.get(base);
        access.displacement = displacement;
        access.width_bytes = width;
        access.width_source = width != 0 ? "opcode" : "";
        access.implicit = true;
        access.decomposed = true;
        return access;
    }

    unsigned stack_pointer(Context& ctx)
    {
        return ctx.regs.find(ctx.triple.getArch() == llvm::Triple::x86_64 ? "RSP" : "ESP");
    }
} // namespace

void decode_x86(Context& ctx, StructuredInstruction& out)
{
    const llvm::StringRef name = ctx.name;
    const AccessDirection flag_direction = direction_from_flags(ctx.desc);
    const unsigned pointer_size = ctx.triple.getArch() == llvm::Triple::x86_64 ? 8 : 4;
    bool handled = false;

    // LLVM flags only the `ud` family as traps.
    if (name_in(name, { "INT3", "INTO", "INT1", "HLT", "UD0", "UD1", "UD2" }) || name.starts_with("UD1")
        || name.starts_with("UD0")) {
        if (!ctx.desc.isTrap()) {
            note_target_code(out, "flag:trap");
        }
        out.is_trap = true;
    }
    if (name_in(name, { "SYSCALL", "SYSENTER" }) || (name == "INT" && ctx.is_imm(0) && ctx.imm(0) == 0x80)) {
        out.is_syscall = true;
        note_target_code(out, "flag:syscall");
    }

    // Explicit addresses: runs of five memory-typed operands. LEA is the exception: it computes an address and its
    // operand has no memory type, so the five operands after the destination are taken as the address.
    const unsigned operand_count = static_cast<unsigned>(ctx.desc.operands().size());
    const bool is_lea = name.starts_with("LEA") && operand_count == 1 + ADDRESS_OPERANDS;
    for (unsigned index = 0; index < operand_count;) {
        if (!ctx.is_memory_operand(index) && !(is_lea && index == 1)) {
            ++index;
            continue;
        }
        unsigned run = 0;
        if (is_lea) {
            run = ADDRESS_OPERANDS;
        } else {
            while (index + run < operand_count && ctx.is_memory_operand(index + run)) {
                ++run;
            }
        }
        if (run >= ADDRESS_OPERANDS) {
            MemoryAccess access;
            access.direction = flag_direction;
            // These read or write the explicit operand, and the stack through the implicit one below.
            if (starts_with_any(name, { "PUSH", "CALL", "JMP", "LJMP", "LCALL" })) {
                access.direction = AccessDirection::Read;
            } else if (name.starts_with("POP")) {
                access.direction = AccessDirection::Write;
            }
            access.base = ctx.regs.get(ctx.reg_id(index));
            access.scale = ctx.imm(index + 1);
            access.index = ctx.regs.get(ctx.reg_id(index + 2));
            if (access.index.is_zero) {
                // `eiz` and `riz` stand for an absent index register.
                access.index = RegisterRef {};
            }
            access.displacement = ctx.imm(index + 3);
            access.segment = ctx.regs.get(ctx.reg_id(index + 4));
            access.first_operand = static_cast<int32_t>(index);
            access.operand_count = ADDRESS_OPERANDS;
            access.decomposed = true;
            if (access.direction != AccessDirection::None) {
                access.width_bytes = width_from_printed_text(ctx.text);
                access.width_source = access.width_bytes != 0 ? "printer" : "";
            }
            if (access.base.name == "RIP" || access.base.name == "EIP") {
                access.pc_relative = true;
                if (ctx.analysis != nullptr) {
                    const auto resolved
                        = ctx.analysis->evaluateMemoryOperandAddress(ctx.inst, &ctx.sti, ctx.address, ctx.size);
                    if (resolved) {
                        access.has_address = true;
                        access.address = *resolved;
                    }
                }
            } else if (!access.base.valid() && !access.index.valid() && !access.segment.valid()) {
                access.has_address = true;
                access.address = static_cast<uint64_t>(access.displacement);
            }
            const int memory_index = static_cast<int>(out.memory.size());
            set_operand_role(out, index, "base", memory_index);
            set_operand_role(out, index + 1, "scale", memory_index);
            set_operand_role(out, index + 2, "index", memory_index);
            set_operand_role(out, index + 3, "displacement", memory_index);
            set_operand_role(out, index + 4, "segment", memory_index);
            out.memory.push_back(std::move(access));
            handled = true;
        }
        index += run;
    }

    // String instructions: both pointers are implicit operands.
    uint32_t string_width = 0;
    const llvm::StringRef stem = string_instruction(name, string_width);
    if (!stem.empty()) {
        const unsigned source = operand_register_ending(ctx, "SI");
        const unsigned destination = operand_register_ending(ctx, "DI");
        const bool reads_source = stem == "MOVS" || stem == "CMPS" || stem == "LODS" || stem == "OUTS";
        const bool writes_destination = stem == "MOVS" || stem == "STOS" || stem == "INS";
        const bool reads_destination = stem == "CMPS" || stem == "SCAS";
        if (reads_source) {
            out.memory.push_back(implicit_access(ctx, AccessDirection::Read, source, 0, string_width));
        }
        if (writes_destination) {
            out.memory.push_back(implicit_access(ctx, AccessDirection::Write, destination, 0, string_width));
        }
        if (reads_destination) {
            out.memory.push_back(implicit_access(ctx, AccessDirection::Read, destination, 0, string_width));
        }
        handled = true;
    }

    // Stack instructions: the access goes through the stack pointer.
    const bool pushes = starts_with_any(name, { "PUSH", "CALL", "LCALL" }) && !name.starts_with("PUSHA");
    const bool pops = (name.starts_with("POP") && !name.starts_with("POPA") && !name.starts_with("POPCNT"))
        || name.starts_with("RET")
        || name.starts_with("LRET") || name.starts_with("IRET");
    if (pushes || pops) {
        uint32_t width = operand_size_from_name(name, pointer_size);
        if (name.starts_with("LCALL") || name.starts_with("LRET") || name.starts_with("IRET")) {
            width *= 2; // the far forms move an offset and a selector
        }
        const unsigned sp = stack_pointer(ctx);
        // LLVM's tables give `call` a use of the stack pointer and `ret` none, and neither a definition. Both change it.
        const RegisterRef& sp_ref = ctx.regs.get(sp);
        bool sp_read = false;
        bool sp_written = false;
        for (const RegisterAccess& access : out.regs_read) {
            sp_read = sp_read || access.reg == sp_ref;
        }
        for (const RegisterAccess& access : out.regs_written) {
            sp_written = sp_written || access.reg == sp_ref;
        }
        if (!sp_read) {
            out.regs_read.push_back(RegisterAccess { sp_ref, true, false });
            note_target_code(out, "stack_pointer");
        }
        if (!sp_written) {
            out.regs_written.push_back(RegisterAccess { sp_ref, true, false });
            note_target_code(out, "stack_pointer");
        }
        out.memory.push_back(pushes ? implicit_access(ctx, AccessDirection::Write, sp, -static_cast<int64_t>(width), width)
                                    : implicit_access(ctx, AccessDirection::Read, sp, 0, width));
        handled = true;
    } else if (name == "LEAVE" || name == "LEAVE64") {
        const unsigned frame = ctx.regs.find(pointer_size == 8 ? "RBP" : "EBP");
        out.memory.push_back(implicit_access(ctx, AccessDirection::Read, frame, 0, pointer_size));
        handled = true;
    }

    // Fences and system instructions are flagged as loads and stores to keep them in order, and touch no address.
    if (!handled && is_ordering_only(ctx)) {
        out.memory_incomplete = false;
    }
}

} // namespace nyxstone::structured
