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

#include <algorithm>
#include <iterator>
#include <string>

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
        return std::any_of(
            prefixes.begin(), prefixes.end(), [&](const char* prefix) { return name.starts_with(prefix); });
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

    MemoryAccess implicit_access(
        Context& ctx, AccessDirection direction, unsigned base, int64_t displacement, uint32_t width)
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

    // `MOV32ao32` (`mov eax, [moffs]`) and `MOV32o32a` (`mov [moffs], eax`): the accumulator and an absolute offset,
    // which LLVM gives as two memory-typed operands, the offset and the segment. Returns false for any other opcode.
    bool parse_moffs(llvm::StringRef name, bool& loads, uint32_t& width, uint32_t& address_bits)
    {
        if (!name.consume_front("MOV")) {
            return false;
        }
        unsigned data_bits = 0;
        if (name.consumeInteger(10, data_bits)
            || (data_bits != 8 && data_bits != 16 && data_bits != 32 && data_bits != 64)) {
            return false;
        }
        loads = name.consume_front("ao");
        if (!loads && !name.consume_front("o")) {
            return false;
        }
        unsigned offset_bits = 0;
        if (name.consumeInteger(10, offset_bits) || (offset_bits != 16 && offset_bits != 32 && offset_bits != 64)) {
            return false;
        }
        if (!loads && !name.consume_front("a")) {
            return false;
        }
        if (!name.empty()) {
            return false;
        }
        width = data_bits / 8;
        address_bits = offset_bits;
        return true;
    }

    // The width of an address in bits: the mode's, or the other one that the address-size prefix (0x67) selects. A REX
    // prefix does not change it, and one that is followed by a legacy prefix is ignored (Intel SDM Vol. 2, 2.2.1).
    unsigned address_bits(const Context& ctx, const StructuredInstruction& out)
    {
        unsigned mode = 32;
        if (ctx.triple.getArch() == llvm::Triple::x86_64) {
            mode = 64;
        } else if (ctx.triple.getEnvironment() == llvm::Triple::CODE16 || ctx.sti.checkFeatures("+16bit-mode")) {
            mode = 16;
        }
        bool prefix = false;
        for (const uint8_t byte : out.bytes) {
            const bool rex = mode == 64 && byte >= 0x40 && byte <= 0x4F;
            const bool legacy = rex || byte == 0xF0 || byte == 0xF2 || byte == 0xF3 || byte == 0x2E || byte == 0x36
                || byte == 0x3E || byte == 0x26 || byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67;
            if (!legacy) {
                break;
            }
            prefix = prefix || byte == 0x67;
        }
        if (!prefix) {
            return mode;
        }
        return mode == 32 ? 16 : 32;
    }

    // Whether the operand size is 16 bits outside 64-bit mode: in 16-bit mode without an operand-size prefix (0x66), in
    // 32-bit mode with one (Intel SDM Vol. 1, 3.3.1).
    bool operand_size_is_16(const Context& ctx, const StructuredInstruction& out, bool include_64_bit_mode = false)
    {
        if (ctx.triple.getArch() == llvm::Triple::x86_64 && !include_64_bit_mode) {
            return false;
        }
        const bool mode16 = ctx.triple.getEnvironment() == llvm::Triple::CODE16 || ctx.sti.checkFeatures("+16bit-mode");
        const bool mode64 = ctx.triple.getArch() == llvm::Triple::x86_64;
        bool prefix = false;
        // REX.W, or REX2.W (bit 3 of the byte after 0xD5), selects a 64-bit operand size and overrides 0x66, but only
        // when it is the last prefix: a REX prefix followed by a legacy prefix is ignored (Intel SDM Vol. 2, 2.2.1.2).
        bool wide = false;
        for (size_t index = 0; index < out.bytes.size(); ++index) {
            const uint8_t byte = out.bytes[index];
            if (mode64 && byte >= 0x40 && byte <= 0x4F) {
                wide = (byte & 0x08) != 0;
                continue;
            }
            if (mode64 && byte == 0xD5 && index + 1 < out.bytes.size()) {
                wide = (out.bytes[index + 1] & 0x08) != 0;
                break;
            }
            const bool legacy = byte == 0xF0 || byte == 0xF2 || byte == 0xF3 || byte == 0x2E || byte == 0x36
                || byte == 0x3E || byte == 0x26 || byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67;
            if (!legacy) {
                break;
            }
            wide = false;
            prefix = prefix || byte == 0x66;
        }
        if (wide) {
            return false;
        }
        return mode16 != prefix;
    }

    uint64_t truncate_address(uint64_t address, unsigned bits)
    {
        return bits >= 64 ? address : address & ((uint64_t { 1 } << bits) - 1);
    }

    // The segment register that a segment-override prefix names, 0 when the instruction has none.
    unsigned segment_override(Context& ctx, const StructuredInstruction& out)
    {
        unsigned segment = 0;
        for (const uint8_t byte : out.bytes) {
            switch (byte) {
            case 0x2E:
                segment = ctx.regs.find("CS");
                break;
            case 0x36:
                segment = ctx.regs.find("SS");
                break;
            case 0x3E:
                segment = ctx.regs.find("DS");
                break;
            case 0x26:
                segment = ctx.regs.find("ES");
                break;
            case 0x64:
                segment = ctx.regs.find("FS");
                break;
            case 0x65:
                segment = ctx.regs.find("GS");
                break;
            case 0xF0:
            case 0xF2:
            case 0xF3:
            case 0x66:
            case 0x67:
                break;
            default:
                // A REX prefix that does not come right before the opcode is ignored, and the legacy prefixes
                // around it still apply (Intel SDM Vol. 2, 2.2.1, REX prefixes). Outside 64-bit mode 0x40 to 0x4F
                // are the opcodes of `inc` and `dec`.
                if (byte >= 0x40 && byte <= 0x4F && ctx.triple.getArch() == llvm::Triple::x86_64) {
                    break;
                }
                return segment;
            }
        }
        return segment;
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

    // The x87 arithmetic forms with one register operand (`fadd st, st(2)`) and the memory forms (`fadd dword ptr
    // [eax]`) read and write ST(0), which LLVM's tables leave out.
    if (starts_with_any(name, { "ADD_F", "SUB_F", "SUBR_F", "MUL_F", "DIV_F", "DIVR_F" })) {
        const RegisterRef& top = ctx.regs.get(ctx.regs.find("ST0"));
        add_register(out.regs_read, top, true);
        if (!name.ends_with("rST0") && !name.ends_with("PrST0")) {
            add_register(out.regs_written, top, true);
        } else if (ctx.is_reg(0)) {
            // `fadd st(i), st` and `faddp st(i), st` write ST(i) and read it too.
            add_register(out.regs_read, ctx.regs.get(ctx.reg_id(0)), false);
            add_register(out.regs_written, ctx.regs.get(ctx.reg_id(0)), false);
        }
        note_target_code(out, "x87_top");
    }

    // The x87 compares examine ST(0), and the two-operand-pop forms ST(1) as well (Intel SDM, FCOM, FUCOM, FTST,
    // FXAM). LLVM's tables list the operand register of `fcom st(i)` and leave the stack top out, and give `ftst`
    // and `fxam` no register at all. None of them writes a stack register: the result goes to the status word.
    if (starts_with_any(name, { "COM_F", "COMP_F", "UCOM_F", "FCOM", "FICOM", "TST_F", "XAM_F" })) {
        add_register(out.regs_read, ctx.regs.get(ctx.regs.find("ST0")), true);
        if (name_in(name, { "FCOMPP", "UCOM_FPPr" })) {
            add_register(out.regs_read, ctx.regs.get(ctx.regs.find("ST1")), true);
        }
        note_target_code(out, "x87_top");
    }

    // `fst st(i)` and `fstp st(i)` copy ST(0) to ST(i), and the second pops the stack (Intel SDM, FST, FSTP). LLVM's
    // tables list ST(i) as a source and leave ST(0) out. The pop is not reported, as for `faddp`.
    if (name_in(name, { "ST_Frr", "ST_FPrr" }) && ctx.is_reg(0)) {
        const RegisterRef& destination = ctx.regs.get(ctx.reg_id(0));
        const RegisterRef& top = ctx.regs.get(ctx.regs.find("ST0"));
        out.operands[0].is_def = true;
        out.operands[0].is_use = destination == top;
        if (!(destination == top)) {
            out.regs_read.erase(
                std::remove_if(out.regs_read.begin(), out.regs_read.end(),
                    [&](const RegisterAccess& entry) { return entry.reg == destination && !entry.implicit; }),
                out.regs_read.end());
        }
        add_register(out.regs_written, destination, false);
        add_register(out.regs_read, top, true);
        note_target_code(out, "x87_top");
    }

    // `fcmovcc st, st(i)` copies ST(i) to ST(0) if the condition holds on EFLAGS (CF, ZF or PF), so it reads ST(i),
    // ST(0), which stays as it was otherwise, and the flags, and writes ST(0) (Intel SDM, FCMOVcc).
    if (name.starts_with("CMOV") && name.ends_with("_F")) {
        const RegisterRef& top = ctx.regs.get(ctx.regs.find("ST0"));
        add_register(out.regs_read, top, true);
        add_register(out.regs_written, top, true);
        add_register(out.regs_read, ctx.regs.get(ctx.regs.find("EFLAGS")), true);
        note_target_code(out, "x87_top");
    }

    // x87 instructions whose operand st(i) is st(0) alias the implicit ST(0) of the descriptor, and a register list
    // holds a register once, so the flag follows the role that the printer names. The forms with ST(0) as destination
    // (`fadd st, st(i)`, `fcmove st, st(i)`, opcodes `*_FST0r` and `CMOV*_F`) print it first, so its write is explicit,
    // and so is the write of `fadd st(0), st` (`*_FrST0`, `*_FPrST0`) when st(i) is st(0). The source ST(0) of
    // `fst st(i)` and `fstp st(i)` is never printed, so its read is implicit also when st(i) is st(0). The opcode and
    // its operand decide this, not the printed text, so prefixes such as `addr32` do not change it.
    {
        const unsigned top_id = ctx.regs.find("ST0");
        const bool operand_is_top = ctx.is_reg(0) && ctx.reg_id(0) == top_id;
        const bool top_destination = (name.starts_with("CMOV") && name.ends_with("_F")) || name.ends_with("_FST0r")
            || ((name.ends_with("_FrST0") || name.ends_with("_FPrST0")) && operand_is_top);
        if (top_id != 0 && top_destination) {
            for (RegisterAccess& entry : out.regs_written) {
                if (entry.reg == ctx.regs.get(top_id)) {
                    entry.implicit = false;
                }
            }
        } else if (top_id != 0 && operand_is_top && name_in(name, { "ST_Frr", "ST_FPrr" })) {
            for (RegisterAccess& entry : out.regs_read) {
                if (entry.reg == ctx.regs.get(top_id)) {
                    entry.implicit = true;
                }
            }
        }
    }

    // `arpl r/m16, r16` reads and may write the destination and sets ZF (Intel SDM, ARPL).
    if (name.starts_with("ARPL")) {
        if (ctx.is_reg(0)) {
            add_register(out.regs_read, ctx.regs.get(ctx.reg_id(0)), false);
        }
        add_register(out.regs_written, ctx.regs.get(ctx.regs.find("EFLAGS")), true);
    }

    // `cmpxchg r/m, r` compares AL, AX, EAX or RAX with the destination, so a register destination is read as well as
    // written (Intel SDM, CMPXCHG).
    if (name.starts_with("CMPXCHG") && !name.starts_with("CMPXCHG8B") && !name.starts_with("CMPXCHG16B")
        && name.ends_with("rr") && ctx.is_reg(0)) {
        add_register(out.regs_read, ctx.regs.get(ctx.reg_id(0)), false);
        out.operands[0].is_use = true;
    }

    // `bound r, m` reads the register and compares it with the bounds in memory; it writes nothing but raises #BR
    // (Intel SDM, BOUND).
    if (name.starts_with("BOUNDS") && ctx.is_reg(0)) {
        const RegisterRef& checked = ctx.regs.get(ctx.reg_id(0));
        out.regs_written.erase(std::remove_if(out.regs_written.begin(), out.regs_written.end(),
                                   [&](const RegisterAccess& entry) { return entry.reg == checked; }),
            out.regs_written.end());
        add_register(out.regs_read, checked, false);
        out.operands[0].is_def = false;
        out.operands[0].is_use = true;
    }

    // `sysret` returns from a system call: it loads RIP from RCX and RFLAGS from R11 and sets CS and SS from
    // IA32_STAR for user code (Intel SDM, SYSRET). The header's kinds have no privilege-level return, and Return is the
    // closest: control goes back to the instruction after the `syscall`, as it does for `ret` and `iret`.
    if (name_in(name, { "SYSRET", "SYSRET64", "SYSRETL", "SYSRETQ" })) {
        out.is_return = true;
        out.is_indirect_branch = false;
        note_target_code(out, "flag:return");
        for (const char* source : { "RCX", "R11" }) {
            add_register(out.regs_read, ctx.regs.get(ctx.regs.find(source)), true);
        }
        for (const char* target : { "RIP", "EFLAGS", "CS", "SS" }) {
            add_register(out.regs_written, ctx.regs.get(ctx.regs.find(target)), true);
        }
    }

    // `push fs` reads a segment register and `pop fs` writes one (Intel SDM, PUSH, POP). The name carries the register
    // after the mnemonic: PUSHFS64, POPGS32, PUSHES16.
    if (starts_with_any(name, { "PUSH", "POP" })) {
        const llvm::StringRef rest = name.drop_front(name.starts_with("PUSH") ? 4 : 3);
        for (const char* segment : { "CS", "DS", "ES", "FS", "GS", "SS" }) {
            if (rest.starts_with(segment)
                && rest.drop_front(2).find_first_not_of("0123456789") == llvm::StringRef::npos) {
                add_register(name.starts_with("PUSH") ? out.regs_read : out.regs_written,
                    ctx.regs.get(ctx.regs.find(segment)), true);
            }
        }
    }

    // `emms` marks the x87 stack empty by setting the tag word to all ones (Intel SDM, EMMS). It changes no value in
    // the MMX or x87 registers, which LLVM's descriptor lists as definitions to keep later instructions ordered.
    if (name_in(name, { "MMX_EMMS", "MMX_FEMMS" })) {
        for (const char* group : { "MM", "ST" }) {
            for (int number = 0; number < 8; ++number) {
                const unsigned id = ctx.regs.find(group + std::to_string(number));
                remove_implicit_register(out.regs_written, id);
                remove_implicit_register(out.regs_read, id);
            }
        }
        note_target_code(out, "emms");
    }

    // `enter size, level` pushes the frame pointer, points it at the new frame and reserves `size` bytes below it
    // (Intel SDM, ENTER). Nesting levels above 0 also copy frame pointers, which the instruction does not bound here.
    if (name == "ENTER") {
        const RegisterRef& sp = ctx.regs.get(stack_pointer(ctx));
        const RegisterRef& frame = ctx.regs.get(ctx.regs.find(pointer_size == 8 ? "RBP" : "EBP"));
        add_register(out.regs_read, sp, true);
        add_register(out.regs_read, frame, true);
        add_register(out.regs_written, sp, true);
        add_register(out.regs_written, frame, true);
        out.memory.push_back(implicit_access(
            ctx, AccessDirection::Write, stack_pointer(ctx), -static_cast<int64_t>(pointer_size), pointer_size));
        out.memory_incomplete = ctx.imm(1) != 0;
        note_target_code(out, "enter");
        handled = true;
    }

    // `fxch st(i)` exchanges ST(0) and ST(i); LLVM's tables give it neither as a definition.
    if (name == "XCH_F" && ctx.is_reg(0)) {
        const RegisterRef& top = ctx.regs.get(ctx.regs.find("ST0"));
        add_register(out.regs_read, top, true);
        add_register(out.regs_written, top, true);
        add_register(out.regs_written, ctx.regs.get(ctx.reg_id(0)), false);
        note_target_code(out, "fxch");
    }

    // Explicit addresses: runs of five memory-typed operands. LEA is the exception: it computes an address and its
    // operand has no memory type, so the five operands after the destination are taken as the address.
    const unsigned operand_count = ctx.desc.getNumOperands();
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
            if (starts_with_any(name, { "PUSH", "CALL", "JMP", "LJMP", "LCALL", "FARJMP", "FARCALL" })) {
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
            if (starts_with_any(name, { "FARJMP", "FARCALL" })) {
                // A far pointer is an offset of the operand size and a 16-bit selector (Intel SDM, CALL and JMP:
                // m16:16, m16:32, m16:64), and the printer writes no size keyword for it.
                access.width_bytes = operand_size_from_name(name, pointer_size) + 2;
                access.width_source = "opcode";
            } else if (name.starts_with("BOUNDS")) {
                // `bound` reads the lower and the upper bound, one operand-size word each (Intel SDM, BOUND).
                access.direction = AccessDirection::Read;
                access.width_bytes = operand_size_from_name(name, pointer_size) * 2;
                access.width_source = "opcode";
            } else if (access.direction != AccessDirection::None) {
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
                if (!access.has_address && access.base.name == "EIP" && !access.segment.valid()) {
                    // LLVM resolves only RIP. With the address-size prefix the address wraps at 32 bits. A segment
                    // override adds a base that is not known here.
                    access.has_address = true;
                    access.address
                        = truncate_address(ctx.address + ctx.size + static_cast<uint64_t>(access.displacement), 32);
                    note_target_code(out, "memory");
                }
            } else if (!access.base.valid() && !access.index.valid() && !access.segment.valid()) {
                // An absolute address. Its displacement is signed, and the address wraps at the address size: 32 bits
                // in 32-bit code or with the address-size prefix in 64-bit code, 16 bits in 16-bit code.
                access.has_address = true;
                access.address = truncate_address(static_cast<uint64_t>(access.displacement), address_bits(ctx, out));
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

    // The accumulator moves with an absolute offset.
    bool moffs_loads = false;
    uint32_t moffs_width = 0;
    uint32_t moffs_bits = 0;
    if (!handled && parse_moffs(name, moffs_loads, moffs_width, moffs_bits) && ctx.is_imm(0)) {
        MemoryAccess access;
        access.direction = moffs_loads ? AccessDirection::Read : AccessDirection::Write;
        access.displacement = ctx.imm(0);
        access.segment = ctx.regs.get(ctx.reg_id(1));
        access.width_bytes = moffs_width;
        access.width_source = "opcode";
        access.first_operand = 0;
        access.operand_count = 2;
        access.decomposed = true;
        if (!access.segment.valid()) {
            access.has_address = true;
            access.address = truncate_address(static_cast<uint64_t>(access.displacement), moffs_bits);
        }
        const int memory_index = static_cast<int>(out.memory.size());
        set_operand_role(out, 0, "displacement", memory_index);
        set_operand_role(out, 1, "segment", memory_index);
        out.memory.push_back(std::move(access));
        note_target_code(out, "memory");
        handled = true;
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
        // LLVM's tables list ESI and EDI as the implicit pointers whatever the address size. The operands name the
        // registers the instruction uses and advances (RSI and RDI in 64-bit code), so those replace them.
        for (const char* pointer_name : { "SI", "DI", "ESI", "EDI", "RSI", "RDI" }) {
            const unsigned id = ctx.regs.find(pointer_name);
            remove_implicit_register(out.regs_read, id);
            remove_implicit_register(out.regs_written, id);
        }
        const bool uses_destination = writes_destination || reads_destination;
        if (reads_source && source != 0) {
            add_register(out.regs_read, ctx.regs.get(source), true);
            add_register(out.regs_written, ctx.regs.get(source), true);
        }
        if (uses_destination && destination != 0) {
            add_register(out.regs_read, ctx.regs.get(destination), true);
            add_register(out.regs_written, ctx.regs.get(destination), true);
        }
        // A `rep` prefix repeats the instruction count-register times and counts the register down. The MCInst keeps
        // the prefix only as a flag the printer turns into text, so the text decides. The count register has the
        // width of the pointers.
        const unsigned pointer = uses_destination ? destination : source;
        if (ctx.text.ltrim().starts_with("rep") && pointer != 0) {
            const llvm::StringRef pointer_name(ctx.regs.info().getName(pointer));
            const char* count_name = pointer_name.starts_with("R") ? "RCX"
                : pointer_name.starts_with("E")                    ? "ECX"
                                                                   : "CX";
            const RegisterRef& count = ctx.regs.get(ctx.regs.find(count_name));
            add_register(out.regs_read, count, true);
            add_register(out.regs_written, count, true);
            note_target_code(out, "rep_count");
        }
        handled = true;
    }

    // `xlatb` loads AL from the byte at [rBX + zero-extended AL] (Intel SDM, XLAT). The base follows the address size.
    if (name == "XLAT") {
        const unsigned bits = address_bits(ctx, out);
        const unsigned base = ctx.regs.find(bits == 64 ? "RBX" : bits == 32 ? "EBX" : "BX");
        const unsigned al = ctx.regs.find("AL");
        for (const char* wrong : { "BX", "EBX", "RBX" }) {
            remove_implicit_register(out.regs_read, ctx.regs.find(wrong));
        }
        add_register(out.regs_read, ctx.regs.get(base), true);
        MemoryAccess access = implicit_access(ctx, AccessDirection::Read, base, 0, 1);
        access.index = ctx.regs.get(al);
        access.index_extend = "uxtb";
        access.segment = ctx.regs.get(segment_override(ctx, out));
        out.memory.push_back(std::move(access));
        note_target_code(out, "xlat");
        handled = true;
    }

    // `pusha` stores the eight registers below the stack pointer and `popa` loads them from it (Intel SDM, PUSHA and
    // POPA): 32 bytes with 32-bit registers, 16 with 16-bit ones. LLVM lists the 32-bit registers for both.
    if (name_in(name, { "PUSHA16", "PUSHA32", "POPA16", "POPA32" })) {
        const bool words = name.ends_with("16");
        const uint32_t width = words ? 16 : 32;
        if (words) {
            for (const char* wide : { "EAX", "ECX", "EDX", "EBX", "EBP", "ESI", "EDI" }) {
                const unsigned id = ctx.regs.find(wide);
                remove_implicit_register(out.regs_read, id);
                remove_implicit_register(out.regs_written, id);
            }
            const bool pushes_all = name.starts_with("PUSHA");
            for (const char* narrow : { "AX", "CX", "DX", "BX", "BP", "SI", "DI" }) {
                add_register(pushes_all ? out.regs_read : out.regs_written, ctx.regs.get(ctx.regs.find(narrow)), true);
            }
        }
        const unsigned sp = stack_pointer(ctx);
        out.memory.push_back(name.starts_with("PUSHA")
                ? implicit_access(ctx, AccessDirection::Write, sp, -static_cast<int64_t>(width), width)
                : implicit_access(ctx, AccessDirection::Read, sp, 0, width));
        note_target_code(out, "pusha");
        handled = true;
    }

    // Stack instructions: the access goes through the stack pointer.
    const bool pushes = starts_with_any(name, { "PUSH", "CALL", "LCALL", "FARCALL" }) && !name.starts_with("PUSHA");
    const bool pops = (name.starts_with("POP") && !name.starts_with("POPA") && !name.starts_with("POPCNT"))
        || name.starts_with("RET") || name.starts_with("LRET") || name.starts_with("IRET");
    if (pushes || pops) {
        uint32_t width = operand_size_from_name(name, pointer_size);
        if (name.starts_with("IRET")) {
            // the instruction pointer, the code segment and the flags; in 64-bit mode also the stack pointer and the
            // stack segment. Outside 64-bit mode this is the return to the same privilege level: one to an outer level
            // pops the stack pointer and segment too, which the instruction alone does not tell.
            width *= name == "IRET64" || pointer_size == 8 ? 5 : 3;
        } else if (starts_with_any(name, { "LCALL", "FARCALL", "LRET" })) {
            width *= 2; // the far forms move an offset and a selector
        }
        const unsigned sp = stack_pointer(ctx);
        // LLVM's tables give `call` a use of the stack pointer and `ret` none, and neither a definition. Both change
        // it.
        const RegisterRef& sp_ref = ctx.regs.get(sp);
        // LLVM's far-call descriptor lists ESP whatever the mode.
        for (const char* other : { "SP", "ESP", "RSP" }) {
            if (ctx.regs.find(other) != sp) {
                remove_implicit_register(out.regs_read, ctx.regs.find(other));
                remove_implicit_register(out.regs_written, ctx.regs.find(other));
            }
        }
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
        out.memory.push_back(pushes
                ? implicit_access(ctx, AccessDirection::Write, sp, -static_cast<int64_t>(width), width)
                : implicit_access(ctx, AccessDirection::Read, sp, 0, width));
        handled = true;
    } else if (name == "LEAVE" || name == "LEAVE64") {
        const unsigned frame = ctx.regs.find(pointer_size == 8 ? "RBP" : "EBP");
        out.memory.push_back(implicit_access(ctx, AccessDirection::Read, frame, 0, pointer_size));
        handled = true;
    }

    // A relative branch with an effective operand size of 16 bits outside 64-bit mode wraps the new instruction pointer
    // at 16 bits: IP <- (IP + rel) AND 0xFFFF (Intel SDM, CALL, JMP, Jcc, LOOP and JCXZ, operand size 16). This holds
    // for the rel16 and the rel8 forms alike, so it keys on the operand size and not on the opcode.
    if (ctx.triple.getArch() != llvm::Triple::x86_64 && out.has_branch_target
        && std::any_of(out.operands.begin(), out.operands.end(),
            [](const StructuredOperand& operand) { return operand.kind == OperandKind::PcRelative; })
        && operand_size_is_16(ctx, out)) {
        out.branch_target &= 0xffff;
        for (StructuredOperand& operand : out.operands) {
            if (operand.has_target) {
                operand.target = out.branch_target;
            }
        }
        note_target_code(out, "pc_relative_target");
    }

    // `cwd`, `cdq` and `cqo` copy the sign of the accumulator into DX, EDX or RDX and leave the accumulator as it is
    // (Intel SDM, CWD/CDQ/CQO); LLVM lists the accumulator among their definitions.
    if (name_in(name, { "CWD", "CDQ", "CQO" })) {
        const char* const accumulator = name == "CWD" ? "AX" : name == "CDQ" ? "EAX" : "RAX";
        remove_implicit_register(out.regs_written, ctx.regs.find(accumulator));
        note_target_code(out, "sign_extension_pair");
    }

    // `aaa` and `aas` adjust AL and AH together: AX <- AX + 106H and AX <- AX - 6 with AH <- AH - 1 (Intel SDM, AAA,
    // AAS), so they read AX, where LLVM lists AL only.
    if (name_in(name, { "AAA", "AAS" })) {
        remove_implicit_register(out.regs_read, ctx.regs.find("AL"));
        add_register(out.regs_read, ctx.regs.get(ctx.regs.find("AX")), true);
        note_target_code(out, "bcd_adjust");
    }

    // `popcnt` reads its source and writes only the destination register and the flags (Intel SDM, POPCNT); LLVM flags
    // the memory form as a store.
    if (name.starts_with("POPCNT") && !out.memory.empty()) {
        out.memory.front().direction = AccessDirection::Read;
        out.may_store = false;
        note_target_code(out, "popcnt_read");
    }

    // `arpl` with a memory destination reads it for the comparison and writes it when its RPL is lower, so the access
    // is a read-modify-write. In 64-bit mode opcode 0x63 is `movsxd`, and ARPL does not exist (Intel SDM, ARPL).
    if (!out.memory.empty() && name.starts_with("ARPL")) {
        out.memory.front().direction = AccessDirection::ReadWrite;
        out.may_load = true;
        out.may_store = true;
    }
    // `ldmxcsr` reads four bytes into MXCSR and `stmxcsr` writes four (Intel SDM, LDMXCSR, STMXCSR).
    if (!out.memory.empty() && name_in(name, { "LDMXCSR", "VLDMXCSR", "STMXCSR", "VSTMXCSR" })) {
        const bool load = name.contains("LDMXCSR");
        out.memory.front().direction = load ? AccessDirection::Read : AccessDirection::Write;
        out.memory.front().width_bytes = 4;
        out.may_load = load;
        out.may_store = !load;
        note_target_code(out, "mxcsr_direction");
    }
    // `clflush`, `clflushopt`, `clwb` and the prefetches name a cache line and move no data (Intel SDM, CLFLUSH,
    // CLFLUSHOPT, CLWB, PREFETCHh): the direction is None, as for the prefetches of the other architectures. The
    // address is still resolved.
    if (!out.memory.empty()
        && (name.starts_with("CLFLUSH") || name.starts_with("CLWB") || name.starts_with("PREFETCH"))) {
        out.memory.front().direction = AccessDirection::None;
        out.may_load = false;
        out.may_store = false;
        note_target_code(out, "cache_hint");
    }

    // The state-save instructions write the area and the state-restore instructions read it (Intel SDM, FXSAVE,
    // FXRSTOR, XSAVE, XRSTOR, FNSAVE, FRSTOR, FNSTENV, FLDENV). LLVM gives the first four both flags. FXSAVE's area is
    // 512 bytes, FNSAVE's 108 (94 with a 16-bit operand size) and FNSTENV's 28 (14); XSAVE's size depends on CPUID.
    if (!out.memory.empty()) {
        const bool save = name.starts_with("FXSAVE") || name.starts_with("XSAVE") || name.starts_with("FSAVE")
            || name.starts_with("FNSAVE") || name.starts_with("FSTENV") || name.starts_with("FNSTENV");
        const bool restore = name.starts_with("FXRSTOR") || name.starts_with("XRSTOR") || name.starts_with("FRSTOR")
            || name.starts_with("FLDENV");
        if (save || restore) {
            MemoryAccess& area = out.memory.front();
            area.direction = save ? AccessDirection::Write : AccessDirection::Read;
            out.may_load = restore;
            out.may_store = save;
            const bool short_form = operand_size_is_16(ctx, out, true);
            uint32_t width = 0;
            if (name.starts_with("FXSAVE") || name.starts_with("FXRSTOR")) {
                width = 512;
            } else if (name.contains("SAVE") && name.starts_with("F")) {
                width = short_form ? 94 : 108;
            } else if (name.starts_with("FRSTOR")) {
                width = short_form ? 94 : 108;
            } else if (name.contains("ENV")) {
                width = short_form ? 14 : 28;
            }
            if (width != 0) {
                area.width_bytes = width;
                area.width_source = "opcode";
            }
        }
    }

    // `loop`, `loope`, `loopne`, `jcxz` and `jecxz` use the count register that the address size selects: RCX, ECX or
    // CX. The loops decrement it and `loope` and `loopne` also read ZF (Intel SDM, LOOP/LOOPcc, JCXZ).
    if (name_in(name, { "LOOP", "LOOPE", "LOOPNE", "JCXZ", "JECXZ", "JRCXZ" })) {
        const unsigned bits = address_bits(ctx, out);
        const unsigned count = ctx.regs.find(bits == 64 ? "RCX" : bits == 32 ? "ECX" : "CX");
        if (count != 0) {
            add_register(out.regs_read, ctx.regs.get(count), true);
            if (name.starts_with("LOOP")) {
                add_register(out.regs_written, ctx.regs.get(count), true);
            }
        }
        if (name == "LOOPE" || name == "LOOPNE") {
            add_register(out.regs_read, ctx.regs.get(ctx.regs.find("EFLAGS")), true);
        }
        note_target_code(out, "count_register");
    }

    // The one-operand byte `mul` and `imul` write AX, of which AL is a part, so AL is not listed as a second write
    // (Intel SDM, MUL, IMUL: AX <- AL * r/m8). AL is still read.
    if (name_in(name, { "MUL8r", "MUL8m", "IMUL8r", "IMUL8m" })) {
        remove_implicit_register(out.regs_written, ctx.regs.find("AL"));
        note_target_code(out, "byte_multiply_ax");
    }
    // A write of a 32-bit register in 64-bit mode clears bits 63:32 (Intel SDM Vol. 1, 3.4.1.1), also when the register
    // is an implicit operand, as ESI, EDI and ECX are for a string instruction or a loop under an address-size prefix.
    if (ctx.triple.getArch() == llvm::Triple::x86_64) {
        for (RegisterAccess& entry : out.regs_written) {
            if (entry.implicit && !entry.clears_upper) {
                static const char* const NAMES[] = { "EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP", "R8D",
                    "R9D", "R10D", "R11D", "R12D", "R13D", "R14D", "R15D" };
                if (std::any_of(std::begin(NAMES), std::end(NAMES),
                        [&](const char* candidate) { return entry.reg.name == candidate; })) {
                    entry.clears_upper = true;
                }
            }
        }
    }

    // `rdtsc` and `rdtscp` load EDX:EAX (and `rdtscp` ECX): in 64-bit mode the upper halves of RAX, RDX and RCX are
    // cleared (Intel SDM, RDTSC, RDTSCP).
    if (name_in(name, { "RDTSC", "RDTSCP" })) {
        const bool is64 = ctx.triple.getArch() == llvm::Triple::x86_64;
        for (RegisterAccess& entry : out.regs_written) {
            const struct {
                const char* wide;
                const char* narrow;
            } pairs[] = { { "RAX", "EAX" }, { "RDX", "EDX" }, { "RCX", "ECX" } };
            for (const auto& pair : pairs) {
                if (entry.reg.name == pair.wide || entry.reg.name == pair.narrow) {
                    entry.reg = ctx.regs.get(ctx.regs.find(pair.narrow));
                    entry.clears_upper = is64;
                }
            }
        }
        note_target_code(out, "rdtsc_width");
    }

    // `leave` sets RSP from RBP and pops RBP: it reads RBP and the memory at it, and writes RSP and RBP, not reading
    // RSP (Intel SDM, LEAVE).
    if (name == "LEAVE" || name == "LEAVE64") {
        remove_implicit_register(out.regs_read, stack_pointer(ctx));
        note_target_code(out, "leave_registers");
    }

    // `lea` computes an address and accesses no segment, so a segment override is ignored (Intel SDM, LEA).
    if (name.starts_with("LEA")) {
        for (const char* segment : { "CS", "DS", "ES", "FS", "GS", "SS" }) {
            const unsigned id = ctx.regs.find(segment);
            if (id != 0
                && !std::any_of(out.operands.begin(), out.operands.end(), [&](const StructuredOperand& operand) {
                       return operand.kind == OperandKind::Register && operand.role.empty()
                           && operand.reg.name == segment;
                   })) {
                out.regs_read.erase(std::remove_if(out.regs_read.begin(), out.regs_read.end(),
                                        [&](const RegisterAccess& entry) { return entry.reg.name == segment; }),
                    out.regs_read.end());
            }
        }
    }

    // `ud0`, `ud1` and `ud2` raise #UD when they are decoded and evaluate no operand, so they access no memory even
    // with a memory-form ModRM byte (`ud1 eax, dword ptr [eax + 8]`), and nothing reads the base or index register
    // (Intel SDM, UD). The operands stay in the operand list, and neither register list has an entry.
    if (name.starts_with("UD0") || name.starts_with("UD1") || name_in(name, { "UD2", "TRAP" })) {
        for (const StructuredOperand& operand : out.operands) {
            const bool address_register
                = operand.kind == OperandKind::Register && (operand.role == "base" || operand.role == "index");
            // A register that is also the first, non-address operand (`ud1 eax, [eax + 8]`) stays.
            const bool also_operand
                = std::any_of(out.operands.begin(), out.operands.end(), [&](const StructuredOperand& other) {
                      return other.kind == OperandKind::Register && other.role.empty() && other.reg == operand.reg;
                  });
            if (address_register && !also_operand) {
                out.regs_read.erase(std::remove_if(out.regs_read.begin(), out.regs_read.end(),
                                        [&](const RegisterAccess& entry) { return entry.reg == operand.reg; }),
                    out.regs_read.end());
            }
        }
        out.memory.clear();
        out.regs_read.clear();
        out.regs_written.clear();
        for (StructuredOperand& operand : out.operands) {
            operand.memory_index = -1;
        }
        out.may_load = false;
        out.may_store = false;
        out.memory_incomplete = false;
        return;
    }

    // Fences and system instructions are flagged as loads and stores to keep them in order, and touch no address.
    if (!handled && is_ordering_only(ctx)) {
        out.memory_incomplete = false;
    }
}

} // namespace nyxstone::structured
