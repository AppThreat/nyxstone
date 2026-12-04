// AArch64 memory accesses.
//
// LLVM's AArch64 descriptors say that an instruction loads or stores and nothing else: no operand carries the
// memory operand type, the target flags are empty, and the immediates are in the encoding's own units. Everything
// here comes from the opcode name, whose parts follow TableGen's naming (`LDRXui`: load, 64-bit register, unsigned
// scaled 12-bit offset). Names that this file does not know are left incomplete instead of guessed.

#include "StructuredTarget.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/MC/MCInstrAnalysis.h>
#pragma GCC diagnostic pop

#include <algorithm>
#include <iterator>

namespace nyxstone::structured {

namespace {
    // The size in bytes of the element that a name's type part moves, 0 if it is not one this file knows.
    uint32_t element_width(llvm::StringRef type)
    {
        static const struct {
            const char* type;
            uint32_t bytes;
        } TYPES[] = { { "X", 8 }, { "W", 4 }, { "S", 4 }, { "D", 8 }, { "Q", 16 }, { "B", 1 }, { "BB", 1 }, { "H", 2 },
            { "HH", 2 }, { "SBW", 1 }, { "SBX", 1 }, { "SHW", 2 }, { "SHX", 2 }, { "SW", 4 },
            // the SIMD&FP forms of the unscaled-with-acquire loads and the release stores
            { "", 4 }, { "b", 1 }, { "h", 2 }, { "s", 4 }, { "d", 8 }, { "q", 16 } };
        const auto* const found
            = std::find_if(std::begin(TYPES), std::end(TYPES), [&](const auto& entry) { return type == entry.type; });
        return found != std::end(TYPES) ? found->bytes : 0;
    }

    bool strip_suffix(llvm::StringRef& text, llvm::StringRef suffix)
    {
        if (ends_with(text, suffix)) {
            text = text.drop_back(suffix.size());
            return true;
        }
        return false;
    }

    struct Form {
        bool known = false;
        bool is_pair = false;
        bool is_literal = false;
        bool is_register_offset = false; // roX or roW
        bool is_unscaled = false; // the immediate is a byte offset
        bool index_is_word = false; // roW: the index register is a W register
        Writeback writeback = Writeback::None;
        bool no_offset = false; // the address is the base register alone
        bool has_trailing_imm = false; // an unscaled immediate after the base, as in LDAPUR
        bool is_prefetch = false;
        AccessDirection direction = AccessDirection::None;
        uint32_t element = 0; // bytes per element
        uint32_t width = 0; // bytes touched
    };

    Form parse_single_pair(llvm::StringRef name)
    {
        struct Stem {
            const char* text;
            bool pair;
            bool unscaled;
            AccessDirection direction;
        };
        // Longest first, because `LDRSW` starts with `LDR` and `LDUR` is not `LDR`.
        static const Stem STEMS[]
            = { { "LDNP", true, false, AccessDirection::Read }, { "STNP", true, false, AccessDirection::Write },
                  { "LDUR", false, true, AccessDirection::Read }, { "STUR", false, true, AccessDirection::Write },
                  { "LDTR", false, true, AccessDirection::Read }, { "STTR", false, true, AccessDirection::Write },
                  { "PRFUM", false, true, AccessDirection::None }, { "PRFM", false, false, AccessDirection::None },
                  { "LDP", true, false, AccessDirection::Read }, { "STP", true, false, AccessDirection::Write },
                  { "LDR", false, false, AccessDirection::Read }, { "STR", false, false, AccessDirection::Write } };
        Form form;
        for (const Stem& stem : STEMS) {
            if (!starts_with(name, stem.text)) {
                continue;
            }
            llvm::StringRef rest = name.drop_front(llvm::StringRef(stem.text).size());
            form.is_pair = stem.pair;
            form.is_unscaled = stem.unscaled;
            form.direction = stem.direction;
            if (strip_suffix(rest, "ui")) {
                // scaled
            } else if (strip_suffix(rest, "roX")) {
                form.is_register_offset = true;
            } else if (strip_suffix(rest, "roW")) {
                form.is_register_offset = true;
                form.index_is_word = true;
            } else if (strip_suffix(rest, "pre")) {
                form.writeback = Writeback::PreIndex;
            } else if (strip_suffix(rest, "post")) {
                form.writeback = Writeback::PostIndex;
            } else if (strip_suffix(rest, "l")) {
                form.is_literal = true;
            } else if (strip_suffix(rest, "i")) {
                // LDUR, LDP: the offset is unscaled for LDUR and scaled by the element for pairs
            } else if (stem.direction == AccessDirection::None && rest.empty()) {
                // not reached: PRFM always has a suffix
            } else {
                return Form {};
            }
            if (stem.direction == AccessDirection::None) {
                // PRFM takes no type letter.
                if (!rest.empty()) {
                    return Form {};
                }
                form.is_prefetch = true;
                form.element = 8; // PRFM scales its offset and its index shift by 8
                form.width = 0;
                form.known = true;
                return form;
            }
            form.element = element_width(rest);
            if (form.element == 0) {
                return Form {};
            }
            form.width = form.element * (form.is_pair ? 2 : 1);
            form.known = true;
            return form;
        }
        return Form {};
    }

    // LDAR, LDXR, STLXR, LDADD, SWP, CAS and their relatives: one address register, no offset.
    Form parse_ordered(llvm::StringRef name)
    {
        struct Stem {
            const char* text;
            AccessDirection direction;
        };
        // `LDAPR` before `LDAP...`, `LDAXR` before `LDAR`, and so on: each stem is tried against the whole name.
        static const Stem STEMS[] = { { "LDAXP", AccessDirection::Read }, { "LDAXR", AccessDirection::Read },
            { "LDXP", AccessDirection::Read }, { "LDXR", AccessDirection::Read }, { "LDAPR", AccessDirection::Read },
            { "LDLAR", AccessDirection::Read }, { "LDAR", AccessDirection::Read }, { "STLXP", AccessDirection::Write },
            { "STLXR", AccessDirection::Write }, { "STXP", AccessDirection::Write }, { "STXR", AccessDirection::Write },
            { "STLLR", AccessDirection::Write }, { "STLR", AccessDirection::Write },
            { "LDADD", AccessDirection::ReadWrite }, { "LDCLR", AccessDirection::ReadWrite },
            { "LDEOR", AccessDirection::ReadWrite }, { "LDSET", AccessDirection::ReadWrite },
            { "LDSMAX", AccessDirection::ReadWrite }, { "LDSMIN", AccessDirection::ReadWrite },
            { "LDUMAX", AccessDirection::ReadWrite }, { "LDUMIN", AccessDirection::ReadWrite },
            { "SWP", AccessDirection::ReadWrite }, { "CASP", AccessDirection::ReadWrite },
            { "CAS", AccessDirection::ReadWrite } };
        Form form;
        for (const Stem& stem : STEMS) {
            if (!starts_with(name, stem.text)) {
                continue;
            }
            llvm::StringRef rest = name.drop_front(llvm::StringRef(stem.text).size());
            if (strip_suffix(rest, "post")) {
                form.writeback = Writeback::PostIndex;
            } else if (strip_suffix(rest, "pre")) {
                form.writeback = Writeback::PreIndex;
            }
            const llvm::StringRef stem_name(stem.text);
            // RCPC3 has only post-indexed loads (`ldapr w0, [x1], #4`) and pre-indexed stores (`stlr w0, [x1, #-4]!`),
            // and LLVM 16 and 17 name the load `LDAPRWpre` all the same, so the stem decides.
            if (form.writeback != Writeback::None) {
                form.writeback = stem.direction == AccessDirection::Read ? Writeback::PostIndex : Writeback::PreIndex;
            }
            const bool pair = ends_with(stem_name, "XP") || stem_name == "CASP";
            // The type is the last letter. A and L before it mark acquire and release.
            if (rest.empty()) {
                return Form {};
            }
            uint32_t element = 0;
            switch (rest.back()) {
            case 'B':
                element = 1;
                break;
            case 'H':
                element = 2;
                break;
            case 'W':
                element = 4;
                break;
            case 'X':
                element = 8;
                break;
            case 'P': // LDCLRP, LDSETP: 128-bit atomics
                element = 16;
                break;
            default:
                return Form {};
            }
            for (size_t index = 0; index + 1 < rest.size(); ++index) {
                if (rest[index] != 'A' && rest[index] != 'L') {
                    return Form {};
                }
            }
            form.direction = stem.direction;
            form.element = element;
            form.width = element * (pair ? 2 : 1);
            form.no_offset = true;
            form.known = true;
            return form;
        }
        return Form {};
    }

    // LDAPUR, STLUR: an unscaled offset with acquire or release semantics.
    Form parse_ordered_offset(llvm::StringRef name)
    {
        Form form;
        llvm::StringRef rest;
        if (starts_with(name, "LDAPUR")) {
            rest = name.drop_front(6);
            form.direction = AccessDirection::Read;
        } else if (starts_with(name, "STLUR")) {
            rest = name.drop_front(5);
            form.direction = AccessDirection::Write;
        } else {
            return form;
        }
        if (!strip_suffix(rest, "i")) {
            return Form {};
        }
        form.element = element_width(rest);
        if (form.element == 0) {
            return Form {};
        }
        form.width = form.element;
        form.no_offset = true;
        form.has_trailing_imm = true;
        form.is_unscaled = true;
        form.known = true;
        return form;
    }

    uint32_t log2_exact(uint32_t value)
    {
        uint32_t shift = 0;
        while ((1U << shift) < value) {
            ++shift;
        }
        return shift;
    }

    // `LD1Onev16b`, `ST2Twov4s_POST`, `LD1i32`, `LD3Rv8b`: the number of bytes of a structure load or store, or 0.
    uint32_t structure_width(llvm::StringRef name, bool& post)
    {
        post = strip_suffix(name, "_POST");
        if (name.size() < 4 || (!starts_with(name, "LD") && !starts_with(name, "ST")) || name[2] < '1'
            || name[2] > '4') {
            return 0;
        }
        const uint32_t count = static_cast<uint32_t>(name[2] - '0');
        llvm::StringRef rest = name.drop_front(3);
        uint32_t registers = 0;
        if (starts_with(rest, "One")) {
            registers = 1;
            rest = rest.drop_front(3);
        } else if (starts_with(rest, "Two")) {
            registers = 2;
            rest = rest.drop_front(3);
        } else if (starts_with(rest, "Three")) {
            registers = 3;
            rest = rest.drop_front(5);
        } else if (starts_with(rest, "Four")) {
            registers = 4;
            rest = rest.drop_front(4);
        }
        if (registers != 0 && starts_with(rest, "v")) {
            // whole-vector form: `v16b`, `v8h`, `v2d`
            const llvm::StringRef lanes = rest.drop_front(1).drop_back(1);
            uint32_t lane_count = 0;
            if (lanes.getAsInteger(10, lane_count)) {
                return 0;
            }
            const char element = rest.back();
            const uint32_t element_bytes = element == 'b' ? 1 : element == 'h' ? 2 : element == 's' ? 4 : 8;
            return registers * lane_count * element_bytes;
        }
        if (registers == 0 && starts_with(rest, "R") && rest.size() > 2 && rest[1] == 'v') {
            // replicate: one element per structure member
            const char element = rest.back();
            const uint32_t element_bytes = element == 'b' ? 1 : element == 'h' ? 2 : element == 's' ? 4 : 8;
            return count * element_bytes;
        }
        if (registers == 0 && starts_with(rest, "i")) {
            // single lane: `i8`, `i16`, `i32`, `i64`
            uint32_t bits = 0;
            if (rest.drop_front(1).getAsInteger(10, bits) || bits == 0) {
                return 0;
            }
            return count * (bits / 8);
        }
        return 0;
    }

    unsigned last_register_before(const Context& ctx, unsigned end)
    {
        for (unsigned index = end; index-- > 0;) {
            if (ctx.is_reg(index)) {
                return index;
            }
        }
        return static_cast<unsigned>(-1);
    }

    bool is_zero_register(const Context& ctx, unsigned reg)
    {
        const llvm::StringRef name = ctx.regs.info().getName(reg);
        return name == "XZR" || name == "WZR";
    }
} // namespace

void decode_aarch64(Context& ctx, StructuredInstruction& out)
{
    const llvm::StringRef name = ctx.name;
    const unsigned count = ctx.inst.getNumOperands();

    if (name_in(name, { "BRK", "UDF", "HLT" })) {
        out.is_trap = true;
        if (!ctx.desc.isTrap()) {
            note_target_code(out, "flag:trap");
        }
    }
    if (name_in(name, { "SVC" })) {
        out.is_syscall = true;
        note_target_code(out, "flag:syscall");
    }

    // Addresses that are not memory accesses: ADR and ADRP give a PC-relative value.
    if ((name == "ADR" || name == "ADRP") && count >= 2 && ctx.is_imm(1)) {
        const int64_t imm = ctx.imm(1);
        const uint64_t target = name == "ADRP" ? (ctx.address & ~uint64_t { 0xfff }) + static_cast<uint64_t>(imm * 4096)
                                               : ctx.address + static_cast<uint64_t>(imm);
        out.operands[1].kind = OperandKind::PcRelative;
        out.operands[1].has_target = true;
        out.operands[1].target = target;
        note_target_code(out, "pc_relative_target");
    }

    if (!out.may_load && !out.may_store) {
        return;
    }

    MemoryAccess access;
    access.decomposed = false;

    Form form = parse_single_pair(name);
    if (!form.known) {
        form = parse_ordered(name);
    }
    if (!form.known) {
        form = parse_ordered_offset(name);
    }

    if (form.known) {
        access.direction = form.direction;
        access.width_bytes = form.width;
        access.width_source = form.width != 0 ? "opcode" : "";
        access.writeback = form.writeback;
        if (form.is_literal) {
            // [Rt, imm]: the offset is in words from the instruction's address.
            if (count >= 2 && ctx.is_imm(count - 1)) {
                access.pc_relative = true;
                access.has_address = true;
                access.address = ctx.address + static_cast<uint64_t>(ctx.imm(count - 1) * 4);
                access.displacement = ctx.imm(count - 1) * 4;
                access.first_operand = static_cast<int32_t>(count - 1);
                access.operand_count = 1;
                access.decomposed = true;
                set_operand_role(out, count - 1, "displacement", 0);
            }
        } else if (form.is_register_offset) {
            // [..., Rn, Rm, extend/sign flag, shift flag]
            if (count >= 5 && ctx.is_reg(count - 4) && ctx.is_reg(count - 3) && ctx.is_imm(count - 2)
                && ctx.is_imm(count - 1)) {
                access.base = ctx.regs.get(ctx.reg_id(count - 4));
                access.index = ctx.regs.get(ctx.reg_id(count - 3));
                const bool signed_extend = ctx.imm(count - 2) != 0;
                const bool shifted = ctx.imm(count - 1) != 0;
                access.index_extend
                    = form.index_is_word ? (signed_extend ? "sxtw" : "uxtw") : (signed_extend ? "sxtx" : "lsl");
                // The shift is the element size's log2 whenever the instruction's shift flag is set. For a
                // prefetch the amount is fixed by the instruction.
                access.index_shift = shifted && form.element != 0 ? log2_exact(form.element) : 0;
                access.scale = int64_t { 1 } << access.index_shift;
                access.first_operand = static_cast<int32_t>(count - 4);
                access.operand_count = 4;
                access.decomposed = true;
                set_operand_role(out, count - 4, "base", 0);
                set_operand_role(out, count - 3, "index", 0);
                set_operand_role(out, count - 2, "extend", 0);
                set_operand_role(out, count - 1, "shift", 0);
            }
        } else if (form.no_offset && !form.has_trailing_imm) {
            const unsigned base = last_register_before(ctx, count);
            if (base != static_cast<unsigned>(-1)) {
                // RCPC3 `stlr w0, [x1, #-4]!` moves the base down by the access size first; the offset is implied by
                // the opcode and is no operand. The post-indexed `ldapr w0, [x1], #4` reaches the base itself.
                if (access.writeback == Writeback::PreIndex) {
                    access.displacement = -static_cast<int64_t>(access.width_bytes);
                }
                access.base = ctx.regs.get(ctx.reg_id(base));
                access.first_operand = static_cast<int32_t>(base);
                access.operand_count = 1;
                access.decomposed = true;
                set_operand_role(out, base, "base", 0);
            }
        } else if (count >= 2 && ctx.is_reg(count - 2) && ctx.is_imm(count - 1)) {
            // [..., Rn, imm]: the offset of LDR/STR `ui` and of pairs counts elements, the offsets of the unscaled and
            // the pre- and post-indexed single forms count bytes.
            int64_t scale = 1;
            if (form.is_pair) {
                scale = form.element;
            } else if (!form.is_unscaled && form.writeback == Writeback::None) {
                scale = form.element;
            }
            access.displacement = ctx.imm(count - 1) * scale;
            access.base = ctx.regs.get(ctx.reg_id(count - 2));
            access.first_operand = static_cast<int32_t>(count - 2);
            access.operand_count = 2;
            access.decomposed = true;
            set_operand_role(out, count - 2, "base", 0);
            set_operand_role(out, count - 1, "displacement", 0);
        }
        if (form.is_prefetch) {
            access.direction = AccessDirection::None;
        }
        if (access.decomposed) {
            out.memory.push_back(std::move(access));
            // A pre-indexed access reaches base + imm and then updates the base to it, a post-indexed access
            // reaches the base itself. For post-indexing the immediate is the update, not part of the address.
            MemoryAccess& stored = out.memory.back();
            if (stored.writeback == Writeback::PostIndex) {
                stored.displacement = 0;
            }
            return;
        }
        out.memory.push_back(std::move(access));
        return;
    }

    // Structure loads and stores: LD1 to LD4 and ST1 to ST4.
    bool post = false;
    const uint32_t structure_bytes = structure_width(name, post);
    if (structure_bytes != 0) {
        const unsigned base = post ? count - 2 : last_register_before(ctx, count);
        if (base < count && ctx.is_reg(base)) {
            access.direction = direction_from_flags(ctx.desc);
            access.base = ctx.regs.get(ctx.reg_id(base));
            access.width_bytes = structure_bytes;
            access.width_source = "opcode";
            access.first_operand = static_cast<int32_t>(base);
            access.operand_count = 1;
            access.decomposed = true;
            set_operand_role(out, base, "base", 0);
            if (post) {
                access.writeback = Writeback::PostIndex;
                const unsigned increment = ctx.reg_id(count - 1);
                if (increment != 0 && !is_zero_register(ctx, increment)) {
                    // the register that the base is increased by, which is no index of the access
                    set_operand_role(out, count - 1, "writeback_offset", 0);
                }
            }
            out.memory.push_back(std::move(access));
            return;
        }
    }

    // Barriers and hints carry the load and store flags to stay ordered, and touch no address.
    if (is_ordering_only(ctx)) {
        out.memory_incomplete = false;
        return;
    }

    // Not decomposed: report the direction so the instruction shows up as incomplete.
    access.direction = direction_from_flags(ctx.desc);
    out.memory.push_back(std::move(access));
}

} // namespace nyxstone::structured
