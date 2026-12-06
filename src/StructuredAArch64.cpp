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
        if (text.ends_with(suffix)) {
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
                  // the unprivileged pairs of FEAT_LSUI, `ldtp x0, x1, [x2, #16]`, and their non-temporal forms
                  { "LDTNP", true, false, AccessDirection::Read }, { "STTNP", true, false, AccessDirection::Write },
                  { "LDTP", true, false, AccessDirection::Read }, { "STTP", true, false, AccessDirection::Write },
                  { "LDUR", false, true, AccessDirection::Read }, { "STUR", false, true, AccessDirection::Write },
                  { "LDTR", false, true, AccessDirection::Read }, { "STTR", false, true, AccessDirection::Write },
                  { "PRFUM", false, true, AccessDirection::None }, { "PRFM", false, false, AccessDirection::None },
                  { "LDP", true, false, AccessDirection::Read }, { "STP", true, false, AccessDirection::Write },
                  { "LDR", false, false, AccessDirection::Read }, { "STR", false, false, AccessDirection::Write } };
        Form form;
        for (const Stem& stem : STEMS) {
            if (!name.starts_with(stem.text)) {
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
            // The X forms of the unprivileged pairs have no type letter (`LDTPi`), and the empty type of the table
            // above means a 32-bit SIMD&FP register.
            if (rest.empty() && (name.starts_with("LDTP") || name.starts_with("STTP"))) {
                form.element = 8;
            }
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
            { "LDLAR", AccessDirection::Read }, { "LDAR", AccessDirection::Read },
            // FEAT_LRCPC3 pairs
            { "LDIAPP", AccessDirection::Read }, { "LDAPP", AccessDirection::Read },
            { "STILP", AccessDirection::Write }, { "STLXP", AccessDirection::Write },
            { "STLXR", AccessDirection::Write }, { "STXP", AccessDirection::Write }, { "STXR", AccessDirection::Write },
            { "STLLR", AccessDirection::Write }, { "STLR", AccessDirection::Write },
            { "LDADD", AccessDirection::ReadWrite }, { "LDCLR", AccessDirection::ReadWrite },
            { "LDEOR", AccessDirection::ReadWrite }, { "LDSET", AccessDirection::ReadWrite },
            { "LDSMAX", AccessDirection::ReadWrite }, { "LDSMIN", AccessDirection::ReadWrite },
            { "LDUMAX", AccessDirection::ReadWrite }, { "LDUMIN", AccessDirection::ReadWrite },
            { "SWP", AccessDirection::ReadWrite }, { "CASP", AccessDirection::ReadWrite },
            { "CAS", AccessDirection::ReadWrite } };
        Form form;
        // Forms whose names do not follow the stems below: the RCPC3 pair `ldap` and `stlp` (Arm ARM, LDAP, STLP) and
        // the lane forms `ldap1` and `stl1`, which move one 64-bit element; the unprivileged exclusives of FEAT_LSUI
        // (`ldtxr`, `ldatxr`, `sttxr`, `stltxr`), 32 or 64 bits; and the 64-byte atomic store `st64bv`.
        const auto fixed_form = [&](AccessDirection direction, uint32_t width) {
            form.direction = direction;
            form.element = width;
            form.width = width;
            form.no_offset = true;
            form.known = true;
            return form;
        };
        if (name == "LDAPi" || name == "STLPi") {
            return fixed_form(name == "LDAPi" ? AccessDirection::Read : AccessDirection::Write, 16);
        }
        if (name == "LDAP1" || name == "STL1") {
            return fixed_form(name == "LDAP1" ? AccessDirection::Read : AccessDirection::Write, 8);
        }
        if (name == "ST64BV" || name == "ST64BV0") {
            return fixed_form(AccessDirection::Write, 64);
        }
        if (name.starts_with("LDTXR") || name.starts_with("LDATXR") || name.starts_with("STTXR")
            || name.starts_with("STLTXR")) {
            const llvm::StringRef tail = name.starts_with("ST") ? name.drop_back(name.ends_with("r") ? 1 : 0) : name;
            if (tail.ends_with("W") || tail.ends_with("X")) {
                return fixed_form(name.starts_with("ST") ? AccessDirection::Write : AccessDirection::Read,
                    tail.ends_with("W") ? 4 : 8);
            }
        }
        // FEAT_THE read-check-write atomics: `rcwcas`, `rcwclr`, `rcwset` and `rcwswp`, with an S for the software
        // form, a P for the 128-bit form and the A and L orderings (Arm ARM, RCWCAS, RCWSWP).
        if (name.starts_with("RCW")) {
            llvm::StringRef tail = name.drop_front(3);
            if (tail.starts_with("SCAS")) {
                tail = tail.drop_front(1); // `RCWSCAS`: the S of the software form comes first for CAS only
            }
            if (name_in(tail.take_front(3), { "CAS", "CLR", "SET", "SWP" })) {
                tail = tail.drop_front(3);
                tail.consume_front("S");
                const bool pair = tail.consume_front("P");
                if (tail.find_first_not_of("AL") == llvm::StringRef::npos) {
                    return fixed_form(AccessDirection::ReadWrite, pair ? 16 : 8);
                }
            }
        }
        for (const Stem& stem : STEMS) {
            if (!name.starts_with(stem.text)) {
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
            // and LLVM names the load `LDAPRWpre` all the same, so the stem decides.
            if (form.writeback != Writeback::None) {
                form.writeback = stem.direction == AccessDirection::Read ? Writeback::PostIndex : Writeback::PreIndex;
            }
            const bool pair = stem_name.ends_with("XP") || stem_name == "CASP" || stem_name == "LDIAPP"
                || stem_name == "LDAPP" || stem_name == "STILP";
            // The type is the last letter. A and L before it mark acquire and release.
            if (rest.empty()) {
                return Form {};
            }
            uint32_t element = 0;
            // `LDAPPi` is the only form of `ldapp`, with X registers. The 128-bit atomics `SWPP`, `LDCLRP` and
            // `LDSETP` carry the acquire and release letters after their P: `SWPPAL`.
            if (stem_name == "LDAPP" && rest == "i") {
                rest = "X";
            }
            const bool atomic_pair = rest.starts_with("P") && !pair;
            switch (atomic_pair ? 'P' : rest.back()) {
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
            for (size_t index = atomic_pair ? 1 : 0; index + (atomic_pair ? 0 : 1) < rest.size(); ++index) {
                if (rest[index] != 'A' && rest[index] != 'L' && rest[index] != 'T') {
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
        if (name.starts_with("LDAPUR")) {
            rest = name.drop_front(6);
            form.direction = AccessDirection::Read;
        } else if (name.starts_with("STLUR")) {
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
        if (name.size() < 4 || (!name.starts_with("LD") && !name.starts_with("ST")) || name[2] < '1' || name[2] > '4') {
            return 0;
        }
        const uint32_t count = static_cast<uint32_t>(name[2] - '0');
        llvm::StringRef rest = name.drop_front(3);
        uint32_t registers = 0;
        if (rest.starts_with("One")) {
            registers = 1;
            rest = rest.drop_front(3);
        } else if (rest.starts_with("Two")) {
            registers = 2;
            rest = rest.drop_front(3);
        } else if (rest.starts_with("Three")) {
            registers = 3;
            rest = rest.drop_front(5);
        } else if (rest.starts_with("Four")) {
            registers = 4;
            rest = rest.drop_front(4);
        }
        if (registers != 0 && rest.starts_with("v")) {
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
        if (registers == 0 && rest.starts_with("R") && rest.size() > 2 && rest[1] == 'v') {
            // replicate: one element per structure member
            const char element = rest.back();
            const uint32_t element_bytes = element == 'b' ? 1 : element == 'h' ? 2 : element == 's' ? 4 : 8;
            return count * element_bytes;
        }
        if (registers == 0 && rest.starts_with("i")) {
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

    void set_writeback_offset(MemoryAccess& access, int64_t offset)
    {
        access.has_writeback_offset = true;
        access.writeback_offset = offset;
    }

    // The memory tagging extension and the pointer-authenticated loads: `stg`, `stzg`, `st2g`, `stz2g`, `stgp`,
    // `ldg`, `ldraa` and `ldrab`. The offset immediate is scaled by the 16-byte tag granule (8 bytes for `ldraa` and
    // `ldrab`), and the base is the register that precedes the immediate.
    bool decode_tag_and_authenticated(Context& ctx, StructuredInstruction& out)
    {
        const llvm::StringRef name = ctx.name;
        struct Form {
            const char* stem;
            AccessDirection direction;
            uint32_t width;
            int64_t scale;
            bool tags_only;
        };
        // The width is that of the data or, for `stg` and `st2g` and `ldg`, of the granules whose tags are accessed.
        static const Form FORMS[]
            = { { "STZ2G", AccessDirection::Write, 32, 16, false }, { "STZG", AccessDirection::Write, 16, 16, false },
                  { "ST2G", AccessDirection::Write, 32, 16, true }, { "STGP", AccessDirection::Write, 16, 16, false },
                  { "STG", AccessDirection::Write, 16, 16, true }, { "LDG", AccessDirection::Read, 16, 16, true },
                  { "LDRAA", AccessDirection::Read, 8, 8, false }, { "LDRAB", AccessDirection::Read, 8, 8, false } };
        for (const Form& form : FORMS) {
            if (!name.starts_with(form.stem)) {
                continue;
            }
            const llvm::StringRef rest = name.drop_front(llvm::StringRef(form.stem).size());
            Writeback writeback = Writeback::None;
            if (rest == "PreIndex" || rest == "pre" || rest == "writeback") {
                writeback = Writeback::PreIndex;
            } else if (rest == "PostIndex" || rest == "post") {
                writeback = Writeback::PostIndex;
            } else if (rest != "i" && rest != "indexed" && !(rest.empty() && name == "LDG")) {
                continue;
            }
            const unsigned count = ctx.inst.getNumOperands();
            if (count < 3 || !ctx.is_imm(count - 1) || !ctx.is_reg(count - 2)) {
                return false;
            }
            MemoryAccess access;
            access.direction = form.direction;
            access.width_bytes = form.width;
            access.width_source = "opcode";
            access.allocation_tags_only = form.tags_only;
            access.writeback = writeback;
            access.base = ctx.regs.get(ctx.reg_id(count - 2));
            const int64_t offset = ctx.imm(count - 1) * form.scale;
            if (writeback == Writeback::PostIndex) {
                set_writeback_offset(access, offset);
            } else {
                access.displacement = offset;
                if (writeback == Writeback::PreIndex) {
                    set_writeback_offset(access, offset);
                }
            }
            access.first_operand = static_cast<int32_t>(count - 2);
            access.operand_count = 2;
            access.decomposed = true;
            set_operand_role(out, count - 2, "base", 0);
            set_operand_role(
                out, count - 1, writeback == Writeback::PostIndex ? "writeback_offset" : "displacement", 0);
            out.memory.push_back(std::move(access));
            return true;
        }
        return false;
    }

    // The SVE and SME contiguous loads and stores, and the SVE fills and spills (`ldr z0, [x0, #1, mul vl]`). The
    // extent of such an access depends on the run-time vector length, so `width_bytes` stays 0 and the access says in
    // which units its extent and its immediate displacement are. The replicating loads (`ld1rw`, `ld1rqb`) have a
    // fixed size and an immediate in bytes. Gathers, scatters and prefetches are element-addressed, and the SME tile
    // and array accesses are one vector long.
    bool decode_sve_contiguous(Context& ctx, StructuredInstruction& out)
    {
        const llvm::StringRef name = ctx.name;
        const unsigned count = ctx.inst.getNumOperands();
        for (const char* excluded : { "ZZR", "SCALED", "XTW", "MXIPXX", "_ZA", "PZI" }) {
            if (name.find(excluded) != llvm::StringRef::npos) {
                return false;
            }
        }
        if (count < 3 || name.starts_with("G") || name.starts_with("PRF") || name.starts_with("SST")) {
            return false;
        }
        const bool has_imm = ctx.is_imm(count - 1);
        const unsigned base = count - 2;
        if ((!has_imm && !ctx.is_reg(count - 1)) || !ctx.is_reg(base)) {
            return false;
        }

        MemoryAccess access;
        if (name_in(name, { "LDR_ZXI", "STR_ZXI", "LDR_PXI", "STR_PXI" })) {
            // A whole vector (a predicate is an eighth of one), stored at `imm` vector lengths from the base.
            access.direction = name.starts_with("LDR") ? AccessDirection::Read : AccessDirection::Write;
            access.vl_scaled = true;
            access.vl_unit_divisor = name.ends_with("PXI") ? 8 : 1;
        } else {
            struct Stem {
                const char* text;
                bool load;
                uint32_t registers;
            };
            static const Stem STEMS[] = { { "LDNF1", true, 1 }, { "LDFF1", true, 1 }, { "LDNT1", true, 1 },
                { "LD1RQ_", true, 1 }, { "LD1RO_", true, 1 }, { "LD1R", true, 1 }, { "LD1", true, 1 },
                { "LD2", true, 2 }, { "LD3", true, 3 }, { "LD4", true, 4 }, { "STNT1", false, 1 }, { "ST1", false, 1 },
                { "ST2", false, 2 }, { "ST3", false, 3 }, { "ST4", false, 4 } };
            const Stem* stem = std::find_if(std::begin(STEMS), std::end(STEMS),
                [&](const Stem& candidate) { return name.starts_with(candidate.text); });
            if (stem == std::end(STEMS)) {
                return false;
            }
            llvm::StringRef rest = name.drop_front(llvm::StringRef(stem->text).size());
            const llvm::StringRef stem_name(stem->text);
            const bool block = stem_name == "LD1RQ_" || stem_name == "LD1RO_";
            const bool replicate = block || stem_name == "LD1R";
            if (!block) {
                rest.consume_front("S"); // the sign-extending forms: ld1sb, ld1sh, ld1sw
            }
            const auto size_of = [](char letter) -> uint32_t {
                switch (letter) {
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
            };
            const uint32_t element = rest.empty() ? 0 : size_of(rest.front());
            if (element == 0) {
                return false; // the NEON structure loads (`LD1Onev16b`) and everything else
            }
            rest = rest.drop_front(1);
            uint32_t register_element = element;
            uint32_t registers = stem->registers;
            llvm::SmallVector<llvm::StringRef, 6> tokens;
            rest.split(tokens, '_', -1, false);
            for (const llvm::StringRef token : tokens) {
                if (token == "H" || token == "S" || token == "D" || token == "Q") {
                    register_element = token == "H" ? 2 : token == "S" ? 4 : token == "D" ? 8 : 16;
                } else if (token == "2Z") {
                    registers = 2;
                } else if (token == "4Z") {
                    registers = 4;
                } else if (token != "IMM" && token != "ZRI" && token != "ZRR" && token != "STRIDED") {
                    return false;
                }
            }
            access.direction = stem->load ? AccessDirection::Read : AccessDirection::Write;
            uint32_t immediate_unit = 1;
            if (replicate) {
                access.width_bytes = block ? (stem_name == "LD1RQ_" ? 16 : 32) : element;
                access.width_source = "opcode";
                immediate_unit = access.width_bytes;
            } else {
                access.vl_scaled = true;
                access.vl_unit_count = registers;
                // A register's elements are `register_element` bytes wide and memory's `element`: one memory vector
                // is VL * element / register_element bytes. The structure forms and `.q` loads keep their own sizes.
                access.vl_unit_divisor = stem->registers > 1 ? 1 : register_element / element;
                immediate_unit = registers;
            }
            if (has_imm) {
                access.displacement = ctx.imm(count - 1) * immediate_unit;
                access.displacement_in_vl_units = access.vl_scaled;
            } else if (!is_zero_register(ctx, ctx.reg_id(count - 1))) {
                access.index = ctx.regs.get(ctx.reg_id(count - 1));
                // The index register is shifted by the size of the memory element.
                access.index_extend = element > 1 ? "lsl" : "";
                access.index_shift = element > 1 ? log2_exact(element) : 0;
                access.scale = element;
                set_operand_role(out, count - 1, "index", 0);
            }
        }
        if (name_in(name, { "LDR_ZXI", "STR_ZXI", "LDR_PXI", "STR_PXI" })) {
            access.displacement = ctx.imm(count - 1);
            access.displacement_in_vl_units = true;
        }
        if (has_imm) {
            set_operand_role(out, count - 1, "displacement", 0);
        }
        access.base = ctx.regs.get(ctx.reg_id(base));
        set_operand_role(out, base, "base", 0);
        access.first_operand = static_cast<int32_t>(base);
        access.operand_count = static_cast<int32_t>(count - base);
        access.decomposed = true;
        out.memory.push_back(std::move(access));
        return true;
    }

    // The memory size that a letter of an SVE or SME opcode name stands for.
    uint32_t sve_memory_size(char letter)
    {
        switch (letter) {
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

    // The memory copy and set instructions of FEAT_MOPS (Arm ARM, CPYP, CPYM, CPYE, SETP, SETM, SETE and their `f`, `g`
    // and `n`, `rt`, `wt` and `t` forms): the destination and source pointers and the byte count are registers, which
    // the instruction advances. The size is in a register, so `width_bytes` is 0 and `width_source` is `size_register`.
    bool decode_memory_copy_set(Context& ctx, StructuredInstruction& out)
    {
        const llvm::StringRef name = ctx.name;
        const bool copy = name.starts_with("CPY");
        const bool set = name.starts_with("SET") || name.starts_with("MOPSSETG");
        const unsigned count = ctx.inst.getNumOperands();
        if ((!copy && !set) || count < 5) {
            return false;
        }
        const unsigned dest = count - 3;
        const unsigned middle = count - 2;
        const unsigned last = count - 1;
        if (!ctx.is_reg(dest) || !ctx.is_reg(middle) || !ctx.is_reg(last)) {
            return false;
        }
        const auto pointer = [&](unsigned operand, AccessDirection direction) {
            MemoryAccess access;
            access.direction = direction;
            access.base = ctx.regs.get(ctx.reg_id(operand));
            access.width_source = "size_register";
            access.writeback = Writeback::PostIndex;
            access.decomposed = true;
            access.first_operand = static_cast<int32_t>(operand);
            access.operand_count = 1;
            set_operand_role(out, operand, "base", static_cast<int32_t>(out.memory.size()));
            return access;
        };
        out.memory.push_back(pointer(dest, AccessDirection::Write));
        if (copy) {
            out.memory.push_back(pointer(middle, AccessDirection::Read));
            set_operand_role(out, last, "size", 0);
        } else {
            set_operand_role(out, middle, "size", 0);
        }
        return true;
    }

    // SVE gathers, scatters, non-temporal accesses with a vector base, and prefetches (Arm ARM, LD1B (scalar plus
    // vector), LD1W (vector plus immediate), LDNT1B (vector plus scalar), ST1B, PRFB, ...). Each active element makes
    // its own access, so the access is `element_addressed`.
    bool decode_sve_element_addressed(Context& ctx, StructuredInstruction& out)
    {
        const llvm::StringRef name = ctx.name;
        const unsigned count = ctx.inst.getNumOperands();
        if (count < 4) {
            return false;
        }
        struct Stem {
            const char* text;
            AccessDirection direction;
        };
        static const Stem STEMS[] = { { "GLDFF1", AccessDirection::Read }, { "GLD1", AccessDirection::Read },
            { "LDNT1", AccessDirection::Read }, { "SST1", AccessDirection::Write }, { "STNT1", AccessDirection::Write },
            { "PRF", AccessDirection::None } };
        const Stem* stem = std::find_if(std::begin(STEMS), std::end(STEMS),
            [&](const Stem& candidate) { return name.starts_with(candidate.text); });
        if (stem == std::end(STEMS)) {
            return false;
        }
        llvm::StringRef rest = name.drop_front(llvm::StringRef(stem->text).size());
        const bool prefetch = stem->direction == AccessDirection::None;
        if (!prefetch) {
            rest.consume_front("S"); // the sign-extending loads
        }
        const uint32_t memory = rest.empty() ? 0 : sve_memory_size(rest.front());
        if (memory == 0) {
            return false;
        }
        rest = rest.drop_front(1);
        uint32_t container = 0;
        bool immediate = false;
        bool scaled = prefetch;
        bool vector_base = false;
        bool scalar_offset = false;
        bool vector_index = false;
        const char* extend = "";
        llvm::SmallVector<llvm::StringRef, 6> tokens;
        rest.split(tokens, '_', -1, false);
        for (const llvm::StringRef token : tokens) {
            if (token == "S") {
                container = 4;
            } else if (token == "D") {
                container = 8;
            } else if (token == "IMM" || token == "PZI") {
                immediate = true;
                vector_base = true;
            } else if (token == "ZZR") {
                scalar_offset = true;
                vector_base = true;
            } else if (token == "SCALED") {
                scaled = true;
                vector_index = true;
            } else if (token == "SXTW") {
                extend = "sxtw";
                vector_index = true;
            } else if (token == "UXTW") {
                extend = "uxtw";
                vector_index = true;
            } else if (token == "PRI" || token == "PRR") {
                // the contiguous prefetches, below
            } else {
                return false;
            }
        }
        const bool prefetch_scalar_immediate = prefetch && name.ends_with("_PRI");
        const bool prefetch_scalar_register = prefetch && name.ends_with("_PRR");
        // No suffix: the vector base of `GLD1Q` holds 128-bit elements, and `GLD1D` and `GLD1W_IMM` have 64- and
        // 32-bit ones.
        if (container == 0) {
            container = memory == 16 ? 16 : memory == 8 ? 8 : 4;
        }
        // `ld1q {z0.q}, p0/z, [z1.d, x2]` has a vector base and a scalar offset, like the non-temporal forms.
        if (memory == 16 && !prefetch) {
            vector_base = true;
            scalar_offset = true;
        }
        // `ld1b {z0.d}, p0/z, [x1, z2.d]` has no extend, nor does an unscaled 64-bit offset.
        if (!immediate && !scalar_offset && !prefetch_scalar_immediate && !prefetch_scalar_register) {
            vector_index = true;
        }
        // The operands end with the address: governing predicate, then the base and the index or immediate.
        const unsigned last = count - 1;
        const unsigned base = count - 2;
        if (!ctx.is_reg(base)) {
            return false;
        }

        MemoryAccess access;
        access.direction = stem->direction;
        access.decomposed = true;
        access.first_operand = static_cast<int32_t>(base);
        access.operand_count = 2;
        access.base = ctx.regs.get(ctx.reg_id(base));
        set_operand_role(out, base, "base", 0);
        if (prefetch_scalar_immediate) {
            // `prfb pldl1keep, p0, [x1, #1, mul vl]`: the offset counts vector lengths.
            access.vl_scaled = true;
            access.displacement = ctx.imm(last);
            access.displacement_in_vl_units = true;
            set_operand_role(out, last, "displacement", 0);
        } else if (prefetch_scalar_register) {
            // `prfh pldl1keep, p0, [x1, x2, lsl #1]`: the index register is scaled by the element size.
            if (!ctx.is_reg(last)) {
                return false;
            }
            if (!is_zero_register(ctx, ctx.reg_id(last))) {
                access.index = ctx.regs.get(ctx.reg_id(last));
                access.index_extend = memory > 1 ? "lsl" : "";
                access.index_shift = memory > 1 ? log2_exact(memory) : 0;
                access.scale = memory;
                set_operand_role(out, last, "index", 0);
            }
        } else {
            access.element_addressed = true;
            access.element_container_bytes = container;
            access.base_is_vector = vector_base;
            if (!prefetch) {
                access.width_bytes = memory;
                access.width_source = "opcode";
            }
            if (immediate) {
                // The 5-bit immediate counts elements of the memory size.
                if (!ctx.is_imm(last)) {
                    return false;
                }
                access.displacement = ctx.imm(last) * memory;
                set_operand_role(out, last, "displacement", 0);
            } else {
                if (!ctx.is_reg(last)) {
                    return false;
                }
                access.index = ctx.regs.get(ctx.reg_id(last));
                access.index_is_vector = vector_index;
                access.operand_count = 2;
                set_operand_role(out, last, "index", 0);
                if (vector_index) {
                    access.index_extend = extend;
                    if (scaled && memory > 1) {
                        access.index_shift = log2_exact(memory);
                        access.scale = memory;
                        if (access.index_extend.empty()) {
                            access.index_extend = "lsl";
                        }
                    }
                }
            }
        }
        out.memory.push_back(std::move(access));
        return true;
    }

    // The SME accesses to ZA: a slice of a tile, `ld1w {za0h.s[w12, 0]}, p0/z, [x0, x1, lsl #2]`, and a whole array
    // vector, `ldr za[w12, 0], [x0, #0, mul vl]` (Arm ARM, LD1W (SME), LDR (array vector)). Both touch at most one
    // streaming vector length of memory.
    bool decode_sme_array(Context& ctx, StructuredInstruction& out)
    {
        const llvm::StringRef name = ctx.name;
        const unsigned count = ctx.inst.getNumOperands();
        // `ldr zt0, [x0]` and `str zt0, [x0]` move the 512-bit lookup table register (Arm ARM, LDR (ZT0)).
        if ((name == "LDR_TX" || name == "STR_TX") && count == 2 && ctx.is_reg(1)) {
            MemoryAccess table;
            table.direction = name.starts_with("LD") ? AccessDirection::Read : AccessDirection::Write;
            table.base = ctx.regs.get(ctx.reg_id(1));
            table.width_bytes = 64;
            table.width_source = "opcode";
            table.decomposed = true;
            table.first_operand = 1;
            table.operand_count = 1;
            set_operand_role(out, 1, "base", 0);
            out.memory.push_back(std::move(table));
            return true;
        }
        const bool slice = name.contains("_MXIPXX_");
        const bool array = name == "LDR_ZA" || name == "STR_ZA";
        if ((!slice && !array) || count < 5) {
            return false;
        }
        MemoryAccess access;
        access.direction = name.starts_with("LD") ? AccessDirection::Read : AccessDirection::Write;
        access.vl_scaled = true;
        access.decomposed = true;
        if (slice) {
            // The tile type letter: `S` is the 32-bit element, as in `za0h.s`.
            const uint32_t memory = name.back() == 'S' ? 4 : sve_memory_size(name.back());
            const unsigned base = count - 2;
            if (memory == 0 || !ctx.is_reg(base) || !ctx.is_reg(count - 1)) {
                return false;
            }
            access.base = ctx.regs.get(ctx.reg_id(base));
            set_operand_role(out, base, "base", 0);
            access.first_operand = static_cast<int32_t>(base);
            access.operand_count = 2;
            if (!is_zero_register(ctx, ctx.reg_id(count - 1))) {
                access.index = ctx.regs.get(ctx.reg_id(count - 1));
                access.index_extend = memory > 1 ? "lsl" : "";
                access.index_shift = memory > 1 ? log2_exact(memory) : 0;
                access.scale = memory;
                set_operand_role(out, count - 1, "index", 0);
            }
        } else {
            if (!ctx.is_reg(count - 2) || !ctx.is_imm(count - 1)) {
                return false;
            }
            access.base = ctx.regs.get(ctx.reg_id(count - 2));
            access.displacement = ctx.imm(count - 1);
            access.displacement_in_vl_units = true;
            set_operand_role(out, count - 2, "base", 0);
            set_operand_role(out, count - 1, "displacement", 0);
            access.first_operand = static_cast<int32_t>(count - 2);
            access.operand_count = 2;
        }
        out.memory.push_back(std::move(access));
        return true;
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

    // `sysl` reads a system operation into Xt, which LLVM lists as a use. `mrs` of NZCV reads the flags and `msr` to
    // NZCV writes them (Arm ARM, MRS and MSR (register)), where LLVM puts an NZCV definition on `mrs` and none on
    // `msr`. The `msr` forms that write a PSTATE field (`msr DAIFSet, #2`) touch no flag.
    if (name == "SYSLxt" && ctx.is_reg(0) && ctx.reg_id(0) != 0) {
        out.operands[0].is_def = true;
        out.operands[0].is_use = false;
        const RegisterRef& target = ctx.regs.get(ctx.reg_id(0));
        out.regs_read.erase(std::remove_if(out.regs_read.begin(), out.regs_read.end(),
                                [&](const RegisterAccess& entry) { return entry.reg == target && !entry.implicit; }),
            out.regs_read.end());
        add_register(out.regs_written, target, false);
        note_target_code(out, "sysl_def");
    }
    if (name_in(name, { "MRS", "MSR", "MSRpstateImm1", "MSRpstateImm4" })) {
        constexpr int64_t NZCV_ENCODING = 0xda10;
        const unsigned nzcv = ctx.regs.find("NZCV");
        remove_implicit_register(out.regs_written, nzcv);
        const unsigned sysreg = name == "MRS" ? 1 : 0;
        if (name_in(name, { "MRS", "MSR" }) && ctx.is_imm(sysreg) && ctx.imm(sysreg) == NZCV_ENCODING) {
            if (name == "MRS") {
                add_register(out.regs_read, ctx.regs.get(nzcv), true);
            } else {
                add_register(out.regs_written, ctx.regs.get(nzcv), true);
            }
            note_target_code(out, "nzcv_access");
        }
    }

    // `prfm` names an address and accesses nothing; LLVM flags it neither as a load nor as a store.
    const bool prefetch = name.starts_with("PRF");
    if (!out.may_load && !out.may_store && !prefetch) {
        return;
    }
    if (decode_tag_and_authenticated(ctx, out)) {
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
                    set_writeback_offset(access, access.displacement);
                } else if (access.writeback == Writeback::PostIndex) {
                    set_writeback_offset(access, static_cast<int64_t>(access.width_bytes));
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
            if (form.writeback != Writeback::None) {
                set_writeback_offset(access, access.displacement);
            }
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

    if (decode_sve_contiguous(ctx, out) || decode_sve_element_addressed(ctx, out) || decode_sme_array(ctx, out)
        || decode_memory_copy_set(ctx, out)) {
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
                } else {
                    // `ld1 {v0.16b}, [x0], #16`: the immediate form is encoded with XZR, and adds the transfer size
                    set_writeback_offset(access, static_cast<int64_t>(structure_bytes));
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
    // The FP8 conversions and dot products (`fcvtn v0.8b, v1.4s, v2.4s`, `fdot`) carry the load flag in LLVM's tables
    // because they read FPMR, and no operand of theirs is an address. Every real access, including the PC-relative
    // literal loads handled above, is written with a bracket that opens on an X register, SP or a vector base, whereas
    // the lane of `fdot z0.h, z1.b, z2.b[1]` and the slice of a tile move (`za0h.b[w12, 1]`) open on a number or a W
    // register.
    const bool bracket_address = ctx.text.find("[x") != llvm::StringRef::npos
        || ctx.text.find("[sp") != llvm::StringRef::npos || ctx.text.find("[z") != llvm::StringRef::npos;
    if (!bracket_address) {
        out.memory_incomplete = false;
        note_target_code(out, "no_address");
        return;
    }

    // Not decomposed: report the direction so the instruction shows up as incomplete.
    access.direction = direction_from_flags(ctx.desc);
    out.memory.push_back(std::move(access));
}

} // namespace nyxstone::structured
