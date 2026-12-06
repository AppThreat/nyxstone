#include "StructuredBuilder.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <llvm/ADT/APInt.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Config/llvm-config.h>
#include <llvm/Support/raw_ostream.h>
#pragma GCC diagnostic pop

#include <algorithm>
#include <cctype>

namespace nyxstone::structured {

namespace {
    const RegisterRef EMPTY_REGISTER {};

    std::vector<unsigned> implicit_registers(const llvm::MCInstrDesc& desc, bool uses)
    {
        const llvm::ArrayRef<llvm::MCPhysReg> registers = uses ? desc.implicit_uses() : desc.implicit_defs();
        return { registers.begin(), registers.end() };
    }

    void add_unique(std::vector<RegisterAccess>& list, const RegisterRef& reg, bool implicit, bool clears_upper)
    {
        if (!reg.valid() || reg.is_zero) {
            return;
        }
        const auto existing
            = std::find_if(list.begin(), list.end(), [&](const RegisterAccess& entry) { return entry.reg == reg; });
        if (existing != list.end()) {
            // An explicit mention wins over an implicit one, and a clearing write wins over a plain one.
            existing->implicit = existing->implicit && implicit;
            existing->clears_upper = existing->clears_upper || clears_upper;
            return;
        }
        list.push_back(RegisterAccess { reg, implicit, clears_upper });
    }

    // The registers that the printed operand list names as operands of their own, lowercase. A register inside a
    // memory operand (`[rdi]`, `(r3)`) is not one of them, because the printer writes it as part of an address and the
    // instruction's own use of the register (the update of a stack pointer, the string instructions' index registers)
    // is not written. A register list (`{r0, r1}`) is split into its registers.
    std::vector<std::string> printed_operand_registers(llvm::StringRef text)
    {
        std::vector<std::string> names;
        text = text.trim();
        // The mnemonic and any prefix belong to the first operand's segment, whose last word is the operand.
        std::string segment;
        int depth = 0;
        const auto flush = [&]() {
            llvm::StringRef word = llvm::StringRef(segment).trim();
            const size_t space = word.find_last_of(" \t");
            if (space != llvm::StringRef::npos) {
                word = word.substr(space + 1);
            }
            word = word.trim("{}!^ \t");
            if (!word.empty() && word.find_first_of("[]()") == llvm::StringRef::npos) {
                names.push_back(word.lower());
            }
            segment.clear();
        };
        for (const char c : text) {
            if (c == '[' || c == '(') {
                ++depth;
            } else if (c == ']' || c == ')') {
                depth = std::max(0, depth - 1);
            }
            if (c == ',' && depth == 0) {
                flush();
            } else {
                segment.push_back(c);
            }
        }
        flush();
        return names;
    }
} // namespace

uint64_t vfp_expand_immediate(uint64_t imm8, unsigned exponent_bits, unsigned fraction_bits)
{
    const uint64_t sign = (imm8 >> 7) & 1;
    const bool b6 = ((imm8 >> 6) & 1) != 0;
    const unsigned middle_bits = exponent_bits - 3;
    const uint64_t exponent = ((b6 ? 0 : uint64_t { 1 }) << (exponent_bits - 1))
        | ((b6 ? (uint64_t { 1 } << middle_bits) - 1 : 0) << 2) | ((imm8 >> 4) & 3);
    const uint64_t fraction = (imm8 & 0xf) << (fraction_bits - 4);
    return (sign << (exponent_bits + fraction_bits)) | (exponent << fraction_bits) | fraction;
}

// Register tuples (`X0_X1`, `R0_R1`, `D0_D1`, `LR_XZR`, `X10_PD`, PPC register pairs) are super-registers in LLVM's
// tables but not registers that code names, so the family search skips them. A tuple's name joins the names of two
// registers with underscores.
void RegisterTable::tuple_members(unsigned id, llvm::SmallVectorImpl<unsigned>& members)
{
    // Only the tuples whose name joins the names of their members; the PowerPC pairs and accumulators keep their own
    // name.
    const llvm::StringRef name = m_register_info.getName(id);
    if (id == 0 || name.find('_') == llvm::StringRef::npos || !is_tuple(id)) {
        return;
    }
    llvm::SmallVector<llvm::StringRef, 8> parts;
    name.split(parts, '_');
    for (const llvm::StringRef part : parts) {
        const unsigned member = find(part);
        if (member != 0) {
            members.push_back(member);
        }
    }
}

bool RegisterTable::is_tuple(unsigned id)
{
    const llvm::StringRef name = m_register_info.getName(id);
    if (name.find('_') != llvm::StringRef::npos) {
        llvm::SmallVector<llvm::StringRef, 8> parts;
        name.split(parts, '_');
        const bool all_registers = std::all_of(
            parts.begin(), parts.end(), [&](llvm::StringRef part) { return part == "PD" || find(part) != 0; });
        if (all_registers) {
            return true;
        }
    }
    static const char* const PREFIXES[] = { "G8p", "Gp", "VSRp", "ACC", "UACC", "WACC", "DMR" };
    for (const char* prefix : PREFIXES) {
        const size_t length = std::char_traits<char>::length(prefix);
        if (name.starts_with(prefix) && name.size() > length
            && std::isdigit(static_cast<unsigned char>(name[length])) != 0) {
            return true;
        }
    }
    return false;
}

const RegisterRef& RegisterTable::get(unsigned id)
{
    if (id == 0) {
        return EMPTY_REGISTER;
    }
    auto found = m_cache.find(id);
    if (found != m_cache.end()) {
        return found->second;
    }
    RegisterRef ref;
    ref.id = id;
    ref.name = m_register_info.getName(id);
    {
        std::string text;
        llvm::raw_string_ostream stream(text);
        m_printer.printRegName(stream, id);
        stream.flush();
        ref.asm_name = std::move(text);
    }
    const unsigned root = family_root(id);
    ref.family = m_register_info.getName(root);
    const llvm::StringRef llvm_name = ref.name;
    ref.is_zero = (m_triple.isAArch64() && (llvm_name == "XZR" || llvm_name == "WZR"))
        || (m_triple.isMIPS() && (llvm_name == "ZERO" || llvm_name == "ZERO_64"))
        || (m_triple.isRISCV() && llvm_name == "X0")
        // PowerPC ZERO and ZERO8 are the RA = 0 operand, which reads the value 0 and not R0.
        || (m_triple.isPPC() && (llvm_name == "ZERO" || llvm_name == "ZERO8"))
        // x86 `eiz` and `riz` are the "no index register" placeholders that the disassembler shows in `lea esi, [esi +
        // eiz]`.
        || (m_triple.isX86() && (llvm_name == "EIZ" || llvm_name == "RIZ"));
    ref.width_bits = width_bits(id);
    return m_cache.emplace(id, std::move(ref)).first->second;
}

unsigned RegisterTable::find(llvm::StringRef llvm_name)
{
    if (m_by_name.empty()) {
        for (unsigned id = 1; id < m_register_info.getNumRegs(); ++id) {
            const char* name = m_register_info.getName(id);
            if (name != nullptr) {
                m_by_name.emplace(name, id);
            }
        }
    }
    const auto found = m_by_name.find(llvm_name.str());
    return found == m_by_name.end() ? 0 : found->second;
}

unsigned RegisterTable::family_root(unsigned id)
{
    unsigned current = id;
    // Each round moves to the widest super-register that is no tuple. Super-register lists are transitive in LLVM's
    // tables, so one round usually ends it, and the loop covers targets whose lists are not.
    for (int round = 0; round < 8; ++round) {
        unsigned best = current;
        uint32_t best_width = width_bits(current);
        for (const llvm::MCRegister super : m_register_info.superregs(current)) {
            if (is_tuple(super)) {
                continue;
            }
            const uint32_t width = width_bits(super);
            // PowerPC has two 64-bit registers over each 32-bit one: `X3`, and `S3` of the SPE register file, which
            // 64-bit PowerPC code does not use. The `X` register wins a tie.
            const bool prefer_x = m_triple.isPPC() && width == best_width && best != current
                && llvm::StringRef(m_register_info.getName(super)).starts_with("X")
                && !llvm::StringRef(m_register_info.getName(best)).starts_with("X");
            if (width > best_width || (width == best_width && best == current) || prefer_x) {
                best = super;
                best_width = width;
            }
        }
        if (best == current) {
            break;
        }
        current = best;
    }
    return current;
}

uint32_t RegisterTable::width_bits(unsigned id)
{
    // A register's width is the size of the largest register class that holds it. A class never gives a register more
    // bits than it has, but some classes are sized by what part of the register they use: x86's `LOW32_ADDR_ACCESS`
    // holds 64-bit registers and has size 32, and ARM's `FPWithVPR` holds `D16` with size 32.
    uint32_t chosen = 0;
    for (unsigned index = 0; index < m_register_info.getNumRegClasses(); ++index) {
        const llvm::MCRegisterClass& register_class = m_register_info.getRegClass(index);
        if (register_class.contains(id)) {
            chosen = std::max<uint32_t>(chosen, register_class.getSizeInBits());
        }
    }
    if (m_triple.isRISCV() && m_register_info.getName(id)[0] == 'X') {
        // RISC-V's integer register classes have a size that depends on XLEN, and the MC tables give none, so the
        // triple decides. A pair (`X10_X11`, for Zdinx and Zacas) is two registers wide.
        const llvm::StringRef name = m_register_info.getName(id);
        llvm::SmallVector<llvm::StringRef, 4> parts;
        name.split(parts, '_');
        const bool all_integer = std::all_of(parts.begin(), parts.end(), [](llvm::StringRef part) {
            return part.size() >= 2 && part[0] == 'X' && std::isdigit(static_cast<unsigned char>(part[1]));
        });
        if (all_integer && parts.size() <= 2) {
            return static_cast<uint32_t>(parts.size()) * (m_triple.isArch64Bit() ? 64 : 32);
        }
    }
    return chosen;
}

bool Context::is_memory_operand(unsigned index) const
{
    const llvm::MCOperandInfo* info = operand_info(index);
    return info != nullptr && info->OperandType == llvm::MCOI::OPERAND_MEMORY;
}

void set_operand_role(StructuredInstruction& out, unsigned operand, const char* role, int memory_index)
{
    if (operand < out.operands.size()) {
        out.operands[operand].role = role;
        out.operands[operand].memory_index = memory_index;
    }
}

bool is_ordering_only(const Context& ctx)
{
    if (!ctx.desc.hasUnmodeledSideEffects()) {
        return false;
    }
    for (unsigned index = 0; index < ctx.inst.getNumOperands(); ++index) {
        if (ctx.is_memory_operand(index)) {
            return false;
        }
        const llvm::MCOperandInfo* info = ctx.operand_info(index);
        const bool predicate = info != nullptr && info->isPredicate();
        if (ctx.reg_id(index) != 0 && !predicate) {
            return false;
        }
    }
    return true;
}

void add_register(std::vector<RegisterAccess>& list, const RegisterRef& reg, bool implicit)
{
    add_unique(list, reg, implicit, false);
}

void remove_implicit_register(std::vector<RegisterAccess>& list, unsigned reg)
{
    list.erase(std::remove_if(list.begin(), list.end(),
                   [&](const RegisterAccess& entry) { return entry.implicit && entry.reg.id == reg; }),
        list.end());
}

void note_target_code(StructuredInstruction& out, const char* what)
{
    if (std::find(out.target_code.begin(), out.target_code.end(), what) == out.target_code.end()) {
        out.target_code.emplace_back(what);
    }
}

bool name_in(llvm::StringRef name, std::initializer_list<const char*> names)
{
    return std::any_of(names.begin(), names.end(), [&](const char* candidate) { return name == candidate; });
}

AccessDirection direction_from_flags(const llvm::MCInstrDesc& desc)
{
    if (desc.mayLoad() && desc.mayStore()) {
        return AccessDirection::ReadWrite;
    }
    if (desc.mayLoad()) {
        return AccessDirection::Read;
    }
    if (desc.mayStore()) {
        return AccessDirection::Write;
    }
    return AccessDirection::None;
}

SharedTables::SharedTables(const llvm::Target& target, const llvm::Triple& triple,
    const llvm::MCRegisterInfo& register_info, const llvm::MCInstrInfo& instr_info, llvm::MCInstPrinter& printer)
    : triple(triple)
    , analysis(target.createMCInstrAnalysis(&instr_info))
    , regs(register_info, printer, this->triple)
{
}

StructuredBuilder::StructuredBuilder(SharedTables& tables, const llvm::MCRegisterInfo& register_info,
    const llvm::MCInstrInfo& instr_info, const llvm::MCSubtargetInfo& sti)
    : m_triple(tables.triple)
    , m_instr_info(instr_info)
    , m_sti(sti)
    , m_register_info(register_info)
    , m_analysis(tables.analysis.get())
    , m_regs(tables.regs)
{
}

StructuredInstruction StructuredBuilder::build(
    const llvm::MCInst& inst, uint64_t address, llvm::ArrayRef<uint8_t> bytes, llvm::StringRef text)
{
    StructuredInstruction out;
    out.address = address;
    out.size = static_cast<uint32_t>(bytes.size());
    out.bytes.assign(bytes.begin(), bytes.end());
    out.assembly = text.str();

    const llvm::MCInstrDesc& desc = m_instr_info.get(inst.getOpcode());
    out.opcode = inst.getOpcode();
    out.opcode_name = m_instr_info.getName(inst.getOpcode()).str();

    // The target's MCInstrAnalysis refines the descriptor's flags where the descriptor alone is wrong, f. i. ARM's
    // `pop {pc}`, which no flag marks as a return. Without an analysis object the descriptor stands alone.
    const llvm::MCInstrAnalysis* analysis = m_analysis;
    out.is_call = analysis != nullptr ? analysis->isCall(inst) : desc.isCall();
    out.is_return = analysis != nullptr ? analysis->isReturn(inst) : desc.isReturn();
    out.is_branch = analysis != nullptr ? analysis->isBranch(inst) : desc.isBranch();
    out.is_conditional_branch = analysis != nullptr ? analysis->isConditionalBranch(inst) : desc.isConditionalBranch();
    out.is_indirect_branch = analysis != nullptr ? analysis->isIndirectBranch(inst) : desc.isIndirectBranch();
    out.is_barrier = desc.isBarrier();
    out.is_trap = desc.isTrap();
    out.may_load = desc.mayLoad();
    out.may_store = desc.mayStore();
    out.has_delay_slot = desc.hasDelaySlot();
    out.is_predicable = desc.isPredicable();

    uint64_t target = 0;
    if (analysis != nullptr && (out.is_branch || out.is_call)
        && analysis->evaluateBranch(inst, address, out.size, target)) {
        out.has_branch_target = true;
        // The program counter of a 32-bit target has 32 bits: a branch target that goes below zero or past 2^32 wraps.
        if (m_triple.isArch32Bit()) {
            target &= 0xffffffffULL;
        }
        out.branch_target = target;
    }

    // Operands. The first `getNumDefs()` are definitions, variadic operands are definitions when the target says so
    // (ARM's load-multiple register list), and an optional definition, f. i. ARM's `cc_out`, is one when it names a
    // register.
    const unsigned num_defs = desc.getNumDefs();
    const bool variadic_defs = desc.isVariadic() && desc.variadicOpsAreDefs();
    const unsigned info_count = desc.getNumOperands();
    out.operands.resize(inst.getNumOperands());
    for (unsigned index = 0; index < inst.getNumOperands(); ++index) {
        const llvm::MCOperand& operand = inst.getOperand(index);
        const llvm::MCOperandInfo* info = index < info_count ? &desc.operands()[index] : nullptr;
        StructuredOperand& result = out.operands[index];
        result.llvm_operand_type = info != nullptr ? info->OperandType : -1;

        bool is_def = index < num_defs || (info == nullptr && variadic_defs);
        if (info != nullptr && info->isOptionalDef() && operand.isReg() && operand.getReg() != 0) {
            is_def = true;
        }

        if (operand.isReg()) {
            result.reg = m_regs.get(operand.getReg());
            result.kind = result.reg.valid() ? OperandKind::Register : OperandKind::None;
            result.is_def = is_def && result.reg.valid();
            result.is_use = !is_def && result.reg.valid();
        } else if (operand.isImm()) {
            const bool pc_relative
                = info != nullptr && (info->OperandType == llvm::MCOI::OPERAND_PCREL || info->isBranchTarget());
            result.kind = pc_relative ? OperandKind::PcRelative : OperandKind::Immediate;
            result.imm = operand.getImm();
            result.is_use = true;
            if (pc_relative && out.has_branch_target) {
                result.has_target = true;
                result.target = out.branch_target;
            }
        } else if (operand.isExpr()) {
            result.kind = OperandKind::Expression;
            result.is_use = true;
        } else {
            result.kind = OperandKind::Other;
            result.is_use = true;
        }
    }

    // Registers read and written: explicit operands first, then the implicit lists from the descriptor.
    for (const StructuredOperand& operand : out.operands) {
        if (operand.kind != OperandKind::Register) {
            continue;
        }
        // A register tuple (`Q0_Q1` for `st1 {v0.16b, v1.16b}`) stands for its members, which are what the
        // instruction reads or writes.
        llvm::SmallVector<unsigned, 4> members;
        m_regs.tuple_members(operand.reg.id, members);
        if (members.empty()) {
            members.push_back(operand.reg.id);
        }
        for (const unsigned member : members) {
            const RegisterRef& reg = member == operand.reg.id ? operand.reg : m_regs.get(member);
            if (operand.is_def) {
                add_unique(out.regs_written, reg, false, false);
            }
            if (operand.is_use) {
                add_unique(out.regs_read, reg, false, false);
            }
        }
    }

    const std::vector<unsigned> implicit_uses = implicit_registers(desc, true);
    const std::vector<unsigned> implicit_defs = implicit_registers(desc, false);

    // Writes that clear the rest of their family. The mask holds one bit per explicit definition, then one per
    // implicit definition, in that order. A 32-bit x86 has no upper half to clear: its register tables are the
    // 64-bit ones, so the analysis reports a clearing write to EAX that the architecture does not have.
    llvm::APInt clears(static_cast<unsigned>(std::max<size_t>(1, num_defs + implicit_defs.size())), 0);
    bool any_clears = false;
    const bool x86_32 = m_triple.getArch() == llvm::Triple::x86;
    if (analysis != nullptr && !x86_32 && num_defs + implicit_defs.size() > 0) {
        any_clears = analysis->clearsSuperRegisters(m_register_info, inst, clears);
    }
    if (any_clears) {
        for (unsigned index = 0; index < num_defs && index < out.operands.size(); ++index) {
            if (clears[index] && out.operands[index].kind == OperandKind::Register) {
                for (RegisterAccess& written : out.regs_written) {
                    if (written.reg == out.operands[index].reg) {
                        written.clears_upper = true;
                    }
                }
            }
        }
    }
    for (unsigned reg : implicit_uses) {
        add_unique(out.regs_read, m_regs.get(reg), true, false);
    }
    for (size_t index = 0; index < implicit_defs.size(); ++index) {
        const bool clears_upper = any_clears && clears[static_cast<unsigned>(num_defs + index)];
        add_unique(out.regs_written, m_regs.get(implicit_defs[index]), true, clears_upper);
    }

    // The access may be incomplete until the architecture's decoder has handled the opcode.
    out.memory_incomplete = out.may_load || out.may_store;

    Context context { inst, desc, m_instr_info, m_sti, analysis, m_triple, m_regs, m_state, address, out.size,
        m_instr_info.getName(inst.getOpcode()), text };
    switch (m_triple.getArch()) {
    case llvm::Triple::x86:
    case llvm::Triple::x86_64:
        decode_x86(context, out);
        break;
    case llvm::Triple::aarch64:
    case llvm::Triple::aarch64_be:
    case llvm::Triple::aarch64_32:
        decode_aarch64(context, out);
        break;
    case llvm::Triple::arm:
    case llvm::Triple::armeb:
    case llvm::Triple::thumb:
    case llvm::Triple::thumbeb:
        decode_arm(context, out);
        break;
    case llvm::Triple::riscv32:
    case llvm::Triple::riscv64:
        decode_riscv(context, out);
        break;
    case llvm::Triple::mips:
    case llvm::Triple::mipsel:
    case llvm::Triple::mips64:
    case llvm::Triple::mips64el:
        decode_mips(context, out);
        break;
    case llvm::Triple::ppc:
    case llvm::Triple::ppcle:
    case llvm::Triple::ppc64:
    case llvm::Triple::ppc64le:
        decode_ppc(context, out);
        break;
    default:
        break;
    }

    // A register that the instruction printer writes as an operand (`add al, 5`, `in al, dx`, `shl ecx, cl`) is an
    // explicit operand of the text, though LLVM lists it among the implicit uses and definitions of the opcode, unless
    // it is also an operand of the MCInst.
    {
        const std::vector<std::string> printed = printed_operand_registers(text);
        for (std::vector<RegisterAccess>* list : { &out.regs_read, &out.regs_written }) {
            for (RegisterAccess& entry : *list) {
                // A register that is an operand of the MCInst is the instruction's own operand: `blx lr` names its
                // target, and the link register that it writes stays implicit.
                const bool is_operand
                    = std::any_of(out.operands.begin(), out.operands.end(), [&](const StructuredOperand& operand) {
                          return operand.kind == OperandKind::Register && operand.reg == entry.reg;
                      });
                if (entry.implicit && !is_operand
                    && std::find(printed.begin(), printed.end(), llvm::StringRef(entry.reg.asm_name).lower())
                        != printed.end()) {
                    entry.implicit = false;
                }
            }
        }
    }

    if (!out.memory.empty()) {
        note_target_code(out, "memory");
    }
    if (!out.memory.empty() && !std::any_of(out.memory.begin(), out.memory.end(), [](const MemoryAccess& access) {
            return !access.decomposed;
        })) {
        out.memory_incomplete = false;
    }

    if (out.is_trap) {
        out.kind = InstructionKind::Trap;
    } else if (out.is_return) {
        out.kind = InstructionKind::Return;
    } else if (out.is_call) {
        out.kind = out.has_branch_target ? InstructionKind::Call : InstructionKind::IndirectCall;
    } else if (out.is_conditional_branch) {
        out.kind = InstructionKind::ConditionalBranch;
    } else if (out.is_indirect_branch) {
        out.kind = InstructionKind::IndirectBranch;
    } else if (out.is_branch) {
        out.kind = out.has_branch_target ? InstructionKind::Branch : InstructionKind::IndirectBranch;
    }
    return out;
}

} // namespace nyxstone::structured
