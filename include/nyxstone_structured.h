#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace nyxstone {

/// @brief A register as LLVM's MC layer names it.
struct RegisterRef {
    /// The LLVM register number, 0 when the operand names no register.
    uint32_t id = 0;
    /// The name in LLVM's register table, f. i. `RAX`, `W0`, `X10`.
    std::string name;
    /// The name as the instruction printer writes it, f. i. `rax`, `w0`, `a0`.
    std::string asm_name;
    /// The architectural register that holds this one, found by following the super-registers to the top.
    /// `EAX`, `AX` and `AL` all give `RAX`, and `W0` gives `X0`. On AArch64 `D0` and `Q0` give `Z0`, whatever
    /// features are on: the register tables always hold the SVE registers.
    std::string family;
    /// The size of the register in bits, 0 when LLVM's tables do not give one.
    uint32_t width_bits = 0;

    /// The register always reads as zero and discards writes (`xzr`, `wzr`, MIPS `$zero`, RISC-V `x0`). The register
    /// lists of an instruction leave it out, and its operands keep it.
    bool is_zero = false;

    bool valid() const { return id != 0; }
    bool operator==(const RegisterRef& other) const { return id == other.id; }
};

enum class OperandKind : uint8_t {
    /// A register slot that is empty, f. i. the index register of `[rax + 8]`.
    None = 0,
    Register = 1,
    /// A signed immediate.
    Immediate = 2,
    /// An immediate that LLVM types as PC-relative. `target` holds the absolute address when it can be computed.
    PcRelative = 3,
    /// An expression operand, which the disassembler does not produce today.
    Expression = 4,
    Other = 5,
};

/// @brief What a memory access does with the memory.
enum class AccessDirection : uint8_t {
    /// The address is computed but the memory is not touched (`lea`, a prefetch hint).
    None = 0,
    Read = 1,
    Write = 2,
    ReadWrite = 3,
};

enum class Writeback : uint8_t {
    None = 0,
    /// The base register is updated before the access (`ldr x0, [x1, #8]!`).
    PreIndex = 1,
    /// The base register is updated after the access (`ldr x0, [x1], #8`).
    PostIndex = 2,
};

/// @brief One operand of the decoded `MCInst`, in LLVM's order.
struct StructuredOperand {
    OperandKind kind = OperandKind::None;
    /// The instruction writes this operand. It is a definition in LLVM's operand list.
    bool is_def = false;
    /// The instruction reads this operand.
    bool is_use = false;
    RegisterRef reg;
    int64_t imm = 0;
    /// For PC-relative operands: whether `target` is set.
    bool has_target = false;
    uint64_t target = 0;
    /// `MCOI::OperandType` of the operand's description, as LLVM reports it.
    int32_t llvm_operand_type = 0;
    /// Which part of a memory access the operand is: `base`, `index`, `scale`, `displacement`, `segment`,
    /// `offset`, `shift`, `extend`, `register_list`, `writeback_offset` (the register that a post-indexed base grows
    /// by) or empty.
    std::string role;
    /// The index of the memory access in `StructuredInstruction::memory` this operand belongs to, -1 for none.
    int32_t memory_index = -1;
    /// The value that the instruction uses, for an immediate operand whose LLVM encoding packs fields. Unset for every
    /// other operand, whose `imm` is the value. `value_meaning` says what it is: `rotated_immediate` (ARM and Thumb
    /// modified immediate: the 8-bit value rotated right by twice the rotation field, as a 32-bit number),
    /// `shift_amount` (the shift amount of an ARM register operand shifted by an immediate, 0 to 32, with `asr #32`
    /// and `lsr #32` as 32 and `ror #0` as `rrx` with 1, also for the shift of a memory index), `coprocessor` and
    /// `coprocessor_register` (the coprocessor number and the register `CRd` of an ARM `ldc`, `stc`, `ldc2` or `stc2`,
    /// which LLVM gives as plain numbers although no general register is meant) or `coprocessor_option` (the option
    /// of the unindexed `ldc p5, c6, [r2], {5}` form). More ARM and Thumb meanings: `shift_amount` also for the shift
    /// of `asr`, `lsr` (a field of zero meaning 32), `ssat`, `usat` and `pkh`, with the shift kind in `shift`;
    /// `byte_offset` (the word count of `add r0, sp, #imm`, `add sp, #imm` and `sub sp, #imm` as bytes);
    /// `saturate_width` (the number of bits `ssat` and `usat` saturate to); `bitfield_lsb` and `bitfield_width` (of
    /// `bfc`, `bfi`, `sbfx` and `ubfx`: `bfc` and `bfi` have one operand for both, with the width in `value_width`);
    /// `rotation` (the rotation in bits of `sxtb`, `uxth` and the other extensions, with `shift` of `ror`);
    /// `coprocessor`, `coprocessor_opcode` and `coprocessor_register` (the fields of `mcr`, `mrc`, `cdp`, `mcrr`,
    /// `mrrc` and their `2` forms: the number, the opcode fields and the registers `CRn`, `CRm` and `CRd`);
    /// `modified_immediate` (the value of a NEON `vmov`, `vmvn`, `vorr` or `vbic` immediate as the assembler writes it:
    /// the element for `.i8`, `.i16` and `.i32`, the 64 bits for `.i64`, as a signed number), `float_bits` (the IEEE
    /// bit pattern of a `vmov.f32` or VFP `vmov` immediate) and `fraction_bits` (the number of fraction bits of a
    /// `vcvt` between floating point and fixed point) More AArch64 meanings: `bitmask_immediate` (a logical
    /// immediate, decoded from `N:immr:imms` to the mask at the width of the register, as a signed number for a 64-bit
    /// register), `shift_amount` also for shifted-register operands (with `shift` `lsl`, `lsr`, `asr` or `ror`), for
    /// the `lsl`, `lsr` and `asr` aliases of the bit-field moves and for the `lsl` of `movz`, `movn` and `movk`,
    /// `extend_amount` for extended-register operands (`shift` is then the extend kind, `uxtb` to `sxtx`), `condition`
    /// (0 to 15 with `value_name` `eq` to `nv`), `nzcv` (the flags a failed `ccmp` sets), `bitfield_lsb` with
    /// `value_width` and `bitfield_width` (of `ubfx`, `sbfx`, `bfi`, `bfxil`, `ubfiz`, `sbfiz`, `bfc` and the extension
    /// aliases), `modified_immediate` and `float_bits` for vector and scalar immediates (the bit pattern for `fmov`),
    /// and `system_register` (the 16-bit encoding that LLVM keeps: bit 15 set, then op0 - 2, op1, CRn, CRm and op2 in
    /// 1, 3, 4, 4 and 3 bits, with the register's name in `value_name`). PowerPC: `special_purpose_register` (the SPR
    /// number of `mfspr` and `mtspr`, which LLVM also uses for `mfxer`; `mflr`, `mtlr`, `mfctr` and `mtctr` have no SPR
    /// operand because the opcode fixes the register). Operands that the opcode fixes but LLVM keeps as operands stay
    /// in the list, such as the L field of `sync` (0) and `lwsync` (1) and the field mask 255 of `mtcr`.
    bool has_value = false;
    int64_t value = 0;
    std::string value_meaning;
    /// For the meaning `bitfield_lsb`: the width of the bit field in bits.
    int64_t value_width = 0;
    /// The name of the value where it has one: the condition code of `condition` (`ne`, `hs`, `lo`) and the system
    /// register of `system_register` (`tpidr_el0`; empty where LLVM knows no name and the generic `s3_3_c4_c5_6` is
    /// printed).
    std::string value_name;
    /// For a shifted operand: the shift (`lsl`, `lsr`, `asr`, `ror`, `rrx`), empty otherwise.
    std::string shift;
};

/// @brief A register that the instruction reads or writes.
struct RegisterAccess {
    RegisterRef reg;
    /// The register is not an explicit operand: it comes from the instruction's implicit uses or definitions.
    bool implicit = false;
    /// For written registers: a write to this register clears the rest of its family (`mov eax, 1` clears the upper
    /// half of `RAX`). Only targets that implement `MCInstrAnalysis::clearsSuperRegisters` give it.
    bool clears_upper = false;
};

/// @brief One access to memory, decomposed into the address parts.
///
/// The address is `base + index * scale + displacement`, plus the segment base where one is given.
struct MemoryAccess {
    AccessDirection direction = AccessDirection::None;
    RegisterRef base;
    RegisterRef index;
    RegisterRef segment;
    /// The factor on `index`. 1 when the index is not scaled or there is none.
    int64_t scale = 1;
    /// The constant part of the address, already multiplied by LLVM's immediate scale where the encoding scales it.
    int64_t displacement = 0;
    /// How the index register is extended before it is added (`uxtw`, `sxtw`, `lsl`, and `uxtb` for the byte index of
    /// x86 `xlatb`), empty if it is not.
    std::string index_extend;
    /// A shift applied to the index register, in bits. For `ldr x0, [x1, x2, lsl #3]` this is 3 and `scale` is 8.
    uint32_t index_shift = 0;
    /// For a load- or store-multiple (ARM `ldm`, `stm`, `push`, `pop`) the access is the whole block: `displacement` is
    /// the offset of its lowest word from the base as it was before the instruction, and `width_bytes` its size. With
    /// writeback the base moves by `width_bytes`, up for IA and IB and down for DA and DB, after the transfer.
    /// `writeback` is `PreIndex` for IB and DB, which step the address before each word, and `PostIndex` for IA and DA,
    /// which step it after; unlike for a single load or store, it does not give the new base.
    Writeback writeback = Writeback::None;
    /// The number of bytes the access touches. 0 when the target's tables and opcode names do not give it, and for
    /// accesses whose size depends on a run-time vector length.
    uint32_t width_bytes = 0;
    /// Where `width_bytes` came from: `opcode` (LLVM's opcode name), `printer` (the instruction printer's size
    /// keyword), `operand` (the register or operand type), `list` (a register list), `element` (the element size of a
    /// NEON lane or replicating access times the number of registers of the structure), `first_word` (an ARM
    /// coprocessor transfer, whose extent the coprocessor decides: the width is that of its first word),
    /// `size_register` (the byte count of an AArch64 memory copy or set is in a register, the operand with the role
    /// `size`, and `width_bytes` is 0), `dczid_block` (the block of an AArch64 `dc zva`, `dc gva` or `dc gzva`, whose
    /// size the system register DCZID_EL0 gives, and `width_bytes` is 0) or empty when unknown.
    std::string width_source;
    /// The constant that writeback adds to the base register, in bytes and signed, when `writeback` is not `None` and
    /// the amount is known. For `PreIndex` it is the displacement. For `PostIndex` it is the decoded post-index
    /// immediate (`ldr x0, [x1], #8` gives 8, `ldr r0, [r1], #-4` gives -4, a NEON `vld1.8 {d0}, [r0]!` or an AArch64
    /// `ld1 {v0.16b}, [x0], #16` gives the size of the transfer). For load- and store-multiple it is the size of the
    /// block, negative for DA and DB, `push` and the descending forms. It stays unset when the base is updated by a
    /// register (the operand with the role `writeback_offset`).
    bool has_writeback_offset = false;
    int64_t writeback_offset = 0;
    /// The index register of an ARM access (`ldr r0, [r1, -r2]`, `ldr r0, [r1], -r2`, `ldrh r0, [r1], -r2`) is
    /// subtracted. `scale` is -1 as well when the index is part of the address; for a post-indexed access the register
    /// is the operand with the role `writeback_offset`, no index of the access, and this flag gives its sign.
    bool index_subtract = false;
    /// The access works on the allocation tags of the 16-byte granules in `width_bytes`, and not on the data
    /// (AArch64 `stg`, `st2g`, `ldg`). `stgp` writes data and a tag, and `stzg` and `stz2g` write zero data and tags:
    /// they are ordinary writes, and this is false for them.
    bool allocation_tags_only = false;
    /// The extent of the access depends on the run-time vector length (SVE and SME contiguous loads and stores). It
    /// is at most `vl_unit_count` units of `VL / vl_unit_divisor` bytes, fewer when predicate lanes are inactive, and
    /// `width_bytes` is 0. `ld1b {z0.s}, p0/z, [x0]` has the divisor 4 (a quarter of a vector is read), `ld2w` has
    /// the count 2, and `ldr z0, [x0]` the divisor 1 and count 1. `ldr p0, [x0]` has the divisor 8: a predicate is a
    /// vector length divided by eight bits.
    bool vl_scaled = false;
    uint32_t vl_unit_divisor = 1;
    uint32_t vl_unit_count = 1;
    /// `displacement` counts the units of the vector length (`[x0, #3, mul vl]` gives 3, and `[x0, #-8, mul vl]` of a
    /// two-vector `ld1b` gives -8): the byte displacement is `displacement * VL / vl_unit_divisor`. It is not in
    /// bytes, and this library does not fake a byte value for it. Only an SVE or SME immediate offset sets it.
    bool displacement_in_vl_units = false;
    /// Each active element of a vector makes its own access (SVE gathers, scatters and prefetches: `ld1w {z0.s}, p0/z,
    /// [x1, z2.s, uxtw #2]`, `st1d {z0.d}, p0, [z1.d, #16]`, `ldnt1b {z0.d}, p0/z, [z1.d, x2]`). The address of
    /// element i is the base plus the index plus the displacement, where `base_is_vector` says that the base is element
    /// i of the vector register in `base`, and `index_is_vector` that the index is element i of the vector register in
    /// `index` (extended by `index_extend`, `uxtw` or `sxtw` for 32-bit elements, and shifted by `index_shift`). The
    /// elements are `element_container_bytes` wide (4, 8 or 16), so at most VL / `element_container_bytes` elements
    /// are accessed, those whose governing predicate lane is active. `width_bytes` is the size of one element's access
    /// (0 for a prefetch), and not the total, which is at most the number of elements times it. `vl_scaled` is not
    /// set for these accesses.
    bool element_addressed = false;
    bool base_is_vector = false;
    bool index_is_vector = false;
    uint32_t element_container_bytes = 0;
    /// The base is the program counter (`[rip + 8]`, `ldr x0, #16`, `ldr r0, [pc, #8]`).
    bool pc_relative = false;
    /// The access has an absolute address that does not depend on a register, or the PC-relative address was resolved.
    bool has_address = false;
    uint64_t address = 0;
    /// The access is not written in the instruction's operands (`push`, `ret`, a string instruction's pointers).
    bool implicit = false;
    /// The index of the first MCInst operand that belongs to this access, -1 when none does.
    int32_t first_operand = -1;
    int32_t operand_count = 0;
    /// The access is split into its parts. False when the opcode has a memory access that this build does not
    /// decompose, in which case only the direction is set.
    bool decomposed = false;
};

/// @brief The control-flow kind of an instruction.
enum class InstructionKind : uint8_t {
    Other = 0,
    Call = 1,
    IndirectCall = 2,
    Return = 3,
    Branch = 4,
    ConditionalBranch = 5,
    IndirectBranch = 6,
    Trap = 7,
};

/// @brief Everything that the LLVM MC layer knows about one decoded instruction.
struct StructuredInstruction {
    uint64_t address = 0;
    uint32_t size = 0;
    std::vector<uint8_t> bytes;
    /// The text that `disassemble_to_instructions` gives for the instruction.
    std::string assembly;
    /// The LLVM opcode name, f. i. `MOV32rm`, `LDRXui`, `LW`.
    std::string opcode_name;
    uint32_t opcode = 0;

    InstructionKind kind = InstructionKind::Other;
    bool is_call = false;
    bool is_return = false;
    bool is_branch = false;
    bool is_conditional_branch = false;
    bool is_indirect_branch = false;
    bool is_barrier = false;
    /// A breakpoint, an undefined instruction or a conditional trap. LLVM's own `isTrap` flag covers only some of
    /// these: per-architecture opcode lists add the rest.
    bool is_trap = false;
    /// A system call or supervisor call (`syscall`, `svc`, `ecall`, `sc`). LLVM flags some of these as calls.
    bool is_syscall = false;
    bool may_load = false;
    bool may_store = false;
    bool has_delay_slot = false;
    bool is_predicable = false;

    /// The branch or call target, when the instruction has a direct one that `MCInstrAnalysis::evaluateBranch` or
    /// the target's PC-relative operand gives.
    bool has_branch_target = false;
    uint64_t branch_target = 0;

    std::vector<StructuredOperand> operands;
    /// Registers the instruction reads, explicit ones first in operand order, then implicit ones.
    /// A register appears once in a list, whatever roles it has, so `implicit` is decided per register: it is false
    /// when the printed instruction names the register in the role that the list stands for (a read or a write), and
    /// true otherwise. Where an operand aliases an implicit register, the roles are told apart by the printed text: for
    /// the x87 `fadd st, st(0)` and `fcmove st, st(0)` the written `st` is explicit, and for `fst st(0)` and `fstp
    /// st(0)` the read of ST(0), which the printer does not name, is implicit while the write is explicit.
    std::vector<RegisterAccess> regs_read;
    /// Registers the instruction writes, in the same order.
    std::vector<RegisterAccess> regs_written;
    std::vector<MemoryAccess> memory;
    /// The opcode touches memory (`may_load` or `may_store`) and no access was found for it, or an access is not
    /// decomposed. Counts instructions that this build leaves incomplete. It is also set, with `unpredictable` in
    /// `target_code`, for an encoding that the architecture manual calls UNPREDICTABLE (ARM `vld3` and `vld4` with the
    /// PC as base register and a base update), whose behaviour is not defined.
    bool memory_incomplete = false;
    /// The encoding is UNPREDICTABLE in the architecture manual, and `target_code` has `unpredictable`. Set for ARM
    /// `vld3` and `vld4` with the PC as base register, for ARM multiplies that write the PC, and for
    /// NEON register lists that run past d31 (`vtbl`, `vtbx`, `vld1` to `vld4`, `vst1` to `vst4`). The literal loads
    /// (`ldr`, `ldrd`, `ldc`, `vldr`, `pld` with a PC base and no base update) are defined and not marked. Also set for
    /// ARM `ldm`, `stm`, `vld1` to `vld4` and `vst1` to `vst4` with the PC as base, `ldc`, `stc`, `vldm` and `vstm`
    /// with the PC as base and a base update, `ldrex` with the PC as base or destination, `strex` whose status register
    /// is its data or base register, a register offset that is the PC, a base update whose base is the PC or the
    /// transfer register, A32 `ldrd` and `strd` with an odd first register or the PC as second register, T32 `ldrd`
    /// with equal or PC registers, `blx` of the PC, T32 `ldm` with both LR and PC, AArch64 `stxr`, `stlxr`, `stxp` and
    /// `stlxp` whose status register is a data or base register, AArch64 pre-indexed and post-indexed loads and stores
    /// whose base is also a transferred register, and PowerPC `bcctr` and `bcctrl` with BO bit 2 clear. What the
    /// instruction does is not defined, so its other fields describe only what the encoding says.
    bool unpredictable = false;

    /// ARM32 only: the instruction carries a condition and it is not "always".
    bool has_condition = false;
    /// ARM32 only: `eq`, `ne`, `hs`, `lo`, `mi`, `pl`, `vs`, `vc`, `hi`, `ls`, `ge`, `lt`, `gt`, `le`, `al`.
    std::string condition;
    /// Thumb only: the instruction is an `it` instruction.
    bool is_it = false;
    /// Thumb only: the 1-based position inside the IT block, 0 when outside one.
    uint32_t it_position = 0;
    /// Thumb only: the length of the IT block that the instruction belongs to, 0 when outside one.
    uint32_t it_length = 0;
    /// MIPS only: the instruction sits in the delay slot of the previous instruction.
    bool in_delay_slot = false;

    /// What the architecture's own code added to what LLVM's tables give for this instruction, as a list of
    /// `memory`, `flag:trap`, `flag:syscall`, `flag:return`, `flag:call`, `stack_pointer`, `pc_relative_target`,
    /// `condition`, `it_block` and `delay_slot`. An instruction with an empty list is described by LLVM's tables alone.
    std::vector<std::string> target_code;
};

} // namespace nyxstone
