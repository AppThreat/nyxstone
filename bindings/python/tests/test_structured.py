"""Tests for the structured disassembly result.

Most cases are instructions taken from a build of the blint memory-safety corpus. The comment on each such case names
the build (toolchain/target/profile) and the file, and the address of the instruction in it. The cases in the section
"Edge cases of the address forms" are encodings written for the test, each named by its text. The expected values are
read off the instruction's text and the architecture manual, and not copied from this library's own output.

Run with `pytest bindings/python/tests/test_structured.py` or `python bindings/python/tests/test_structured.py`.
"""

from nyxstone import InstructionKind, Nyxstone, structured_to_dict

# Feature strings the corpus consumers decode these architectures with.
AARCH64_FEATURES = "+v9.5a,+lse,+rcpc,+crc,+aes,+sha2,+sve,+sve2"
RISCV_FEATURES = "+m,+a,+f,+d,+c,+zicsr,+zifencei"


def decode(triple, features, address, hex_bytes, count=0):
    nyx = Nyxstone(triple, features=features)
    return nyx.disassemble_to_structured(list(bytes.fromhex(hex_bytes)), address, count)


def regs(entries):
    return {entry.reg.asm_name for entry in entries}


def families(entries):
    return {entry.reg.family for entry in entries}


def access(insn, index=0):
    return insn.memory[index]


def shape(mem):
    """The parts of an access as a comparable tuple."""
    return (
        mem.direction.name,
        mem.base.asm_name if mem.base else None,
        mem.index.asm_name if mem.index else None,
        mem.scale,
        mem.displacement,
        mem.width_bytes,
        mem.writeback.name,
    )


# ------------------------------------------------------------------------------------------------------------
# x86-64 and x86


def test_x86_64_load_with_base_and_displacement():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x1eca: movzx eax, byte ptr [rbp - 1]
    (insn,) = decode("x86_64-linux-gnu", "", 0x1ECA, "0fb645ff")
    assert insn.opcode_name == "MOVZX32rm8"
    assert insn.may_load and not insn.may_store
    assert shape(access(insn)) == ("Read", "rbp", None, 1, -1, 1, "None_")
    assert access(insn).width_source == "printer"
    assert regs(insn.regs_read) == {"rbp"}
    assert regs(insn.regs_written) == {"eax"}
    assert families(insn.regs_written) == {"RAX"}


def test_x86_64_write_to_eax_clears_the_upper_half():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x1eca: movzx eax, ...
    (insn,) = decode("x86_64-linux-gnu", "", 0x1ECA, "0fb645ff")
    (written,) = [w for w in insn.regs_written if w.reg.asm_name == "eax"]
    assert written.clears_upper


def test_x86_64_store_with_scaled_index():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin07_compiler_idioms.so at 0x1933: jmp qword ptr [rcx + 8*rax]
    (insn,) = decode("x86_64-linux-gnu", "", 0x1933, "ff24c1")
    assert insn.opcode_name == "JMP64m"
    assert insn.is_indirect_branch and insn.kind.name == "IndirectBranch"
    assert not insn.has_branch_target
    assert shape(access(insn)) == ("Read", "rcx", "rax", 8, 0, 8, "None_")


def test_x86_64_rip_relative_load_resolves_its_address():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin02_format_strings.so at 0x19ec: mov rax, qword ptr [rip + 4621]
    (insn,) = decode("x86_64-linux-gnu", "", 0x19EC, "488b050d120000")
    mem = access(insn)
    assert mem.pc_relative and mem.has_address
    # the address is the end of the instruction (0x19ec + 7) plus the displacement
    assert mem.address == 0x19EC + 7 + 4621
    assert mem.displacement == 4621


def test_x86_64_read_modify_write_memory_operand():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin08_cpp_families.so at 0x1e96a: add dword ptr [rbx + 40], -1
    (insn,) = decode("x86_64-linux-gnu", "", 0x1E96A, "834328ff")
    assert shape(access(insn)) == ("ReadWrite", "rbx", None, 1, 40, 4, "None_")
    assert "eflags" in {r.reg.family.lower() for r in insn.regs_written}


def test_x86_64_lea_is_address_only():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x1edc: lea rbx, [rbp - 32]
    (insn,) = decode("x86_64-linux-gnu", "", 0x1EDC, "488d5de0")
    assert not insn.may_load and not insn.may_store
    assert shape(access(insn)) == ("None_", "rbp", None, 1, -32, 0, "None_")
    assert not insn.memory_incomplete


def test_x86_64_call_ret_and_stack_accesses():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x1ee8 call (+0x453), 0x1ecf ret
    (call,) = decode("x86_64-linux-gnu", "", 0x1EE8, "e853040000")
    assert call.is_call and call.kind.name == "Call"
    assert call.branch_target == 0x1EE8 + 5 + 0x453 == 9024
    assert shape(access(call)) == ("Write", "rsp", None, 1, -8, 8, "None_")
    assert access(call).implicit
    assert "rsp" in regs(call.regs_written)
    (ret,) = decode("x86_64-linux-gnu", "", 0x1ECF, "c3")
    assert ret.is_return and ret.kind.name == "Return"
    assert shape(access(ret)) == ("Read", "rsp", None, 1, 0, 8, "None_")


def test_x86_64_conditional_branch_target():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x20c9: jle +9
    (insn,) = decode("x86_64-linux-gnu", "", 0x20C9, "7e09")
    assert insn.is_conditional_branch and insn.kind.name == "ConditionalBranch"
    assert insn.branch_target == 0x20C9 + 2 + 9 == 8404
    assert "eflags" in {r.reg.family.lower() for r in insn.regs_read}


def test_x86_64_indirect_call_through_register():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin08_cpp_families.so at 0x13924: call rdi
    (insn,) = decode("x86_64-linux-gnu", "", 0x13924, "ffd7")
    assert insn.is_call and insn.kind.name == "IndirectCall"
    assert not insn.has_branch_target
    assert "rdi" in regs(insn.regs_read)


def test_x86_64_vector_store_width_from_the_printer():
    # zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x1f13: movaps xmmword ptr [rbp], xmm1
    (insn,) = decode("x86_64-linux-gnu", "", 0x1F13, "0f294d00")
    assert shape(access(insn)) == ("Write", "rbp", None, 1, 0, 16, "None_")
    assert families(insn.regs_read) == {"RBP", "ZMM1"}


def test_x86_64_string_instruction_has_two_implicit_accesses():
    # gcc/linux-x86_64-gnu/plain-O2: rep movsq qword ptr es:[rdi], qword ptr [rsi]
    (insn,) = decode("x86_64-linux-gnu", "", 0x1000, "f348a5")
    assert [shape(m)[:2] for m in insn.memory] == [("Read", "rsi"), ("Write", "rdi")]
    assert all(m.implicit and m.width_bytes == 8 for m in insn.memory)


def test_x86_trap_and_syscall():
    # x86_64: ud2 is flagged by LLVM, int3 and syscall are not
    (ud2,) = decode("x86_64-linux-gnu", "", 0x1000, "0f0b")
    (int3,) = decode("x86_64-linux-gnu", "", 0x1000, "cc")
    (syscall,) = decode("x86_64-linux-gnu", "", 0x1000, "0f05")
    assert ud2.is_trap and int3.is_trap and int3.kind.name == "Trap"
    assert syscall.is_syscall and not syscall.is_trap


def test_x86_32_eiz_is_no_index_register():
    # gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x1133: lea esi, cs:[esi + eiz] (padding)
    (insn,) = decode("i686-linux-gnu", "", 0x1133, "2e8d742600")
    mem = access(insn)
    assert mem.base.asm_name == "esi" and not mem.index
    assert mem.segment.asm_name == "cs"
    # LEA computes the address and accesses no segment, so the override is ignored and cs is not read (Intel SDM, LEA).
    assert regs(insn.regs_read) == {"esi"}


def test_x86_32_stack_and_frame_loads():
    # zig/linux-i386-gnu/plain-O2/binary__bin01_libc_call_sizes.so: push ebp, mov eax, [ebp + 8], call, ret
    (push,) = decode("i686-linux-gnu", "", 0x1BD0, "55")
    assert shape(access(push)) == ("Write", "esp", None, 1, -4, 4, "None_")
    (load,) = decode("i686-linux-gnu", "", 0x1BD4, "8b4508")
    assert shape(access(load)) == ("Read", "ebp", None, 1, 8, 4, "None_")
    (call,) = decode("i686-linux-gnu", "", 0x1C13, "e8f8050000")
    assert call.branch_target == 0x1C13 + 5 + 0x5F8
    assert shape(access(call)) == ("Write", "esp", None, 1, -4, 4, "None_")


# ------------------------------------------------------------------------------------------------------------
# AArch64


def test_aarch64_scaled_offset_load():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x111a8: ldr x19, [sp, #48]
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x111A8, "f31b40f9")
    assert insn.opcode_name == "LDRXui"
    assert shape(access(insn)) == ("Read", "sp", None, 1, 48, 8, "None_")
    assert regs(insn.regs_read) == {"sp"}
    assert regs(insn.regs_written) == {"x19"}


def test_aarch64_store_reads_the_stored_register():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x11178: str x19, [sp, #48]
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x11178, "f31b00f9")
    assert shape(access(insn)) == ("Write", "sp", None, 1, 48, 8, "None_")
    assert regs(insn.regs_read) == {"x19", "sp"}
    assert not insn.regs_written


def test_aarch64_pair_with_pre_index_writeback():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin02_format_strings.so at 0x108a8: stp x29, x30, [sp, #-32]!
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x108A8, "fd7bbea9")
    assert shape(access(insn)) == ("Write", "sp", None, 1, -32, 16, "PreIndex")
    assert regs(insn.regs_written) == {"sp"}


def test_aarch64_pair_with_post_index_writeback():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin02_format_strings.so at 0x108cc: ldp x29, x30, [sp], #32
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x108CC, "fd7bc2a8")
    # the access is at the base itself, and the 32 is the update that follows
    assert shape(access(insn)) == ("Read", "sp", None, 1, 0, 16, "PostIndex")
    assert regs(insn.regs_written) == {"x29", "x30", "sp"}


def test_aarch64_register_offset_with_extend_and_shift():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin05_index_bounds.so at 0x10760: ldr w0, [x9, w8, uxtw #2]
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x10760, "205968b8")
    mem = access(insn)
    assert shape(mem) == ("Read", "x9", "w8", 4, 0, 4, "None_")
    assert mem.index_extend == "uxtw" and mem.index_shift == 2
    # w8 is the low half of x8
    assert families(insn.regs_read) == {"X9", "X8"}


def test_aarch64_unscaled_offset_and_sign_extending_load():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin08_cpp_families.so: 0x22934 ldur x11, [x10, #5]; 0x3cdcc ldrsw x10, [x22, #44]
    (ldur,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x22934, "4b5140f8")
    assert shape(access(ldur)) == ("Read", "x10", None, 1, 5, 8, "None_")
    (ldrsw,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x3CDCC, "ca2e80b9")
    assert shape(access(ldrsw)) == ("Read", "x22", None, 1, 44, 4, "None_")


def test_aarch64_exclusive_pair_of_instructions():
    # zig/linux-aarch64-gnu/plain-O2/cpp__cwe362_concurrency.so: 0x6af88 ldxr x8, [x22]; 0x4abf0 stlxr w11, w10, [x9]
    (ldxr,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x6AF88, "c87e5fc8")
    assert shape(access(ldxr)) == ("Read", "x22", None, 1, 0, 8, "None_")
    (stlxr,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x4ABF0, "2afd0b88")
    assert shape(access(stlxr)) == ("Write", "x9", None, 1, 0, 4, "None_")
    assert regs(stlxr.regs_written) == {"w11"}
    assert regs(stlxr.regs_read) == {"w10", "x9"}


def test_aarch64_branches_and_returns():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so
    (bl,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x10F0C, "0d010094")
    assert bl.kind.name == "Call" and bl.branch_target == 0x10F0C + 1076
    (ret,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x10EB8, "c0035fd6")
    assert ret.kind.name == "Return" and "x30" in regs(ret.regs_read)
    (bcc,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x110BC, "6b000054")
    assert bcc.kind.name == "ConditionalBranch" and bcc.branch_target == 0x110BC + 12
    (cbz,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x11124, "600000b4")
    assert cbz.kind.name == "ConditionalBranch" and cbz.branch_target == 0x11124 + 12
    (blr,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x223D4, "00003fd6")
    assert blr.kind.name == "IndirectCall" and "x0" in regs(blr.regs_read)


def test_aarch64_adrp_target_is_the_page_of_the_result():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x11008: adrp x1, #-69632
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x11008, "61fffff0")
    operand = [op for op in insn.operands if op.has_target][0]
    assert operand.target == (0x11008 & ~0xFFF) - 69632


def test_aarch64_zero_register_is_not_a_register_that_is_read():
    # `mov x16, x1` is `orr x16, xzr, x1`
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "f003012a")  # orr w16, wzr, w1
    assert regs(insn.regs_read) == {"w1"}
    assert regs(insn.regs_written) == {"w16"}


def test_aarch64_literal_load_resolves_its_address():
    # an `ldr x0, #16` style literal load, assembled for the test: ldr x0, <pc + 16>
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x2000, "80000058")
    mem = access(insn)
    assert mem.pc_relative and mem.address == 0x2010 and mem.width_bytes == 8


def test_aarch64_trap_and_syscall():
    (brk,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "200020d4")  # brk #0x1
    (svc,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "010000d4")  # svc #0
    assert brk.is_trap and svc.is_syscall


def test_aarch64_nop_is_not_a_memory_access():
    # zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x10f88: nop (HINT)
    (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x10F88, "1f2003d5")
    assert not insn.memory and not insn.memory_incomplete


# ------------------------------------------------------------------------------------------------------------
# ARM and Thumb-2


def test_arm_pre_index_store_of_the_link_register():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x7d4: str lr, [sp, #-4]!
    (insn,) = decode("armv7-linux-gnueabihf", "", 0x7D4, "04e02de5")
    assert shape(access(insn)) == ("Write", "sp", None, 1, -4, 4, "PreIndex")
    assert regs(insn.regs_read) == {"lr", "sp"}
    assert regs(insn.regs_written) == {"sp"}


def test_arm_pc_relative_load_resolves_its_address():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x7d8: ldr lr, [pc, #4]
    (insn,) = decode("armv7-linux-gnueabihf", "", 0x7D8, "04e09fe5")
    mem = access(insn)
    # in ARM state the PC reads as the instruction's address plus 8
    assert mem.pc_relative and mem.address == 0x7D8 + 8 + 4


def test_arm_pre_index_load_into_pc_and_register_offset():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x7e0 ldr pc, [lr, #8]!; 0x89c ldr r2, [r3, r2]
    (pre,) = decode("armv7-linux-gnueabihf", "", 0x7E0, "08f0bee5")
    assert shape(access(pre)) == ("Read", "lr", None, 1, 8, 4, "PreIndex")
    (reg,) = decode("armv7-linux-gnueabihf", "", 0x89C, "022093e7")
    assert shape(access(reg)) == ("Read", "r3", "r2", 1, 0, 4, "None_")


def test_post_indexed_register_offset_is_not_an_index():
    # assembled for the test: strh r1, [r3], r2 and ld1 {v0.16b}, [x0], x1
    (strh,) = decode("armv7-linux-gnueabihf", "", 0x1000, "b21083e0")
    assert shape(access(strh)) == ("Write", "r3", None, 1, 0, 2, "PostIndex")
    assert [op.role for op in strh.operands if op.role == "writeback_offset"] == ["writeback_offset"]
    assert regs(strh.regs_written) == {"r3"}
    (ld1,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "0070c14c")
    assert shape(access(ld1)) == ("Read", "x0", None, 1, 0, 16, "PostIndex")
    assert regs(ld1.regs_read) == {"x0", "x1"}


def test_arm_push_and_pop_use_the_register_list_for_the_size():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x7c8 push {r3, lr}; 0x7d0 pop {r3, pc}
    (push,) = decode("armv7-linux-gnueabihf", "", 0x7C8, "08402de9")
    assert shape(access(push)) == ("Write", "sp", None, 1, -8, 8, "PreIndex")
    (pop,) = decode("armv7-linux-gnueabihf", "", 0x7D0, "0880bde8")
    assert shape(access(pop)) == ("Read", "sp", None, 1, 0, 8, "PostIndex")
    # LLVM's analysis does not call a pop into pc a return, and this library does
    assert pop.is_return and pop.kind.name == "Return"
    # the register list is written by a pop, including its first register, which LLVM lists as a plain operand
    assert regs(pop.regs_written) == {"sp", "r3", "pc"}
    assert regs(pop.regs_read) == {"sp"}
    assert regs(push.regs_read) == {"sp", "r3", "lr"}
    assert regs(push.regs_written) == {"sp"}


def test_arm_condition_code_on_a_conditional_return():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x8a4: bxeq lr
    (insn,) = decode("armv7-linux-gnueabihf", "", 0x8A4, "1eff2f01")
    assert insn.has_condition and insn.condition == "eq"
    assert insn.kind.name == "Return"
    assert "cpsr" in {r.reg.family.lower() for r in insn.regs_read}


def test_arm_bl_target_includes_the_pipeline_offset():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x7cc: bl #188
    (insn,) = decode("armv7-linux-gnueabihf", "", 0x7CC, "2f0000eb")
    assert insn.kind.name == "Call" and insn.branch_target == 0x7CC + 8 + 188


def test_thumb_push_pop_and_return():
    # ndk/android-armv7/plain-O2/binary__bin01_libc_call_sizes.so: 0x1914 push {r4, r6, r7, lr}; 0x1930 pop {r4, r6, r7, pc}
    (push,) = decode("thumbv7-linux-android", "", 0x1914, "d0b5")
    assert shape(access(push)) == ("Write", "sp", None, 1, -16, 16, "PreIndex")
    assert access(push).implicit
    (pop,) = decode("thumbv7-linux-android", "", 0x1930, "d0bd")
    assert shape(access(pop)) == ("Read", "sp", None, 1, 0, 16, "PostIndex")
    assert pop.kind.name == "Return"
    (bx,) = decode("thumbv7-linux-android", "", 0x1912, "7047")
    assert bx.kind.name == "Return"


def test_thumb_literal_load_aligns_the_pc():
    # ndk/android-armv7/plain-O2/binary__bin01_libc_call_sizes.so at 0x1992: ldr r0, [pc, #36]
    (insn,) = decode("thumbv7-linux-android", "", 0x1992, "0948")
    # Thumb loads use the PC rounded down to a multiple of four, which reads as the address plus 4
    assert access(insn).address == ((0x1992 + 4) & ~3) + 36


def test_thumb2_addressing_modes():
    # ndk/android-armv7/plain-O2: 0x166c ldr.w r0, [r2, r0, lsl #2] (bin02_format_strings.so)
    (shifted,) = decode("thumbv7-linux-android", "", 0x166C, "52f82000")
    assert shape(access(shifted)) == ("Read", "r2", "r0", 4, 0, 4, "None_")
    # 0x1548 ldr.w r9, [r0, #56] (bin05_index_bounds.so)
    (offset,) = decode("thumbv7-linux-android", "", 0x1548, "d0f83890")
    assert shape(access(offset)) == ("Read", "r0", None, 1, 56, 4, "None_")
    # 0x2312 ldr r5, [r2, #-4]! (cpp__cwe362_concurrency.so)
    (pre,) = decode("thumbv7-linux-android", "", 0x2312, "52f8045d")
    assert shape(access(pre)) == ("Read", "r2", None, 1, -4, 4, "PreIndex")
    # 0x1674 ldrd r0, r1, [r0, #4] (bin04_heap_state.so)
    (pair,) = decode("thumbv7-linux-android", "", 0x1674, "d0e90101")
    assert shape(access(pair)) == ("Read", "r0", None, 1, 4, 8, "None_")


def test_thumb_it_block_positions_and_conditions():
    # ndk/android-armv7/plain-O2/binary__bin01_libc_call_sizes.so at 0x1a6c:
    #   itt ge; movge r0, sp; blxge #460; add sp, #64
    insns = decode("thumbv7-linux-android", "", 0x1A6C, "a4bf" "6846" "00f0e6e8" "10b0")
    it, first, second, after = insns
    assert it.is_it and it.it_position == 0
    assert (first.it_position, first.it_length, first.condition) == (1, 2, "ge")
    assert (second.it_position, second.it_length, second.condition) == (2, 2, "ge")
    assert after.it_position == 0 and not after.has_condition
    assert second.kind.name == "Call"


def test_thumb_state_does_not_leak_into_the_next_call():
    nyx = Nyxstone("thumbv7-linux-android")
    nyx.disassemble_to_structured(list(bytes.fromhex("a4bf6846")), 0x1A6C)
    (mov,) = nyx.disassemble_to_structured(list(bytes.fromhex("6846")), 0x1A6E)
    assert mov.it_position == 0


def test_arm_vfp_load_has_the_scaled_offset():
    # gcc/linux-armhf-gnu/plain-O2/binary__bin12_contracts_and_input.so at 0xae2 (Thumb): vldr d7, [pc, #44]
    (insn,) = decode("thumbv7-linux-gnueabihf", "", 0xAE2, "9fed0b7b")
    mem = access(insn)
    assert mem.width_bytes == 8 and mem.pc_relative and mem.displacement == 44


def test_arm_svc_is_a_system_call_and_not_a_call():
    (svc,) = decode("armv7-linux-gnueabihf", "", 0x1000, "000000ef")
    assert svc.is_syscall and not svc.is_call and svc.kind.name == "Other"


# ------------------------------------------------------------------------------------------------------------
# RISC-V 64


def test_riscv_loads_and_stores_with_compressed_forms():
    # zig/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x1f36 sd ra, 24(sp) (c.sdsp), 0x1f48 ld ra, 24(sp)
    (store,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1F36, "06ec")
    assert shape(access(store)) == ("Write", "sp", None, 1, 24, 8, "None_")
    assert regs(store.regs_read) == {"ra", "sp"}
    (load,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1F48, "e260")
    assert shape(access(load)) == ("Read", "sp", None, 1, 24, 8, "None_")
    assert regs(load.regs_written) == {"ra"}


def test_riscv_negative_displacements_and_unsigned_loads():
    # zig/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x2148 sd a0, -120(s0); 0x1f3c lbu a0, 0(a0)
    (sd,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x2148, "2334a4f8")
    assert shape(access(sd)) == ("Write", "s0", None, 1, -120, 8, "None_")
    (lbu,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1F3C, "03450500")
    assert shape(access(lbu)) == ("Read", "a0", None, 1, 0, 1, "None_")


def test_riscv_register_widths_follow_xlen():
    (insn,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x2148, "2334a4f8")
    assert {r.reg.width_bits for r in insn.regs_read} == {64}


def test_riscv_control_flow():
    # zig/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x1f4e ret (c.jr ra), 0x2368 beqz a0, 14
    (ret,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1F4E, "8280")
    assert ret.kind.name == "Return"
    (beqz,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x2368, "19c5")
    assert beqz.kind.name == "ConditionalBranch" and beqz.branch_target == 0x2368 + 14
    # bin08_cpp_families.so at 0x14fec: jalr a0 (c.jalr)
    (jalr,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x14FEC, "0295")
    assert jalr.kind.name == "IndirectCall" and "a0" in regs(jalr.regs_read)
    # bin08_cpp_families.so at 0x163fc: j 3522 (jal x0)
    (jump,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x163FC, "6f00305c")
    assert jump.kind.name == "Branch" and jump.branch_target == 0x163FC + 3522
    assert not jump.regs_written  # x0 discards the link


def test_riscv_auipc_target():
    # zig/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x1f62: auipc ra, 0
    (insn,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1F62, "97000000")
    operand = [op for op in insn.operands if op.has_target][0]
    assert operand.target == 0x1F62


def test_riscv_atomics_and_vector_loads():
    # assembled for the test: lr.w a0, (a1) / amoadd.d a0, a1, (a2) / sc.d a0, a1, (a2)
    (lr,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1000, "2fa50510")
    assert shape(access(lr)) == ("Read", "a1", None, 1, 0, 4, "None_")
    (amo,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1000, "2f35b600")
    assert shape(access(amo)) == ("ReadWrite", "a2", None, 1, 0, 8, "None_")
    (sc,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1000, "2f35b618")
    assert shape(access(sc)) == ("Write", "a2", None, 1, 0, 8, "None_")
    # vle8.v v0, (a0): the size depends on the vector length
    (vle,) = decode("riscv64-linux-gnu", RISCV_FEATURES + ",+v", 0x1000, "07000502")
    assert access(vle).base.asm_name == "a0" and access(vle).width_bytes == 0


def test_riscv_traps_and_calls():
    (ebreak,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1000, "0290")  # c.ebreak
    assert ebreak.is_trap
    (ecall,) = decode("riscv64-linux-gnu", RISCV_FEATURES, 0x1000, "73000000")
    assert ecall.is_syscall


# ------------------------------------------------------------------------------------------------------------
# MIPS (little-endian 64-bit here; the decoder code is the same for 32-bit and big-endian)


def test_mips_loads_and_stores():
    triple = "mips64el-unknown-linux-gnu"
    # zig/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x10e64 sd $ra, 24($sp); 0x10e70 lbu $1, 0($4)
    (sd,) = decode(triple, "", 0x10E64, "1800bfff")
    assert shape(access(sd)) == ("Write", "$sp", None, 1, 24, 8, "None_")
    (lbu,) = decode(triple, "", 0x10E70, "00008190")
    assert shape(access(lbu)) == ("Read", "$4", None, 1, 0, 1, "None_")
    # 0x11058 lwl $3, 18($2)
    (lwl,) = decode(triple, "", 0x11058, "12004388")
    assert shape(access(lwl)) == ("Read", "$2", None, 1, 18, 4, "None_")
    # cpp__cwe362_concurrency.so: 0x52c70 ll $5, 0($1); 0x52c78 sc $6, 0($1)
    (ll,) = decode(triple, "", 0x52C70, "000025c0")
    assert shape(access(ll)) == ("Read", "$1", None, 1, 0, 4, "None_")
    (sc,) = decode(triple, "", 0x52C78, "000026e0")
    assert shape(access(sc)) == ("Write", "$1", None, 1, 0, 4, "None_")


def test_mips32_and_big_endian_variants_decode_the_same_way():
    # The corpus has only mips64el builds. These are assembled with llvm-mc for the test: big-endian MIPS32,
    # little-endian MIPS32 and big-endian MIPS64.
    (lw,) = decode("mips-unknown-linux-gnu", "", 0x1000, "8fa80008")  # lw $8, 8($sp)
    assert shape(access(lw)) == ("Read", "$sp", None, 1, 8, 4, "None_")
    jr, slot = decode("mips-unknown-linux-gnu", "", 0x1000, "03e00008" "00000000")  # jr $ra; nop
    assert jr.kind.name == "Return" and slot.in_delay_slot
    (sw,) = decode("mipsel-unknown-linux-gnu", "", 0x1000, "0400bfaf")  # sw $ra, 4($sp)
    assert shape(access(sw)) == ("Write", "$sp", None, 1, 4, 4, "None_")
    (ld,) = decode("mips64-unknown-linux-gnu", "", 0x1000, "dfa80010")  # ld $8, 16($sp)
    assert shape(access(ld)) == ("Read", "$sp", None, 1, 16, 8, "None_")


def test_mips_return_and_delay_slot():
    triple = "mips64el-unknown-linux-gnu"
    # zig/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x10e88: jr $ra, then daddiu $sp, $sp, 32
    jr, slot, after = decode(triple, "", 0x10E88, "0800e003" "2000bd67" "d0ffbd67")
    assert jr.kind.name == "Return" and jr.has_delay_slot
    assert slot.in_delay_slot and not after.in_delay_slot


def test_mips_branches_and_calls():
    triple = "mips64el-unknown-linux-gnu"
    # 0x11384 beqz $2, 20: LLVM prints the distance from the branch itself, so the target is 0x11384 + 20
    (beqz,) = decode(triple, "", 0x11384, "04004010")
    assert beqz.kind.name == "ConditionalBranch" and beqz.has_delay_slot
    assert beqz.branch_target == 70552
    # 0x10ec4 jalr $25
    (jalr,) = decode(triple, "", 0x10EC4, "09f82003")
    assert jalr.kind.name == "IndirectCall" and "$25" in regs(jalr.regs_read)


# ------------------------------------------------------------------------------------------------------------
# PowerPC 64 little-endian


def test_ppc_displacement_forms():
    triple = "powerpc64le-unknown-linux-gnu"
    # zig/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so: 0x10edc std 31, -8(1); 0x10fd0 ld 2, 24(1)
    (std,) = decode(triple, "", 0x10EDC, "f8ffe1fb")
    assert shape(access(std)) == ("Write", "r1", None, 1, -8, 8, "None_")
    (ld,) = decode(triple, "", 0x10FD0, "180041e8")
    assert shape(access(ld)) == ("Read", "r1", None, 1, 24, 8, "None_")
    # bin08_cpp_families.so at 0x2d1e4: lhz 3, 9(3)
    (lhz,) = decode(triple, "", 0x2D1E4, "090063a0")
    assert shape(access(lhz)) == ("Read", "r3", None, 1, 9, 2, "None_")


def test_ppc_negative_d_form_displacement_is_signed():
    triple = "powerpc64le-unknown-linux-gnu"
    # stb 3, -9(1), assembled for the test: the immediate arrives as the unsigned 16-bit value 65527
    (stb,) = decode(triple, "", 0x1000, "f7ff6198")
    assert shape(access(stb)) == ("Write", "r1", None, 1, -9, 1, "None_")


def test_ppc_update_form_is_a_pre_indexed_writeback():
    triple = "powerpc64le-unknown-linux-gnu"
    # zig/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so at 0x10ee0: stdu 1, -64(1)
    (stdu,) = decode(triple, "", 0x10EE0, "c1ff21f8")
    assert shape(access(stdu)) == ("Write", "r1", None, 1, -64, 8, "PreIndex")
    assert "r1" in regs(stdu.regs_written)


def test_ppc_indexed_and_zero_base_forms():
    triple = "powerpc64le-unknown-linux-gnu"
    # bin07_compiler_idioms.so at 0x10b3c: ldx 12, 5, 3
    (ldx,) = decode(triple, "", 0x10B3C, "2a18857d")
    assert shape(access(ldx)) == ("Read", "r5", "r3", 1, 0, 8, "None_")
    # cpp__cwe362_concurrency.so at 0x845fc: stdcx. 4, 0, 3 (RA = 0 means no base register)
    (stdcx,) = decode(triple, "", 0x845FC, "ad19807c")
    # A store conditional stores if the reservation holds and reads no memory (Power ISA Book II, Store Doubleword
    # Conditional Indexed), although LLVM flags it as a load and a store.
    assert shape(access(stdcx)) == ("Write", None, "r3", 1, 0, 8, "None_")


def test_ppc_control_flow():
    triple = "powerpc64le-unknown-linux-gnu"
    # bin01_libc_call_sizes.so: 0x10fcc bl .+2120; bin04_heap_state.so 0x10a94 blr; 0x11810 bctr; bin08 0x1f998 bctrl
    (bl,) = decode(triple, "", 0x10FCC, "49080048")
    assert bl.kind.name == "Call" and bl.branch_target == 0x10FCC + 2120
    (blr,) = decode(triple, "", 0x10A94, "2000804e")
    assert blr.kind.name == "Return"
    (bctr,) = decode(triple, "", 0x11810, "2004804e")
    assert bctr.kind.name == "IndirectBranch"
    (bctrl,) = decode(triple, "", 0x1F998, "2104804e")
    assert bctrl.kind.name == "IndirectCall"


# ------------------------------------------------------------------------------------------------------------
# Edge cases of the address forms


def test_arm_load_multiple_writes_a_base_in_its_list():
    # ldm r0, {r0, r1}: r0 is the address and is then loaded
    for triple, hex_bytes in (("armv7-linux-gnueabihf", "030090e8"), ("thumbv7-linux-gnueabihf", "03c8")):
        (insn,) = decode(triple, "", 0x1000, hex_bytes)
        assert insn.assembly == "ldm r0, {r0, r1}", triple
        assert regs(insn.regs_read) == {"r0"}, triple
        assert regs(insn.regs_written) == {"r0", "r1"}, triple
        assert shape(access(insn)) == ("Read", "r0", None, 1, 0, 8, "None_"), triple


def test_arm_block_transfer_writeback_follows_the_addressing_mode():
    # IB and DB step the address before each word, IA and DA after it; the displacement is where the block starts.
    cases = (
        ("0600b0e9", "ldmib r0!, {r1, r2}", 4, "PreIndex"),
        ("060030e8", "ldmda r0!, {r1, r2}", -4, "PostIndex"),
        ("060030e9", "ldmdb r0!, {r1, r2}", -8, "PreIndex"),
        ("0600b0e8", "ldm r0!, {r1, r2}", 0, "PostIndex"),
    )
    for hex_bytes, text, displacement, writeback in cases:
        (insn,) = decode("armv7-linux-gnueabihf", "", 0x1000, hex_bytes)
        assert insn.assembly == text
        assert shape(access(insn)) == ("Read", "r0", None, 1, displacement, 8, writeback), text


def test_arm_minus_zero_offset_is_the_base_itself():
    # ldr r0, [r1, #-0]: the encoding subtracts zero
    (insn,) = decode("armv7-linux-gnueabihf", "", 0x1000, "000011e5")
    assert insn.assembly == "ldr r0, [r1, #-0]"
    assert shape(access(insn)) == ("Read", "r1", None, 1, 0, 4, "None_")
    # ldr.w r0, [pc, #-0] at 0x1000: Align(pc, 4) is 0x1004
    (insn,) = decode("thumbv7-linux-gnueabihf", "", 0x1000, "5ff80000")
    assert access(insn).displacement == 0
    assert access(insn).address == 0x1004


def test_x86_absolute_address_wraps_at_the_address_size():
    # mov ecx, dword ptr [0x80000000] in 32-bit code
    (insn,) = decode("i686-linux-gnu", "", 0x1000, "8b0d00000080")
    assert access(insn).has_address and access(insn).address == 0x80000000
    # in 64-bit code the 32-bit displacement is sign-extended, unless the address-size prefix makes it 32 bits wide
    (insn,) = decode("x86_64-linux-gnu", "", 0x1000, "8b042500000080")
    assert access(insn).address == 0xFFFFFFFF80000000
    (insn,) = decode("x86_64-linux-gnu", "", 0x1000, "678b042500000080")
    assert access(insn).address == 0x80000000


def test_x86_moffs_forms_have_an_absolute_access():
    # mov eax, dword ptr [0x80000000] (a1 moffs32) and mov dword ptr [0x80000000], eax (a3 moffs32)
    (load,) = decode("i686-linux-gnu", "", 0x1000, "a100000080")
    assert load.opcode_name == "MOV32ao32" and not load.memory_incomplete
    assert shape(access(load)) == ("Read", None, None, 1, 0x80000000, 4, "None_")
    assert access(load).address == 0x80000000
    (store,) = decode("i686-linux-gnu", "", 0x1000, "a300000080")
    assert shape(access(store)) == ("Write", None, None, 1, 0x80000000, 4, "None_")
    # movabs al, byte ptr [0x1122334455667788]
    (wide,) = decode("x86_64-linux-gnu", "", 0x1000, "a08877665544332211")
    assert shape(access(wide)) == ("Read", None, None, 1, 0x1122334455667788, 1, "None_")
    assert regs(wide.regs_written) == {"al"}


def test_x86_eip_relative_address_is_resolved():
    # mov eax, dword ptr [eip + 16] at 0x1000, seven bytes: 0x1007 + 16
    (insn,) = decode("x86_64-linux-gnu", "", 0x1000, "678b0510000000")
    assert access(insn).pc_relative and access(insn).address == 0x1017
    # with fs: the segment base is not known, so neither is the address
    (insn,) = decode("x86_64-linux-gnu", "", 0x1000, "64678b0510000000")
    assert access(insn).pc_relative and not access(insn).has_address


def test_x86_iret_pops_the_whole_frame():
    # iretq: rip, cs, rflags, rsp and ss, eight bytes each
    (insn,) = decode("x86_64-linux-gnu", "", 0x1000, "48cf")
    assert shape(access(insn)) == ("Read", "rsp", None, 1, 0, 40, "None_")
    # iretd in 32-bit code: eip, cs and eflags
    (insn,) = decode("i686-linux-gnu", "", 0x1000, "cf")
    assert access(insn).width_bytes == 12


def test_riscv32_auipc_target_wraps_at_32_bits():
    # auipc a0, 0xfffff at address 0: 0 - 0x1000 modulo 2^32
    (insn,) = decode("riscv32-linux-gnu", "", 0, "17f5ffff")
    assert insn.operands[1].target == 0xFFFFF000


def test_aarch64_rcpc3_pre_indexed_release_store():
    # stlr w0, [x1, #-4]!: the base moves down by the access size, and the offset is no operand
    try:
        (insn,) = decode("aarch64-linux-gnu", "+rcpc3", 0x1000, "20088099")
    except ValueError:
        return  # an LLVM without RCPC3
    assert insn.assembly == "stlr w0, [x1, #-4]!"
    assert shape(access(insn)) == ("Write", "x1", None, 1, -4, 4, "PreIndex")
    # ldapr w0, [x1], #4: the load reaches the base, then the base grows by the access size
    (insn,) = decode("aarch64-linux-gnu", "+rcpc3", 0x1000, "2008c099")
    assert insn.assembly == "ldapr w0, [x1], #4"
    assert shape(access(insn)) == ("Read", "x1", None, 1, 0, 4, "PostIndex")


def test_riscv_register_pairs_are_two_registers_wide():
    # amocas.q a0, a2, (a1) on RV64: a0:a1 and a2:a3 are 128-bit pairs
    try:
        (insn,) = decode("riscv64-linux-gnu", "+a,+zacas", 0x1000, "2fc5c528")
    except ValueError:
        return  # an LLVM without Zacas
    widths = {op.reg.name: op.reg.width_bits for op in insn.operands if op.reg}
    assert widths == {"X10_X11": 128, "X11": 64, "X12_X13": 128}


# ------------------------------------------------------------------------------------------------------------
# Result shape


def test_structured_result_matches_the_text_result():
    nyx = Nyxstone("x86_64-linux-gnu")
    code = list(bytes.fromhex("55" "4889e5" "8b4508" "5d" "c3"))
    text = nyx.disassemble_to_instructions(code, 0x1000)
    structured = nyx.disassemble_to_structured(code, 0x1000)
    assert [(i.address, i.assembly, list(i.bytes)) for i in structured] == [
        (t.address, t.assembly, list(t.bytes)) for t in text
    ]
    assert [i.size for i in structured] == [1, 3, 3, 1, 1]


def test_count_limits_the_structured_result():
    nyx = Nyxstone("x86_64-linux-gnu")
    assert len(nyx.disassemble_to_structured(list(bytes.fromhex("90909090")), 0, 2)) == 2


def test_invalid_bytes_raise_value_error():
    nyx = Nyxstone("x86_64-linux-gnu")
    try:
        # 0x06 (push es) does not exist in 64-bit mode
        nyx.disassemble_to_structured([0x06], 0)
    except ValueError:
        return
    raise AssertionError("expected a ValueError")


def test_dict_form_is_plain_data():
    (insn,) = decode("x86_64-linux-gnu", "", 0x1ECA, "0fb645ff")
    data = structured_to_dict(insn)
    assert data["opcode_name"] == "MOVZX32rm8"
    assert data["memory"][0]["base"]["asm_name"] == "rbp"
    assert data["memory"][0]["displacement"] == -1


# ------------------------------------------------------------------------------------------------------------
# Classification the LLVM tables get wrong or leave raw

def test_mips_b_is_an_unconditional_branch():
    # The ISA encodes `b` as `beq $zero, $zero` (MIPS32 ISA manual, "Branch"), and the encoded operands decide:
    # LLVM's analysis calls every BEQ conditional. The bytes are the little-endian word 0x10000014, whose offset
    # field 20 reads against the delay-slot PC: 0x1004 + 80 = 0x1054.
    (b,) = decode("mips64el-unknown-linux-gnu", "", 0x1000, "14000010")
    assert b.assembly == "b 84"
    assert b.kind == InstructionKind.Branch
    assert b.branch_target == 0x1054


def test_mips_j_and_jal_targets_join_the_jump_region():
    # The manual (MIPS32 ISA manual, "Jump") puts the target at the upper four bits of the delay-slot PC joined
    # with the shifted field; at 0x81000000 that is 0x80000014 for the printed `j 20`. Little-endian words
    # 0x08000008 and 0x0c000005.
    nyx = Nyxstone("mips64el-unknown-linux-gnu")
    (j,) = nyx.disassemble_to_structured(list(bytes.fromhex("05000008")), 0x81000000)
    assert j.assembly == "j 20"
    assert j.branch_target == 0x80000014
    (jal,) = nyx.disassemble_to_structured(list(bytes.fromhex("0500000c")), 0x81000000)
    assert jal.assembly == "jal 20"
    assert jal.branch_target == 0x80000014
    assert jal.kind == InstructionKind.Call


def test_riscv_jalr_names_no_target():
    # `jalr`'s destination is rs1 + imm; LLVM types the immediate PC-relative, and the analysis resolves a direct
    # target out of it. Assembled from the RISC-V manual's JALR layout: jalr a0, 0(a1).
    (jalr,) = decode("riscv64-unknown-linux-gnu", RISCV_FEATURES, 0x1000, "e7 05 05 00".replace(" ", ""))
    assert jalr.assembly == "jalr a1, a0"
    assert jalr.has_branch_target is False
    assert jalr.branch_target == 0
    assert jalr.kind == InstructionKind.IndirectCall
    assert jalr.regs_read[0].reg.asm_name == "a0"
    assert jalr.regs_written[0].reg.asm_name == "a1"


def test_x86_32_bit_writes_carry_no_clears_upper():
    # In 32-bit mode the register halves the analysis clears do not architecturally exist; the register tables are
    # the 64-bit ones regardless of the mode. `push eax` writes ESP, and `mov eax, 1` clears nothing.
    nyx = Nyxstone("i686-linux-gnu")
    (push,) = nyx.disassemble_to_structured(list(bytes.fromhex("50")), 0x1000)
    assert all(access.clears_upper is False for access in push.regs_written)
    (mov,) = nyx.disassemble_to_structured(list(bytes.fromhex("b8 01 00 00 00".replace(" ", ""))), 0x1000)
    assert mov.regs_written[0].reg.asm_name == "eax"
    assert mov.regs_written[0].clears_upper is False


def test_x86_bit_scan_keeps_the_destination_read():
    # On a zero source BSF and BSR leave the destination unchanged (AMD64 APM volume 3, BSF and BSR; Intel calls the
    # result undefined), and LLVM ties the destination to model it, so the old value is read. LZCNT, TZCNT and POPCNT
    # always write a defined result and read the source only. Bytes: bsr esi, ecx and lzcnt eax, ecx.
    nyx = Nyxstone("x86_64-linux-gnu")
    (insn,) = nyx.disassemble_to_structured(list(bytes.fromhex("0fbdf1")), 0x1000)
    assert insn.assembly == "bsr esi, ecx"
    assert {entry.reg.asm_name for entry in insn.regs_read} == {"esi", "ecx"}
    (insn,) = nyx.disassemble_to_structured(list(bytes.fromhex("f30fbdc1")), 0x1000)
    assert insn.assembly == "lzcnt eax, ecx"
    assert {entry.reg.asm_name for entry in insn.regs_read} == {"ecx"}


def test_aarch64_w_register_writes_clear_the_upper_half():
    # Writing a W register zeroes bits 63:32 of the X register (Arm ARM, B1.2.1). Bytes: mov w0, w1.
    (mov,) = decode("aarch64-linux-gnu", "", 0x1000, "e003012a")
    assert mov.regs_written[0].reg.asm_name == "w0"
    assert mov.regs_written[0].clears_upper is True


def test_x86_string_instructions_advance_the_pointers_the_operands_name():
    # In 64-bit code MOVS reads and advances RSI and RDI, and a REP prefix reads and counts down RCX (Intel SDM,
    # MOVS and REP). Bytes: movsb and rep stosq.
    nyx = Nyxstone("x86_64-linux-gnu")
    (movs,) = nyx.disassemble_to_structured(list(bytes.fromhex("a4")), 0x1000)
    assert {entry.reg.asm_name for entry in movs.regs_written} == {"rsi", "rdi"}
    assert not {"esi", "edi"} & {entry.reg.asm_name for entry in movs.regs_read}
    (stos,) = nyx.disassemble_to_structured(list(bytes.fromhex("f348ab")), 0x1000)
    assert {"rdi", "rcx"} <= {entry.reg.asm_name for entry in stos.regs_written}
    assert {"rdi", "rax", "rcx"} <= {entry.reg.asm_name for entry in stos.regs_read}
    # Without the prefix the count register is untouched.
    (single,) = nyx.disassemble_to_structured(list(bytes.fromhex("48ab")), 0x1000)
    assert "rcx" not in {entry.reg.asm_name for entry in single.regs_read}


def test_x87_fxch_writes_both_registers():
    # FXCH exchanges ST(0) and ST(i) (Intel SDM, FXCH). Bytes: fxch st(1).
    (fxch,) = decode("i686-linux-gnu", "", 0x1000, "d9c9")
    written = {entry.reg.asm_name for entry in fxch.regs_written}
    read = {entry.reg.asm_name for entry in fxch.regs_read}
    assert {"st", "st(1)"} <= written
    assert {"st", "st(1)"} <= read


def test_arm_bx_lr_reads_the_link_register():
    # `bx lr` branches to the address in LR (Arm ARM, BX). Bytes: the ARM-state word 0xe12fff1e.
    (bx,) = decode("armv7-linux-gnueabihf", "", 0x1000, "1eff2fe1")
    assert bx.assembly == "bx lr"
    assert bx.kind == InstructionKind.Return
    assert [entry.reg.asm_name for entry in bx.regs_read] == ["lr"]


def test_thumb_vldr_reads_pc_as_thumb_state_does():
    # A literal load in Thumb state reads Align(PC, 4) where PC is the address plus 4 (Arm ARM, VLDR and A2.3.1):
    # at 0x1000 that is 0x1004 + 44 = 0x1030. ARM state reads the address plus 8: 0x1034. Bytes: vldr d7, [pc, #44].
    (thumb,) = decode("thumbv7-linux-gnueabihf", "", 0x1000, "9fed0b7b")
    assert thumb.memory[0].address == 0x1030
    (arm,) = decode("armv7-linux-gnueabihf", "", 0x1000, "0b7b9fed")
    assert arm.memory[0].address == 0x1034


def test_mips_branches_write_no_assembler_temporary():
    # LLVM gives branches an implicit $at definition for the assembler's expansions; the instructions write no
    # register (MIPS32 ISA manual, BEQ and BC1F). Bytes: b 24 and bc1f $fcc1, 24 (little endian).
    nyx = Nyxstone("mipsel-linux-gnu")
    for word in ("05000010", "05000445"):
        insn = nyx.disassemble_to_structured(list(bytes.fromhex(word)), 0x1000)[0]
        assert insn.regs_written == []


def test_ppc_move_multiple_covers_every_register_to_r31():
    # lmw RT, D(RA) loads the registers RT to R31 from consecutive words (Power ISA, Book I, Load Multiple Word).
    # Bytes: lmw 28, -16(1) and stmw 28, -16(1), little endian.
    nyx = Nyxstone("powerpc64le-linux-gnu")
    (lmw,) = nyx.disassemble_to_structured(list(bytes.fromhex("f0ff81bb")), 0x1000)
    assert lmw.assembly == "lmw 28, -16(1)"
    assert lmw.memory_incomplete is False
    assert lmw.memory[0].width_bytes == 16
    assert {entry.reg.asm_name for entry in lmw.regs_written} == {"r28", "r29", "r30", "r31"}
    (stmw,) = nyx.disassemble_to_structured(list(bytes.fromhex("f0ff81bf")), 0x1000)
    assert {entry.reg.asm_name for entry in stmw.regs_read} >= {"r1", "r28", "r29", "r30", "r31"}


def test_x86_64_bit_writes_keep_clears_upper():
    (mov,) = decode("x86_64-linux-gnu", "", 0x1000, "b801000000")
    assert mov.regs_written[0].reg.asm_name == "eax"
    assert mov.regs_written[0].clears_upper is True


# ------------------------------------------------------------------------------------------------------------
# Fixes after the blint review of 0.3.1 (blint issue 358). The bytes are the review's. Each expected value is
# from the architecture manual or the LLVM target description named in the comment, or from llvm-objdump 23.


def kinds(insn):
    return insn.kind.name


def test_mips_jalr_with_rd_zero_is_a_jump_that_writes_nothing():
    # MIPS32 manual, JALR: "rd = 0" gives GPR[rd] <- return_addr with $zero discarding it, so the instruction is
    # `jr rs` and writes no register; on release 6 `jr` is this encoding. Bytes are jalr $zero, $25 and
    # jalr $zero, $ra, little endian; llvm-objdump prints `jr $25` and `jr $ra`.
    (jump,) = decode("mipsel-linux-gnu", "+mips32r2", 0x1000, "09002003")
    assert jump.assembly == "jr $25"
    assert jump.kind == InstructionKind.IndirectBranch
    assert not jump.is_call
    assert regs(jump.regs_read) == {"$25"}
    assert regs(jump.regs_written) == set()
    (ret,) = decode("mipsel-linux-gnu", "+mips32r2", 0x1000, "0900e003")
    assert ret.kind == InstructionKind.Return
    assert not ret.is_call
    assert regs(ret.regs_written) == set()


def test_mips_jalr_with_another_rd_writes_that_register_only():
    # MIPS32 manual, JALR: GPR[rd] <- return_addr. `jalr $4, $25` writes $4 and not $ra.
    (call,) = decode("mipsel-linux-gnu", "+mips32r2", 0x1000, "09202003")
    assert call.assembly == "jalr $4, $25"
    assert call.kind == InstructionKind.IndirectCall
    assert regs(call.regs_written) == {"$4"}
    assert all(not entry.implicit for entry in call.regs_written)
    # `jalr $25` is jalr $ra, $25.
    (plain,) = decode("mipsel-linux-gnu", "+mips32r2", 0x1000, "09f82003")
    assert regs(plain.regs_written) == {"$ra"}


def test_mips_dins_reads_rt_like_ins():
    # MIPS64 manual, DINS: GPR[rt] <- GPR[rt] with the field replaced, so rt is read. Bytes: dins $2, $3, 4, 8, and
    # the same word with the INS function code (ins $2, $3, 4, 8) for comparison.
    (dins,) = decode("mips64el-linux-gnu", "+mips64r2", 0x1000, "0759627c")
    assert dins.assembly == "dins $2, $3, 4, 8"
    assert regs(dins.regs_read) == {"$2", "$3"}
    (ins,) = decode("mips64el-linux-gnu", "+mips64r2", 0x1000, "0459627c")
    assert regs(ins.regs_read) == {"$2", "$3"}


def test_mips_rdhwr_names_the_hardware_register():
    # MIPS32 manual, RDHWR: rd names a hardware register, not a general register. LLVM's MipsRegisterInfo.td has
    # HWR29 for `rdhwr $3, $29`, and it is the register that the instruction reads.
    (rdhwr,) = decode("mipsel-linux-gnu", "+mips32r2", 0x1000, "3be8037c")
    (hwr,) = [entry for entry in rdhwr.regs_read]
    assert hwr.reg.name == "HWR29"
    assert regs(rdhwr.regs_written) == {"$3"}


def test_mips_indexed_double_loads_and_stores_are_decomposed():
    # MIPS64 manual, LDXC1 and SDXC1: the address is GPR[base] + GPR[index], and 8 bytes move. Bytes: ldxc1 $f0,
    # $5($6) and sdxc1 $f0, $5($6), the same layout as the word forms lwxc1 and swxc1.
    (ldxc1,) = decode("mips64el-linux-gnu", "+mips64r2", 0x1000, "0100c54c")
    assert ldxc1.memory_incomplete is False
    assert shape(access(ldxc1)) == ("Read", "$6", "$5", 1, 0, 8, "None_")
    (sdxc1,) = decode("mips64el-linux-gnu", "+mips64r2", 0x1000, "0900c54c")
    assert sdxc1.memory_incomplete is False
    assert shape(access(sdxc1)) == ("Write", "$6", "$5", 1, 0, 8, "None_")


def test_x86_far_call_pushes_the_return_address_and_writes_sp():
    # Intel SDM, CALL, far call through m16:32: the offset and the selector are read from memory (6 bytes with a
    # 32-bit operand), and CS and EIP are pushed, 4 bytes each. The call changes ESP. Bytes `ff 5c 74 5a`: modrm /3.
    (call,) = decode("i386-linux-gnu", "", 0x1000, "ff5c745a")
    assert call.opcode_name == "FARCALL32m"
    assert shape(access(call, 0)) == ("Read", "esp", "esi", 2, 90, 6, "None_")
    assert shape(access(call, 1)) == ("Write", "esp", None, 1, -8, 8, "None_")
    assert "esp" in regs(call.regs_written)
    (call64,) = decode("x86_64-linux-gnu", "", 0x1000, "ff5c745a")
    assert shape(access(call64, 1)) == ("Write", "rsp", None, 1, -8, 8, "None_")
    assert regs(call64.regs_written) == {"rsp"}
    assert "esp" not in regs(call64.regs_read)


def test_x86_near_indirect_call_through_sp_has_the_pushed_slot():
    # Intel SDM, CALL, near indirect: the target is read from r/m, the return address is pushed (8 bytes in 64-bit
    # mode, 4 in 32-bit mode) and RSP/ESP is written. Bytes: call qword ptr [rsp + 2*rsi + 90] (ff /2) and
    # call dword ptr [esp].
    (call,) = decode("x86_64-linux-gnu", "", 0x1000, "ff54745a")
    assert shape(access(call, 0)) == ("Read", "rsp", "rsi", 2, 90, 8, "None_")
    assert shape(access(call, 1)) == ("Write", "rsp", None, 1, -8, 8, "None_")
    assert "rsp" in regs(call.regs_written)
    (call32,) = decode("i386-linux-gnu", "", 0x1000, "ff1424")
    assert shape(access(call32, 1)) == ("Write", "esp", None, 1, -4, 4, "None_")
    assert "esp" in regs(call32.regs_written)


def test_x86_call_rel16_wraps_the_target_at_16_bits():
    # Intel SDM, CALL, near relative with a 16-bit operand: IP <- (IP + rel16) AND 0xFFFF. Bytes `66 e8 00 00` at
    # 0x10000: the next instruction is 0x10004, and the target is 0x0004. The return slot is 2 bytes.
    (call,) = decode("i386-linux-gnu", "", 0x10000, "66e80000")
    assert call.has_branch_target and call.branch_target == 0x4
    assert call.operands[0].target == 0x4
    assert shape(access(call)) == ("Write", "esp", None, 1, -2, 2, "None_")
    # JMP rel16 (66 e9 fc ff = -4) at 0x10000 goes to (0x10004 - 4) AND 0xFFFF = 0.
    (jmp,) = decode("i386-linux-gnu", "", 0x10000, "66e9fcff")
    assert jmp.branch_target == 0x0
    # The 32-bit form keeps all bits.
    (near,) = decode("i386-linux-gnu", "", 0x10000, "e800000000")
    assert near.branch_target == 0x10005


def test_x86_bound_reads_both_bounds():
    # Intel SDM, BOUND: the lower and the upper bound are read, one operand-size word each: 8 bytes, 4 with the 0x66
    # prefix. Bytes: bound eax, [edi + 10] and bound ax, [edi + 10].
    (bound,) = decode("i386-linux-gnu", "", 0x1000, "62470a")
    assert shape(access(bound)) == ("Read", "edi", None, 1, 10, 8, "None_")
    (bound16,) = decode("i386-linux-gnu", "", 0x1000, "6662470a")
    assert shape(access(bound16)) == ("Read", "edi", None, 1, 10, 4, "None_")


def test_x87_compares_read_st0_and_write_no_stack_register():
    # Intel SDM: FCOM, FCOMP, FUCOM, FUCOMP compare ST(0) with the operand, FCOMPP and FUCOMPP compare ST(0) with
    # ST(1), FTST compares ST(0) with 0.0 and FXAM examines ST(0). The condition codes go to the status word.
    # Bytes: fcom st(1), fcomp st(1), fucom st(1), fcompp, fucompp, ftst, fxam.
    for hex_bytes in ("d8d1", "d8d9", "dde1", "dde9"):
        (compare,) = decode("i386-linux-gnu", "", 0x1000, hex_bytes)
        assert {"st", "st(1)"} <= regs(compare.regs_read), compare.assembly
        assert "st" not in regs(compare.regs_written), compare.assembly
        assert "st(1)" not in regs(compare.regs_written), compare.assembly
    for hex_bytes in ("ded9", "dae9"):
        (compare,) = decode("i386-linux-gnu", "", 0x1000, hex_bytes)
        assert {"st", "st(1)"} <= regs(compare.regs_read), compare.assembly
    for hex_bytes in ("d9e4", "d9e5"):
        (test,) = decode("i386-linux-gnu", "", 0x1000, hex_bytes)
        assert "st" in regs(test.regs_read), test.assembly
        assert "st" not in regs(test.regs_written), test.assembly
    # The memory forms read ST(0) as well (fcom dword ptr [eax]).
    (fcom,) = decode("i386-linux-gnu", "", 0x1000, "d810")
    assert "st" in regs(fcom.regs_read)


def test_x86_emms_writes_no_register_value():
    # Intel SDM, EMMS: sets the x87 tag word to empty; the MMX and x87 data registers keep their values.
    (emms,) = decode("x86_64-linux-gnu", "", 0x1000, "0f77")
    assert regs(emms.regs_written) == set()


def test_x86_xlatb_is_a_one_byte_read_through_rbx_and_al():
    # Intel SDM, XLAT: AL <- [seg:(E)BX + ZeroExtend(AL)], one byte; the base is RBX in 64-bit mode, EBX in 32-bit
    # mode, BX with the address-size prefix in 32-bit mode, and EBX with it in 64-bit mode. A segment override
    # replaces DS.
    cases = (
        ("x86_64-linux-gnu", "d7", "rbx"),
        ("x86_64-linux-gnu", "67d7", "ebx"),
        ("i386-linux-gnu", "d7", "ebx"),
        ("i386-linux-gnu", "67d7", "bx"),
    )
    for triple, hex_bytes, base in cases:
        (xlat,) = decode(triple, "", 0x1000, hex_bytes)
        assert xlat.memory_incomplete is False, hex_bytes
        mem = access(xlat)
        assert (mem.direction.name, mem.base.asm_name, mem.index.asm_name) == ("Read", base, "al"), hex_bytes
        assert (mem.scale, mem.displacement, mem.width_bytes, mem.index_extend) == (1, 0, 1, "uxtb"), hex_bytes
        assert mem.implicit and not mem.segment
        assert base in regs(xlat.regs_read)
        assert regs(xlat.regs_written) == {"al"}
    (fs,) = decode("x86_64-linux-gnu", "", 0x1000, "64d7")
    assert access(fs).segment.asm_name == "fs"


def test_x86_pusha_and_popa_move_eight_registers_through_esp():
    # Intel SDM, PUSHA and POPA: eight registers are stored below ESP or loaded from it, 32 bytes with 32-bit
    # registers, 16 bytes with 16-bit ones (0x66 prefix). The stack pointer is ESP in 32-bit code in both cases.
    (pusha,) = decode("i386-linux-gnu", "", 0x1000, "60")
    assert pusha.memory_incomplete is False
    assert shape(access(pusha)) == ("Write", "esp", None, 1, -32, 32, "None_")
    (popa,) = decode("i386-linux-gnu", "", 0x1000, "61")
    assert shape(access(popa)) == ("Read", "esp", None, 1, 0, 32, "None_")
    (pushaw,) = decode("i386-linux-gnu", "", 0x1000, "6660")
    assert shape(access(pushaw)) == ("Write", "esp", None, 1, -16, 16, "None_")
    assert {"ax", "cx", "dx", "bx", "bp", "si", "di"} <= regs(pushaw.regs_read)
    assert "eax" not in regs(pushaw.regs_read)
    (popaw,) = decode("i386-linux-gnu", "", 0x1000, "6661")
    assert shape(access(popaw)) == ("Read", "esp", None, 1, 0, 16, "None_")
    assert {"ax", "cx", "dx", "bx", "bp", "si", "di"} <= regs(popaw.regs_written)


def test_ppc_absolute_branches_are_direct_with_the_absolute_target():
    # Power ISA 3.1, Book I, 2.4.1 Branch Instructions: with AA = 1 the target is EXTS(LI || 0b00) (b, bl) or
    # EXTS(BD || 0b00) (bc), an absolute address. Bytes: ba 0x100, bla 0x100 and bta 2, 0x100 (bca 12, 2, 0x100) at
    # 0x10000, little endian; the target does not depend on the address.
    (ba,) = decode("powerpc64le-linux-gnu", "", 0x10000, "02010048")
    assert ba.kind == InstructionKind.Branch
    assert ba.has_branch_target and ba.branch_target == 0x100
    assert not ba.is_indirect_branch
    (bla,) = decode("powerpc64le-linux-gnu", "", 0x10000, "03010048")
    assert bla.kind == InstructionKind.Call
    assert bla.branch_target == 0x100
    (bta,) = decode("powerpc64le-linux-gnu", "", 0x10000, "02018241")
    assert bta.kind == InstructionKind.ConditionalBranch
    assert bta.branch_target == 0x100
    # LI = -1 gives the address -4, which is 0xfffffffc in 32-bit mode.
    (low,) = decode("powerpc64le-linux-gnu", "", 0x10000, "feffff4b")
    assert low.branch_target == 0xFFFFFFFFFFFFFFFC
    (low32,) = decode("powerpcle-linux-gnu", "", 0x10000, "feffff4b")
    assert low32.branch_target == 0xFFFFFFFC
    # The relative form still resolves against the address: bl .+256.
    (bl,) = decode("powerpc64le-linux-gnu", "", 0x10000, "01010048")
    assert bl.branch_target == 0x10100


def test_ppc_vsx_scalar_integer_indexed_accesses_are_decomposed():
    # Power ISA 3.1, Book I, 7.6.1.1: lxsiwzx and lxsiwax load a word (4 bytes) from RA|0 + RB, and stxsiwx stores
    # one. Bytes: lxsiwzx 3, 4, 5; lxsiwax 3, 4, 5; stxsiwx 3, 4, 5 (xo 12, 76, 140 of primary opcode 31).
    for hex_bytes, direction in (("1828647c", "Read"), ("9828647c", "Read"), ("1829647c", "Write")):
        (insn,) = decode("powerpc64le-linux-gnu", "", 0x1000, hex_bytes)
        assert insn.memory_incomplete is False, insn.assembly
        assert shape(access(insn)) == (direction, "r4", "r5", 1, 0, 4, "None_"), insn.assembly


AARCH64_REVIEW_FEATURES = AARCH64_FEATURES + ",+mte,+fp8,+pauth"


def test_aarch64_sysl_writes_xt():
    # Arm ARM, SYSL: "Xt" is the destination of the system instruction's result. Bytes: sysl x5, #3, c7, c5, #1.
    (sysl,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "25752bd5")
    assert sysl.assembly == "sysl x5, #3, c7, c5, #1"
    assert regs(sysl.regs_written) == {"x5"}
    assert regs(sysl.regs_read) == set()
    assert sysl.operands[0].is_def and not sysl.operands[0].is_use


def test_aarch64_nzcv_moves_read_and_write_the_flags():
    # Arm ARM, MRS: the system register is read into Xt; MSR (register) writes it from Xt. For NZCV the register is
    # the condition flags. Bytes: mrs x0, NZCV and msr NZCV, x1. `msr DAIFClr, #2` writes PSTATE.DAIF only.
    (mrs,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "00423bd5")
    assert regs(mrs.regs_read) == {"nzcv"}
    assert regs(mrs.regs_written) == {"x0"}
    (msr,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "01421bd5")
    assert regs(msr.regs_read) == {"x1"}
    assert regs(msr.regs_written) == {"nzcv"}
    (daif,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "ff4203d5")
    assert regs(daif.regs_written) == set()


def test_aarch64_fp8_conversions_touch_no_memory():
    # Arm ARM, FCVTN (FP8): converts vector registers and reads FPMR; no memory is accessed. LLVM's tables carry a
    # load flag on it, which the structured result must not turn into an access. Bytes: fcvtn v22.8b, v3.4s, v10.4s
    # and fcvtn v15.8b, v15.4h, v1.4h.
    for hex_bytes in ("76f40a0e", "eff5410e"):
        (fcvtn,) = decode("aarch64-linux-gnu", AARCH64_REVIEW_FEATURES, 0x1000, hex_bytes)
        assert fcvtn.memory == [], fcvtn.assembly
        assert fcvtn.memory_incomplete is False, fcvtn.assembly


def test_aarch64_prefetch_names_an_address_and_accesses_nothing():
    # Arm ARM, PRFM (immediate, register, literal) and PRFUM: the address is computed and the prefetch hint cannot
    # fault. Bytes: prfm pldl1keep, [x0, #8] (the immediate is scaled by 8), prfm pldl1keep, [x0, x1], prfum
    # pldl1keep, [x0] and prfm pldl1keep, #8 at 0x1000.
    (imm,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "000480f9")
    assert shape(access(imm)) == ("None_", "x0", None, 1, 8, 0, "None_")
    (reg,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "0068a1f8")
    assert access(reg).direction.name == "None_"
    assert (access(reg).base.asm_name, access(reg).index.asm_name) == ("x0", "x1")
    (unscaled,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "000080f8")
    assert shape(access(unscaled)) == ("None_", "x0", None, 1, 0, 0, "None_")
    (literal,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "400000d8")
    assert literal.assembly.startswith("prfm pldl1keep")
    assert access(literal).direction.name == "None_" and access(literal).address == 0x1008
    for insn in (imm, reg, unscaled, literal):
        assert insn.memory_incomplete is False


def test_aarch64_memory_tagging_stores_and_loads_are_decomposed():
    # Arm ARM, STG, STZG, ST2G, STZ2G, STGP and LDG: the signed 9-bit offset is scaled by the 16-byte tag
    # granule. STG, ST2G and LDG access the allocation tags of 1, 2 and 1 granules and no data (the access says so);
    # STZG and STZ2G write 16 and 32 bytes of zeros and tags; STGP writes 16 bytes of data and the tag.
    # Bytes: stg x19, [sp, #-4000]!; stg x1, [x2], #-16; ldg x26, [x4, #1536]; stgp x16, x12, [x23, #-896];
    # stgp x26, x23, [x30], #32; stgp x8, x29, [x19, #272]!; stz2g x17, [x12, #784]; st2g x26, [x2], #-4016.
    cases = (
        ("f36f30d9", ("Write", "sp", None, 1, -4000, 16, "PreIndex"), True, -4000),
        ("41f43fd9", ("Write", "x2", None, 1, 0, 16, "PostIndex"), True, -16),
        ("9a0066d9", ("Read", "x4", None, 1, 1536, 16, "None_"), True, None),
        ("f0322469", ("Write", "x23", None, 1, -896, 16, "None_"), False, None),
        ("da5f8168", ("Write", "x30", None, 1, 0, 16, "PostIndex"), False, 32),
        ("68f68869", ("Write", "x19", None, 1, 272, 16, "PreIndex"), False, 272),
        ("9119e3d9", ("Write", "x12", None, 1, 784, 32, "None_"), False, None),
        ("5a54b0d9", ("Write", "x2", None, 1, 0, 32, "PostIndex"), True, -4016),
    )
    for hex_bytes, expected, tags_only, writeback_offset in cases:
        (insn,) = decode("aarch64-linux-gnu", AARCH64_REVIEW_FEATURES, 0x1000, hex_bytes)
        assert insn.memory_incomplete is False, insn.assembly
        assert shape(access(insn)) == expected, insn.assembly
        assert access(insn).allocation_tags_only is tags_only, insn.assembly
        assert access(insn).has_writeback_offset is (writeback_offset is not None), insn.assembly
        if writeback_offset is not None:
            assert access(insn).writeback_offset == writeback_offset, insn.assembly


def test_aarch64_authenticated_loads_are_decomposed():
    # Arm ARM, LDRAA and LDRAB: the signed 10-bit offset is scaled by 8, the load is 8 bytes, and the `!` form
    # writes the address back to the base. Bytes: ldraa x22, [x30, #3024]; ldraa x11, [sp, #-1008]!; ldrab x21,
    # [x7, #-632]!.
    (plain,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "d6a737f8")
    assert shape(access(plain)) == ("Read", "x30", None, 1, 3024, 8, "None_")
    (pre,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "eb2f78f8")
    assert shape(access(pre)) == ("Read", "sp", None, 1, -1008, 8, "PreIndex")
    assert access(pre).writeback_offset == -1008
    (ldrab,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "f51cfbf8")
    assert shape(access(ldrab)) == ("Read", "x7", None, 1, -632, 8, "PreIndex")
    for insn in (plain, pre, ldrab):
        assert insn.memory_incomplete is False


def sve_shape(mem):
    return (
        mem.direction.name,
        mem.base.asm_name,
        mem.index.asm_name if mem.index else None,
        mem.displacement,
        mem.width_bytes,
        mem.vl_scaled,
        mem.displacement_in_vl_units,
        mem.vl_unit_divisor,
        mem.vl_unit_count,
    )


def test_aarch64_sve_fills_spills_and_contiguous_accesses_have_vl_units():
    # Arm ARM, SVE LDR (vector), LDR (predicate), LD1W, LD1B (scalar plus immediate), LD2B: the immediate counts
    # multiples of the vector length ("mul vl"): a vector for LDR z and for LD1W, a predicate (VL/8 bytes) for LDR p,
    # and for a widening load such as `ld1b {z7.s}` the memory vector, which is VL/4 bytes. LD2B moves two vectors
    # and its immediate is a multiple of two. The extent depends on the vector length, so the width is 0.
    # Bytes: ldr z0, [x0, #1, mul vl]; ldr p0, [x0]; ldr p4, [x21, #22, mul vl]; ld1w {z0.s}, p0/z, [x0];
    # st1w {z0.s}, p0, [x0, #1, mul vl]; ld1b {z7.s}, p7/z, [x10, #-3, mul vl]; ld2b {z17.b, z18.b}, p6/z,
    # [x11, #-4, mul vl].
    cases = (
        ("00448085", ("Read", "x0", None, 1, 0, True, True, 1, 1)),
        ("00008085", ("Read", "x0", None, 0, 0, True, True, 8, 1)),
        ("a41a8285", ("Read", "x21", None, 22, 0, True, True, 8, 1)),
        ("00a040a5", ("Read", "x0", None, 0, 0, True, True, 1, 1)),
        ("00e041e5", ("Write", "x0", None, 1, 0, True, True, 1, 1)),
        ("47bd4da4", ("Read", "x10", None, -3, 0, True, True, 4, 1)),
        ("71f92ea4", ("Read", "x11", None, -4, 0, True, True, 1, 2)),
    )
    for hex_bytes, expected in cases:
        (insn,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, hex_bytes)
        assert insn.memory_incomplete is False, insn.assembly
        assert sve_shape(access(insn)) == expected, insn.assembly


def test_aarch64_sve_register_offsets_and_replicating_loads():
    # Arm ARM, LD1H (scalar plus scalar): the index is shifted left by the element size, here 1. LD1RB loads one byte
    # and replicates it, LD1RQB loads 16 bytes and LD1RQH (scalar plus scalar) shifts its index by 1; their
    # immediates are in bytes and their size is fixed. Bytes: ld1h {z12.h}, p3/z, [x23, x11, lsl #1]; ld1rb
    # {z20.b}, p6/z, [x19, #1]; ld1rqb {z8.b}, p2/z, [x19, #112]; ld1rqh {z27.h}, p4/z, [x2, x13, lsl #1].
    (ld1h,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "ec4eaba4")
    assert (access(ld1h).base.asm_name, access(ld1h).index.asm_name, access(ld1h).scale) == ("x23", "x11", 2)
    assert access(ld1h).index_shift == 1 and access(ld1h).vl_scaled and not access(ld1h).displacement_in_vl_units
    (ld1rb,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "749a4184")
    assert shape(access(ld1rb)) == ("Read", "x19", None, 1, 1, 1, "None_")
    assert not access(ld1rb).vl_scaled
    (ld1rqb,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "682a07a4")
    assert shape(access(ld1rqb)) == ("Read", "x19", None, 1, 112, 16, "None_")
    (ld1rqh,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "5b108da4")
    assert (access(ld1rqh).index.asm_name, access(ld1rqh).scale, access(ld1rqh).width_bytes) == ("x13", 2, 16)


def test_aarch64_post_index_immediates_are_decoded():
    # Arm ARM, LDR (immediate, post-index): the base grows by the signed 9-bit immediate, in bytes; LDP post-index
    # scales it by the register size; LD1 (multiple structures, post-indexed) by an immediate adds the transfer
    # size (16 bytes for one 128-bit register) and by a register adds that register, which no constant describes.
    # Bytes: ldr x1, [x2], #8; ldrh w11, [x0, #-16]!; ldp x29, x30, [sp], #16; ld1 {v0.16b}, [x0], #16;
    # ld1 {v0.16b}, [x0], x1.
    (ldr,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "418440f8")
    assert access(ldr).writeback.name == "PostIndex" and access(ldr).writeback_offset == 8
    assert access(ldr).displacement == 0
    (pre,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "0b0c5f78")
    assert access(pre).writeback.name == "PreIndex" and access(pre).writeback_offset == -16
    (ldp,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "fd7bc1a8")
    assert ldp.assembly == "ldp x29, x30, [sp], #16"
    assert access(ldp).writeback_offset == 16
    (ld1,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "0070df4c")
    assert ld1.assembly == "ld1 { v0.16b }, [x0], #16"
    assert access(ld1).writeback_offset == 16
    (by_register,) = decode("aarch64-linux-gnu", AARCH64_FEATURES, 0x1000, "0070c14c")
    assert by_register.assembly == "ld1 { v0.16b }, [x0], x1"
    assert access(by_register).has_writeback_offset is False
    assert [op.role for op in by_register.operands if op.role == "writeback_offset"] == ["writeback_offset"]



def test_register_tuples_stand_for_their_members():
    # st1 {v0.16b, v1.16b}, [x0] stores both vectors (Arm ARM, ST1 multiple structures); LLVM names the pair Q0_Q1.
    (st1,) = decode("aarch64-linux-gnu", "", 0x1000, "00a0004c")
    assert regs(st1.regs_read) == {"q0", "q1", "x0"}


def test_arm_mov_pc_lr_reads_lr_and_writes_pc():
    # The ARM-state word 0xe1a0f00e is `mov pc, lr`, whose MCInst carries only the predicate.
    (mov,) = decode("armv7-linux-gnueabihf", "", 0x1000, "0ef0a0e1")
    assert mov.assembly == "mov pc, lr"
    assert mov.kind == InstructionKind.Return
    assert regs(mov.regs_read) == {"lr"}
    assert regs(mov.regs_written) == {"pc"}


def test_arm_blx_immediate_writes_the_link_register():
    # BLX (immediate) writes the return address to LR (Arm ARM, BL, BLX (immediate)). Bytes: blx #256.
    (blx,) = decode("armv7-linux-gnueabihf", "", 0x1000, "400000fa")
    assert blx.kind == InstructionKind.Call
    assert "lr" in regs(blx.regs_written)


def test_thumb_ldm_writes_back_a_base_outside_the_list():
    # Thumb-1 LDM writes the base back unless the base is in the list (Arm ARM, LDM, encoding T1).
    (ldm,) = decode("thumbv7-linux-gnueabihf", "", 0x1000, "92ca")
    assert ldm.assembly == "ldm r2!, {r1, r4, r7}"
    assert regs(ldm.regs_written) == {"r1", "r4", "r7", "r2"}
    (kept,) = decode("thumbv7-linux-gnueabihf", "", 0x1000, "16ca")
    assert kept.assembly == "ldm r2, {r1, r2, r4}"
    assert kept.memory[0].writeback.name == "None_"


def test_arm_unprivileged_halfword_loads_are_post_indexed():
    # LDRHT accesses the base and then adds the offset (Arm ARM, LDRHT, encoding A1). Bytes: ldrht r1, [r2], #4.
    (ldrht,) = decode("armv7-linux-gnueabihf", "", 0x1000, "b410f2e0")
    assert ldrht.memory[0].displacement == 0
    assert ldrht.memory[0].writeback.name == "PostIndex"


def test_x86_enter_and_x87_top_of_stack():
    # ENTER pushes the frame pointer and moves both pointers (Intel SDM, ENTER); FADD ST(0), ST(i) reads and writes
    # ST(0) (Intel SDM, FADD). Bytes: enter 16, 0 and fadd st, st(2).
    (enter,) = decode("x86_64-linux-gnu", "", 0x1000, "c8100000")
    assert {"rsp", "rbp"} <= regs(enter.regs_written)
    assert enter.memory[0].displacement == -8
    assert enter.memory[0].width_bytes == 8
    (fadd,) = decode("x86_64-linux-gnu", "", 0x1000, "d8c2")
    assert {"st", "st(2)"} <= regs(fadd.regs_read)
    assert "st" in regs(fadd.regs_written)


def test_mips_pref_names_an_address_it_does_not_access():
    # pref hint, offset(base) (MIPS32 ISA manual, PREF). Bytes: pref 0, 16($4), little endian.
    (pref,) = decode("mipsel-linux-gnu", "", 0x1000, "100080cc")
    (access,) = pref.memory
    assert access.direction.name == "None_"
    assert access.base.asm_name == "$4"
    assert access.displacement == 16


def test_ppc_ra_zero_reads_no_register():
    # In a D-form access RA = 0 means the value 0, not R0 (Power ISA, Book I, 1.10.3). Bytes: ld 3, 8(0).
    (ld,) = decode("powerpc64le-linux-gnu", "", 0x1000, "080060e8")
    assert regs(ld.regs_read) == set()
    assert ld.memory[0].address == 8

ARM_NEON = "+neon,+vfp4,+dsp"
ARM_TRIPLE = "armv7-unknown-linux-gnueabihf"
THUMB_TRIPLE = "thumbv7-unknown-linux-gnueabihf"


def arm(hex_bytes, address=0x1000):
    (insn,) = decode(ARM_TRIPLE, ARM_NEON, address, hex_bytes)
    return insn


def thumb(hex_bytes, address=0x1000):
    (insn,) = decode(THUMB_TRIPLE, ARM_NEON, address, hex_bytes)
    return insn


def test_arm_neon_lists_of_three_and_four_registers_have_their_full_width():
    # VLD1 and VST1 (multiple single elements) move every register of the list, 8 bytes for each D register (Arm ARM,
    # VLD1, VST1). Bytes: vst1.64 {d0-d3}, [r0:256]! (ARM and Thumb), vld1.8 {d0,d1,d2}, vld1.8 {d1-d4}.
    for insn in (arm("fd0200f4"), thumb("00f9fd02")):
        assert insn.assembly.startswith("vst1.64")
        assert access(insn).width_bytes == 32
        assert regs(insn.regs_read) >= {"r0", "d0", "d1", "d2", "d3"}
        # With Rm = 1101 the base grows by the size of the transfer (Arm ARM, VST1, "Rm == 13").
        assert access(insn).writeback.name == "PostIndex" and access(insn).writeback_offset == 32
    three = arm("0f0620f4")
    assert access(three).width_bytes == 24
    assert regs(three.regs_written) == {"d0", "d1", "d2"}
    four = arm("0f1220f4")
    assert access(four).width_bytes == 32
    assert regs(four.regs_written) == {"d1", "d2", "d3", "d4"}


def test_arm_neon_lane_and_replicating_forms_have_their_element_width():
    # VLD1 (single element to one lane) and VLD1 (single element to all lanes) move one element: the size in the
    # opcode (Arm ARM, VLD1). VLD3 and VLD4 of a lane move one element for each register of the structure. Bytes:
    # vld1.8 {d0[1]}, [r0]!; vld1.32 {d0[1]}, [r0]; vld1.8 {d0[]}, [r0]!; vld1.16 {d0[], d1[]}, [r0];
    # vld4.16 {d0[1]-d3[1]}, [r0]; vld3.8 {d0-d2}, [r0].
    assert access(arm("2d00a0f4")).width_bytes == 1
    assert access(arm("8f08a0f4")).width_bytes == 4
    assert access(arm("0d0ca0f4")).width_bytes == 1
    assert access(arm("6f0ca0f4")).width_bytes == 2
    assert access(arm("4f07a0f4")).width_bytes == 8
    assert access(arm("0f0420f4")).width_bytes == 24


def test_arm_neon_lane_forms_write_the_base_back():
    # Rm = 1101 (`!`) adds the transfer size to the base and any other Rm adds that register (Arm ARM, VLD1 single
    # element to one lane, and VST1). Bytes: vld1.8 {d0[1]}, [r0]!; vld1.8 {d0[1]}, [r0], r2;
    # vst1.16 {d0[1]}, [r0]!; vld1.8 {d0[]}, [r0], r2.
    fixed = arm("2d00a0f4")
    assert access(fixed).writeback.name == "PostIndex" and access(fixed).writeback_offset == 1
    assert "r0" in regs(fixed.regs_written)
    by_register = arm("2200a0f4")
    assert access(by_register).writeback.name == "PostIndex"
    assert access(by_register).has_writeback_offset is False
    assert [op.role for op in by_register.operands if op.role == "writeback_offset"] == ["writeback_offset"]
    store = arm("4d0480f4")
    assert access(store).writeback_offset == 2
    replicate = arm("020ca0f4")
    assert access(replicate).has_writeback_offset is False
    assert [op.role for op in replicate.operands if op.role == "writeback_offset"] == ["writeback_offset"]


def test_arm_coprocessor_transfers_are_decomposed():
    # LDC and STC address [Rn, #+/-imm8*4] with P and W choosing offset, pre-index and post-index forms (Arm ARM, LDC
    # (immediate)). The option form [Rn], {option} (P = 0, W = 0, U = 1) does not step the base. Bytes:
    # ldc p5, c6, [r2, #-448]!; ldc p5, c6, [r12], #-416; stc p5, c6, [r12, #8]; ldcl p5, c6, [r2], #4;
    # stcl p5, c6, [r12], {5}; ldc2 p5, c6, [r2, #4].
    pre = arm("706532ed")
    assert pre.assembly == "ldc p5, c6, [r2, #-448]!"
    assert (access(pre).direction.name, access(pre).base.asm_name) == ("Read", "r2")
    assert access(pre).displacement == -448 and access(pre).writeback.name == "PreIndex"
    assert access(pre).decomposed and access(pre).width_bytes == 4
    assert "r2" in regs(pre.regs_written)
    assert [(op.value, op.value_meaning) for op in pre.operands[:2]] == [(5, "coprocessor"), (6, "coprocessor_register")]
    post = arm("68653cec")
    assert access(post).displacement == 0 and access(post).writeback.name == "PostIndex"
    assert access(post).writeback_offset == -416
    plain = arm("02658ced")
    assert plain.assembly == "stc p5, c6, [r12, #8]"
    assert access(plain).direction.name == "Write" and access(plain).displacement == 8
    assert access(plain).writeback.name == "None_"
    long_post = arm("0165f2ec")
    assert access(long_post).writeback_offset == 4 and access(long_post).direction.name == "Read"
    option = arm("0565ccec")
    assert option.assembly == "stcl p5, c6, [r12], {5}"
    assert access(option).writeback.name == "None_" and access(option).displacement == 0
    assert option.operands[3].value_meaning == "coprocessor_option" and option.operands[3].value == 5
    unconditional = arm("016592fd")
    assert unconditional.assembly == "ldc2 p5, c6, [r2, #4]"
    assert access(unconditional).direction.name == "Read" and access(unconditional).displacement == 4
    assert access(thumb("95ed0236")).decomposed


def test_thumb_unprivileged_loads_access_memory():
    # LDRT, LDRBT, LDRHT, LDRSHT and LDRSBT read [Rn, #imm8] with the access rights of user code (Arm ARM, LDRT,
    # encoding T1). Bytes: ldrt r0, [r1, #4]; ldrbt r0, [r1]; ldrsht r0, [r1, #3]; ldrsbt r0, [r1, #2].
    for hex_bytes, width, displacement in (("51f8040e", 4, 4), ("11f8000e", 1, 0), ("31f9030e", 2, 3), ("11f9020e", 1, 2)):
        insn = thumb(hex_bytes)
        assert insn.may_load
        assert (access(insn).direction.name, access(insn).base.asm_name) == ("Read", "r1")
        assert (access(insn).width_bytes, access(insn).displacement) == (width, displacement)
        assert insn.memory_incomplete is False


def test_thumb_table_branches_read_the_table_entry():
    # TBB reads the byte at Rn + Rm and TBH the halfword at Rn + 2 * Rm (Arm ARM, TBB, TBH). With Rn = PC the table
    # follows the instruction. Bytes: tbb [r0, r1]; tbh [r0, r1, lsl #1]; tbb [pc, r1].
    tbb = thumb("d0e801f0")
    assert tbb.assembly == "tbb [r0, r1]"
    assert (access(tbb).base.asm_name, access(tbb).index.asm_name) == ("r0", "r1")
    assert (access(tbb).scale, access(tbb).width_bytes, access(tbb).direction.name) == (1, 1, "Read")
    tbh = thumb("d0e811f0")
    assert (access(tbh).scale, access(tbh).width_bytes) == (2, 2)
    assert access(thumb("dfe801f0")).pc_relative
    assert tbb.memory_incomplete is False


def test_arm_instructions_without_an_address_have_no_access():
    # SADD8, SEL, VMSR and VMRS touch registers only (Arm ARM, SADD8, SEL, VMSR, VMRS); LLVM's tables carry a load flag
    # on them. Bytes: sadd8 r0, r1, r2 (ARM and Thumb); sel r0, r1, r2; vmsr fpscr, r0; vmrs r0, fpscr.
    for insn in (arm("920f11e6"), arm("b20f81e6"), thumb("81fa02f0"), arm("100ae1ee"), arm("100af1ee")):
        assert insn.memory == []
        assert insn.memory_incomplete is False


def test_arm_adr_has_a_resolved_target():
    # ADR adds the offset to Align(PC, 4), the PC being the address plus 4 in Thumb state (Arm ARM, ADR). At 0x1000,
    # `adr r0, #16` (04a0) is at 0x1004 + 16 and `adr.w r0, #-16` (aff21000) at 0x1004 - 16.
    assert thumb("04a0").operands[1].target == 0x1014
    assert thumb("aff21000").operands[1].target == 0x0FF4
    assert thumb("04a0").operands[1].kind.name == "PcRelative"


def test_arm_status_registers_are_read_and_written():
    # MRS reads the CPSR or, with R set, the SPSR; MSR writes them (Arm ARM, MRS, MSR (immediate)); RRX shifts the
    # carry flag in (Arm ARM, RRX); the exception-return LDM restores the CPSR from the SPSR. Bytes:
    # mrs r0, apsr; mrs r0, spsr; msrle CPSR_fxc, #imm; msrhi SPSR_fsc, #imm; add r0, r1, r2, rrx;
    # ldm r6!, {r0, r7, pc}^; ldm r6, {r0, r1}^.
    assert "cpsr" in regs(arm("00000fe1").regs_read)
    assert "spsr" in regs(arm("00004fe1").regs_read)
    assert "cpsr" in regs(arm("17f72bd3").regs_written)
    spsr_write = arm("54f76d83")
    assert "spsr" in regs(spsr_write.regs_written) and "cpsr" not in regs(spsr_write.regs_written)
    assert "cpsr" in regs(arm("620081e0").regs_read)
    assert "cpsr" in regs(arm("674051e0").regs_read)
    exception_return = arm("8180f6e8")
    assert {"cpsr"} <= regs(exception_return.regs_written) and "spsr" in regs(exception_return.regs_read)
    assert "cpsr" not in regs(arm("0300d6e8").regs_written)


def test_arm_vtbx_lists_every_table_register():
    # VTBX with three table registers reads d12, d13 and d14 (Arm ARM, VTBL, VTBX). Bytes: vtbx.8 d17, {d12-d14}, d29.
    insn = thumb("fcff6d1a")
    assert regs(insn.regs_read) == {"d17", "d12", "d13", "d14", "d29"}


def test_arm_immediates_and_shifts_are_decoded():
    # A modified immediate is an 8-bit value rotated right by twice the 4-bit field (Arm ARM, ARMExpandImm); a
    # register-shifted operand has its shift decoded, with a shift field of 0 meaning 32 for LSR and ASR and ROR #0
    # meaning RRX (Arm ARM, DecodeImmShift). Bytes: movlt sp, #116, #26 (116 ror 26 = 7424); mvnlo r7, #21, #30
    # (21 ror 30 = 84); add r0, r1, r2, rrx; ldr r0, [r1, -r2, asr #32]; ldr r0, [r1, r2, lsr #32];
    # ldr r0, [r1, r2, rrx].
    first = arm("74dda0b3").operands[1]
    assert (first.value, first.value_meaning) == (7424, "rotated_immediate")
    assert arm("157fe033").operands[1].value == 84
    rrx = arm("620081e0").operands[3]
    assert (rrx.shift, rrx.value, rrx.value_meaning) == ("rrx", 1, "shift_amount")
    asr = access(arm("420011e7"))
    assert (asr.index_extend, asr.index_shift) == ("asr", 32)
    lsr = access(arm("220091e7"))
    assert (lsr.index_extend, lsr.index_shift) == ("lsr", 32)
    memory_rrx = arm("620091e7")
    assert access(memory_rrx).index_extend == "rrx" and "cpsr" in regs(memory_rrx.regs_read)


def test_arm_post_index_offsets_are_decoded():
    # A post-indexed access is at the base and the base then changes by the offset (Arm ARM, LDR (immediate), A1;
    # LDRT). Bytes: ldr r0, [r1], #4; strge pc, [r5], #-2470; ldrt r0, [r1], #4; ldrsh r0, [r1], -r2.
    ldr = arm("040091e4")
    assert access(ldr).displacement == 0 and access(ldr).writeback_offset == 4
    assert access(arm("a6f905a4")).writeback_offset == -2470
    assert access(arm("0400b1e4")).writeback_offset == 4
    assert access(arm("f20011e0")).has_writeback_offset is False

def bytes_of(text):
    """The ARM encoding of one instruction, assembled by Nyxstone itself."""
    return bytes(Nyxstone("armv7-unknown-linux-gnueabihf", features=ARM_NEON).assemble(text, 0x1000)).hex()


def _implicit(entries, name):
    return [e.implicit for e in entries if e.reg.asm_name == name]


def test_arm_blx_register_writes_lr_implicitly():
    # BLX (register) reads Rm and writes LR as a side effect of the call, LR is not an operand of the instruction (Arm ARM,
    # BLX (register), A1 and T1). `blx lr` has LR as its operand, so LR is read explicitly and still written implicitly.
    for insn in (arm("3eff2fe1"), thumb("f047")):
        assert insn.kind.name == "IndirectCall"
        assert _implicit(insn.regs_written, "lr") == [True]
        assert _implicit(insn.regs_read, "lr") == [False]
    # `bx lr` has no implicit register at all and `blx r12` reads r12 explicitly (Arm ARM, BX and BLX (register)).
    assert _implicit(arm("1eff2fe1").regs_read, "lr") == [False]
    assert _implicit(arm("3cff2fe1").regs_read, "r12") == [False]


def test_arm_thumb_subs_pc_lr_is_a_return():
    # SUBS PC, LR, #imm8 (T32 encoding T1 of SUBS PC, LR and related instructions, Arm ARM) reads LR and SPSR, writes the PC
    # and restores CPSR from SPSR. `subs pc, lr, #4` is the usual exception return. Bytes: subs pc, lr, #4.
    insn = thumb("def3048f")
    assert insn.kind.name == "Return"
    assert {"lr", "spsr"} <= regs(insn.regs_read)
    assert {"pc", "cpsr"} <= regs(insn.regs_written)


def test_arm_unprivileged_halfword_offsets_are_signed():
    # LDRHT, LDRSHT, LDRSBT with an immediate (Arm ARM, A1 encodings) add or subtract the 8-bit offset after the access,
    # U (bit 23) selects the sign. Bytes: ldrht r0, [r1], #4; ldrsht r0, [r1], #-62; ldrsbt r0, [r1], #-3.
    assert access(arm("b400f1e0")).writeback_offset == 4
    assert access(arm("be0371e0")).writeback_offset == -62
    assert access(arm("d30071e0")).writeback_offset == -3


def test_arm_neon_post_index_register_is_the_writeback_offset():
    # VLD1 (multiple single elements) with Rm other than 13 and 15 adds Rm to the base after the access (Arm ARM, VLD1,
    # post-indexed register). Bytes: vld1.8 {d1}, [r3:64], lr; vld1.8 {d1}, [r3], r2.
    for text, name in (("1e1723f4", "lr"), ("021723f4", "r2")):
        insn = arm(text, address=0x1000)
        roles = {op.reg.asm_name: op.role for op in insn.operands if op.kind.name == "Register"}
        assert roles[name] == "writeback_offset"


def test_arm_register_offsets_report_their_sign():
    # LDR (register), A1: U (bit 23) selects add or subtract of Rm (Arm ARM). Bytes: ldr r0, [r1], -r2; ldr r0, [r1], r2;
    # ldrsh r0, [r10, -r0]!.
    assert access(arm("020011e6")).index_subtract is True
    assert access(arm("020091e6")).index_subtract is False
    assert access(arm("f0003ae1")).index_subtract is True


def test_arm_pre_index_and_block_transfers_report_writeback_offsets():
    # Pre-indexed forms update the base to the address (Arm ARM, LDRSB (immediate), pre-indexed; LDC). A block transfer
    # with writeback moves the base by the number of registers times four, down for DA and DB (Arm ARM, STM and LDM).
    # Bytes: ldrsb r0, [r1, #-3]!; ldc p1, c2, [r3, #8]!; stmda r0!, {r1, r2}.
    assert access(arm("d30071e1")).writeback_offset == -3
    assert access(arm("0221b3ed")).writeback_offset == 8
    assert access(arm("060020e8")).writeback_offset == -8


def _values(insn):
    return [(op.value, op.value_meaning, op.shift) for op in insn.operands if op.has_value]


def test_thumb_shift_by_32_and_scaled_stack_offsets_are_decoded():
    # LSR and ASR (immediate) encode a shift by 32 as imm5 = 0 (Arm ARM, ASR (immediate), LSR (immediate)). ADD (SP plus
    # immediate) T1 and T2 and SUB (SP minus immediate) T1 hold imm8 or imm7 as a number of words. Bytes: asrs r0, r1,
    # #32; lsrs r0, r1, #32; asr.w r0, r1, #32; add r0, sp, #8; add sp, #8; sub sp, #8.
    assert _values(thumb("0810")) == [(32, "shift_amount", "asr")]
    assert _values(thumb("0808")) == [(32, "shift_amount", "lsr")]
    assert _values(thumb("4fea2100")) == [(32, "shift_amount", "asr")]
    for text in ("02a8", "02b0", "82b0"):
        assert _values(thumb(text)) == [(8, "byte_offset", "")]


def test_arm_saturation_bit_field_pack_and_extend_fields_are_decoded():
    # SSAT saturates to sat_imm + 1 bits, USAT to sat_imm bits, with an optional LSL or ASR of the source, ASR #0 meaning
    # 32; BFC and BFI take lsb and msb, SBFX and UBFX lsb and widthm1; PKHTB shifts right, ASR #0 meaning 32; the
    # extensions rotate by rotate * 8 (Arm ARM, SSAT, USAT, BFC, BFI, SBFX, UBFX, PKHBT, SXTB and UXTAB). Bytes: ssat r0,
    # #8, r1, asr #3; usat r0, #8, r1, lsl #3; bfi r0, r1, #4, #8; ubfx r0, r1, #4, #8; pkhtb r0, r1, r2, asr #32; uxtab
    # r0, r1, r2, ror #16.
    assert _values(arm(bytes_of("ssat r0, #8, r1, asr #3"))) == [(8, "saturate_width", ""), (3, "shift_amount", "asr")]
    assert _values(arm(bytes_of("usat r0, #8, r1, lsl #3"))) == [(8, "saturate_width", ""), (3, "shift_amount", "lsl")]
    bfi = arm(bytes_of("bfi r0, r1, #4, #8"))
    assert _values(bfi) == [(4, "bitfield_lsb", "")] and bfi.operands[3].value_width == 8
    ubfx = arm(bytes_of("ubfx r0, r1, #4, #8"))
    assert _values(ubfx) == [(4, "bitfield_lsb", ""), (8, "bitfield_width", "")] and ubfx.operands[2].value_width == 8
    assert _values(arm(bytes_of("pkhtb r0, r1, r2, asr #32"))) == [(32, "shift_amount", "asr")]
    assert _values(arm(bytes_of("uxtab r0, r1, r2, ror #16"))) == [(16, "rotation", "ror")]


def test_arm_coprocessor_fields_are_decoded():
    # MCR, MRC and CDP carry coproc, opc1, CRn, CRm and opc2 (CDP: opc1, CRd, CRn, CRm, opc2); MRRC and MCRR carry coproc,
    # opc1 and CRm (Arm ARM, MCR, MRC, CDP, MRRC). Bytes: mrc p15, #1, r0, c2, c3, #4; cdp p7, #1, c2, c3, c4, #5; mrrc p15,
    # #3, r0, r1, c2.
    assert [v[:2] for v in _values(arm(bytes_of("mrc p15, #1, r0, c2, c3, #4")))] == [
        (15, "coprocessor"), (1, "coprocessor_opcode"), (2, "coprocessor_register"), (3, "coprocessor_register"),
        (4, "coprocessor_opcode")]
    assert [v[1] for v in _values(arm(bytes_of("cdp p7, #1, c2, c3, c4, #5")))] == [
        "coprocessor", "coprocessor_opcode", "coprocessor_register", "coprocessor_register", "coprocessor_register",
        "coprocessor_opcode"]
    assert [v[:2] for v in _values(arm(bytes_of("mrrc p15, #3, r0, r1, c2")))] == [
        (15, "coprocessor"), (3, "coprocessor_opcode"), (2, "coprocessor_register")]


def test_arm_neon_immediates_and_fraction_bits_are_decoded():
    # AdvSIMDExpandImm (Arm ARM, VMOV (immediate)): cmode 0010 shifts imm8 left by 8 and 1100 shifts it left by 8 with ones
    # below; op = 1, cmode = 1110 expands each bit of imm8 to a byte. VMOV.F32 uses VFPExpandImm, 1.5f being 0x3fc00000 and
    # 1.5 being 0x3ff8000000000000. VCVT with fixed point has fbits fraction bits, the VFP forms hold size - fbits.
    assert _values(arm(bytes_of("vmov.i32 q0, #0x1200")))[0][:2] == (0x1200, "modified_immediate")
    assert _values(arm(bytes_of("vmov.i32 q0, #0x12ff")))[0][:2] == (0x12FF, "modified_immediate")
    assert _values(arm(bytes_of("vmvn.i32 d0, #0x12ff")))[0][:2] == (0x12FF, "modified_immediate")
    value, meaning, _ = _values(arm(bytes_of("vmov.i64 d0, #0xff00ff00ff00ff00")))[0]
    assert meaning == "modified_immediate" and value & 0xFFFFFFFFFFFFFFFF == 0xFF00FF00FF00FF00
    assert _values(arm(bytes_of("vmov.f32 d0, #1.5")))[0][:2] == (0x3FC00000, "float_bits")
    assert _values(arm(bytes_of("vmov.f64 d0, #1.5")))[0][:2] == (0x3FF8000000000000, "float_bits")
    for text in ("vcvt.f32.s32 q0, q1, #4", "vcvt.f32.s32 s0, s0, #4", "vcvt.s16.f32 s0, s0, #4"):
        assert _values(arm(bytes_of(text))) == [(4, "fraction_bits", "")], text


def test_arm_neon_structure_forms_list_every_register_with_their_width():
    # VLD2, VLD3, VLD4 and the matching stores move the registers of the list whole, 8 bytes for each D register, and a
    # lane or replicating form moves one element for each register of the structure (Arm ARM, VLD2 to VLD4, VST2 to
    # VST4 (multiple, single lane and all lanes)). Double-spaced lists name d0, d2, d4 and d6. Bytes (ARM): vld2.8
    # {d0,d1}; vld2.8 {d0,d2}; vld2.16 {d0-d3}!; vld3.8 {d0,d2,d4}; vld4.8 {d0-d3}; vld4.8 {d0,d2,d4,d6}!;
    # vst2.8 {d0,d1}; vst3.8 {d0-d2}!; vst4.16 {d0,d2,d4,d6}, [r0], r1. Thumb: vst2.16 {d0-d3}; vst2.8 {d0,d2};
    # vld4.32 {d0[1],d2[1],d4[1],d6[1]}; vld3.8 {d0,d2,d4}!.
    cases = (
        (arm("0f0820f4"), 16, {"d0", "d1"}),
        (arm("0f0920f4"), 16, {"d0", "d2"}),
        (arm("4d0320f4"), 32, {"d0", "d1", "d2", "d3"}),
        (arm("0f0520f4"), 24, {"d0", "d2", "d4"}),
        (arm("0f0020f4"), 32, {"d0", "d1", "d2", "d3"}),
        (arm("0d0120f4"), 32, {"d0", "d2", "d4", "d6"}),
        (thumb("a0f9cf0b"), 16, {"d0", "d2", "d4", "d6"}),
        (thumb("20f90d05"), 24, {"d0", "d2", "d4"}),
    )
    for insn, width, registers in cases:
        assert access(insn).width_bytes == width, insn.assembly
        assert registers <= regs(insn.regs_written) | {"q0"}, insn.assembly
        assert insn.memory_incomplete is False
    stores = ((arm("0f0800f4"), 16, {"q0"}), (arm("0d0400f4"), 24, {"d0", "d1", "d2"}),
              (arm("410100f4"), 32, {"d0", "d2", "d4", "d6"}), (thumb("00f94f03"), 32, {"d0", "d1", "d2", "d3"}),
              (thumb("00f90f09"), 16, {"d0", "d2"}))
    for insn, width, registers in stores:
        assert access(insn).direction.name == "Write" and access(insn).width_bytes == width, insn.assembly
        assert registers <= regs(insn.regs_read), insn.assembly
    # The double-spaced replicating and lane forms: vld2.8 {d0[],d2[]}!; vld4.8 {d0[],d2[],d4[],d6[]}, [r0], r2;
    # vld3.16 {d0[],d2[],d4[]}; vst3.32 {d0[1],d2[1],d4[1]}; vst4.8 {d0[1]-d3[1]}.
    assert access(arm("2d0da0f4")).width_bytes == 2 and access(arm("2d0da0f4")).writeback_offset == 2
    assert access(arm("220fa0f4")).width_bytes == 4 and access(arm("220fa0f4")).has_writeback_offset is False
    assert access(arm("6f0ea0f4")).width_bytes == 6
    assert access(arm("cf0a80f4")).width_bytes == 12
    assert access(arm("2f0380f4")).width_bytes == 4
    # The post-index steps: vst3.8 {d0-d2}! adds the 24 bytes stored, vld4.8 {d0,d2,d4,d6}! adds 32.
    assert access(arm("0d0400f4")).writeback_offset == 24 and access(arm("0d0120f4")).writeback_offset == 32


def test_arm_coprocessor_transfer_is_complete_for_its_first_word():
    # The memory access of ldc and stc is modelled for the first word (see `width_source`), so it is not incomplete.
    for insn in (arm("706532ed"), arm("68653cec"), arm("0565ccec"), thumb("95ed0236")):
        assert insn.memory_incomplete is False
        assert access(insn).decomposed and access(insn).width_source == "first_word"
        assert access(insn).base.valid if hasattr(access(insn).base, "valid") else access(insn).base is not None

AARCH64_PAIR_FEATURES = AARCH64_REVIEW_FEATURES + ",+lse128,+rcpc3,+lscp,+lsui"


def test_aarch64_128_bit_atomics_and_rcpc3_pairs_are_decomposed():
    # FEAT_LSE128 SWPP, LDCLRP and LDSETP, with the A, L and AL orderings, read and write 128 bits at [Xn] (Arm ARM,
    # SWPP, LDCLRP, LDSETP); the register pair is read and written. FEAT_LRCPC3 LDIAPP and STILP transfer a pair of
    # registers, 16 bytes of X registers or 8 of W registers; the post-indexed load adds the size of the pair and the
    # pre-indexed store subtracts it (Arm ARM, LDIAPP, STILP); LDAPP has no offset (Arm ARM, LDAPP). Bytes: swpp x0, x1,
    # [x2]; swppal x0, x1, [x2]; ldclrp; ldsetpa; ldiapp x0, x1, [x2]; ldiapp x0, x1, [x2], #16; ldiapp w0, w1, [x2];
    # stilp x0, x1, [x2, #-16]!; stilp x0, x1, [x2]; ldapp x0, x1, [x2].
    for hex_bytes in ("40802119", "4080e119", "40102119", "4030a119"):
        (insn,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, hex_bytes)
        assert (access(insn).direction.name, access(insn).width_bytes) == ("ReadWrite", 16), insn.assembly
        assert access(insn).base.asm_name == "x2" and access(insn).decomposed
        assert regs(insn.regs_read) >= {"x0", "x1", "x2"} and regs(insn.regs_written) >= {"x0", "x1"}
    cases = (
        ("401841d9", "Read", 16, None, 0),
        ("400841d9", "Read", 16, 16, 0),
        ("40184199", "Read", 8, None, 0),
        ("400801d9", "Write", 16, -16, -16),
        ("401801d9", "Write", 16, None, 0),
        ("407841d9", "Read", 16, None, 0),
    )
    for hex_bytes, direction, width, offset, displacement in cases:
        (insn,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, hex_bytes)
        mem = access(insn)
        assert (mem.direction.name, mem.width_bytes, mem.displacement) == (direction, width, displacement), insn.assembly
        assert mem.base.asm_name == "x2" and mem.decomposed and insn.memory_incomplete is False
        assert (mem.writeback_offset if mem.has_writeback_offset else None) == offset, insn.assembly


def test_aarch64_unprivileged_pairs_scale_their_offset():
    # FEAT_LSUI LDTP, STTP, LDTNP and STTNP address a pair at [Xn, #imm7 * size], size being 8 for X and 16 for Q
    # registers (Arm ARM, LDTP, STTP, LDTNP, STTNP). Bytes: ldtp x0, x1, [x2, #16]; sttp x0, x1, [x2], #16;
    # ldtnp x0, x1, [x2]; ldtp q0, q1, [x2, #-32]!; sttnp q0, q1, [x2].
    (ldtp,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, "400441e9")
    assert (access(ldtp).displacement, access(ldtp).width_bytes) == (16, 16)
    (sttp,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, "400481e8")
    assert access(sttp).direction.name == "Write" and access(sttp).writeback_offset == 16
    assert access(sttp).displacement == 0
    (ldtnp,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, "400440e8")
    assert (access(ldtnp).width_bytes, access(ldtnp).direction.name) == (16, "Read")
    (pre,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, "4004ffed")
    assert (access(pre).displacement, access(pre).width_bytes, access(pre).writeback.name) == (-32, 32, "PreIndex")
    (sttnp,) = decode("aarch64-linux-gnu", AARCH64_PAIR_FEATURES, 0x1000, "400400ec")
    assert (access(sttnp).direction.name, access(sttnp).width_bytes) == ("Write", 32)

AARCH64_SVE_FEATURES = AARCH64_PAIR_FEATURES + ",+sve2p1,+sme2,+sme-f64f64,+sme-i16i64"


def sve(hex_bytes):
    (insn,) = decode("aarch64-linux-gnu", AARCH64_SVE_FEATURES, 0x1000, hex_bytes)
    return insn


def test_sve_gathers_and_scatters_address_each_element():
    # A gather or scatter makes one access per active element: the address of element i is the scalar base plus the
    # vector index element, extended and optionally scaled by the memory element size, or the vector base element plus
    # an immediate counted in memory elements (Arm ARM, LD1B (scalar plus vector), LD1W (vector plus immediate), ST1D
    # (vector plus immediate)). The vector holds 32- or 64-bit elements. Bytes: ld1b {z0.d}, p0/z, [x1, z2.d];
    # ld1sb {z0.s}, p0/z, [x1, z2.s, uxtw]; ld1h {z0.d}, p0/z, [x1, z2.d, lsl #1]; ld1w {z0.s}, p0/z,
    # [x1, z2.s, sxtw #2]; ld1d {z0.d}, p0/z, [x1, z2.d, uxtw #3]; ld1w {z0.s}, p0/z, [z1.s, #8]; ld1sh {z0.d}, p0/z,
    # [z1.d, #62]; st1d {z0.d}, p0, [z1.d, #16].
    plain = access(sve("20c042c4"))
    assert plain.element_addressed and plain.index_is_vector and not plain.base_is_vector
    assert (plain.base.asm_name, plain.index.asm_name) == ("x1", "z2")
    assert (plain.width_bytes, plain.element_container_bytes, plain.index_extend, plain.index_shift) == (1, 8, "", 0)
    unsigned = access(sve("20000284"))
    assert (unsigned.index_extend, unsigned.element_container_bytes, unsigned.width_bytes) == ("uxtw", 4, 1)
    shifted = access(sve("20c0e2c4"))
    assert (shifted.index_extend, shifted.index_shift, shifted.scale, shifted.width_bytes) == ("lsl", 1, 2, 2)
    signed = access(sve("20406285"))
    assert (signed.index_extend, signed.index_shift, signed.scale, signed.element_container_bytes) == ("sxtw", 2, 4, 4)
    doubles = access(sve("2040a2c5"))
    assert (doubles.index_extend, doubles.index_shift, doubles.width_bytes) == ("uxtw", 3, 8)
    word = access(sve("20c02285"))
    assert word.base_is_vector and not word.index_is_vector and word.base.asm_name == "z1"
    assert (word.displacement, word.width_bytes, word.element_container_bytes) == (8, 4, 4)
    half = access(sve("2080bfc4"))
    assert (half.displacement, half.width_bytes, half.direction.name) == (62, 2, "Read")
    scatter = access(sve("20a0c2e5"))
    assert (scatter.direction.name, scatter.displacement, scatter.width_bytes) == ("Write", 16, 8)
    assert scatter.element_addressed and scatter.base_is_vector
    assert sve("20c042c4").memory_incomplete is False


def test_sve_vector_base_with_scalar_offset_forms():
    # LDNT1, STNT1, LD1Q and ST1Q take a vector base and a scalar offset register in bytes: [Zn.d, Xm] (Arm ARM, LDNT1B
    # (vector plus scalar), LD1Q, ST1Q). LD1Q and ST1Q move one 128-bit element for each 128 bits of the vector. Bytes:
    # ldnt1w {z0.s}, p0/z, [z1.s, x2]; ldnt1b {z0.d}, p0/z, [z1.d, x2]; stnt1d {z0.d}, p0, [z1.d, x2];
    # ld1q {z0.q}, p0/z, [z1.d, x2]; st1q {z0.q}, p0, [z1.d, x2].
    for hex_bytes, direction, width, container in (("20a00285", "Read", 4, 4), ("20c002c4", "Read", 1, 8),
                                                  ("202082e5", "Write", 8, 8), ("20a002c4", "Read", 16, 16),
                                                  ("202022e4", "Write", 16, 16)):
        mem = access(sve(hex_bytes))
        assert (mem.direction.name, mem.width_bytes, mem.element_container_bytes) == (direction, width, container)
        assert mem.base_is_vector and not mem.index_is_vector and mem.index.asm_name == "x2"
        assert mem.base.asm_name == "z1" and mem.element_addressed


def test_sve_prefetches_name_an_address_and_access_nothing():
    # A prefetch has no direction and no width. [Xn, Zm.d, lsl #3] and [Zn.s, #imm] address per element, [Xn, #imm, mul
    # vl] counts vector lengths and [Xn, Xm, lsl #k] scales the index by the element size (Arm ARM, PRFB, PRFD, PRFW).
    # Bytes: prfb [x1, z2.d]; prfd [x1, z2.d, lsl #3]; prfw [z1.s, #4]; prfd [z1.d, #248]; prfb [x1, #1, mul vl];
    # prfw [x1, #-2, mul vl]; prfb [x1, x2]; prfd [sp, x2, lsl #3].
    scaled = access(sve("20e062c4"))
    assert scaled.direction.name == "None_" and scaled.width_bytes == 0 and scaled.element_addressed
    assert (scaled.index_extend, scaled.index_shift, scaled.element_container_bytes) == ("lsl", 3, 8)
    assert access(sve("208062c4")).index_shift == 0
    vector = access(sve("20e00185"))
    assert vector.base_is_vector and vector.displacement == 4 and vector.element_container_bytes == 4
    assert access(sve("2be49fc5")).displacement == 248
    by_vl = access(sve("2000c185"))
    assert (by_vl.displacement, by_vl.displacement_in_vl_units, by_vl.vl_scaled) == (1, True, True)
    assert access(sve("2040fe85")).displacement == -2
    plain = access(sve("20c00284"))
    assert (plain.index.asm_name, plain.index_shift, plain.element_addressed) == ("x2", 0, False)
    scaled_register = access(sve("e0c38285"))
    assert (scaled_register.base.asm_name, scaled_register.index_shift, scaled_register.scale) == ("sp", 3, 8)
    assert sve("20e062c4").memory_incomplete is False


def test_sme_tile_slices_and_array_vectors_are_decomposed():
    # A ZA tile slice loads or stores at most one streaming vector length of contiguous memory from [Xn, Xm, lsl #k],
    # k being the log2 of the element size, with the index register XZR when it is absent (Arm ARM, LD1W (SME), ST1Q).
    # LDR and STR (array vector) move one ZA array vector from [Xn, #imm, mul vl]; LDR (ZT0) moves 64 bytes. Bytes:
    # ld1w {za0h.s[w12, 0]}, p0/z, [x0]; ld1b {za0v.b[w12, 5]}, p1/z, [x0, x1]; ld1h {za1h.h[w13, 3]}, p0/z,
    # [x0, x1, lsl #1]; ld1q {za5h.q[w12, 0]}, p0/z, [x0, x1, lsl #4]; st1q {za2v.q[w15, 0]}, p7, [x9, x1, lsl #4];
    # ldr za[w13, 5], [x1, #5, mul vl]; str za[w12, 0], [x0]; ldr zt0, [x0].
    no_index = access(sve("00009fe0"))
    assert (no_index.base.asm_name, no_index.index.asm_name, no_index.vl_scaled) == ("x0", "", True)
    assert (no_index.vl_unit_divisor, no_index.vl_unit_count, no_index.width_bytes) == (1, 1, 0)
    byte = access(sve("058401e0"))
    assert (byte.index.asm_name, byte.index_shift, byte.direction.name) == ("x1", 0, "Read")
    half = access(sve("0b2041e0"))
    assert (half.index_extend, half.index_shift, half.scale) == ("lsl", 1, 2)
    quad = access(sve("0500c1e1"))
    assert (quad.index_shift, quad.scale) == (4, 16)
    store = access(sve("22fde1e1"))
    assert (store.direction.name, store.base.asm_name, store.index_shift) == ("Write", "x9", 4)
    array = access(sve("252000e1"))
    assert (array.base.asm_name, array.displacement, array.displacement_in_vl_units, array.vl_scaled) == ("x1", 5, True, True)
    assert access(sve("000020e1")).direction.name == "Write" and access(sve("000020e1")).displacement == 0
    table = access(sve("00801fe1"))
    assert (table.width_bytes, table.direction.name, table.base.asm_name) == (64, "Read", "x0")
    for hex_bytes in ("00009fe0", "0500c1e1", "252000e1", "00801fe1"):
        assert sve(hex_bytes).memory_incomplete is False

AARCH64_ATOMIC_FEATURES = AARCH64_SVE_FEATURES + ",+ls64,+mops,+the,+d128"


def atomic(hex_bytes):
    (insn,) = decode("aarch64-linux-gnu", AARCH64_ATOMIC_FEATURES, 0x1000, hex_bytes)
    return insn


def test_aarch64_remaining_atomic_and_pair_forms_are_decomposed():
    # CAST and CASPT (FEAT_LSUI) compare and swap 64 or 128 bits (Arm ARM, CAST, CASPT); RCWCAS, RCWCLR, RCWSET and
    # RCWSWP (FEAT_THE, with S for the software form and P for 128 bits) read and write 64 bits, or 128 with P (Arm ARM,
    # RCWCAS, RCWSWPP); LDAP and STLP (FEAT_LRCPC3) transfer a pair of 64-bit registers; LDAP1 and STL1 one 64-bit lane;
    # LDTXR, STTXR and STLTXR (FEAT_LSUI) exclusive 32 or 64 bits; ST64BV stores 64 bytes (Arm ARM, ST64BV). Bytes:
    # casat x23, x26, [x8]; caspat x10, x11, x30, xzr, [x17]; rcwcas x3, x16, [x26]; rcwcaspal ...; rcwscas ...;
    # rcwsclral x1, x10, [x17]; ldap x22, x6, [x9]; stlp x0, x13, [x26]; stl1 {v6.d}[1], [x30]; stltxr w16, w11, [x0];
    # sttxr w27, w27, [x3]; st64bv x30, x12, [x14].
    cases = (
        ("1a7dd7c9", "ReadWrite", 8, "x8"), ("3e7eca49", "ReadWrite", 16, "x17"), ("500b2319", "ReadWrite", 8, "x26"),
        ("ac0fe819", "ReadWrite", 16, "x29"), ("690b2659", "ReadWrite", 8, "x27"), ("2a92e178", "ReadWrite", 8, "x17"),
        ("365946d9", "Read", 16, "x9"), ("405b0dd9", "Write", 16, "x26"), ("c687014d", "Write", 8, "x30"),
        ("0bfc1089", "Write", 4, "x0"), ("7b7c1b89", "Write", 4, "x3"), ("ccb13ef8", "Write", 64, "x14"),
    )
    for hex_bytes, direction, width, base in cases:
        insn = atomic(hex_bytes)
        mem = access(insn)
        assert (mem.direction.name, mem.width_bytes, mem.base.asm_name) == (direction, width, base), insn.assembly
        assert mem.decomposed and insn.memory_incomplete is False


def test_aarch64_memory_copy_and_set_name_both_pointers():
    # CPYP, CPYM and CPYE write the destination and read the source, both pointers in registers that the instruction
    # advances, and the byte count is a register (Arm ARM, CPYP, CPYM, CPYE); SETP, SETM, SETE and SETGP write the
    # destination (Arm ARM, SETP, SETGP). Bytes: cpye [x8]!, [x28]!, x4!; setpt [x9]!, x21!, x8; setgp [x0]!, x1!, x2.
    copy = atomic("88049c1d")
    assert [(m.direction.name, m.base.asm_name) for m in copy.memory] == [("Write", "x8"), ("Read", "x28")]
    assert all(m.width_source == "size_register" and m.width_bytes == 0 for m in copy.memory)
    assert [op.role for op in copy.operands if op.role == "size"] == ["size"]
    for hex_bytes, base in (("a916c819", "x9"), ("2004c21d", "x0")):
        (mem,) = atomic(hex_bytes).memory
        assert (mem.direction.name, mem.base.asm_name, mem.width_source) == ("Write", base, "size_register")
        assert atomic(hex_bytes).memory_incomplete is False

def implicit_names(entries):
    return {entry.reg.asm_name for entry in entries if entry.implicit}


def test_x86_registers_that_the_printer_writes_are_explicit():
    # The Intel SDM operand tables name these registers as operands of the instruction (ADD AL, imm8; ADD EAX, imm32;
    # TEST EAX, imm32; IN AL, DX; OUT DX, AL; SHL r/m32, CL; XCHG EAX, r32; MOV AL, moffs8), and the printer writes
    # them, so they are not implicit. Bytes: add al, 5 (04 05); add eax, imm32 (05); test eax, imm32 (a9); in al, dx
    # (ec); out dx, al (ee); shl ecx, cl (d3 e1); xchg eax, ecx (91); movabs al, [moffs64] (a0).
    cases = (
        ("0405", {"al"}, {"al"}),
        ("05efbeadde", {"eax"}, {"eax"}),
        ("a9efbeadde", {"eax"}, set()),
        ("ec", {"dx"}, {"al"}),
        ("ee", {"dx", "al"}, set()),
        ("d3e1", {"ecx", "cl"}, {"ecx"}),
        ("91", {"ecx", "eax"}, {"ecx", "eax"}),
        ("a0efbeadde00000000", set(), {"al"}),
    )
    for hex_bytes, read, written in cases:
        (insn,) = decode("x86_64-linux-gnu", "", 0x1000, hex_bytes)
        assert read <= regs(insn.regs_read) and written <= regs(insn.regs_written), insn.assembly
        assert not (read & implicit_names(insn.regs_read)), insn.assembly
        assert not (written & implicit_names(insn.regs_written)), insn.assembly


def test_x86_registers_that_the_printer_leaves_out_stay_implicit():
    # The Intel SDM lists these as implicit operands: PUSH decrements RSP (Operation), MUL r/m32 multiplies EAX and
    # writes EDX:EAX, CWDE widens AX into EAX, and REP MOVSB steps RSI, RDI and counts RCX. A register inside the
    # printed address (`[rsi]`) is part of the memory operand and not a separate operand. Bytes: push rax; mul ecx;
    # cwde; rep movsb.
    (push,) = decode("x86_64-linux-gnu", "", 0x1000, "50")
    assert {"rsp"} <= implicit_names(push.regs_read) and {"rsp"} <= implicit_names(push.regs_written)
    assert "rax" not in implicit_names(push.regs_read)
    (mul,) = decode("x86_64-linux-gnu", "", 0x1000, "f7e1")
    assert {"eax"} <= implicit_names(mul.regs_read) and {"eax", "edx"} <= implicit_names(mul.regs_written)
    (cwde,) = decode("x86_64-linux-gnu", "", 0x1000, "98")
    assert implicit_names(cwde.regs_read) == {"ax"} and implicit_names(cwde.regs_written) == {"eax"}
    (movs,) = decode("x86_64-linux-gnu", "", 0x1000, "f3a4")
    assert {"rcx"} <= implicit_names(movs.regs_read) and {"rsi", "rdi", "rcx"} <= implicit_names(movs.regs_written)


def test_mips_fp_arithmetic_reads_fcsr_and_not_the_return_address():
    # MUL.S, MUL.D, DIV.S, DIV.D and MUL.PS round by the rounding mode in the floating-point control and status
    # register, FCSR (MIPS32 manual, MUL.fmt, DIV.fmt, "Floating Point Control and Status Register"), the register
    # that the assembler calls FCR31 and prints as $31. It is not $ra, which the manual calls GPR 31 and prints as $ra.
    # Bytes (little endian): mul.s $f0, $f1, $f2; div.s $f0, $f1, $f2; mul.d and div.d on MIPS32; mul.ps on MIPS64.
    for triple, features, hex_bytes in (
        ("mipsel-linux-gnu", "+mips32r2", "02080246"),
        ("mipsel-linux-gnu", "+mips32r2", "03080246"),
        ("mipsel-linux-gnu", "+mips32r2", "02102446"),
        ("mipsel-linux-gnu", "+mips32r2", "03102446"),
        ("mips64el-linux-gnu", "+mips64r2", "0210c446"),
    ):
        (insn,) = decode(triple, features, 0x1000, hex_bytes)
        names = {entry.reg.name for entry in insn.regs_read}
        assert "FCR31" in names and not names & {"RA", "RA_64"}, insn.assembly
        assert all(entry.implicit for entry in insn.regs_read if entry.reg.name == "FCR31")

def test_mips_jalr_hb_calls_when_rd_is_not_zero():
    # JALR.HB rs places the return address in GPR[rd] (rd = 31 when omitted) and jumps with a hazard barrier, so with
    # rd != 0 it is a call, as JALR is; with rd = 0 it is a plain jump (MIPS32 and MIPS64 manuals, JALR.HB). Bytes:
    # jalr.hb $25 (rd = 31, hint 16) on MIPS32 and MIPS64; jalr.hb $4, $25; jalr.hb $zero, $25 on MIPS32, MIPS64 and
    # release 6, where the zero form is spelled jr.hb.
    for triple, features in (("mipsel-linux-gnu", "+mips32r2"), ("mips64el-linux-gnu", "+mips64r2"),
                             ("mipsel-linux-gnu", "+mips32r6"), ("mips64el-linux-gnu", "+mips64r6")):
        (link,) = decode(triple, features, 0x1000, "09fc2003")
        assert link.kind.name == "IndirectCall" and link.is_call, (triple, features)
        assert regs(link.regs_written) == {"$ra"} and "$25" in regs(link.regs_read)
        (other,) = decode(triple, features, 0x1000, "09242003")
        assert other.kind.name == "IndirectCall" and regs(other.regs_written) == {"$4"}
        (jump,) = decode(triple, features, 0x1000, "09042003")
        assert jump.kind.name == "IndirectBranch" and not jump.is_call and regs(jump.regs_written) == set()


def test_ppc_store_conditional_only_writes():
    # A store-conditional stores if the reservation holds and reads no memory (Power ISA Book II, Store Word Conditional
    # Indexed, and the byte, halfword and doubleword forms); it sets CR0. Bytes: stwcx. 3, 4, 5.
    (stwcx,) = decode("powerpc64le-linux-gnu", "", 0x1000, "2d29647c")
    assert stwcx.assembly == "stwcx. 3, 4, 5"
    assert access(stwcx).direction.name == "Write" and access(stwcx).width_bytes == 4
    assert "cr0" in regs(stwcx.regs_written)
    for asm, width in (("stbcx. 3, 4, 5", 1), ("sthcx. 3, 4, 5", 2), ("stdcx. 3, 4, 5", 8)):
        code = Nyxstone("powerpc64le-linux-gnu").assemble(asm, 0x1000)
        (insn,) = decode("powerpc64le-linux-gnu", "", 0x1000, bytes(code).hex())
        assert (access(insn).direction.name, access(insn).width_bytes) == ("Write", width), asm

def x86(hex_bytes, triple="x86_64-linux-gnu"):
    (insn,) = decode(triple, "", 0x1000, hex_bytes)
    return insn


def test_x87_stores_to_a_register_and_conditional_moves():
    # FST ST(i) and FSTP ST(i) copy ST(0) to ST(i), so ST(0) is read and ST(i) written; FSTP then pops the stack (Intel
    # SDM, FST/FSTP: "Copy ST(0) to ST(i)"). FCMOVcc ST(0), ST(i) copies ST(i) to ST(0) when the condition holds on
    # CF, ZF or PF, and leaves ST(0) as it was otherwise (Intel SDM, FCMOVcc), so it reads ST(i), ST(0) and EFLAGS and
    # writes ST(0). Bytes: fst st(1) (dd d1); fstp st(1) (dd d9); fstp st(0) (dd d8); fcmovb st, st(1) (da c1);
    # fcmovnb (db c1); fcmovu st, st(7) (da df); fcmovnu st, st(0) (db d8).
    for hex_bytes in ("ddd1", "ddd9"):
        insn = x86(hex_bytes)
        assert "st" in regs(insn.regs_read) and "st(1)" in regs(insn.regs_written), insn.assembly
        assert "st(1)" not in regs(insn.regs_read), insn.assembly
    pop_to_top = x86("ddd8")
    assert "st" in regs(pop_to_top.regs_read) and "st" in regs(pop_to_top.regs_written)
    for hex_bytes, source in (("dac1", "st(1)"), ("dbc1", "st(1)"), ("dadf", "st(7)"), ("dbd8", "st")):
        insn = x86(hex_bytes)
        assert {source, "st", "flags"} <= regs(insn.regs_read), insn.assembly
        assert "st" in regs(insn.regs_written), insn.assembly
    for second in range(0xC0, 0xE0):
        for first in (0xDA, 0xDB):
            insn = x86(bytes([first, second]).hex())
            assert insn.assembly.startswith("fcmov") and "flags" in regs(insn.regs_read)
            assert {"st"} <= regs(insn.regs_written)


def test_x86_arpl_cmpxchg_and_bound_operands():
    # ARPL r/m16, r16 adjusts the RPL field of the destination, which it reads and writes, and sets ZF (Intel SDM,
    # ARPL). CMPXCHG r/m, r compares the accumulator with the destination, so a register destination is read and
    # written (Intel SDM, CMPXCHG). BOUND r, m reads the register and the bounds in memory and writes nothing (Intel
    # SDM, BOUND). Bytes: arpl bx, cx (i386, 63 cb); cmpxchg cl, dl (0f b0 d1); bound eax, [edi+10] (62 47 0a);
    # bound ax, [edi+2] (66 62 47 02).
    arpl = x86("63cb", "i386-linux-gnu")
    assert {"bx", "cx"} <= regs(arpl.regs_read) and "bx" in regs(arpl.regs_written)
    assert "flags" in regs(arpl.regs_written)
    cmpxchg = x86("0fb0d1")
    assert {"cl", "dl", "al"} <= regs(cmpxchg.regs_read) and {"cl", "al", "flags"} <= regs(cmpxchg.regs_written)
    for hex_bytes, register in (("62470a", "eax"), ("66624702", "ax")):
        bound = x86(hex_bytes, "i386-linux-gnu")
        assert register in regs(bound.regs_read) and register not in regs(bound.regs_written), bound.assembly
        assert regs(bound.regs_written) == set()


def test_x86_sysret_returns_and_segment_registers_move_on_the_stack():
    # SYSRET loads RIP from RCX and RFLAGS from R11 and sets CS and SS for user mode (Intel SDM, SYSRET); it is
    # reported as a return, the kind that fits control going back to the caller. PUSH Sreg reads the segment register
    # and POP Sreg loads it (Intel SDM, PUSH, POP). Bytes: sysret (0f 07); sysretq (48 0f 07); push fs (0f a0); push gs
    # (0f a8); pop fs (0f a1); pop gs (0f a9); on i386 push and pop of es, cs, ss, ds (06 0e 16 1e, 07 17 1f), and with
    # 66.
    for hex_bytes in ("0f07", "480f07"):
        sysret = x86(hex_bytes)
        assert sysret.kind.name == "Return" and sysret.is_return
        assert {"rcx", "r11"} <= regs(sysret.regs_read) and {"rip", "flags", "cs", "ss"} <= regs(sysret.regs_written)
    for hex_bytes, segment in (("0fa0", "fs"), ("0fa8", "gs")):
        assert segment in regs(x86(hex_bytes).regs_read), hex_bytes
    for hex_bytes, segment in (("0fa1", "fs"), ("0fa9", "gs")):
        assert segment in regs(x86(hex_bytes).regs_written), hex_bytes
    for prefix in ("", "66"):
        for opcode, segment in (("06", "es"), ("0e", "cs"), ("16", "ss"), ("1e", "ds")):
            assert segment in regs(x86(prefix + opcode, "i386-linux-gnu").regs_read), opcode
        for opcode, segment in (("07", "es"), ("17", "ss"), ("1f", "ds")):
            assert segment in regs(x86(prefix + opcode, "i386-linux-gnu").regs_written), opcode


def test_x86_segment_override_survives_a_rex_prefix():
    # A REX prefix that does not come right before the opcode is ignored, and the legacy prefixes around it still apply
    # (Intel SDM Vol. 2, 2.2.1). Bytes: fs xlatb (64 d7); rex fs xlatb (40 64 d7); fs rex xlatb (64 40 d7).
    for hex_bytes in ("64d7", "4064d7", "6440d7"):
        assert access(x86(hex_bytes)).segment.asm_name == "fs", hex_bytes
    # Outside 64-bit mode 0x40 is `inc eax`, which ends the prefixes.
    (inc, xlat) = decode("i386-linux-gnu", "", 0x1000, "40d7")
    assert inc.assembly == "inc eax" and access(xlat).segment.asm_name == ""

A64 = "aarch64-linux-gnu"
A64_FEATURES = "+v9.5a,+mte,+sve,+sme,+pauth,+lse,+fp8"


def a64(text, address=0x1000):
    """One AArch64 instruction, assembled by Nyxstone itself and decoded again."""
    nyx = Nyxstone(A64, features=A64_FEATURES)
    code = list(bytes(nyx.assemble(text, address)))
    return nyx.disassemble_to_structured(code, address, 0)[0]


def test_aarch64_dc_zva_gva_and_gzva_write_a_block():
    # DC ZVA, DC GVA and DC GZVA are SYS #3, C7, C4, #1, #3 and #4 (Arm ARM, DC ZVA, DC GVA, DC GZVA). Each writes the
    # block that contains the address in Xt: zeros, allocation tags, or both. The size of the block is in DCZID_EL0, so the
    # width is unknown. DC GVA sets allocation tags only. Bytes: dc zva, x0 (20740bd5).
    zva = decode(A64, A64_FEATURES, 0x1000, "20740bd5")[0]
    mem = access(zva)
    assert (mem.direction.name, mem.base.asm_name, mem.width_bytes, mem.width_source) == ("Write", "x0", 0, "dczid_block")
    assert zva.may_store and not mem.allocation_tags_only
    gva, gzva = a64("dc gva, x1"), a64("dc gzva, x2")
    assert (access(gva).base.asm_name, access(gva).allocation_tags_only) == ("x1", True)
    assert (access(gzva).base.asm_name, access(gzva).allocation_tags_only) == ("x2", False)
    # DC CIVAC, a maintenance by address, is not a data write.
    assert not a64("dc civac, x0").memory


def test_aarch64_logical_immediates_shifts_and_extends_are_decoded():
    # DecodeBitMasks (Arm ARM, AND (immediate)): 0xff00 is eight ones rotated left by 8 and 0x5555555555555555 is a
    # two-bit element of one 1, repeated. ADD (shifted register) and ADD (extended register) keep a shift or extend kind
    # and an amount.
    assert _values(a64("and x0, x1, #0xff00")) == [(0xFF00, "bitmask_immediate", "")]
    assert _values(a64("orr w0, w1, #0xff00ff00")) == [(0xFF00FF00, "bitmask_immediate", "")]
    assert _values(a64("and x0, x1, #0x5555555555555555")) == [(0x5555555555555555, "bitmask_immediate", "")]
    assert _values(a64("eor x0, x1, #0xfffffffffffffffe")) == [(-2, "bitmask_immediate", "")]
    assert _values(a64("add x0, x1, x2, lsl #3")) == [(3, "shift_amount", "lsl")]
    assert _values(a64("orn x0, x1, x2, ror #3")) == [(3, "shift_amount", "ror")]
    assert _values(a64("add x0, x1, w2, uxtw #2")) == [(2, "extend_amount", "uxtw")]
    assert _values(a64("add x0, x1, w2, sxtw #1")) == [(1, "extend_amount", "sxtw")]


def test_aarch64_condition_codes_have_values_and_names():
    # The condition field of CSEL, CCMP, FCSEL and B.cond: EQ 0, NE 1, HS 2, LO 3 (Arm ARM, Condition codes table).
    # CCMP also has the flag value nzcv.
    csel = a64("csel x0, x1, x2, ne")
    assert [(op.value, op.value_meaning, op.value_name) for op in csel.operands if op.has_value] == [(1, "condition", "ne")]
    ccmp = a64("ccmp x0, x1, #4, hs")
    assert [(op.value, op.value_meaning, op.value_name) for op in ccmp.operands if op.has_value] == [
        (4, "nzcv", ""), (2, "condition", "hs")]
    fcsel = a64("fcsel d0, d1, d2, lo")
    assert [op.value for op in fcsel.operands if op.value_meaning == "condition"] == [3]
    bne = a64("b.ne #8")
    assert [(op.value, op.value_name) for op in bne.operands if op.value_meaning == "condition"] == [(1, "ne")]


def test_aarch64_bit_fields_and_move_wide_shifts_are_decoded():
    # UBFX is UBFM with immr = lsb and imms = lsb + width - 1, UBFIZ has immr = -lsb mod size and imms = width - 1; LSL,
    # LSR and ASR are UBFM and SBFM aliases (Arm ARM, UBFM, SBFM, BFM). MOVZ, MOVN and MOVK shift a 16-bit immediate by
    # 0, 16, 32 or 48 (Arm ARM, MOVZ).
    for text in ("ubfx x0, x1, #4, #8", "ubfiz x0, x1, #4, #8", "bfi x0, x1, #4, #8", "bfxil x0, x1, #4, #8",
                 "bfc x0, #4, #8", "sbfx w0, w1, #4, #8"):
        values = _values(a64(text))
        assert [v[:2] for v in values] == [(4, "bitfield_lsb"), (8, "bitfield_width")], text
    assert _values(a64("sxtb x0, w1")) == [(0, "bitfield_lsb", ""), (8, "bitfield_width", "")]
    assert _values(a64("lsl x0, x1, #4")) == [(4, "shift_amount", "lsl")]
    assert _values(a64("lsr x0, x1, #4")) == [(4, "shift_amount", "lsr")]
    assert _values(a64("asr w0, w1, #4")) == [(4, "shift_amount", "asr")]
    assert _values(a64("movk x0, #1, lsl #48")) == [(48, "shift_amount", "lsl")]


def test_aarch64_floating_point_and_vector_immediates_are_decoded():
    # VFPExpandImm: 1.5 is 0x3ff8000000000000 as a double, -2.0 is 0xc0000000 as a single and 1.5 is 0x3e00 as a half
    # (Arm ARM, FMOV (scalar, immediate)). AdvSIMDExpandImm (Arm ARM, MOVI): LSL shifts imm8, MSL shifts it in ones,
    # and `movi d0` turns each bit of imm8 into a byte.
    assert _values(a64("fmov d0, #1.5")) == [(0x3FF8000000000000, "float_bits", "")]
    assert _values(a64("fmov s0, #-2.0")) == [(0xC0000000, "float_bits", "")]
    assert _values(a64("fmov h0, #1.5")) == [(0x3E00, "float_bits", "")]
    assert _values(a64("fmov v0.4s, #1.5")) == [(0x3FC00000, "float_bits", "")]
    assert _values(a64("movi v0.4s, #0x12, lsl #8")) == [(0x1200, "modified_immediate", ""), (8, "shift_amount", "lsl")]
    assert _values(a64("movi v0.4s, #0x12, msl #8")) == [(0x12FF, "modified_immediate", ""), (8, "shift_amount", "msl")]
    assert _values(a64("movi v0.8b, #0x12")) == [(0x12, "modified_immediate", "")]
    value, meaning, _ = _values(a64("movi d0, #0xff00ff00ff00ff00"))[0]
    assert meaning == "modified_immediate" and value & 0xFFFFFFFFFFFFFFFF == 0xFF00FF00FF00FF00


def test_aarch64_system_registers_have_encodings_and_names():
    # TPIDR_EL0 is S3_3_C13_C0_2 and NZCV is S3_3_C4_C2_0 (Arm ARM, System registers). LLVM keeps op0 - 2, op1, CRn, CRm
    # and op2 below a set bit 15. A register without a name prints in the generic form and has no value_name.
    def system(text):
        insn = a64(text)
        return [(op.value, op.value_name) for op in insn.operands if op.value_meaning == "system_register"]

    def encoding(op0, op1, crn, crm, op2):
        return 0x8000 | ((op0 - 2) << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2

    assert system("mrs x0, tpidr_el0") == [(encoding(3, 3, 13, 0, 2), "tpidr_el0")]
    assert system("msr tpidr_el0, x1") == [(encoding(3, 3, 13, 0, 2), "tpidr_el0")]
    assert system("mrs x0, nzcv") == [(encoding(3, 3, 4, 2, 0), "nzcv")]
    assert system("msr s3_3_c4_c5_6, x1") == [(encoding(3, 3, 4, 5, 6), "")]


def test_aarch64_adr_and_adrp_targets():
    # ADR adds the immediate to the address of the instruction and ADRP adds it, in pages, to the address with the low 12
    # bits cleared (Arm ARM, ADR, ADRP). Bytes: adr x0, #8 at 0x1000 (40000010), adrp x0, #0x1000 at 0x1fff (000000b0).
    (adr,) = decode(A64, A64_FEATURES, 0x1000, "40000010")
    assert [op.target for op in adr.operands if op.has_target] == [0x1008]
    (adrp,) = decode(A64, A64_FEATURES, 0x1FFF, "000000b0")
    assert [op.target for op in adrp.operands if op.has_target] == [0x2000]


def test_x86_rel8_branches_with_a_16_bit_operand_size_wrap_at_16_bits():
    # With an effective operand size of 16 bits the new IP is (IP + rel) AND 0xFFFF (Intel SDM, Jcc and JMP): in 32-bit
    # mode the 0x66 prefix selects it, in 16-bit mode it is the default. Bytes: 66 74 f0 (je -16) and 66 eb 10 (jmp +16)
    # at 0x40000000, with ((0x40000003 - 16) & 0xffff) = 0xfff3 and ((0x40000003 + 16) & 0xffff) = 0x13. Without the
    # prefix the target is the full 32-bit sum.
    (je,) = decode("i386-linux-gnu", "", 0x40000000, "6674f0")
    assert je.branch_target == 0xFFF3
    (jmp,) = decode("i386-linux-gnu", "", 0x40000000, "66eb10")
    assert jmp.branch_target == 0x13
    (plain,) = decode("i386-linux-gnu", "", 0x40000000, "74f0")
    assert plain.branch_target == 0x40000002 - 16
    (real,) = decode("i386-linux-code16", "", 0x1000, "74f0")
    assert real.branch_target == 0x1002 - 16
    (prefixed,) = decode("i386-linux-code16", "", 0x1000, "66eb10")
    assert prefixed.branch_target == 0x1003 + 16


def test_x86_64_xlatb_segment_prefix_after_a_rex_byte():
    # A REX byte that does not come right before the opcode is ignored, and the segment prefix after it still applies
    # (Intel SDM Vol. 2, 2.2.1). Bytes: 47 2e d7 (cs) and 40 64 d7 (fs).
    assert access(decode("x86_64-linux-gnu", "", 0x1000, "472ed7")[0]).segment.asm_name == "cs"
    assert access(decode("x86_64-linux-gnu", "", 0x1000, "4064d7")[0]).segment.asm_name == "fs"


def test_x86_sign_extension_pairs_write_only_the_upper_register():
    # CWD, CDQ and CQO copy the sign of AX, EAX or RAX into DX, EDX or RDX and leave the accumulator alone; CWDE and CDQE
    # widen the accumulator in place (Intel SDM, CBW/CWDE/CDQE and CWD/CDQ/CQO). Bytes: 99, 48 99, 66 99, 98, 48 98.
    for triple, code, written in (("i386-linux-gnu", "99", {"edx"}), ("x86_64-linux-gnu", "4899", {"rdx"}),
                                  ("i386-linux-gnu", "6699", {"dx"}), ("i386-linux-gnu", "98", {"eax"}),
                                  ("x86_64-linux-gnu", "4898", {"rax"})):
        (insn,) = decode(triple, "", 0x1000, code)
        assert regs(insn.regs_written) == written, code


def test_x86_printed_registers_keep_their_implicit_results_implicit():
    # `push rsp` writes RSP as part of the push, `mul eax` writes EAX and EDX and `div edx` writes EAX and EDX (Intel SDM,
    # PUSH, MUL, DIV). The printed register is a use operand and the definition of the register stays implicit. Bytes: 54,
    # f7 e0, f7 f2.
    (push,) = decode("x86_64-linux-gnu", "", 0x1000, "54")
    assert _implicit(push.regs_read, "rsp") == [False] and _implicit(push.regs_written, "rsp") == [True]
    (mul,) = decode("i386-linux-gnu", "", 0x1000, "f7e0")
    assert _implicit(mul.regs_read, "eax") == [False]
    assert _implicit(mul.regs_written, "eax") == [True] and _implicit(mul.regs_written, "edx") == [True]
    (div,) = decode("i386-linux-gnu", "", 0x1000, "f7f2")
    assert _implicit(div.regs_read, "edx") == [False]
    assert _implicit(div.regs_written, "eax") == [True] and _implicit(div.regs_written, "edx") == [True]


def test_x86_cmpxchg_byte_mov_to_segment_and_pushaw_follow_the_manual():
    # CMPXCHG r/m8, r8 compares AL (Intel SDM, CMPXCHG). MOV Sreg, r/m16 reads a word and writes the segment register. The
    # stack pointer of PUSHA and POPA is ESP in 32-bit code with a 16-bit operand size, since the stack-size attribute of
    # SS decides (Intel SDM, PUSHA/PUSHAD). Bytes: 0f b0 0b; 8e 1d 00 10 00 00; 66 60.
    (cmpxchg,) = decode("i386-linux-gnu", "", 0x1000, "0fb00b")
    assert "al" in regs(cmpxchg.regs_read) and "al" in regs(cmpxchg.regs_written)
    assert "eax" not in regs(cmpxchg.regs_read) and "eax" not in regs(cmpxchg.regs_written)
    (mov,) = decode("i386-linux-gnu", "", 0x1000, "8e1d00100000")
    assert regs(mov.regs_written) == {"ds"} and access(mov).direction.name == "Read" and access(mov).width_bytes == 2
    (pusha,) = decode("i386-linux-gnu", "", 0x1000, "6660")
    assert access(pusha).base.asm_name == "esp" and access(pusha).width_bytes == 16
    (popa,) = decode("i386-linux-gnu", "", 0x1000, "6661")
    assert access(popa).base.asm_name == "esp" and access(popa).width_bytes == 16


def test_ppc_load_and_reserve_only_reads():
    # Load And Reserve Indexed loads from the address and sets a reservation, and does not write memory (Power ISA
    # Book II, 4.4.1 Load And Reserve and Store Conditional Instructions: lbarx, lharx, lwarx, ldarx, lqarx). The
    # widths are 1, 2, 4, 8 and 16 bytes. Bytes (ppc64le): a830a47c is ldarx 5, 4, 6; the others are the forms of
    # lbarx, lharx, lwarx and lqarx with RT 4, RA 5 and RB 6.
    for code, width in (("6830857c", 1), ("e830857c", 2), ("2830857c", 4), ("a830857c", 8), ("2832857c", 16)):
        (insn,) = decode("powerpc64le-linux-gnu", "+vsx,+power8-vector,+altivec", 0x1000, code)
        mem = access(insn)
        assert (mem.direction.name, mem.width_bytes, mem.base.asm_name, mem.index.asm_name) == ("Read", width, "r5", "r6")
    (ldarx,) = decode("powerpc64le-linux-gnu", "", 0x1000, "a830a47c")
    assert access(ldarx).direction.name == "Read" and access(ldarx).width_bytes == 8


def test_x86_every_relative_branch_wraps_at_the_operand_size():
    # With an operand size of 16 bits the new IP is (IP + rel) AND 0xFFFF for CALL, JMP, Jcc, LOOP and JCXZ alike (Intel
    # SDM, LOOP/LOOPcc, JCXZ/JECXZ: "if OperandSize = 16 then EIP <- EIP AND 0000FFFFH"). 66 e2 f0 (loop -16) at
    # 0x40000000 gives (0x40000003 - 16) & 0xffff = 0xfff3; without the prefix the sum is not truncated.
    for code, mnemonic in (("66e2f0", "loop"), ("66e1f0", "loope"), ("66e0f0", "loopne"), ("66e3f0", "jecxz")):
        (insn,) = decode("i386-linux-gnu", "", 0x40000000, code)
        assert insn.assembly.split()[0] == mnemonic and insn.branch_target == 0xFFF3, code
    (plain,) = decode("i386-linux-gnu", "", 0x40000000, "e2f0")
    assert plain.branch_target == 0x40000002 - 16
    # In 64-bit mode the target is the full 64-bit sum (Intel SDM, LOOP: RIP <- RIP + rel8).
    (wide,) = decode("x86_64-linux-gnu", "", 0x40000000, "e2f0")
    assert wide.branch_target == 0x40000002 - 16


def test_x86_st0_is_explicit_only_when_the_printer_names_it():
    # FCMOVcc writes ST(0) from ST(i) and reads both; FST and FSTP ST(i) read ST(0) and write ST(i) (Intel SDM, FCMOVcc and
    # FST/FSTP). The printer writes `st` for FCMOVcc and for `fst st(0)` as the destination; the source of `fst` is never named, so its read of ST(0) is implicit, as for
    # `fst st(1)`. Bytes: da c1 (fcmovb st, st(1)); dd d0 (fst st(0)); dd d1 (fst st(1)).
    fcmov = decode("x86_64-linux-gnu", "", 0, "dac1")[0]
    assert _implicit(fcmov.regs_read, "st") == [False] and _implicit(fcmov.regs_written, "st") == [False]
    assert _implicit(fcmov.regs_read, "st(1)") == [False]
    fst0 = decode("x86_64-linux-gnu", "", 0, "ddd0")[0]
    assert _implicit(fst0.regs_read, "st") == [True] and _implicit(fst0.regs_written, "st") == [False]
    fst1 = decode("x86_64-linux-gnu", "", 0, "ddd1")[0]
    assert _implicit(fst1.regs_read, "st") == [True] and _implicit(fst1.regs_written, "st(1)") == [False]


def test_x86_ascii_adjust_instructions_use_ax_as_the_manual_says():
    # AAA and AAS compute AX <- AX + 106H and AX <- AX - 6 with AH <- AH - 1, so they read and write AX, and read AF and
    # CF; AAM reads AL and writes AX (AH <- AL / imm8, AL <- AL mod imm8); AAD reads AX and writes AX; DAA and DAS read and
    # write AL only (Intel SDM, AAA, AAS, AAM, AAD, DAA, DAS). Bytes: 37, 3f, d4 0a, d5 0a, 27, 2f in 32-bit mode.
    for code, read, written in (("37", {"ax", "flags"}, {"ax", "flags"}), ("3f", {"ax", "flags"}, {"ax", "flags"}),
                                ("d40a", {"al"}, {"ax", "flags"}), ("d50a", {"ax"}, {"ax", "flags"}),
                                ("27", {"al", "flags"}, {"al", "flags"}), ("2f", {"al", "flags"}, {"al", "flags"})):
        (insn,) = decode("i386-linux-gnu", "", 0x1000, code)
        assert (regs(insn.regs_read), regs(insn.regs_written)) == (read, written), code


def test_arm_exception_returns_read_the_spsr():
    # SUBS PC, LR, #imm and MOVS PC, LR (A32) restore the CPSR from the SPSR as they write the PC (Arm ARM, SUBS PC, LR and
    # related instructions). Bytes: subs pc, lr, #4 (04f05ee2); movs pc, lr (0ef0b0e1); subs pc, lr, r1, lsl #2 (01f15ee0).
    for code in ("04f05ee2", "0ef0b0e1", "01f15ee0"):
        insn = arm(code)
        assert insn.kind.name == "Return", code
        assert {"lr", "spsr"} <= regs(insn.regs_read) and {"pc", "cpsr"} <= regs(insn.regs_written), code
    # A plain `sub pc, lr, #4` has no S bit and restores nothing.
    assert "spsr" not in regs(arm("04f04ee2").regs_read)


def test_arm_vld3_and_vld4_with_the_pc_and_a_base_update_are_not_complete():
    # VLD3 and VLD4 with Rn = 15 are UNPREDICTABLE when the base is updated (Arm ARM, VLD3 and VLD4 (multiple structures)),
    # so no confident access is reported. Without the update the access is complete. Bytes: vld3.8 {d0-d2}, [pc]! (0d042ff4),
    # vld4.8 {d0-d3}, [pc]! (0d002ff4), vld3.8 {d0-d2}, [pc], r2 (02042ff4), vld3.8 {d0-d2}, [pc] (0f042ff4), vld3.8
    # {d0-d2}, [r1]! (0d0421f4).
    for code in ("0d042ff4", "0d002ff4", "02042ff4"):
        assert arm(code).memory_incomplete and "unpredictable" in arm(code).target_code, code
    assert not arm("0f042ff4").memory_incomplete
    assert not arm("0d0421f4").memory_incomplete and access(arm("0d0421f4")).width_bytes == 24


def test_x87_st0_operand_that_aliases_the_implicit_st0_follows_the_printed_role():
    # FCMOVcc ST(0), ST(i) and FADD ST(0), ST(i) write ST(0) and read ST(0) and ST(i); FST and FSTP ST(i) read ST(0) and write
    # ST(i) (Intel SDM, FCMOVcc, FADD, FST). When ST(i) is ST(0) the printer still writes `st` as the destination, so the
    # write of ST(0) is explicit; `fst st(0)` and `fstp st(0)` do not name the source, so their read of ST(0) is implicit.
    # Controls dac9 (fcmove st, st(1)), d8c1 (fadd st, st(1)) and ddd1 (fst st(1)) have the same flags.
    def x87(code):
        return decode("x86_64-linux-gnu", "", 0, code)[0]

    for code in ("dac8", "dbc0", "dad8", "dac0", "dac9", "d8c0", "d8c8", "d8e0", "d8e8", "d8f0", "d8f8", "d8c1", "dcc0",
                 "dce0", "dce8", "dcf0", "dcf8"):
        assert _implicit(x87(code).regs_read, "st") == [False], code
    for code in ("dac8", "dbc0", "dad8", "dac0", "dac9", "d8c0", "d8c8", "d8e0", "d8e8", "d8f0", "d8f8", "d8c1", "dcc0",
                 "dce0", "dce8", "dcf0", "dcf8"):
        assert _implicit(x87(code).regs_written, "st") == [False], code
    for code in ("ddd0", "ddd8"):
        insn = x87(code)
        assert _implicit(insn.regs_read, "st") == [True] and _implicit(insn.regs_written, "st") == [False], code
    for code in ("ddd1", "ddd9"):
        insn = x87(code)
        assert _implicit(insn.regs_read, "st") == [True] and _implicit(insn.regs_written, "st(1)") == [False], code
    # The flags come from the opcode and its operand, so an address-size or segment prefix, which the printer shows as
    # `addr32` or `addr16` before the mnemonic and which does not change an x87 register form, leaves them alone.
    for triple in ("x86_64-linux-gnu", "i686-linux-gnu"):
        for prefix in ("67", "2e"):
            for code in ("dac8", "dac0", "d8c0", "dcc0"):
                insn = decode(triple, "", 0, prefix + code)[0]
                assert _implicit(insn.regs_written, "st") == [False], (triple, prefix, code)
            for code in ("ddd0", "ddd8"):
                insn = decode(triple, "", 0, prefix + code)[0]
                assert _implicit(insn.regs_read, "st") == [True], (triple, prefix, code)
                assert _implicit(insn.regs_written, "st") == [False], (triple, prefix, code)


def test_arm_multiplies_that_write_the_pc_are_unpredictable_and_no_return():
    # Only the data-processing instructions of SUBS PC, LR and related instructions (ADC, ADD, AND, BIC, EOR, MOV, MVN,
    # ORR, RSB, RSC, SBC, SUB with S and Rd = PC) are exception returns. A multiply with the PC as RdLo or RdHi is
    # UNPREDICTABLE (Arm ARM, SMLAL, UMLAL). Bytes: smlalsvc pc, r6, r0, r2 (90f2f670); umlalsls r6, pc, r0, r2 (9062bf90).
    for code in ("90f2f670", "9062bf90"):
        insn = arm(code)
        assert insn.unpredictable and "unpredictable" in insn.target_code, code
        assert insn.kind.name == "Other" and not insn.is_return and "spsr" not in regs(insn.regs_read), code
    # A multiply with ordinary registers and the exception returns are not marked.
    assert not arm("9062a690").unpredictable
    assert not arm("04f05ee2").unpredictable and arm("04f05ee2").kind.name == "Return"
    # The vld3 and vld4 forms with the PC as base carry the same marker, with or without a base update.
    assert arm("0d042ff4").unpredictable and arm("0f042ff4").unpredictable and not arm("0f0421f4").unpredictable


def test_x86_ud_register_forms_touch_no_memory():
    # UD0 and UD1 raise #UD whatever their operands (Intel SDM, UD). The register form `ud1 esp, ecx` has no memory
    # operand and is a trap with no incomplete memory access. Bytes: 0f b9 e1.
    for triple in ("i386-linux-gnu", "x86_64-linux-gnu"):
        (reg,) = decode(triple, "", 0x1000, "0fb9e1")
        assert reg.kind.name == "Trap" and not reg.memory_incomplete and not reg.memory and not reg.may_load


def test_arm_neon_lists_past_d31_are_unpredictable():
    # VTBL and VTBX are UNPREDICTABLE when n + length > 32, and VLD1 to VLD4 and VST1 to VST4 when d + regs > 32 (Arm ARM).
    # Bytes: vtbl.8 d25, {d31, ...}, d21 in Thumb (ffffa59b, a table of four registers from d31); in ARM state vld1.8 with
    # four registers from d30 (0fe261f4) against the valid list from d26 (0fa261f4).
    vtbl = thumb("ffffa59b")
    assert vtbl.unpredictable and "unpredictable" in vtbl.target_code
    assert arm("0fe261f4").unpredictable
    assert not arm("0fa261f4").unpredictable


def test_x86_ud_instructions_access_no_memory_even_with_a_memory_operand():
    # UD0, UD1 and UD2 raise #UD when they are decoded and evaluate no operand (Intel SDM, UD), so `ud1 ecx, [eax]`
    # (0f b9 08), `ud1 eax, [eax + 8]` (0f b9 40 08), which sanitizers emit as a trap, and `ud2` (0f 0b) have no memory
    # access and no load or store flag. The ModRM operands stay, and the base register is not read.
    for triple in ("i386-linux-gnu", "x86_64-linux-gnu"):
        for code in ("0fb908", "0fb94008", "0f0b"):
            (insn,) = decode(triple, "", 0x1000, code)
            assert insn.kind.name == "Trap" and not insn.memory and not insn.memory_incomplete, code
            assert not insn.may_load and not insn.may_store, code
            assert all(op.memory_index == -1 for op in insn.operands), code
    (ud1,) = decode("i386-linux-gnu", "", 0x1000, "0fb908")
    assert [op.role for op in ud1.operands if op.role] == ["base", "scale", "index", "displacement", "segment"]
    assert "eax" not in regs(ud1.regs_read)


def test_arm_unpredictable_load_store_classes():
    # Arm ARM: LDM with n == 15, VLD1 to VLD4 with n == 15, LDREX with t == 15, a register offset m == 15, BLX (register) with
    # m == 15, STREX with d == t, a base update with n == t, and T32 LDM with both LR and PC in the list are UNPREDICTABLE.
    # Bytes: ldm pc, {r0, r1} (03009fe8); vld1.8 {d0}, [pc] (0f072ff4, Thumb 2ff90f07); vld2.16 lane [pc] (Thumb eff92f65);
    # ldrex pc, [r0] (9fff90e1); ldr r0, [r1, pc] (0f0091e7); blx pc (3fff2fe1); strex r0, r0, [r1] (900f81e1); Thumb
    # ldr.w r0, [r0], #4 (50f8040b); Thumb ldm.w r0, {lr, pc} (90e800c0).
    for code in ("03009fe8", "0f072ff4", "9fff90e1", "0f0091e7", "3fff2fe1", "900f81e1"):
        assert arm(code).unpredictable, code
    for code in ("2ff90f07", "eff92f65", "50f8040b", "90e800c0"):
        assert thumb(code).unpredictable, code
    # Controls: ldm r0, {r1, r2}; ldr r0, [r1, r2]; strex r3, r0, [r1]; ldr r0, [r1], #4; blx r1; Thumb ldm.w r0, {r1, pc}.
    for text in ("ldm r0, {r1, r2}", "ldr r0, [r1, r2]", "strex r3, r0, [r1]", "ldr r0, [r1], #4", "blx r1", "vld1.8 {d0}, [r1]"):
        assert not arm(bytes_of(text)).unpredictable, text


def test_arm_q_flag_and_cc_out_cpsr_writes():
    # QADD, QDADD, SMLABB and SSAT set the sticky Q flag of the APSR (Arm ARM). ADC without the S suffix, in its 32-bit Thumb
    # form, changes no flag (Arm ARM, ADC (register)); ADCS does. Bytes (Thumb): qadd r0, r1, r2 (82fa81f0); qdadd (82fa91f0);
    # smlabb (11fb0230); adc.w r0, r1, r2 (41eb0200); adcs.w (51eb0200).
    for code in ("82fa81f0", "82fa91f0", "11fb0230"):
        assert "cpsr" in regs(thumb(code).regs_written), code
    assert "cpsr" not in regs(thumb("41eb0200").regs_written)
    assert "cpsr" in regs(thumb("51eb0200").regs_written)


def test_aarch64_exclusive_store_status_register_overlap_is_unpredictable():
    # STXR is CONSTRAINED UNPREDICTABLE when the status register is the data register or the base register (Arm ARM, STXR:
    # "s == t || (s == n && n != 31)"). Bytes: stxr w0, x0, [x1] (207c00c8); stxr w1, x1, [x1] (217c01c8); stxr w3, x2, [x1]
    # (227c03c8) is fine.
    assert decode(A64, A64_FEATURES, 0x1000, "207c00c8")[0].unpredictable
    assert decode(A64, A64_FEATURES, 0x1000, "217c01c8")[0].unpredictable
    assert not decode(A64, A64_FEATURES, 0x1000, "227c03c8")[0].unpredictable


def test_x86_popcnt_loop_rdtsc_leave_and_state_save_forms():
    # POPCNT reads its source (Intel SDM, POPCNT). LOOP and JCXZ use the count register of the address size (RCX, ECX, CX): in
    # 64-bit mode 67 e2 fe gives ecx and e2 fe gives rcx, in 32-bit mode 67 e2 fe gives cx; LOOP decrements it, LOOPE reads ZF.
    # RDTSC writes EDX:EAX and clears the upper halves of RAX and RDX in 64-bit mode, RDTSCP also ECX. LEAVE reads RBP and
    # writes RSP and RBP. FXSAVE, XSAVE and FNSAVE write memory and FXRSTOR, XRSTOR and FRSTOR read it; the areas are 512,
    # 108 (94 with a 16-bit operand size) and, for FNSTENV, 28 (14) bytes.
    (popcnt,) = decode("x86_64-linux-gnu", "", 0x1000, "f30fb800")
    assert access(popcnt).direction.name == "Read" and not popcnt.may_store
    (loop,) = decode("x86_64-linux-gnu", "", 0x1000, "67e2fe")
    assert "ecx" in regs(loop.regs_read) and "ecx" in regs(loop.regs_written)
    assert "rcx" in regs(decode("x86_64-linux-gnu", "", 0x1000, "e2fe")[0].regs_read)
    assert "cx" in regs(decode("i386-linux-gnu", "", 0x1000, "67e2fe")[0].regs_read)
    assert {"ecx", "flags"} <= regs(decode("i386-linux-gnu", "", 0x1000, "e1fe")[0].regs_read)
    (rdtsc,) = decode("x86_64-linux-gnu", "", 0x1000, "0f31")
    assert regs(rdtsc.regs_written) == {"eax", "edx"} and all(e.clears_upper for e in rdtsc.regs_written)
    (rdtscp,) = decode("x86_64-linux-gnu", "", 0x1000, "0f01f9")
    assert regs(rdtscp.regs_written) == {"eax", "edx", "ecx"}
    (leave,) = decode("x86_64-linux-gnu", "", 0x1000, "c9")
    assert regs(leave.regs_read) == {"rbp"} and regs(leave.regs_written) == {"rbp", "rsp"}
    for code, direction, width in (("0fae00", "Write", 512), ("0fae08", "Read", 512), ("0fae20", "Write", 0),
                                   ("0fae28", "Read", 0), ("dd30", "Write", 108), ("dd20", "Read", 108),
                                   ("66dd30", "Write", 94), ("d930", "Write", 28), ("d920", "Read", 28),
                                   ("66d930", "Write", 14), ("66d920", "Read", 14)):
        (insn,) = decode("x86_64-linux-gnu", "", 0x1000, code)
        assert (access(insn).direction.name, access(insn).width_bytes) == (direction, width), code


def test_powerpc_bcctr_registers_and_invalid_form():
    # BCCTR branches to the CTR and reads no LR; it never decrements CTR, and the form with BO_2 = 0 is invalid (Power ISA,
    # Branch Conditional to Count Register). BCCTRL writes LR. Bytes (ppc64le): bcctr 12, 2 (2004824d); bcctrl 12, 2
    # (2104824d); bcctr 8, 0 (2004004d). The SPR field is an operand of mfspr and mtspr only.
    ppc = "powerpc64le-linux-gnu"
    bcctr = decode(ppc, "", 0x1000, "2004824d")[0]
    assert "lr" not in regs(bcctr.regs_read) and "ctr" in regs(bcctr.regs_read) and not bcctr.regs_written
    bcctrl = decode(ppc, "", 0x1000, "2104824d")[0]
    assert regs(bcctrl.regs_written) == {"lr"}
    assert decode(ppc, "", 0x1000, "2004004d")[0].unpredictable and not bcctr.unpredictable
    mfxer = decode(ppc, "", 0x1000, "a602617c")[0]
    assert [(o.value, o.value_meaning) for o in mfxer.operands if o.has_value] == [(1, "special_purpose_register")]
    assert not [o for o in decode(ppc, "", 0x1000, "a602687c")[0].operands if o.has_value]


def test_mips_jump_region_and_32_bit_branch_targets():
    # J and JAL replace the low 28 bits of the address of the delay slot, PC + 4 (MIPS32 Architecture, J): 00010008 (word
    # 0x08000100) at 0x0ffffffc gives 0x10000400. On a 32-bit target a branch target wraps at 32 bits: 00800010 (b -131068)
    # at 0x10000 gives 0x10004 - 0x20000 + 2**32 - 4 = 0xffff0004, and a 32-bit PowerPC branch likewise.
    assert decode("mipsel-linux-gnu", "+mips32r2", 0x0FFFFFFC, "00010008")[0].branch_target == 0x10000400
    assert decode("mipsel-linux-gnu", "+mips32r2", 0x1000, "00010008")[0].branch_target == 0x400
    assert decode("mipsel-linux-gnu", "+mips32r2", 0x10000, "00800010")[0].branch_target == 0xFFFF0004
    assert decode("powerpc-linux-gnu", "", 0x10000, "4bfffff0")[0].branch_target == 0xFFF0


def test_riscv_jalr_from_x0_fp_state_and_cbo():
    # JALR with rs1 = x0 jumps to imm & ~1, a fixed address (RISC-V Unprivileged ISA, JALR). FADD.S and FCVT.W.S with the
    # rounding mode 7 (dynamic) read frm, and floating-point arithmetic accrues flags in fflags (F extension, Floating-Point
    # Control and Status Register); FEQ.S reads no frm. Bytes: e7000000 (jalr zero), 67000000 (jr zero), e7008000 (jalr 8(zero)),
    # 53f5c500 (fadd.s fa0, fa1, fa2), 537505c0 (fcvt.w.s a0, fa0), 53a5c5a0 (feq.s a0, fa1, fa2).
    rv = "riscv64-linux-gnu"
    feats = "+m,+a,+f,+d,+c"
    call = decode(rv, feats, 0x1000, "e7000000")[0]
    assert call.kind.name == "Call" and call.branch_target == 0
    assert decode(rv, feats, 0x1000, "67000000")[0].kind.name == "Branch"
    assert decode(rv, feats, 0x1000, "e7008000")[0].branch_target == 8
    for code in ("53f5c500", "537505c0"):
        insn = decode(rv, feats, 0x1000, code)[0]
        assert "frm" in regs(insn.regs_read) and "fflags" in regs(insn.regs_written), code
    feq = decode(rv, feats, 0x1000, "53a5c5a0")[0]
    assert "frm" not in regs(feq.regs_read) and "fflags" in regs(feq.regs_written)


def test_aarch64_fpsr_flags_and_smstart_flags():
    # An exception-raising floating-point instruction accumulates flags in the FPSR (Arm ARM, FPSR), and SMSTART changes no
    # condition flag (Arm ARM, SMSTART). Bytes: frintx d0, d1 (2040671e); smstart (7f4703d5); fmov d0, d1 (2040601e).
    assert "fpsr" in regs(decode(A64, A64_FEATURES, 0, "2040671e")[0].regs_written)
    assert not decode(A64, A64_FEATURES, 0, "7f4703d5")[0].regs_written
    assert "fpsr" not in regs(decode(A64, A64_FEATURES, 0, "2040601e")[0].regs_written)


def test_powerpc_conditional_branch_reads_follow_the_bo_field():
    # Branch Conditional (Power ISA): CTR is decremented and tested only when BO bit 2 (0x04) is 0, the condition register
    # bit is read only when BO bit 0 (0x10) is 0, and no floating-point rounding mode is read. bclr and bcctr use LR and
    # CTR as the target. Bytes (ppc64le): bf 0, .+8 (08008040, BO 4); bclr 12, 2 (2000824d); bc 20, 0 (20008042, always);
    # bclr 17, 0 (2000204e: BO 17 ignores CR and decrements CTR); bdnzt 1 (08000141, BO 8); bclr 0, 0 (2000004c).
    ppc = "powerpc64le-linux-gnu"
    bf = decode(ppc, "", 0x1000, "08008040")[0]
    assert regs(bf.regs_read) == {"0"} and not bf.regs_written
    bclr = decode(ppc, "", 0x1000, "2000824d")[0]
    assert regs(bclr.regs_read) == {"2", "lr"} and not bclr.regs_written
    always = decode(ppc, "", 0x1000, "20008042")[0]
    assert not always.regs_read and not always.regs_written
    ctr_only = decode(ppc, "", 0x1000, "2000204e")[0]
    assert regs(ctr_only.regs_read) == {"ctr", "lr"} and regs(ctr_only.regs_written) == {"ctr"}
    bdnzt = decode(ppc, "", 0x1000, "08000141")[0]
    assert regs(bdnzt.regs_read) == {"1", "ctr"} and regs(bdnzt.regs_written) == {"ctr"}
    both = decode(ppc, "", 0x1000, "2000004c")[0]
    assert regs(both.regs_read) == {"0", "ctr", "lr"} and regs(both.regs_written) == {"ctr"}


def test_aarch64_branches_read_no_stack_pointer_and_al_nv_read_no_flags():
    # BL and BLR read no SP (Arm ARM, BL, BLR). A condition of AL or NV always passes (ConditionHolds, cond<3:1> == 111), so
    # B.cond, BC.cond, CSINC and CCMN with it read no NZCV; CCMN still writes it. Bytes: bl (44d53894); blr x1 (20003fd6);
    # b.al (4e000054); csinc w16, w13, w15, nv (b0f58f1a); ccmn x15, #4, #4, nv (e4f944ba); b.eq (00000054) is a control.
    assert not regs(decode(A64, A64_FEATURES, 0x1000, "44d53894")[0].regs_read)
    assert regs(decode(A64, A64_FEATURES, 0x1000, "20003fd6")[0].regs_read) == {"x1"}
    assert not regs(decode(A64, A64_FEATURES, 0x1000, "4e000054")[0].regs_read)
    assert "nzcv" not in regs(decode(A64, A64_FEATURES, 0x1000, "b0f58f1a")[0].regs_read)
    ccmn = decode(A64, A64_FEATURES, 0x1000, "e4f944ba")[0]
    assert "nzcv" not in regs(ccmn.regs_read) and "nzcv" in regs(ccmn.regs_written)
    assert "nzcv" in regs(decode(A64, A64_FEATURES, 0x1000, "00000054")[0].regs_read)


def test_aarch64_fpcr_fpsr_cover_every_encoding_and_saturation_sets_qc():
    # Floating-point arithmetic, comparison and conversion read FPCR and set cumulative flags in FPSR in the scalar, vector
    # and by-element encodings alike (Arm ARM, FPCR, FPSR). Advanced SIMD saturating integer instructions set FPSR.QC and
    # read no FPCR; the SVE integer ones set no flag. Bytes: fmul s0, s1, s2 (2008221e); fmul v0.4s, v1.4s, v2.4s
    # (20dc226e); fmul by element (2090a24f); fcmeq v0.4s, v1.4s, #0 (20d8a04e); sqdmulh v0.4s (20b4a24e); sqadd v0.4s
    # (200ca24e); sqadd z0.s (2010a204); fmov s0, s1 (2040201e) raises no exception.
    for code in ("2008221e", "20dc226e", "2090a24f", "20d8a04e"):
        insn = decode(A64, A64_FEATURES, 0, code)[0]
        assert "fpcr" in regs(insn.regs_read) and "fpsr" in regs(insn.regs_written), code
    for code in ("20b4a24e", "200ca24e"):
        insn = decode(A64, A64_FEATURES, 0, code)[0]
        assert "fpcr" not in regs(insn.regs_read) and "fpsr" in regs(insn.regs_written), code
    assert "fpsr" not in regs(decode(A64, A64_FEATURES, 0, "2010a204")[0].regs_written)
    assert "fpsr" not in regs(decode(A64, A64_FEATURES, 0, "2040201e")[0].regs_written)


def test_aarch64_vg_only_where_the_vector_length_is_used():
    # RDVL, ADDVL and CNTD return values derived from the vector length, so vg stays; ADDSVL and ADDSPL use the streaming
    # vector length and MOV Zd.D, #imm writes each element from a constant (Arm ARM). Bytes: rdvl x0, #1 (2050bf04); addsvl
    # (bd5b3004); mov z5.d, #0x38000 (4588c305).
    assert "vg" in regs(decode(A64, A64_FEATURES, 0, "2050bf04")[0].regs_read)
    assert "vg" not in regs(decode(A64, A64_FEATURES, 0, "bd5b3004")[0].regs_read)
    assert "vg" not in regs(decode(A64, A64_FEATURES, 0, "4588c305")[0].regs_read)


def test_arm_calls_and_svc_read_no_stack_pointer():
    # BL, BLX and SVC read no SP (Arm ARM); LLVM adds the use to model the calling convention. Bytes: blne (0200001b), svcne
    # (0000001f), blx lr (3eff2fe1), Thumb blx lr (f047), Thumb bl (00f000f8).
    for code in ("0200001b", "0000001f", "3eff2fe1"):
        assert "sp" not in regs(arm(code).regs_read), code
    for code in ("f047", "00f000f8"):
        assert "sp" not in regs(thumb(code).regs_read), code

def test_mips_fp_arithmetic_conversions_and_compares_write_fcsr():
    # Floating-point arithmetic, conversions, truncations, roundings and compares can raise an IEEE exception and so set
    # the Cause and Flags fields of FCSR (MIPS32 Architecture, Floating Point Exceptions of ADD.fmt, CVT.fmt, TRUNC.fmt,
    # C.cond.fmt, CMP.cond.fmt); ABS, NEG, MOV and CLASS raise none. The conversions to integer round in a fixed direction
    # and read no FCSR. Bytes (mipsel): add.s (00080246), cvt.s.d (20102046), trunc.w.s (0d080046), round.w.d (0c102046),
    # c.eq.s (32000146), mov.s (06080046), abs.s (05080046); R6 cmp.eq.s (02088246), rint.s (1a080046), class.s (1b080046).
    for code in ("00080246", "20102046", "0d080046", "0c102046", "32000146"):
        assert "$31" in {e.reg.asm_name for e in decode("mipsel-linux-gnu", "+mips32r2,+fp64", 0, code)[0].regs_written}, code
    trunc = decode("mipsel-linux-gnu", "+mips32r2,+fp64", 0, "0d080046")[0]
    assert "$31" not in {e.reg.asm_name for e in trunc.regs_read}
    assert "$31" in {e.reg.asm_name for e in decode("mipsel-linux-gnu", "+mips32r2,+fp64", 0, "00080246")[0].regs_read}
    for code in ("06080046", "05080046"):
        assert "$31" not in {e.reg.asm_name for e in decode("mipsel-linux-gnu", "+mips32r2,+fp64", 0, code)[0].regs_written}
    for code in ("02088246", "1a080046"):
        assert "$31" in {e.reg.asm_name for e in decode("mipsel-linux-gnu", "+mips32r6,+fp64", 0, code)[0].regs_written}
    assert "$31" not in {e.reg.asm_name for e in decode("mipsel-linux-gnu", "+mips32r6,+fp64", 0, "1b080046")[0].regs_written}


def test_riscv_prefetch_hints_access_no_memory():
    # PREFETCH.I, PREFETCH.R and PREFETCH.W are hints that name an address and access no memory architecturally (Zicbop
    # specification). Bytes: prefetch.i 0(a0) (13600500), prefetch.r 32(a0) (13601502), prefetch.w 64(a0) (13603504);
    # cbo.clean 0(a0) (0f201500) stays a Write.
    for code in ("13600500", "13601502", "13603504"):
        assert access(decode("riscv64-linux-gnu", "+m,+a,+f,+d,+c,+zicbop", 0, code)[0]).direction.name == "None_", code
    assert access(decode("riscv64-linux-gnu", "+m,+a,+f,+d,+c,+zicbom", 0, "0f201500")[0]).direction.name == "Write"

def test_arm_literal_loads_are_not_unpredictable_and_base_update_forms_are():
    # The literal forms (PC base, no base update) of LDR, LDRB, LDRH, LDRD, LDC, VLDR, VSTR and PLD are defined (Arm ARM,
    # LDR (literal), VLDR, PLD (literal)). The UNPREDICTABLE rules are n == 15 for LDM, STM and the VLD1 to VLD4 and VST1
    # to VST4 structures, n == 15 && wback for LDC, STC, VLDM and VSTM, and wback && n == 15 for LDR and STR. Bytes (A32):
    # vldr d0, [pc, #4] (010b9fed), vldrpl (695bdf5d), vstr d0, [pc, #180] (2d0b8fed), ldr r0, [pc, #8] (08009fe5), ldrd r0,
    # r1, [pc, #8] (d800cfe1), ldc p13, c3, [pc, #8] (023d9fed), pld [pc, #4] (04f0dff5); Thumb vldr d4, [pc, #4] (9fed014b).
    # Marked: ldc with pc! (eb3d3fed), stm pc (62428f88), stmdb pc! (5d942fe9), vst3.8 [pc] (0f040ff4), vldmia pc! (020bbfec).
    for code in ("010b9fed", "695bdf5d", "2d0b8fed", "08009fe5", "d800cfe1", "023d9fed", "04f0dff5", "020bb1ec", "023db1ed"):
        assert not arm(code).unpredictable, code
    assert not thumb("9fed014b").unpredictable
    for code in ("eb3d3fed", "62428f88", "5d942fe9", "0f040ff4", "020bbfec"):
        assert arm(code).unpredictable, code


def test_arm_strd_and_ldrd_unpredictable_rules():
    # A32 LDRD and STRD are UNPREDICTABLE with an odd first register or the PC as second register, not for a PC base
    # without a base update (Arm ARM, STRD (register)); T32 LDRD is UNPREDICTABLE with t == t2 (Arm ARM, LDRD (immediate)).
    # Bytes: strdeq r12, sp, [pc, -r12] (fcc00f01) is allowed; strd r0, r1, [r3, r2] (f20083e1) is allowed; Thumb ldrd r6, r6,
    # [r4], #28 (f4e80766) is marked; Thumb ldrd r6, r7, [r4], #28 (f4e86776) is the control.
    assert not arm("fcc00f01").unpredictable and not arm("f20083e1").unpredictable
    assert thumb("f4e80766").unpredictable and not thumb("f4e86776").unpredictable


def test_arm_svc_reads_no_stack_pointer_byte():
    # SVC reads no SP (Arm ARM, SVC); 000000ef is svc #0.
    assert "sp" not in regs(arm("000000ef").regs_read)

def test_arm_strd_base_update_forms_and_blx_pc_in_thumb():
    # A32 STRD (immediate) is UNPREDICTABLE only for an odd Rt, t2 == 15 or wback with n in {15, t, t2} (Arm ARM, STRD
    # (immediate)), so a base update with a base that differs from the transfer registers is allowed. Bytes: strdeq r2, r3,
    # [r9, #-178]! (f22b6901), strdvs r10, r11, [r5, #-157]! (fda96561), strdeq r6, r7, [r3], #-162 (f26a4300). BLX (register)
    # with m == 15 is UNPREDICTABLE in T32 as in A32 (Arm ARM, BLX (register)): Thumb blx pc (f847) and ARM blx pc
    # (3fff2fe1) are marked; blx lr (3eff2fe1), Thumb blx r8 (4047) are allowed, and Thumb bx pc (7847) is allowed.
    for code in ("f22b6901", "fda96561", "f26a4300"):
        assert not arm(code).unpredictable, code
    assert thumb("f847").unpredictable and arm("3fff2fe1").unpredictable
    assert not arm("3eff2fe1").unpredictable and not thumb("4047").unpredictable and not thumb("7847").unpredictable

def test_x86_mxcsr_cache_hint_and_arpl_directions():
    # LDMXCSR loads four bytes and STMXCSR stores four (Intel SDM, LDMXCSR, STMXCSR). CLFLUSH, CLFLUSHOPT, CLWB and the
    # PREFETCH instructions name a cache line and move no data (Intel SDM), so their direction is None. ARPL with a memory
    # destination reads and may write it (Intel SDM, ARPL), in 32-bit mode; in 64-bit mode 63 08 is movsxd, a read.
    # Bytes: ldmxcsr [rax] (0fae10), vldmxcsr (c5f8ae10), stmxcsr (0fae18), vstmxcsr (c5f8ae18), clflush [rdi] (0fae3f),
    # clflushopt (660fae3f), clwb (660fae37), prefetcht0 [rax] (0f1808), arpl [eax], cx (6308, i386).
    for code in ("0fae10", "c5f8ae10"):
        assert (access(decode("x86_64-linux-gnu", "+avx", 0x1000, code)[0]).direction.name,
                access(decode("x86_64-linux-gnu", "+avx", 0x1000, code)[0]).width_bytes) == ("Read", 4), code
    for code in ("0fae18", "c5f8ae18"):
        assert (access(decode("x86_64-linux-gnu", "+avx", 0x1000, code)[0]).direction.name,
                access(decode("x86_64-linux-gnu", "+avx", 0x1000, code)[0]).width_bytes) == ("Write", 4), code
    for code in ("0fae3f", "660fae3f", "660fae37", "0f1808"):
        insn = decode("x86_64-linux-gnu", "+clflushopt,+clwb", 0x1000, code)[0]
        assert access(insn).direction.name == "None_" and not insn.may_load and not insn.may_store, code
        assert regs(insn.regs_read) == {"rdi"} or regs(insn.regs_read) == {"rax"}
    assert access(decode("i386-linux-gnu", "", 0x1000, "6308")[0]).direction.name == "ReadWrite"
    assert access(decode("x86_64-linux-gnu", "", 0x1000, "6308")[0]).direction.name == "Read"


def test_x86_address_size_override_clears_upper_and_ignores_rex():
    # A write of a 32-bit register in 64-bit mode clears bits 63:32 (Intel SDM Vol. 1, 3.4.1.1), so the ESI, EDI and ECX
    # writes of a string instruction or a loop under the 0x67 prefix clear their upper halves. A REX prefix does not change
    # the address size, and REX before a legacy prefix is ignored (Intel SDM Vol. 2, 2.2.1): 48 67 e1 b2 uses ECX. Bytes:
    # addr32 movsb (67a4), rep movsb (f367a4), stosb (67aa), lodsb (67ac), scasb (67ae), insb (676c), loop (67e2fe), loope
    # (67e1fe), loopne (67e0fe), 66 67 loop (6667e2fe), loope with REX.W (4867e1b2).
    for code in ("67a4", "f367a4", "67aa", "67ac", "67ae", "676c", "67e2fe", "67e1fe", "67e0fe", "6667e2fe", "4867e1b2"):
        insn = decode("x86_64-linux-gnu", "", 0x1000, code)[0]
        implicit = [e for e in insn.regs_written if e.implicit and e.reg.asm_name in ("esi", "edi", "ecx")]
        assert implicit and all(e.clears_upper for e in implicit), code
    assert "ecx" in regs(decode("x86_64-linux-gnu", "", 0x1000, "4867e1b2")[0].regs_written)
    assert "rcx" in regs(decode("x86_64-linux-gnu", "", 0x1000, "48e1b2")[0].regs_written)


def test_x86_ud1_register_form_and_byte_multiply():
    # UD1 evaluates no operand (Intel SDM, UD), so neither the register nor the memory form lists a register. The byte MUL
    # and IMUL write AX (AX <- AL * r/m8, Intel SDM, MUL, IMUL); AL is part of AX and is not listed as a second write.
    # Bytes: ud1 ecx, eax (0fb9c8); mul byte ptr [r8] (41f620); mul ah (f6e4); imul byte ptr [rcx] (f629).
    insn = decode("x86_64-linux-gnu", "", 0x1000, "0fb9c8")[0]
    assert not insn.regs_read and not insn.regs_written and len(insn.operands) >= 2
    for code in ("41f620", "f6e4", "f629"):
        written = regs(decode("x86_64-linux-gnu", "", 0x1000, code)[0].regs_written)
        assert "ax" in written and "al" not in written, code

def test_riscv_exact_integer_to_double_conversions_write_no_fflags():
    # FCVT.D.W and FCVT.D.WU are exact, so they raise no flag and the rounding mode does not matter (RISC-V Unprivileged
    # ISA, D extension, FCVT.D.W). FCVT.D.S can raise NV for a signalling NaN, FCVT.S.W is inexact for large values and
    # FCVT.D.L is inexact beyond 53 bits, so those keep fflags. Bytes: fcvt.d.w fa0, a0 (530505d2); fcvt.d.wu (530515d2);
    # fcvt.d.w with rtz (531505d2); fcvt.d.s fa0, fa1 (53850542); fcvt.s.w fa0, a0 (537505d0); fcvt.d.l fa0, a0 (537525d2).
    rv, feats = "riscv64-linux-gnu", "+m,+a,+f,+d,+c"
    for code in ("530505d2", "530515d2", "531505d2"):
        insn = decode(rv, feats, 0x1000, code)[0]
        assert "fflags" not in regs(insn.regs_written) and "frm" not in regs(insn.regs_read), code
    for code in ("53850542", "537505d0", "537525d2"):
        assert "fflags" in regs(decode(rv, feats, 0x1000, code)[0].regs_written), code

def test_aarch64_writeback_base_that_is_also_transferred_is_unpredictable():
    # A pre-indexed or post-indexed store or load whose base is also the transferred register is CONSTRAINED UNPREDICTABLE
    # (Arm ARM, STR (immediate): wback && n == t && n != 31, Unpredictable_WBOVERLAPST; LDR (immediate),
    # Unpredictable_WBOVERLAPLD). SP as the base is excluded and a floating-point register cannot overlap an X register.
    # Bytes: str w25, [x25, #-44]! (394f1db8); strb w28, [x28], #-46 (9c271d38); ldrsw x1, [x1], #4 (214480b8); controls:
    # str x1, [sp, #8]! (e18f00f8), str d1, [x1, #8]! (218c00fc), ldr x1, [x2, #8]! (418c40f8), stp x1, x2, [x3, #16]!
    # (610881a9). LLVM does not decode the pair and load forms with the overlap.
    for code in ("394f1db8", "9c271d38", "214480b8"):
        assert decode(A64, A64_FEATURES, 0x1000, code)[0].unpredictable, code
    for code in ("e18f00f8", "218c00fc", "418c40f8", "610881a9"):
        assert not decode(A64, A64_FEATURES, 0x1000, code)[0].unpredictable, code

def test_x86_rex_w_overrides_the_operand_size_prefix_for_state_images():
    # REX.W selects a 64-bit operand size and overrides 0x66, so the FNSAVE image is 108 bytes and the FNSTENV image 28
    # (Intel SDM Vol. 2, 2.2.1.2); with 0x66 alone they are 94 and 14. A REX prefix followed by a legacy prefix is ignored,
    # so 48 66 keeps the 16-bit size. REX2.W (bit 3 of the byte after 0xD5) acts the same way. Bytes: fnsave [rcx] with
    # 66 (66dd31), 66 48 (6648dd31), 48 66 (4866dd31), fnstenv with 66 (66d931) and 66 48 (6648d931), and 66 d5 08 (REX2.W) /
    # 66 d5 00 (dd31).
    def width(features, code):
        return access(decode("x86_64-linux-gnu", features, 0x1000, code)[0]).width_bytes
    assert [width("", c) for c in ("66dd31", "6648dd31", "4866dd31", "66d931", "6648d931")] == [94, 108, 94, 14, 28]
    assert width("+egpr,+ndd", "66d508dd31") == 108 and width("+egpr,+ndd", "66d500dd31") == 94

if __name__ == "__main__":
    failures = 0
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            try:
                function()
            except Exception as error:  # noqa: BLE001
                failures += 1
                print("FAIL", name, repr(error))
            else:
                print("ok  ", name)
    raise SystemExit(1 if failures else 0)
