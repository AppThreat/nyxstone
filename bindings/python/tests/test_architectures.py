"""One instruction per architecture, through the text API and the structured API.

This is the check that a built wheel carries every architecture blint disassembles: the LLVM libraries are linked
statically, so a target that was left out of the link shows up here as an error at construction.

Run with `pytest bindings/python/tests/test_architectures.py` or `python bindings/python/tests/test_architectures.py`.
"""

from nyxstone import Nyxstone

RISCV_FEATURES = "+m,+a,+f,+d,+c"

# (triple, features, bytes, text, opcode name, is_return)
CASES = [
    ("x86_64-linux-gnu", "", "4889c0", "mov rax, rax", "MOV64rr", False),
    ("i686-linux-gnu", "", "89c0", "mov eax, eax", "MOV32rr", False),
    ("aarch64-linux-gnu", "", "c0035fd6", "ret", "RET", True),
    ("armv7-linux-gnueabihf", "", "1eff2fe1", "bx lr", "BX_RET", True),
    ("thumbv7-linux-gnueabihf", "", "7047", "bx lr", "tBX", True),
    ("riscv64-linux-gnu", RISCV_FEATURES, "67800000", "ret", "JALR", True),
    ("mipsel-linux-gnu", "", "0800e003", "jr $ra", "JR", True),
    ("mips64-linux-gnu", "", "03e00008", "jr $ra", "JR", True),
    ("powerpc64le-linux-gnu", "", "2000804e", "blr", "BLR", True),
    ("powerpc64-linux-gnu", "", "4e800020", "blr", "BLR", True),
]


def test_text_and_structured_decode_per_architecture():
    for triple, features, hex_bytes, text, opcode_name, is_return in CASES:
        nyx = Nyxstone(triple, features=features)
        code = list(bytes.fromhex(hex_bytes))
        assert nyx.disassemble(code, 0x1000) == text + "\n", triple
        (insn,) = nyx.disassemble_to_structured(code, 0x1000)
        assert insn.address == 0x1000, triple
        assert insn.size == len(code), triple
        assert insn.opcode_name == opcode_name, triple
        assert insn.is_return == is_return, triple


def test_s390x_decodes_the_text():
    # The structured decoder has no s390x support; the text API does.
    nyx = Nyxstone("s390x-linux-gnu")
    assert nyx.disassemble([0x07, 0xFE]) == "br %r14\n"
    assert len(nyx.disassemble_to_structured([0x07, 0xFE])) == 1


def test_assembling_round_trips_on_x86_64_and_aarch64():
    assert Nyxstone("x86_64").assemble("mov rax, rax") == [0x48, 0x89, 0xC0]
    assert Nyxstone("aarch64").assemble("ret") == [0xC0, 0x03, 0x5F, 0xD6]



# Label references assembled at 0x400000, as (triple, assembly, bytes). The bytes are what `llvm-mc -filetype=obj`
# followed by `ld.lld -Ttext=0x400000 --image-base=0 --no-relax` and `llvm-objcopy -O binary --only-section=.text`
# give for the same source. An absolute reference to a label holds the label's address at run time, a difference of
# two labels and a `.set` constant hold their value, and a PC-relative branch holds its displacement.
LABEL_CASES = [
    ("x86_64-linux-gnu", "nop; mov eax, offset l4; l4: nop", "90b80600400090"),
    (
        "x86_64-linux-gnu",
        "nop; l5: nop; .long l5 - .; .quad l5; .quad l5 + 3; .long l5 - l6; l6: nop",
        "9090ffffffff01004000000000000400400000000000e7ffffff90",
    ),
    ("x86_64-linux-gnu", ".set k, 7; nop; .quad k; mov eax, k", "900700000000000000b807000000"),
    ("i686-linux-gnu", "nop; l0: nop; .long l0; jmp l0; mov eax, offset l0", "909001004000ebf9b801004000"),
    (
        "aarch64-linux-gnu",
        "nop; l3: nop; .xword l3; .word l3; ldr x0, l3; adr x1, l3",
        "1f2003d51f2003d504004000000000000400400080ffff5861ffff10",
    ),
    (
        "armv7-linux-gnueabihf",
        "nop; l2: nop; .word l2; ldr r0, =l2; bl l2",
        "00f020e300f020e30400400000009fe5fbffffeb04004000",
    ),
    ("armv7-linux-gnueabihf", "bl l3; bleq l3; nop; l3: nop; bl l3", "010000eb0000000b00f020e300f020e3fdffffeb"),
    (
        "armebv7-linux-gnueabihf",
        "nop; l2: nop; .word l2; bl l2; bleq l3; b l2; l3: nop",
        "e320f000e320f00000400004ebfffffc0b000000eafffffae320f000",
    ),
    (
        "thumbv7-linux-gnueabihf",
        "nop; l2: nop; .word l2; ldr r0, =l2; bl l2",
        "00bf00bf020040000148fff7faff000002004000",
    ),
    (
        "riscv64-linux-gnu",
        "nop; l0: nop; .dword l0; .word l0; beq a0, a1, l0",
        "1300000013000000040040000000000004004000e308b5fe",
    ),
    (
        "powerpc64le-linux-gnu",
        "nop; l0: nop; .quad l0; .long l0; bl l0",
        "0000006000000060040040000000000004004000f1ffff4b",
    ),
    ("powerpc64-linux-gnu", "nop; l0: nop; .quad l0; .long l0", "6000000060000000000000000040000400400004"),
    (
        "mips-linux-gnu",
        "nop; l0: nop; .4byte l0; b l0; nop",
        "0000000000000000004000041000fffd0000000000000000",
    ),
    ("mips64el-linux-gnuabi64", "nop; l0: nop; .8byte l0", "00000000000000000400400000000000"),
    (
        "s390x-linux-gnu",
        "nop; l0: nop; .long l0; .quad l0; larl %r1, l0",
        "4700000047000000004000040000000000400004c010fffffff8",
    ),
]


def test_label_references_match_the_linked_object():
    for triple, assembly, expected in LABEL_CASES:
        got = bytes(Nyxstone(triple).assemble(assembly.replace("; ", "\n"), 0x400000)).hex()
        assert got == expected, f"{triple}: {assembly!r} gave {got}, the linker gives {expected}"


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
