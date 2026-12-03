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
