"""Tests for how the Python binding converts its arguments and results.

The binding was ported from pybind11 to nanobind. nanobind converts some values differently, and the
binding keeps the conversions callers could rely on. Each test pins one of them, and the comments name the
cases where the binding now behaves differently on purpose.

Run with `pytest bindings/python/tests/test_binding.py` or `python bindings/python/tests/test_binding.py`.
"""

import gc
import re
from pathlib import Path

import nyxstone
import nyxstone_cpp
from nyxstone import Instruction, IntegerBase, Nyxstone

MOV_RAX_RAX = [0x48, 0x89, 0xC0]


def raises(exception, function):
    try:
        function()
    except exception:
        return
    except BaseException as error:  # noqa: BLE001
        raise AssertionError(f"expected {exception.__name__}, got {type(error).__name__}: {error}") from error
    raise AssertionError(f"expected {exception.__name__}")


def x86():
    return Nyxstone("x86_64")


# ------------------------------------------------------------------------------------------------------------
# Byte input: any iterable of integers, but not str and not bytes


def test_bytes_argument_takes_list_tuple_bytearray_memoryview_and_generator():
    nyx = x86()
    expected = "mov rax, rax\n"
    assert nyx.disassemble(MOV_RAX_RAX) == expected
    assert nyx.disassemble(tuple(MOV_RAX_RAX)) == expected
    assert nyx.disassemble(bytearray(MOV_RAX_RAX)) == expected
    assert nyx.disassemble(memoryview(bytes(MOV_RAX_RAX))) == expected
    assert nyx.disassemble(b for b in MOV_RAX_RAX) == expected


def test_bytes_argument_rejects_bytes_and_str():
    nyx = x86()
    raises(TypeError, lambda: nyx.disassemble(bytes(MOV_RAX_RAX)))
    raises(TypeError, lambda: nyx.disassemble("abc"))


def test_bytes_argument_rejects_values_that_are_not_a_byte():
    nyx = x86()
    for bad in ([256], [-1], [1.0], ["a"], None):
        raises(TypeError, lambda bad=bad: nyx.disassemble(bad))


def test_empty_input_gives_empty_text():
    assert x86().disassemble([]) == ""
    assert x86().disassemble_to_instructions([]) == []
    assert x86().disassemble_to_structured([]) == []


def test_instruction_constructor_takes_the_same_inputs():
    insn = Instruction(1, "nop", (0x90,))
    assert insn.bytes == [0x90]
    assert Instruction(1, b"nop", bytearray([0x90])).assembly == "nop"
    raises(TypeError, lambda: Instruction(1, "nop", b"\x90"))
    raises(TypeError, lambda: Instruction(1, "nop"))


# ------------------------------------------------------------------------------------------------------------
# Text input: str, or bytes read as UTF-8


def test_assembly_text_may_be_str_or_bytes():
    nyx = x86()
    assert nyx.assemble("nop") == [0x90]
    assert nyx.assemble(b"nop") == [0x90]
    raises(TypeError, lambda: nyx.assemble(None))
    raises(TypeError, lambda: nyx.assemble(5))
    raises(TypeError, lambda: nyx.assemble("nop \ud800"))


def test_triple_cpu_and_features_may_be_bytes():
    assert Nyxstone(b"x86_64", cpu=b"skylake", features=b"").disassemble(MOV_RAX_RAX) == "mov rax, rax\n"
    raises(TypeError, lambda: Nyxstone(None))


def test_assembly_errors_are_value_errors():
    nyx = x86()
    raises(ValueError, lambda: nyx.assemble("bogus"))
    raises(ValueError, lambda: nyx.assemble("nop\x00nop"))
    raises(ValueError, lambda: nyx.disassemble([0x06]))
    raises(ValueError, lambda: nyx.disassemble_to_structured([0x06]))
    raises(ValueError, lambda: Nyxstone("nonsense-triple"))


# ------------------------------------------------------------------------------------------------------------
# Integers and labels


def test_address_and_count_are_unsigned_64_bit_integers():
    nyx = x86()
    assert nyx.disassemble(MOV_RAX_RAX, 2**64 - 1) == "mov rax, rax\n"
    assert nyx.disassemble(MOV_RAX_RAX, True) == "mov rax, rax\n"
    assert nyx.disassemble(MOV_RAX_RAX, 0, 10) == "mov rax, rax\n"

    class Index:
        def __index__(self):
            return 5

    assert nyx.disassemble(MOV_RAX_RAX, Index()) == "mov rax, rax\n"
    for bad in (-1, 1.0, 2**64):
        raises(TypeError, lambda bad=bad: nyx.disassemble(MOV_RAX_RAX, bad))
    raises(TypeError, lambda: nyx.disassemble(MOV_RAX_RAX, 0, -1))
    raises(TypeError, lambda: nyx.disassemble(MOV_RAX_RAX, 0, None))


def test_labels_are_a_dict_of_str_to_unsigned_integer():
    nyx = x86()
    assert nyx.assemble("jmp .x", 0, {".x": 0x10}) == [0xEB, 0x0E]
    assert nyx.assemble("jmp .x", labels={".x": 0x10}, address=0) == [0xEB, 0x0E]
    for bad in ({".x": "a"}, {1: 2}, [(".x", 2)], None, {".x": -1}):
        raises(TypeError, lambda bad=bad: nyx.assemble("jmp .x", 0, bad))


def test_keyword_names_of_the_wrapper_and_the_raw_class():
    nyx = x86()
    assert nyx.nyxstone.disassemble(bytes=MOV_RAX_RAX) == "mov rax, rax\n"
    assert nyx.disassemble(bytecode=MOV_RAX_RAX) == "mov rax, rax\n"
    raw = nyx.nyxstone
    assert raw.assemble("nop") == [0x90]
    assert raw.assemble(assembly="nop", address=1, labels={}) == [0x90]
    raises(TypeError, lambda: raw.assemble())
    raises(TypeError, lambda: raw.assemble("nop", 0, {}, 1))
    raises(TypeError, lambda: nyxstone_cpp.NyxstoneFFI())


def test_raw_class_returns_an_error_object_instead_of_raising():
    raw = x86().nyxstone
    result = raw.assemble("bogus")
    assert type(result).__name__ == "NyxstoneError"
    assert result.err.startswith("Error during assembl")
    assert type(raw.disassemble([0x06])).__name__ == "NyxstoneError"
    assert nyxstone_cpp.NyxstoneError().err == ""


# ------------------------------------------------------------------------------------------------------------
# Enumerations


def test_integer_base_values_and_conversions():
    assert [int(member) for member in IntegerBase] == [0, 1, 2]
    assert int(nyxstone_cpp.IntegerBase.HexSuffix) == 2
    assert nyxstone_cpp.IntegerBase(1).name == "HexPrefix"
    assert nyxstone_cpp.IntegerBase.HexPrefix.value == 1
    assert sorted(nyxstone_cpp.IntegerBase.__members__) == ["Dec", "HexPrefix", "HexSuffix"]


def test_enumerations_are_unordered_and_equal_only_to_their_own_members():
    base = nyxstone_cpp.IntegerBase
    assert base.HexSuffix != 2
    assert base.Dec != nyxstone_cpp.Writeback.None_
    raises(TypeError, lambda: base.Dec < base.HexPrefix)
    assert hash(base.Dec) == hash(base.Dec)
    assert {nyxstone.InstructionKind.Call: 1}[nyxstone.InstructionKind.Call] == 1


def test_enumeration_member_names():
    assert sorted(nyxstone_cpp.OperandKind.__members__) == [
        "Expression",
        "Immediate",
        "None_",
        "Other",
        "PcRelative",
        "Register",
    ]
    assert sorted(nyxstone_cpp.InstructionKind.__members__) == [
        "Branch",
        "Call",
        "ConditionalBranch",
        "IndirectBranch",
        "IndirectCall",
        "Other",
        "Return",
        "Trap",
    ]
    assert sorted(nyxstone_cpp.Writeback.__members__) == ["None_", "PostIndex", "PreIndex"]
    assert sorted(nyxstone_cpp.AccessDirection.__members__) == ["None_", "Read", "ReadWrite", "Write"]
    assert str(nyxstone_cpp.Writeback.None_) == "Writeback.None_"
    assert x86().disassemble_to_structured(MOV_RAX_RAX)[0].kind.name == "Other"


def test_immediate_style_takes_an_integer_base_or_its_integer():
    for style in (IntegerBase.HexPrefix, 1, nyxstone_cpp.IntegerBase.HexPrefix):
        nyx = Nyxstone("x86_64", immediate_style=style)
        assert nyx.disassemble([0x48, 0x83, 0xC0, 0x10]) == "add rax, 0x10\n"


def test_immediate_style_that_is_no_integer_is_a_type_error():
    raises(TypeError, lambda: Nyxstone("x86_64", immediate_style="Dec"))
    raises(TypeError, lambda: Nyxstone("x86_64", immediate_style=None))


def test_immediate_style_outside_the_enumeration_is_a_value_error():
    # The pybind11 binding accepted any integer and handed it to C++. The value is now checked first.
    raises(ValueError, lambda: Nyxstone("x86_64", immediate_style=7))


# ------------------------------------------------------------------------------------------------------------
# Result objects


def test_instruction_equality_repr_and_attributes():
    first = Instruction(1, "nop", [0x90])
    assert first == Instruction(1, "nop", [0x90])
    assert first != Instruction(2, "nop", [0x90])
    assert repr(first) == '<address: 0x00000001, assembly: "nop", bytes: [ 90 ]>'
    assert (first.address, first.assembly, first.bytes) == (1, "nop", [0x90])
    first.address = 7
    first.assembly = "x"
    first.bytes = [1, 2]
    assert (first.address, first.assembly, first.bytes) == (7, "x", [1, 2])
    raises(TypeError, lambda: setattr(first, "address", "x"))
    # the setters take what the constructor takes
    first.assembly = b"int3"
    first.bytes = bytearray([0xCC])
    assert (first.assembly, first.bytes) == ("int3", [0xCC])
    raises(TypeError, lambda: setattr(first, "bytes", b"\xcc"))
    raises(TypeError, lambda: setattr(first, "assembly", None))
    # bytes that are no UTF-8 cannot be returned as str, so they are refused
    raises(ValueError, lambda: setattr(first, "assembly", b"\xff"))
    raises(ValueError, lambda: Instruction(1, b"\xff", [0x90]))
    assert first.assembly == "int3"


def test_instruction_compared_with_another_type_is_a_type_error():
    # Unchanged from the pybind11 binding: __eq__ takes only an Instruction and does not return NotImplemented.
    first = Instruction(1, "nop", [0x90])
    raises(TypeError, lambda: first == 5)
    raises(TypeError, lambda: first == None)  # noqa: E711


def test_instruction_and_register_are_unhashable():
    # A class that defines __eq__ and no __hash__ is unhashable. nanobind would hash by identity.
    raises(TypeError, lambda: hash(Instruction(1, "nop", [0x90])))
    reg = x86().disassemble_to_structured([0x8B, 0x45, 0x08])[0].memory[0].base
    raises(TypeError, lambda: hash(reg))


def test_instruction_subclass_and_results_of_the_wrapper():
    assert issubclass(Instruction, nyxstone_cpp.Instruction)
    assert isinstance(x86().disassemble_to_instructions(MOV_RAX_RAX)[0], Instruction)
    assert nyxstone_cpp.Instruction(1, "nop", [0x90]) == Instruction(1, "nop", [0x90])
    assert type("Sub", (Instruction,), {})(1, "nop", [0x90]).address == 1
    first = Instruction(1, "nop", [0x90])
    first.extra = 1
    assert first.extra == 1
    raises(TypeError, lambda: __import__("copy").copy(first))
    raises(TypeError, lambda: __import__("pickle").dumps(first))


def test_structured_result_objects_are_read_only_and_not_constructible():
    insns = x86().disassemble_to_structured([0x8B, 0x45, 0x08, 0xC3], 0x1000)
    assert type(insns) is list and len(insns) == 2
    assert type(insns[0]).__name__ == "StructuredInstruction"
    assert type(insns[0].regs_read) is list
    assert insns[0].bytes == [0x8B, 0x45, 0x08]
    raises(AttributeError, lambda: setattr(insns[0], "address", 5))
    raises(AttributeError, lambda: setattr(insns[0], "extra", 5))
    raises(TypeError, lambda: nyxstone_cpp.StructuredInstruction())
    assert insns[0] == insns[0]


def test_register_refs_compare_print_and_convert_to_bool():
    insn = x86().disassemble_to_structured([0x8B, 0x45, 0x08])[0]
    base, index = insn.memory[0].base, insn.memory[0].index
    assert bool(base) and not bool(index)
    assert base == insn.regs_read[0].reg
    assert repr(base) == "<Register rbp>"
    assert repr(index) == "<Register none>"
    raises(TypeError, lambda: base == 5)
    assert nyxstone.structured_to_dict(insn)["memory"][0]["base"] == {
        "name": "RBP",
        "asm_name": "rbp",
        "family": "RBP",
        "width_bits": 64,
    }


def test_nested_results_stay_valid_after_their_owner_is_gone():
    insns = x86().disassemble_to_structured([0x8B, 0x45, 0x08])
    operand = insns[0].operands[0]
    register = insns[0].memory[0].base
    reads = insns[0].regs_read
    del insns
    gc.collect()
    assert operand.kind.name == "Register"
    assert register.asm_name == "rbp"
    assert len(reads) == 1


def test_member_lists_are_copies():
    insn = x86().disassemble_to_structured(MOV_RAX_RAX)[0]
    assert insn.operands is not insn.operands
    operands = insn.operands
    operands.append(None)
    assert len(insn.operands) == len(operands) - 1


def test_many_calls_from_threads():
    from concurrent.futures import ThreadPoolExecutor

    nyx = x86()
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: nyx.disassemble(MOV_RAX_RAX), range(16)))
    assert results == ["mov rax, rax\n"] * 16
    assert len(nyx.disassemble([0x90] * 100000).splitlines()) == 100000


def test_module_surface():
    assert sorted(name for name in dir(nyxstone_cpp) if not name.startswith("_")) == [
        "AccessDirection",
        "Instruction",
        "InstructionKind",
        "IntegerBase",
        "MemoryAccess",
        "NyxstoneError",
        "NyxstoneFFI",
        "OperandKind",
        "RegisterAccess",
        "RegisterRef",
        "StructuredInstruction",
        "StructuredOperand",
        "Writeback",
        "create_nyxstone",
        "llvm_version",
    ]
    assert sorted(name for name in dir(nyxstone_cpp.NyxstoneFFI) if not name.startswith("_")) == [
        "assemble",
        "assemble_to_instructions",
        "disassemble",
        "disassemble_to_instructions",
        "disassemble_to_structured",
    ]
    assert "Disassemble" in nyxstone_cpp.NyxstoneFFI.disassemble.__doc__


# ------------------------------------------------------------------------------------------------------------
# Versions


def test_package_and_llvm_versions():
    assert re.fullmatch(r"\d+\.\d+\.\d+", nyxstone.__version__), nyxstone.__version__
    assert re.fullmatch(r"\d+\.\d+\.\d+(git)?", nyxstone.llvm_version), nyxstone.llvm_version
    assert nyxstone.llvm_version == nyxstone_cpp.llvm_version
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if pyproject.exists():
        declared = re.search(r'^version = "([^"]+)"', pyproject.read_text(encoding="utf-8"), re.MULTILINE)
        assert declared and declared.group(1) == nyxstone.__version__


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
