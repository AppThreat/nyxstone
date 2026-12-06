import nyxstone_cpp
from enum import IntEnum

from ._version import __version__

#: The LLVM version that the compiled module is linked with, f. i. "23.1.7".
llvm_version: str = nyxstone_cpp.llvm_version


class IntegerBase(IntEnum):
    """Styles for immediate printing in Nyxstone.

    Members
    -------
    Dec:
        Decimal printing
    HexPrefix:
        Hex, prefixed with '0x'
    HexSuffix:
        Hex, suffixed with 'h'
    """

    Dec = nyxstone_cpp.IntegerBase.Dec
    HexPrefix = nyxstone_cpp.IntegerBase.HexPrefix
    HexSuffix = nyxstone_cpp.IntegerBase.HexSuffix


# Types of the structured disassembly result. They are the extension module's own classes.
StructuredInstruction = nyxstone_cpp.StructuredInstruction
StructuredOperand = nyxstone_cpp.StructuredOperand
MemoryAccess = nyxstone_cpp.MemoryAccess
RegisterAccess = nyxstone_cpp.RegisterAccess
RegisterRef = nyxstone_cpp.RegisterRef
OperandKind = nyxstone_cpp.OperandKind
AccessDirection = nyxstone_cpp.AccessDirection
Writeback = nyxstone_cpp.Writeback
InstructionKind = nyxstone_cpp.InstructionKind


def _register_to_dict(reg) -> dict | None:
    if not reg:
        return None
    return {
        "name": reg.name,
        "asm_name": reg.asm_name,
        "family": reg.family,
        "width_bits": reg.width_bits,
    }


def structured_to_dict(insn: "StructuredInstruction") -> dict:
    """Converts a structured instruction to plain Python data, f. i. for JSON."""
    return {
        "address": insn.address,
        "size": insn.size,
        "bytes": list(insn.bytes),
        "assembly": insn.assembly,
        "opcode_name": insn.opcode_name,
        "kind": insn.kind.name,
        "flags": {
            "call": insn.is_call,
            "return": insn.is_return,
            "branch": insn.is_branch,
            "conditional_branch": insn.is_conditional_branch,
            "indirect_branch": insn.is_indirect_branch,
            "barrier": insn.is_barrier,
            "trap": insn.is_trap,
            "syscall": insn.is_syscall,
            "may_load": insn.may_load,
            "may_store": insn.may_store,
            "delay_slot": insn.has_delay_slot,
            "predicable": insn.is_predicable,
        },
        "branch_target": insn.branch_target if insn.has_branch_target else None,
        "operands": [
            {
                "kind": op.kind.name,
                "is_def": op.is_def,
                "is_use": op.is_use,
                "reg": _register_to_dict(op.reg),
                "imm": op.imm if op.kind.name in ("Immediate", "PcRelative") else None,
                "target": op.target if op.has_target else None,
                "role": op.role or None,
                "memory_index": op.memory_index if op.memory_index >= 0 else None,
                "value": op.value if op.has_value else None,
                "value_meaning": op.value_meaning or None,
                "value_width": op.value_width if op.value_meaning == "bitfield_lsb" else None,
                "value_name": op.value_name or None,
                "shift": op.shift or None,
            }
            for op in insn.operands
        ],
        "regs_read": [
            {"reg": _register_to_dict(r.reg), "implicit": r.implicit}
            for r in insn.regs_read
        ],
        "regs_written": [
            {
                "reg": _register_to_dict(r.reg),
                "implicit": r.implicit,
                "clears_upper": r.clears_upper,
            }
            for r in insn.regs_written
        ],
        "memory": [
            {
                "direction": m.direction.name,
                "base": _register_to_dict(m.base),
                "index": _register_to_dict(m.index),
                "segment": _register_to_dict(m.segment),
                "scale": m.scale,
                "displacement": m.displacement,
                "index_extend": m.index_extend or None,
                "index_shift": m.index_shift,
                "writeback": m.writeback.name,
                "writeback_offset": m.writeback_offset if m.has_writeback_offset else None,
                "index_subtract": m.index_subtract,
                "allocation_tags_only": m.allocation_tags_only,
                "element_addressed": m.element_addressed,
                "base_is_vector": m.base_is_vector,
                "index_is_vector": m.index_is_vector,
                "element_container_bytes": m.element_container_bytes,
                "vl_scaled": m.vl_scaled,
                "vl_unit_divisor": m.vl_unit_divisor,
                "vl_unit_count": m.vl_unit_count,
                "displacement_in_vl_units": m.displacement_in_vl_units,
                "width_bytes": m.width_bytes or None,
                "width_source": m.width_source or None,
                "pc_relative": m.pc_relative,
                "address": m.address if m.has_address else None,
                "implicit": m.implicit,
                "decomposed": m.decomposed,
            }
            for m in insn.memory
        ],
        "memory_incomplete": insn.memory_incomplete,
        "unpredictable": insn.unpredictable,
        "condition": insn.condition or None,
        "it_position": insn.it_position,
        "it_length": insn.it_length,
        "in_delay_slot": insn.in_delay_slot,
        "target_code": list(insn.target_code),
    }


class Instruction(nyxstone_cpp.Instruction):
    """
    Extended information of an Instruction.
    """

    @classmethod
    def _from_cpp_instruction(cls, instr: nyxstone_cpp.Instruction):
        return cls(instr.address, instr.assembly, instr.bytes)


class Nyxstone:
    """
    Nyxstone class used for assembling and disassembling for a given architecture.
    """

    def __init__(
        self,
        target_triple: str,
        cpu: str = "",
        features: str = "",
        immediate_style: IntegerBase = IntegerBase.Dec,
    ):
        """
        Parameters
        ----------
        target_triple : str
            Llvm target triple or architecture identifier of triple.
        cpu : str, optional
            Llvm CPU specifier (defaults to no specific CPU).
        features : str, optional
            Llvm feature string. The feature string is a comma seperated list of
            features which are prepended with a '+' for enabling and a '-' for disabling (defaults to no features).
        immediate_style : IntegerBase, optional
            Printing style of immediates in disassembly and extended instruction details.

        Raises
        ------
        ValueError
            If the creation of the nyxstone instance failed.
        """

        if not isinstance(immediate_style, (int, nyxstone_cpp.IntegerBase)):
            raise TypeError(
                "immediate_style must be an IntegerBase, not "
                f"{type(immediate_style).__name__}"
            )
        res = nyxstone_cpp.create_nyxstone(
            target_triple, cpu, features, nyxstone_cpp.IntegerBase(immediate_style)
        )
        if isinstance(res, nyxstone_cpp.NyxstoneError):
            raise ValueError(res.err)
        self.nyxstone = res

    def assemble(
        self, assembly: str, address: int = 0x0, labels: dict[str, int] = {}
    ) -> list[int]:
        """Translates assembly instructions at a given start address to bytes.

        Additional label definitions by absolute address may be supplied.
        Does not support assembly directives that impact the layout (f. i., .section, .org).

        Parameters
        ----------
        assembly : str
            The assembly instruction(s) to be assembled.
        address : int, optional
            The absolute address of the first instruction (default is 0x0).
        labels : dict[str, int], optional
            Label definitions, should hold all external labels used in assembly (default is an empty dict).

        Raises
        ------
        ValueError
            If assembling failed.

        Returns
        -------
        list[int]
            A list of 8-bit integers representing the assembled byte code.
        """

        res = self.nyxstone.assemble(assembly, address, labels)
        if isinstance(res, nyxstone_cpp.NyxstoneError):
            raise ValueError(res.err)
        return res

    def assemble_to_instructions(
        self, assembly: str, address: int = 0x0, labels: dict[str, int] = {}
    ) -> list[Instruction]:
        """Translates assembly instructions at given start address to instruction details containing bytes.

        Additional label definitions by absolute address may be supplied.
        Does not support assembly directives that impact the layout (f. i., .section, .org).

        Parameters
        ----------
        assembly : str
            The assembly instruction(s) to be assembled.
        address : int, optional
            The absolute address of the first instruction (default is 0x0).
        labels : dict[str, int], optional
            Label definitions, should hold all external labels used in assembly (default is an empty dict).

        Raises
        ------
        ValueError
            If assembling failed.

        Returns
        -------
        list[Instruction]
            A list of instruction details.
        """

        res = self.nyxstone.assemble_to_instructions(assembly, address, labels)
        if isinstance(res, nyxstone_cpp.NyxstoneError):
            raise ValueError(res.err)
        return list(map(Instruction._from_cpp_instruction, res))

    def disassemble(
        self, bytecode: list[int], address: int = 0x0, count: int = 0
    ) -> str:
        """Translates bytes to disassembly text at given start address.

        Parameters
        ----------
        bytes : list[int]
            The byte code to be disassembled.
        address : int, optional
            The absolute address of the byte code (default is 0x0).
        count : int, optional
            The number of instructions which should be disassembled, 0 means all (default is 0).

        Raises
        ------
        ValueError
            If disassembling failed.

        Returns
        -------
        str
            The disassembled text.
        """

        res = self.nyxstone.disassemble(bytecode, address, count)
        if isinstance(res, nyxstone_cpp.NyxstoneError):
            raise ValueError(res.err)
        return res

    def disassemble_to_instructions(
        self, bytecode: list[int], address: int = 0x0, count: int = 0
    ) -> list[Instruction]:
        """Translates bytes to instruction details containing disassembly text at given start address.

        Parameters
        ----------
        bytes : list[int]
            The byte code to be disassembled.
        address : int, optional
            The absolute address of the byte code (default is 0x0).
        count : int, optional
            The number of instructions which should be disassembled, 0 means all (default is 0).

        Raises
        ------
        ValueError
            If disassembling failed.

        Returns
        -------
        list[Instruction]
            A list of instruction details.
        """

        res = self.nyxstone.disassemble_to_instructions(bytecode, address, count)
        if isinstance(res, nyxstone_cpp.NyxstoneError):
            raise ValueError(res.err)
        return list(map(Instruction._from_cpp_instruction, res))

    def disassemble_to_structured(
        self, bytecode: list[int], address: int = 0x0, count: int = 0
    ) -> list["StructuredInstruction"]:
        """Translates bytes to structured instructions at given start address.

        Each result holds what the LLVM MC layer knows about the instruction: the
        opcode name, control-flow flags, typed operands, the registers read and
        written (explicit and implicit, each with its architectural family) and the
        memory accesses split into base, index, scale, displacement and width.

        Parameters
        ----------
        bytes : list[int]
            The byte code to be disassembled.
        address : int, optional
            The absolute address of the byte code (default is 0x0).
        count : int, optional
            The number of instructions which should be disassembled, 0 means all (default is 0).

        Raises
        ------
        ValueError
            If disassembling failed.

        Returns
        -------
        list[StructuredInstruction]
            The structured instructions. `structured_to_dict` converts one to plain data.
        """

        res = self.nyxstone.disassemble_to_structured(bytecode, address, count)
        if isinstance(res, nyxstone_cpp.NyxstoneError):
            raise ValueError(res.err)
        return list(res)
