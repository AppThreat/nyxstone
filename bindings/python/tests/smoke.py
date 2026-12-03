"""Smoke test for built wheels: the module loads and the structured decoder answers."""

from nyxstone import Nyxstone

n = Nyxstone("x86_64-linux-gnu")
name = n.disassemble_to_structured([0x8B, 0x45, 0x08], 0x1000)[0].opcode_name
assert name == "MOV32rm", name
print(name)
