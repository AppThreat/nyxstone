# Nyxstone Python bindings

[![PyPI](https://img.shields.io/pypi/v/nyxstone.svg?release=0.1.9)](https://pypi.org/project/nyxstone)
[![Github Python CI Badge](https://github.com/emproof-com/nyxstone/actions/workflows/python.yml/badge.svg)](https://github.com/emproof-com/nyxstone/actions/workflows/python.yml)

## Installation

Building the bindings requires LLVM with a major version in **15-20** installed on your system. `setup.py` resolves LLVM by running `$NYXSTONE_LLVM_PREFIX/bin/llvm-config` if `NYXSTONE_LLVM_PREFIX` is set, otherwise `llvm-config` on `$PATH`.

Install the published wheel from PyPI:

```sh
pip install nyxstone
```

Or build and install from source (run from the `bindings/python` directory):

```sh
pip install .
```

On Arch Linux (and other distros that mark the system Python as externally managed), do this inside a virtualenv:

```sh
python -m venv env
source env/bin/activate    # or activate.fish / activate.zsh
pip install .              # or `pip install nyxstone`
```

## Example

Import the `Nyxstone` and `Instruction` classes:

```python
from nyxstone import Nyxstone, Instruction
```

Create a `Nyxstone` instance for the target architecture:

```python
nyxstone = Nyxstone("x86_64")
```

Assemble and disassemble raw bytes / text:

```python
assert nyxstone.assemble("mov rax, rbx") == [0x48, 0x89, 0xd8]
assert nyxstone.disassemble([0x48, 0x89, 0xd8]) == "mov rax, rbx\n"
```

Or work with `Instruction` objects that bundle address, bytes, and assembly text:

```python
instructions = [Instruction(0x0, "mov rax, rbx", [0x48, 0x89, 0xd8])]
assert nyxstone.assemble_to_instructions("mov rax, rbx") == instructions
assert nyxstone.disassemble_to_instructions([0x48, 0x89, 0xd8]) == instructions
```

When assembling, you can supply a base address and a label-to-address map for external labels; inline labels are resolved automatically:

```python
assert nyxstone.assemble("jmp .label", address=0x1000, labels={".label": 0x1200}) == [0xe9, 0xfb, 0x01, 0x00, 0x00]
assert nyxstone.assemble("jmp .label; nop; .label:", address=0x1000) == [0xeb, 0x01, 0x90]
```

When disassembling, you can specify the base address and a maximum instruction count (`0` means "until the bytes are exhausted"):

```python
assert nyxstone.disassemble([0x48, 0x31, 0xc0, 0x48, 0x01, 0xd8], 0x1000, 0) == "xor rax, rax\nadd rax, rbx\n"
assert nyxstone.disassemble([0x48, 0x31, 0xc0, 0x48, 0x01, 0xd8], 0x1000, 1) == "xor rax, rax\n"
```

## Structured disassembly

`disassemble_to_structured` returns, for each instruction, what LLVM's machine-code layer knows about it beyond the
text. It leaves `disassemble` and `disassemble_to_instructions` as they are.

```python
from nyxstone import Nyxstone

nyx = Nyxstone("aarch64-linux-gnu")
insn = nyx.disassemble_to_structured([0xfd, 0x7b, 0xbe, 0xa9], 0x108a8)[0]  # stp x29, x30, [sp, #-32]!
insn.opcode_name                                  # 'STPXpre'
insn.kind.name                                    # 'Other' (also Call, IndirectCall, Return, Branch, ConditionalBranch, IndirectBranch, Trap)
[r.reg.asm_name for r in insn.regs_read]          # ['x29', 'x30', 'sp']
[r.reg.asm_name for r in insn.regs_written]       # ['sp']
mem = insn.memory[0]
(mem.direction.name, mem.base.asm_name, mem.displacement, mem.width_bytes, mem.writeback.name)
# ('Write', 'sp', -32, 16, 'PreIndex')
```

Each result carries:

- the opcode name, the control-flow flags (`is_call`, `is_return`, `is_branch`, `is_conditional_branch`,
  `is_indirect_branch`, `is_barrier`, `is_trap`, `is_syscall`, `may_load`, `may_store`, `has_delay_slot`,
  `is_predicable`) and the direct branch target where there is one;
- the operands in LLVM's order, each with its kind (register, immediate, PC-relative), whether it is a definition or a
  use, and its role in a memory access (`base`, `index`, `scale`, `displacement`, `segment`, `register_list`, ...);
- the registers read and written, explicit ones first and then LLVM's implicit ones, each with the architectural
  register that holds it (`eax` and `al` give `RAX`, `w0` gives `X0`) and its width;
- the memory accesses, each split into base, index, scale, displacement, segment, direction, writeback and width in
  bytes, with `width_source` saying where the width came from (`opcode`, `printer`, `operand` or `list`);
- for 32-bit ARM the condition code and the position in a Thumb IT block, and for MIPS whether the instruction sits in
  a delay slot;
- `target_code`, the list of things that this library's own per-architecture code added to what LLVM's tables give, so
  that a consumer can tell the two apart.

`memory_incomplete` is set when an opcode loads or stores and this library does not decompose its address. The
zero register (`xzr`, MIPS `$zero`, RISC-V `x0`) and x86's `eiz` never appear in the register lists. `structured_to_dict`
turns a result into plain data.

## Building

To build without installing:

```sh
python setup.py build
```

## Packaging

To produce a sdist / wheel:

```sh
python -m build
```
