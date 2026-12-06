#include <nanobind/nanobind.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/unordered_map.h>
#include <nanobind/stl/variant.h>
#include <nanobind/stl/vector.h>

#include <llvm/Config/llvm-config.h>

#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <variant>

#include "nyxstone.h"

namespace nb = nanobind;
using namespace nb::literals;

using namespace nyxstone;

// Argument types that keep the conversions of the pybind11 binding this module replaces.
//
// `Text` is a string argument. nanobind takes `str` only, but callers have passed `bytes` (read as UTF-8) too.
// `ByteInput` is a list of byte values. nanobind's vector caster takes lists and tuples only, but callers have
// passed any iterable of integers except `str` and `bytes` (a generator, a `bytearray`, a `memoryview`).
struct Text {
    std::string value;
};

struct ByteInput {
    std::vector<uint8_t> value;
};

NAMESPACE_BEGIN(NB_NAMESPACE)
NAMESPACE_BEGIN(detail)

template <> struct type_caster<Text> {
    NB_TYPE_CASTER(Text, const_name("str | bytes"))

    bool from_python(handle src, uint8_t, cleanup_list*) noexcept
    {
        if (PyBytes_Check(src.ptr())) {
            char* data = nullptr;
            Py_ssize_t size = 0;
            if (PyBytes_AsStringAndSize(src.ptr(), &data, &size) != 0) {
                PyErr_Clear();
                return false;
            }
            // from_python is noexcept: an allocation failure must not reach std::terminate
            try {
                value.value.assign(data, static_cast<size_t>(size));
            } catch (...) {
                return false;
            }
            return true;
        }
        if (!PyUnicode_Check(src.ptr())) {
            return false;
        }
        Py_ssize_t size = 0;
        const char* data = PyUnicode_AsUTF8AndSize(src.ptr(), &size);
        if (data == nullptr) {
            PyErr_Clear(); // f. i. a lone surrogate, which has no UTF-8 form
            return false;
        }
        try {
            value.value.assign(data, static_cast<size_t>(size));
        } catch (...) {
            return false;
        }
        return true;
    }
};

template <> struct type_caster<ByteInput> {
    NB_TYPE_CASTER(ByteInput, const_name("collections.abc.Iterable[int]"))

    bool from_python(handle src, uint8_t flags, cleanup_list* cleanup) noexcept
    {
        if (PyUnicode_Check(src.ptr()) || PyBytes_Check(src.ptr())) {
            return false;
        }
        PyObject* iterator = PyObject_GetIter(src.ptr());
        if (!iterator) {
            PyErr_Clear();
            return false;
        }
        value.value.clear();
        bool ok = true;
        while (PyObject* item = PyIter_Next(iterator)) {
            make_caster<uint8_t> element;
            ok = element.from_python(item, flags, cleanup);
            if (ok) {
                // from_python is noexcept: an allocation failure must not reach std::terminate
                try {
                    value.value.push_back(element.value);
                } catch (...) {
                    ok = false;
                }
            }
            Py_DECREF(item);
            if (!ok) {
                break;
            }
        }
        // An exception from the iterator itself (including KeyboardInterrupt) ends the conversion. A caster cannot
        // pass it on, so the call fails with nanobind's TypeError for the argument.
        if (PyErr_Occurred()) {
            PyErr_Clear();
            ok = false;
        }
        Py_DECREF(iterator);
        return ok;
    }
};

NAMESPACE_END(detail)
NAMESPACE_END(NB_NAMESPACE)

// The assembly text that an Instruction stores is returned as str, so bytes given for it must be valid UTF-8.
std::string checked_assembly(Text&& assembly)
{
    PyObject* decoded
        = PyUnicode_DecodeUTF8(assembly.value.data(), static_cast<Py_ssize_t>(assembly.value.size()), "strict");
    if (decoded == nullptr) {
        PyErr_Clear();
        throw nb::value_error("the assembly text is not valid UTF-8");
    }
    Py_DECREF(decoded);
    return std::move(assembly.value);
}

class NyxstoneError {
public:
    std::string err;
};

std::vector<Nyxstone::LabelDefinition> convert_labels(std::unordered_map<std::string, uint64_t>&& labels)
{
    std::vector<Nyxstone::LabelDefinition> vlabels {};
    vlabels.reserve(labels.size());

    for (auto [label, address] : labels) {
        vlabels.push_back(Nyxstone::LabelDefinition { std::move(label), address });
    }

    return vlabels;
}

std::variant<std::vector<uint8_t>, NyxstoneError> assemble(
    Nyxstone& nyxstone, Text assembly, uint64_t address, std::unordered_map<std::string, uint64_t> labels)
{
    auto vlabels = convert_labels(std::move(labels));

    auto res = nyxstone.assemble(assembly.value, address, vlabels);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::vector<Nyxstone::Instruction>, NyxstoneError> assemble_to_instructions(
    Nyxstone& nyxstone, Text assembly, uint64_t address, std::unordered_map<std::string, uint64_t> labels)
{
    auto vlabels = convert_labels(std::move(labels));

    auto res = nyxstone.assemble_to_instructions(assembly.value, address, vlabels);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::string, NyxstoneError> disassemble(
    Nyxstone& nyxstone, ByteInput bytes, uint64_t address, uint64_t count)
{
    auto res = nyxstone.disassemble(bytes.value, address, count);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::vector<Nyxstone::Instruction>, NyxstoneError> disassemble_to_instructions(
    Nyxstone& nyxstone, ByteInput bytes, uint64_t address, uint64_t count)
{
    auto res = nyxstone.disassemble_to_instructions(bytes.value, address, count);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::vector<StructuredInstruction>, NyxstoneError> disassemble_to_structured(
    Nyxstone& nyxstone, ByteInput bytes, uint64_t address, uint64_t count)
{
    auto res = nyxstone.disassemble_to_structured(bytes.value, address, count);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::unique_ptr<Nyxstone>, NyxstoneError> create_nyxstone(
    Text triple, Text cpu, Text features, NyxstoneBuilder::IntegerBase immediate_style)
{

    auto res = NyxstoneBuilder(std::move(triple.value))
                   .with_cpu(std::move(cpu.value))
                   .with_features(std::move(features.value))
                   .with_immediate_style(immediate_style)
                   .build();

    if (!res) {
        return NyxstoneError { res.error() };
    }

    return std::move(res.value());
}

// Enumerations that convert to int, as the pybind11 enumerations did. A nanobind enumeration is a plain
// `enum.Enum`, which has no `int()`. The enumerations stay unordered and compare equal only to their own members.
template <typename E> nb::enum_<E> int_enum(nb::handle scope, const char* name)
{
    nb::enum_<E> result(scope, name);
    result.def("__int__", [](E value) { return static_cast<int64_t>(value); });
    result.def("__index__", [](E value) { return static_cast<int64_t>(value); });
    return result;
}

NB_MODULE(nyxstone_cpp, m)
{
    m.doc() = "nanobind plugin for nyxstone";
    m.attr("llvm_version") = LLVM_VERSION_STRING;

    nb::class_<Nyxstone::Instruction> instruction(m, "Instruction");
    instruction
        .def(
            "__init__",
            [](Nyxstone::Instruction* self, uint64_t address, Text assembly, ByteInput bytes) {
                std::string text = checked_assembly(std::move(assembly));
                new (self) Nyxstone::Instruction { address, std::move(text), std::move(bytes.value) };
            },
            "address"_a, "assembly"_a, "bytes"_a)
        .def_rw("address", &Nyxstone::Instruction::address, "The address of the instruction")
        // The setters take the same inputs as the constructor: any iterable of byte values, and str or bytes.
        .def_prop_rw(
            "bytes", [](const Nyxstone::Instruction& self) { return self.bytes; },
            [](Nyxstone::Instruction& self, ByteInput bytes) { self.bytes = std::move(bytes.value); },
            "The assembled bytes of the instruction")
        .def_prop_rw(
            "assembly", [](const Nyxstone::Instruction& self) { return self.assembly; },
            [](Nyxstone::Instruction& self, Text assembly) { self.assembly = checked_assembly(std::move(assembly)); },
            "The assembly of the instruction")
        .def("__eq__",
            [](const Nyxstone::Instruction& self, const Nyxstone::Instruction& other) { return self == other; })
        .def("__repr__", [](const Nyxstone::Instruction& i) {
            std::stringstream out;
            out << "<address: 0x" << std::hex << std::setw(8) << std::setfill('0') << i.address << ", assembly: \""
                << i.assembly << "\", bytes: [ ";
            for (const auto& b : i.bytes) {
                out << std::hex << std::setw(2) << std::setfill('0') << static_cast<uint32_t>(b) << " ";
            }
            out << "]>";
            return out.str();
        });
    // A class that defines __eq__ and no __hash__ is unhashable in Python. nanobind leaves the default hash.
    instruction.attr("__hash__") = nb::none();

    int_enum<NyxstoneBuilder::IntegerBase>(m, "IntegerBase")
        .value("Dec", NyxstoneBuilder::IntegerBase::Dec, "Decimal printing")
        .value("HexPrefix", NyxstoneBuilder::IntegerBase::HexPrefix, "Hex, prefixed with '0x'")
        .value("HexSuffix", NyxstoneBuilder::IntegerBase::HexSuffix, "Hex, suffixed with 'h'");

    int_enum<OperandKind>(m, "OperandKind")
        .value("None_", OperandKind::None)
        .value("Register", OperandKind::Register)
        .value("Immediate", OperandKind::Immediate)
        .value("PcRelative", OperandKind::PcRelative)
        .value("Expression", OperandKind::Expression)
        .value("Other", OperandKind::Other);
    int_enum<AccessDirection>(m, "AccessDirection")
        .value("None_", AccessDirection::None)
        .value("Read", AccessDirection::Read)
        .value("Write", AccessDirection::Write)
        .value("ReadWrite", AccessDirection::ReadWrite);
    int_enum<Writeback>(m, "Writeback")
        .value("None_", Writeback::None)
        .value("PreIndex", Writeback::PreIndex)
        .value("PostIndex", Writeback::PostIndex);
    int_enum<InstructionKind>(m, "InstructionKind")
        .value("Other", InstructionKind::Other)
        .value("Call", InstructionKind::Call)
        .value("IndirectCall", InstructionKind::IndirectCall)
        .value("Return", InstructionKind::Return)
        .value("Branch", InstructionKind::Branch)
        .value("ConditionalBranch", InstructionKind::ConditionalBranch)
        .value("IndirectBranch", InstructionKind::IndirectBranch)
        .value("Trap", InstructionKind::Trap);

    nb::class_<RegisterRef> register_ref(m, "RegisterRef");
    register_ref.def_ro("id", &RegisterRef::id)
        .def_ro("name", &RegisterRef::name)
        .def_ro("asm_name", &RegisterRef::asm_name)
        .def_ro("family", &RegisterRef::family)
        .def_ro("width_bits", &RegisterRef::width_bits)
        .def_ro("is_zero", &RegisterRef::is_zero)
        .def("__bool__", &RegisterRef::valid)
        .def("__eq__", [](const RegisterRef& a, const RegisterRef& b) { return a == b; })
        .def("__repr__",
            [](const RegisterRef& r) { return r.valid() ? "<Register " + r.asm_name + ">" : "<Register none>"; });
    register_ref.attr("__hash__") = nb::none();

    nb::class_<StructuredOperand>(m, "StructuredOperand")
        .def_ro("kind", &StructuredOperand::kind)
        .def_ro("is_def", &StructuredOperand::is_def)
        .def_ro("is_use", &StructuredOperand::is_use)
        .def_ro("reg", &StructuredOperand::reg)
        .def_ro("imm", &StructuredOperand::imm)
        .def_ro("has_target", &StructuredOperand::has_target)
        .def_ro("target", &StructuredOperand::target)
        .def_ro("llvm_operand_type", &StructuredOperand::llvm_operand_type)
        .def_ro("role", &StructuredOperand::role)
        .def_ro("memory_index", &StructuredOperand::memory_index)
        .def_ro("has_value", &StructuredOperand::has_value)
        .def_ro("value", &StructuredOperand::value)
        .def_ro("value_meaning", &StructuredOperand::value_meaning)
        .def_ro("value_width", &StructuredOperand::value_width)
        .def_ro("value_name", &StructuredOperand::value_name)
        .def_ro("shift", &StructuredOperand::shift);

    nb::class_<RegisterAccess>(m, "RegisterAccess")
        .def_ro("reg", &RegisterAccess::reg)
        .def_ro("implicit", &RegisterAccess::implicit)
        .def_ro("clears_upper", &RegisterAccess::clears_upper);

    nb::class_<MemoryAccess>(m, "MemoryAccess")
        .def_ro("direction", &MemoryAccess::direction)
        .def_ro("base", &MemoryAccess::base)
        .def_ro("index", &MemoryAccess::index)
        .def_ro("segment", &MemoryAccess::segment)
        .def_ro("scale", &MemoryAccess::scale)
        .def_ro("displacement", &MemoryAccess::displacement)
        .def_ro("index_extend", &MemoryAccess::index_extend)
        .def_ro("index_shift", &MemoryAccess::index_shift)
        .def_ro("writeback", &MemoryAccess::writeback)
        .def_ro("has_writeback_offset", &MemoryAccess::has_writeback_offset)
        .def_ro("writeback_offset", &MemoryAccess::writeback_offset)
        .def_ro("index_subtract", &MemoryAccess::index_subtract)
        .def_ro("allocation_tags_only", &MemoryAccess::allocation_tags_only)
        .def_ro("element_addressed", &MemoryAccess::element_addressed)
        .def_ro("base_is_vector", &MemoryAccess::base_is_vector)
        .def_ro("index_is_vector", &MemoryAccess::index_is_vector)
        .def_ro("element_container_bytes", &MemoryAccess::element_container_bytes)
        .def_ro("vl_scaled", &MemoryAccess::vl_scaled)
        .def_ro("vl_unit_divisor", &MemoryAccess::vl_unit_divisor)
        .def_ro("vl_unit_count", &MemoryAccess::vl_unit_count)
        .def_ro("displacement_in_vl_units", &MemoryAccess::displacement_in_vl_units)
        .def_ro("width_bytes", &MemoryAccess::width_bytes)
        .def_ro("width_source", &MemoryAccess::width_source)
        .def_ro("pc_relative", &MemoryAccess::pc_relative)
        .def_ro("has_address", &MemoryAccess::has_address)
        .def_ro("address", &MemoryAccess::address)
        .def_ro("implicit", &MemoryAccess::implicit)
        .def_ro("first_operand", &MemoryAccess::first_operand)
        .def_ro("operand_count", &MemoryAccess::operand_count)
        .def_ro("decomposed", &MemoryAccess::decomposed);

    nb::class_<StructuredInstruction>(m, "StructuredInstruction")
        .def_ro("address", &StructuredInstruction::address)
        .def_ro("size", &StructuredInstruction::size)
        .def_ro("bytes", &StructuredInstruction::bytes)
        .def_ro("assembly", &StructuredInstruction::assembly)
        .def_ro("opcode_name", &StructuredInstruction::opcode_name)
        .def_ro("opcode", &StructuredInstruction::opcode)
        .def_ro("kind", &StructuredInstruction::kind)
        .def_ro("is_call", &StructuredInstruction::is_call)
        .def_ro("is_return", &StructuredInstruction::is_return)
        .def_ro("is_branch", &StructuredInstruction::is_branch)
        .def_ro("is_conditional_branch", &StructuredInstruction::is_conditional_branch)
        .def_ro("is_indirect_branch", &StructuredInstruction::is_indirect_branch)
        .def_ro("is_barrier", &StructuredInstruction::is_barrier)
        .def_ro("is_trap", &StructuredInstruction::is_trap)
        .def_ro("is_syscall", &StructuredInstruction::is_syscall)
        .def_ro("may_load", &StructuredInstruction::may_load)
        .def_ro("may_store", &StructuredInstruction::may_store)
        .def_ro("has_delay_slot", &StructuredInstruction::has_delay_slot)
        .def_ro("is_predicable", &StructuredInstruction::is_predicable)
        .def_ro("has_branch_target", &StructuredInstruction::has_branch_target)
        .def_ro("branch_target", &StructuredInstruction::branch_target)
        .def_ro("operands", &StructuredInstruction::operands)
        .def_ro("regs_read", &StructuredInstruction::regs_read)
        .def_ro("regs_written", &StructuredInstruction::regs_written)
        .def_ro("memory", &StructuredInstruction::memory)
        .def_ro("memory_incomplete", &StructuredInstruction::memory_incomplete)
        .def_ro("unpredictable", &StructuredInstruction::unpredictable)
        .def_ro("has_condition", &StructuredInstruction::has_condition)
        .def_ro("condition", &StructuredInstruction::condition)
        .def_ro("is_it", &StructuredInstruction::is_it)
        .def_ro("it_position", &StructuredInstruction::it_position)
        .def_ro("it_length", &StructuredInstruction::it_length)
        .def_ro("in_delay_slot", &StructuredInstruction::in_delay_slot)
        .def_ro("target_code", &StructuredInstruction::target_code);

    nb::class_<NyxstoneError>(m, "NyxstoneError").def(nb::init<>()).def_rw("err", &NyxstoneError::err);

    nb::class_<Nyxstone>(m, "NyxstoneFFI")
        .def("assemble", &assemble, "assembly"_a, "address"_a = 0x0, "labels"_a = nb::dict())
        .def("assemble_to_instructions", &assemble_to_instructions, "assembly"_a, "address"_a = 0x0,
            "labels"_a = nb::dict())
        .def("disassemble", &disassemble, "bytes"_a, "address"_a = 0x0, "count"_a = 0,
            "Disassemble bytes to assembly text.\n"
            "count specifies the number of instructions to disassemble, '0' means all instructions")
        .def("disassemble_to_instructions", &disassemble_to_instructions, "bytes"_a, "address"_a = 0x0, "count"_a = 0x0,
            "Disassemble bytes to instruction information.\n"
            "count specifies the number of instructions to disassemble, '0' means all instructions")
        .def("disassemble_to_structured", &disassemble_to_structured, "bytes"_a, "address"_a = 0x0, "count"_a = 0x0,
            "Disassemble bytes to structured instructions: opcode, flags, operands, registers and memory accesses.\n"
            "count specifies the number of instructions to disassemble, '0' means all instructions");

    m.def("create_nyxstone", &create_nyxstone, "target_triple"_a, "cpu"_a = "", "features"_a = "",
        "immediate_style"_a = NyxstoneBuilder::IntegerBase::Dec, "Create a NyxstoneFFI instance");
}
