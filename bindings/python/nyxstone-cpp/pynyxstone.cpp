#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <variant>

#include "nyxstone.h"

namespace py = pybind11;

using namespace nyxstone;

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
    Nyxstone& nyxstone, std::string assembly, uint64_t address, std::unordered_map<std::string, uint64_t> labels)
{
    auto vlabels = convert_labels(std::move(labels));

    auto res = nyxstone.assemble(assembly, address, vlabels);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::vector<Nyxstone::Instruction>, NyxstoneError> assemble_to_instructions(
    Nyxstone& nyxstone, std::string assembly, uint64_t address, std::unordered_map<std::string, uint64_t> labels)
{
    auto vlabels = convert_labels(std::move(labels));

    auto res = nyxstone.assemble_to_instructions(assembly, address, vlabels);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::string, NyxstoneError> disassemble(
    Nyxstone& nyxstone, std::vector<uint8_t> bytes, uint64_t address, uint64_t count)
{
    auto res = nyxstone.disassemble(bytes, address, count);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::vector<Nyxstone::Instruction>, NyxstoneError> disassemble_to_instructions(
    Nyxstone& nyxstone, std::vector<uint8_t> bytes, uint64_t address, uint64_t count)
{
    auto res = nyxstone.disassemble_to_instructions(bytes, address, count);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::vector<StructuredInstruction>, NyxstoneError> disassemble_to_structured(
    Nyxstone& nyxstone, std::vector<uint8_t> bytes, uint64_t address, uint64_t count)
{
    auto res = nyxstone.disassemble_to_structured(bytes, address, count);

    if (!res) {
        return NyxstoneError { std::move(res.error()) };
    }

    return res.value();
}

std::variant<std::unique_ptr<Nyxstone>, NyxstoneError> create_nyxstone(
    std::string&& triple, std::string&& cpu, std::string&& features, NyxstoneBuilder::IntegerBase immediate_style)
{

    auto res = NyxstoneBuilder(std::move(triple))
                   .with_cpu(std::move(cpu))
                   .with_features(std::move(features))
                   .with_immediate_style(immediate_style)
                   .build();

    if (!res) {
        return NyxstoneError { res.error() };
    }

    return std::move(res.value());
}

PYBIND11_MODULE(nyxstone_cpp, m)
{
    m.doc() = "pybind11 plugin for nyxstone";

    py::class_<Nyxstone::Instruction>(m, "Instruction")
        .def(py::init<uint64_t, std::string, std::vector<uint8_t>>(), py::arg("address"), py::arg("assembly"),
            py::arg("bytes"))
        .def_readwrite("address", &Nyxstone::Instruction::address, "The address of the instruction")
        .def_readwrite("bytes", &Nyxstone::Instruction::bytes, "The assembled bytes of the instruction")
        .def_readwrite("assembly", &Nyxstone::Instruction::assembly, "The assembly of the instruction")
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

    py::enum_<NyxstoneBuilder::IntegerBase>(m, "IntegerBase")
        .value("Dec", NyxstoneBuilder::IntegerBase::Dec, "Decimal printing")
        .value("HexPrefix", NyxstoneBuilder::IntegerBase::HexPrefix, "Hex, prefixed with '0x'")
        .value("HexSuffix", NyxstoneBuilder::IntegerBase::HexSuffix, "Hex, suffixed with 'h'");

    py::enum_<OperandKind>(m, "OperandKind")
        .value("None_", OperandKind::None)
        .value("Register", OperandKind::Register)
        .value("Immediate", OperandKind::Immediate)
        .value("PcRelative", OperandKind::PcRelative)
        .value("Expression", OperandKind::Expression)
        .value("Other", OperandKind::Other);
    py::enum_<AccessDirection>(m, "AccessDirection")
        .value("None_", AccessDirection::None)
        .value("Read", AccessDirection::Read)
        .value("Write", AccessDirection::Write)
        .value("ReadWrite", AccessDirection::ReadWrite);
    py::enum_<Writeback>(m, "Writeback")
        .value("None_", Writeback::None)
        .value("PreIndex", Writeback::PreIndex)
        .value("PostIndex", Writeback::PostIndex);
    py::enum_<InstructionKind>(m, "InstructionKind")
        .value("Other", InstructionKind::Other)
        .value("Call", InstructionKind::Call)
        .value("IndirectCall", InstructionKind::IndirectCall)
        .value("Return", InstructionKind::Return)
        .value("Branch", InstructionKind::Branch)
        .value("ConditionalBranch", InstructionKind::ConditionalBranch)
        .value("IndirectBranch", InstructionKind::IndirectBranch)
        .value("Trap", InstructionKind::Trap);

    py::class_<RegisterRef>(m, "RegisterRef")
        .def_readonly("id", &RegisterRef::id)
        .def_readonly("name", &RegisterRef::name)
        .def_readonly("asm_name", &RegisterRef::asm_name)
        .def_readonly("family", &RegisterRef::family)
        .def_readonly("width_bits", &RegisterRef::width_bits)
        .def_readonly("is_zero", &RegisterRef::is_zero)
        .def("__bool__", &RegisterRef::valid)
        .def("__eq__", [](const RegisterRef& a, const RegisterRef& b) { return a == b; })
        .def("__repr__",
            [](const RegisterRef& r) { return r.valid() ? "<Register " + r.asm_name + ">" : "<Register none>"; });

    py::class_<StructuredOperand>(m, "StructuredOperand")
        .def_readonly("kind", &StructuredOperand::kind)
        .def_readonly("is_def", &StructuredOperand::is_def)
        .def_readonly("is_use", &StructuredOperand::is_use)
        .def_readonly("reg", &StructuredOperand::reg)
        .def_readonly("imm", &StructuredOperand::imm)
        .def_readonly("has_target", &StructuredOperand::has_target)
        .def_readonly("target", &StructuredOperand::target)
        .def_readonly("llvm_operand_type", &StructuredOperand::llvm_operand_type)
        .def_readonly("role", &StructuredOperand::role)
        .def_readonly("memory_index", &StructuredOperand::memory_index);

    py::class_<RegisterAccess>(m, "RegisterAccess")
        .def_readonly("reg", &RegisterAccess::reg)
        .def_readonly("implicit", &RegisterAccess::implicit)
        .def_readonly("clears_upper", &RegisterAccess::clears_upper);

    py::class_<MemoryAccess>(m, "MemoryAccess")
        .def_readonly("direction", &MemoryAccess::direction)
        .def_readonly("base", &MemoryAccess::base)
        .def_readonly("index", &MemoryAccess::index)
        .def_readonly("segment", &MemoryAccess::segment)
        .def_readonly("scale", &MemoryAccess::scale)
        .def_readonly("displacement", &MemoryAccess::displacement)
        .def_readonly("index_extend", &MemoryAccess::index_extend)
        .def_readonly("index_shift", &MemoryAccess::index_shift)
        .def_readonly("writeback", &MemoryAccess::writeback)
        .def_readonly("width_bytes", &MemoryAccess::width_bytes)
        .def_readonly("width_source", &MemoryAccess::width_source)
        .def_readonly("pc_relative", &MemoryAccess::pc_relative)
        .def_readonly("has_address", &MemoryAccess::has_address)
        .def_readonly("address", &MemoryAccess::address)
        .def_readonly("implicit", &MemoryAccess::implicit)
        .def_readonly("first_operand", &MemoryAccess::first_operand)
        .def_readonly("operand_count", &MemoryAccess::operand_count)
        .def_readonly("decomposed", &MemoryAccess::decomposed);

    py::class_<StructuredInstruction>(m, "StructuredInstruction")
        .def_readonly("address", &StructuredInstruction::address)
        .def_readonly("size", &StructuredInstruction::size)
        .def_readonly("bytes", &StructuredInstruction::bytes)
        .def_readonly("assembly", &StructuredInstruction::assembly)
        .def_readonly("opcode_name", &StructuredInstruction::opcode_name)
        .def_readonly("opcode", &StructuredInstruction::opcode)
        .def_readonly("kind", &StructuredInstruction::kind)
        .def_readonly("is_call", &StructuredInstruction::is_call)
        .def_readonly("is_return", &StructuredInstruction::is_return)
        .def_readonly("is_branch", &StructuredInstruction::is_branch)
        .def_readonly("is_conditional_branch", &StructuredInstruction::is_conditional_branch)
        .def_readonly("is_indirect_branch", &StructuredInstruction::is_indirect_branch)
        .def_readonly("is_barrier", &StructuredInstruction::is_barrier)
        .def_readonly("is_trap", &StructuredInstruction::is_trap)
        .def_readonly("is_syscall", &StructuredInstruction::is_syscall)
        .def_readonly("may_load", &StructuredInstruction::may_load)
        .def_readonly("may_store", &StructuredInstruction::may_store)
        .def_readonly("has_delay_slot", &StructuredInstruction::has_delay_slot)
        .def_readonly("is_predicable", &StructuredInstruction::is_predicable)
        .def_readonly("has_branch_target", &StructuredInstruction::has_branch_target)
        .def_readonly("branch_target", &StructuredInstruction::branch_target)
        .def_readonly("operands", &StructuredInstruction::operands)
        .def_readonly("regs_read", &StructuredInstruction::regs_read)
        .def_readonly("regs_written", &StructuredInstruction::regs_written)
        .def_readonly("memory", &StructuredInstruction::memory)
        .def_readonly("memory_incomplete", &StructuredInstruction::memory_incomplete)
        .def_readonly("has_condition", &StructuredInstruction::has_condition)
        .def_readonly("condition", &StructuredInstruction::condition)
        .def_readonly("is_it", &StructuredInstruction::is_it)
        .def_readonly("it_position", &StructuredInstruction::it_position)
        .def_readonly("it_length", &StructuredInstruction::it_length)
        .def_readonly("in_delay_slot", &StructuredInstruction::in_delay_slot)
        .def_readonly("target_code", &StructuredInstruction::target_code);

    py::class_<NyxstoneError>(m, "NyxstoneError").def(py::init()).def_readwrite("err", &NyxstoneError::err);

    py::class_<Nyxstone>(m, "NyxstoneFFI")
        .def("assemble", &assemble, py::arg("assembly"), py::arg("address") = 0x0, py::arg("labels") = py::dict {})
        .def("assemble_to_instructions", &assemble_to_instructions, py::arg("assembly"), py::arg("address") = 0x0,
            py::arg("labels") = py::dict {})
        .def("disassemble", &disassemble, py::arg("bytes"), py::arg("address") = 0x0, py::arg("count") = 0,
            "Disassemble bytes to assembly text.\n"
            "count specifies the number of instructions to disassemble, '0' means all instructions")
        .def("disassemble_to_instructions", &disassemble_to_instructions, py::arg("bytes"), py::arg("address") = 0x0,
            py::arg("count") = 0x0,
            "Disassemble bytes to instruction information.\n"
            "count specifies the number of instructions to disassemble, '0' means all instructions")
        .def("disassemble_to_structured", &disassemble_to_structured, py::arg("bytes"), py::arg("address") = 0x0,
            py::arg("count") = 0x0,
            "Disassemble bytes to structured instructions: opcode, flags, operands, registers and memory accesses.\n"
            "count specifies the number of instructions to disassemble, '0' means all instructions");

    m.def("create_nyxstone", &create_nyxstone, py::arg("target_triple"), py::arg("cpu") = "", py::arg("features") = "",
        py::arg("immediate_style") = NyxstoneBuilder::IntegerBase::Dec, "Create a NyxstoneFFI instance");
}
