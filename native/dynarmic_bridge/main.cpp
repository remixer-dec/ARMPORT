#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <boost/json.hpp>
#include <boost/json/src.hpp>
#include <dynarmic/frontend/A32/FPSCR.h>
#include <dynarmic/frontend/A32/PSR.h>
#include <dynarmic/frontend/A32/a32_ir_emitter.h>
#include <dynarmic/frontend/A32/a32_location_descriptor.h>
#include <dynarmic/frontend/A32/a32_types.h>
#include <dynarmic/frontend/A32/translate/a32_translate.h>
#include <dynarmic/frontend/A32/translate/translate_callbacks.h>
#include <dynarmic/interface/A32/a32.h>
#include <dynarmic/ir/basic_block.h>
#include <dynarmic/ir/cond.h>
#include <dynarmic/ir/opcodes.h>
#include <dynarmic/ir/terminal.h>

#if !defined(__aarch64__)
#error "The Task 7B Dynarmic helper is currently qualified only for an AArch64 host"
#endif

#ifndef ARMPORT_DYNARMIC_UPSTREAM_REVISION
#define ARMPORT_DYNARMIC_UPSTREAM_REVISION "unlabelled"
#endif

#ifndef ARMPORT_DYNARMIC_HELPER_BUILD
#define ARMPORT_DYNARMIC_HELPER_BUILD "dynarmic-bridge-v1"
#endif

namespace {

namespace json = boost::json;
using VAddr = Dynarmic::A32::VAddr;

constexpr std::size_t kMaximumFrameBytes = 8U * 1024U * 1024U;
constexpr std::uint64_t kMaximumSourceBytes = 4096;
constexpr std::uint64_t kMaximumMappedBytes = 65536;
constexpr std::uint64_t kMaximumOperationCount = 4096;
constexpr std::uint64_t kMaximumOutputBytes = 1U << 20;
constexpr std::uint64_t kMaximumGuestSteps = 100000;
constexpr std::uint64_t kMaximumWallTimeMs = 30000;
constexpr std::uint32_t kSupportedFpscrMask = 0x03C0009FU;

struct RequestError final : std::runtime_error {
    RequestError(std::string response_status, std::string reason_code, std::string label)
            : std::runtime_error(label), status(std::move(response_status)),
              code(std::move(reason_code)), label(std::move(label)) {}

    std::string status;
    std::string code;
    std::string label;
};

struct ExecutionInput {
    std::string request_label;
    std::uint32_t entry_pc{};
    std::array<std::uint32_t, 16> registers{};
    std::array<std::uint32_t, 64> extension_registers{};
    std::uint32_t cpsr{};
    std::uint32_t fpscr{};
    std::uint64_t guest_steps{};
    std::vector<std::uint8_t> code;
};

struct TranslationInput {
    std::string request_label;
    std::string instruction_id;
    std::uint32_t entry_pc{};
    std::uint32_t cpsr{};
    std::uint32_t fpscr{};
    std::uint64_t operation_limit{};
    std::vector<std::uint8_t> code;
};

[[noreturn]] void Invalid(std::string code, std::string label) {
    throw RequestError{"invalid_request", std::move(code), std::move(label)};
}

[[noreturn]] void Unsupported(std::string code, std::string label) {
    throw RequestError{"unsupported", std::move(code), std::move(label)};
}

void RequireExactKeys(const json::object& object, std::initializer_list<std::string_view> expected,
                      std::string_view location) {
    if (object.size() != expected.size()) {
        Invalid("DYNARMIC_REQUEST_FIELDS", std::string(location) + " fields are incomplete");
    }
    for (const std::string_view key : expected) {
        if (!object.contains(key)) {
            Invalid("DYNARMIC_REQUEST_FIELDS", std::string(location) + " is missing " + std::string(key));
        }
    }
}

const json::object& RequireObject(const json::value& value, std::string_view location) {
    if (!value.is_object()) {
        Invalid("DYNARMIC_REQUEST_TYPE", std::string(location) + " must be an object");
    }
    return value.as_object();
}

const json::array& RequireArray(const json::value& value, std::string_view location) {
    if (!value.is_array()) {
        Invalid("DYNARMIC_REQUEST_TYPE", std::string(location) + " must be an array");
    }
    return value.as_array();
}

std::string RequireString(const json::value& value, std::string_view location) {
    if (!value.is_string() || value.as_string().empty()) {
        Invalid("DYNARMIC_REQUEST_TYPE", std::string(location) + " must be a nonempty string");
    }
    return std::string(value.as_string());
}

std::uint64_t RequireUnsigned(const json::value& value, std::string_view location,
                              std::uint64_t maximum = std::numeric_limits<std::uint64_t>::max()) {
    std::uint64_t result{};
    if (value.is_uint64()) {
        result = value.as_uint64();
    } else if (value.is_int64() && value.as_int64() >= 0) {
        result = static_cast<std::uint64_t>(value.as_int64());
    } else {
        Invalid("DYNARMIC_REQUEST_TYPE", std::string(location) + " must be an unsigned integer");
    }
    if (result > maximum) {
        Invalid("DYNARMIC_REQUEST_LIMIT", std::string(location) + " exceeds its bound");
    }
    return result;
}

std::uint32_t RequireU32(const json::value& value, std::string_view location) {
    return static_cast<std::uint32_t>(
        RequireUnsigned(value, location, std::numeric_limits<std::uint32_t>::max()));
}

std::vector<std::uint8_t> DecodeHex(std::string_view encoded) {
    if (encoded.empty() || encoded.size() % 2 != 0 || encoded.size() / 2 > kMaximumSourceBytes) {
        Invalid("DYNARMIC_SOURCE_BYTES", "source bytes are malformed or oversized");
    }
    auto nibble = [](char value) -> int {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    };
    std::vector<std::uint8_t> result(encoded.size() / 2);
    for (std::size_t index = 0; index < result.size(); ++index) {
        const int high = nibble(encoded[index * 2]);
        const int low = nibble(encoded[index * 2 + 1]);
        if (high < 0 || low < 0) {
            Invalid("DYNARMIC_SOURCE_BYTES", "source bytes are not hexadecimal");
        }
        result[index] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return result;
}

std::uint32_t ReadLe32(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) |
           static_cast<std::uint32_t>(bytes[offset + 1]) << 8 |
           static_cast<std::uint32_t>(bytes[offset + 2]) << 16 |
           static_cast<std::uint32_t>(bytes[offset + 3]) << 24;
}

Dynarmic::A32::ArchVersion ParseArchitecture(std::string_view value) {
    if (value == "v7") return Dynarmic::A32::ArchVersion::v7;
    Unsupported("DYNARMIC_ARCHITECTURE_UNSUPPORTED", "only the frozen ARMv7 pilot is supported");
}

void ValidateLimits(const json::object& limits, ExecutionInput& input) {
    RequireExactKeys(limits,
                     {"guest_steps", "mapped_bytes", "operation_count", "output_bytes",
                      "source_bytes", "wall_time_ms"},
                     "limits");
    const auto check = [&](std::string_view name, std::uint64_t maximum) {
        const std::uint64_t value = RequireUnsigned(limits.at(name), name, maximum);
        if (value == 0) Invalid("DYNARMIC_REQUEST_LIMIT", std::string(name) + " must be positive");
        return value;
    };
    check("source_bytes", kMaximumSourceBytes);
    check("mapped_bytes", kMaximumMappedBytes);
    check("operation_count", kMaximumOperationCount);
    check("output_bytes", kMaximumOutputBytes);
    input.guest_steps = check("guest_steps", kMaximumGuestSteps);
    check("wall_time_ms", kMaximumWallTimeMs);
}

template <std::size_t Size>
std::array<std::uint32_t, Size> ParseRegisterArray(const json::value& value,
                                                   std::string_view location) {
    const json::array& array = RequireArray(value, location);
    if (array.size() != Size) {
        Invalid("DYNARMIC_STATE_SHAPE", std::string(location) + " has the wrong length");
    }
    std::array<std::uint32_t, Size> result{};
    for (std::size_t index = 0; index < Size; ++index) {
        result[index] = RequireU32(array[index], location);
    }
    return result;
}

void RequireEmptyArray(const json::value& value, std::string_view location) {
    if (!RequireArray(value, location).empty()) {
        Unsupported("DYNARMIC_PILOT_SCOPE", std::string(location) + " is outside the no-memory/no-callback pilot");
    }
}

ExecutionInput ParseRequest(const json::object& request) {
    RequireExactKeys(request,
                     {"contract_version", "limits", "operation", "payload", "pilot_profile",
                      "protocol_schema_version", "request_label", "source_artifact", "source_bytes",
                      "source_locations"},
                     "request");
    if (RequireUnsigned(request.at("protocol_schema_version"), "protocol_schema_version") != 1 ||
        RequireString(request.at("contract_version"), "contract_version") != "dynarmic-bridge-v1") {
        Invalid("DYNARMIC_PROTOCOL_MISMATCH", "protocol version is unsupported");
    }
    if (RequireString(request.at("operation"), "operation") != "execute_a32") {
        Unsupported("DYNARMIC_OPERATION_UNSUPPORTED", "only execute_a32 is implemented");
    }
    if (RequireString(request.at("pilot_profile"), "pilot_profile") != "compat32") {
        Unsupported("DYNARMIC_PROFILE_UNSUPPORTED", "only compat32 is implemented");
    }

    ExecutionInput input;
    input.request_label = RequireString(request.at("request_label"), "request_label");
    if (input.request_label.size() > 128) Invalid("DYNARMIC_REQUEST_LABEL", "request label is too long");
    const json::object& artifact = RequireObject(request.at("source_artifact"), "source_artifact");
    const auto identity = artifact.if_contains("artifact_identity");
    const auto legacy_identity = artifact.if_contains("identity");
    if ((identity == nullptr || !identity->is_string() || identity->as_string().empty()) &&
        (legacy_identity == nullptr || !legacy_identity->is_string() || legacy_identity->as_string().empty())) {
        Invalid("DYNARMIC_SOURCE_IDENTITY", "source artifact identity is required");
    }
    input.code = DecodeHex(RequireString(request.at("source_bytes"), "source_bytes"));
    if (input.code.size() != 4) {
        Unsupported("DYNARMIC_SOURCE_SHAPE_UNSUPPORTED", "the frozen pilot requires exactly one ARM instruction");
    }
    ValidateLimits(RequireObject(request.at("limits"), "limits"), input);
    if (input.code.size() > RequireUnsigned(RequireObject(request.at("limits"), "limits").at("source_bytes"),
                                            "source_bytes")) {
        Invalid("DYNARMIC_SOURCE_BYTES", "source bytes exceed the request limit");
    }

    const json::object& payload = RequireObject(request.at("payload"), "payload");
    RequireExactKeys(payload,
                     {"allowed_callbacks", "allowed_exit_ids", "architecture_version", "cpsr",
                      "entry_pc", "extension_registers", "fpscr", "mapped_memory", "registers"},
                     "payload");
    if (RequireString(payload.at("architecture_version"), "architecture_version") != "v7") {
        ParseArchitecture(RequireString(payload.at("architecture_version"), "architecture_version"));
    }
    input.entry_pc = RequireU32(payload.at("entry_pc"), "entry_pc");
    if (input.entry_pc % 4 != 0 || input.entry_pc > std::numeric_limits<std::uint32_t>::max() - 4) {
        Invalid("DYNARMIC_ENTRY_INVALID", "ARM entry must be aligned and have a representable fallthrough");
    }
    input.registers = ParseRegisterArray<16>(payload.at("registers"), "registers");
    input.extension_registers = ParseRegisterArray<64>(payload.at("extension_registers"), "extension_registers");
    input.cpsr = RequireU32(payload.at("cpsr"), "cpsr");
    input.fpscr = RequireU32(payload.at("fpscr"), "fpscr");
    if ((input.cpsr & (1U << 5)) != 0 || (input.cpsr & 0x1FU) != 0x10U) {
        Unsupported("DYNARMIC_SOURCE_MODE_UNSUPPORTED", "the frozen pilot requires ARM user mode");
    }
    if ((input.fpscr & ~kSupportedFpscrMask) != 0) {
        Unsupported("DYNARMIC_FPSCR_MODE_UNSUPPORTED", "FPSCR enables, LEN, STRIDE, or reserved state is unsupported");
    }
    if (input.registers[15] != input.entry_pc) {
        Invalid("DYNARMIC_ENTRY_INVALID", "r15 must equal entry_pc");
    }
    RequireEmptyArray(payload.at("mapped_memory"), "mapped_memory");
    RequireEmptyArray(payload.at("allowed_callbacks"), "allowed_callbacks");
    const json::array& exits = RequireArray(payload.at("allowed_exit_ids"), "allowed_exit_ids");
    if (exits.size() != 1 || !exits[0].is_string() || exits[0].as_string() != "fallthrough") {
        Unsupported("DYNARMIC_EXIT_UNSUPPORTED", "the frozen pilot requires one fallthrough exit");
    }

    const json::array& locations = RequireArray(request.at("source_locations"), "source_locations");
    if (locations.size() != 1) {
        Unsupported("DYNARMIC_SOURCE_SHAPE_UNSUPPORTED", "the frozen pilot requires one source location");
    }
    const json::object& location = RequireObject(locations[0], "source_location");
    RequireExactKeys(location, {"instruction_id", "mode", "pc", "width"}, "source_location");
    RequireString(location.at("instruction_id"), "instruction_id");
    if (RequireString(location.at("mode"), "mode") != "arm" ||
        RequireUnsigned(location.at("width"), "width") != 32 ||
        RequireU32(location.at("pc"), "pc") != input.entry_pc) {
        Unsupported("DYNARMIC_SOURCE_LOCATION_UNSUPPORTED", "source location is outside the ARM32 pilot");
    }
    return input;
}

TranslationInput ParseTranslationRequest(const json::object& request) {
    RequireExactKeys(request,
                     {"contract_version", "limits", "operation", "payload", "pilot_profile",
                      "protocol_schema_version", "request_label", "source_artifact", "source_bytes",
                      "source_locations"},
                     "request");
    if (RequireUnsigned(request.at("protocol_schema_version"), "protocol_schema_version") != 1 ||
        RequireString(request.at("contract_version"), "contract_version") != "dynarmic-bridge-v1") {
        Invalid("DYNARMIC_PROTOCOL_MISMATCH", "protocol version is unsupported");
    }
    if (RequireString(request.at("operation"), "operation") != "translate_a32") {
        Unsupported("DYNARMIC_OPERATION_UNSUPPORTED", "translation request operation is invalid");
    }
    if (RequireString(request.at("pilot_profile"), "pilot_profile") != "compat32") {
        Unsupported("DYNARMIC_PROFILE_UNSUPPORTED", "only compat32 is implemented");
    }

    TranslationInput input;
    input.request_label = RequireString(request.at("request_label"), "request_label");
    if (input.request_label.size() > 128) Invalid("DYNARMIC_REQUEST_LABEL", "request label is too long");
    const json::object& artifact = RequireObject(request.at("source_artifact"), "source_artifact");
    const auto identity = artifact.if_contains("artifact_identity");
    const auto legacy_identity = artifact.if_contains("identity");
    if ((identity == nullptr || !identity->is_string() || identity->as_string().empty()) &&
        (legacy_identity == nullptr || !legacy_identity->is_string() || legacy_identity->as_string().empty())) {
        Invalid("DYNARMIC_SOURCE_IDENTITY", "source artifact identity is required");
    }
    input.code = DecodeHex(RequireString(request.at("source_bytes"), "source_bytes"));
    if (input.code.size() != 4) {
        Unsupported("DYNARMIC_SOURCE_SHAPE_UNSUPPORTED", "the frozen pilot requires exactly one ARM instruction");
    }
    ExecutionInput limit_input;
    ValidateLimits(RequireObject(request.at("limits"), "limits"), limit_input);
    input.operation_limit = RequireUnsigned(
        RequireObject(request.at("limits"), "limits").at("operation_count"), "operation_count",
        kMaximumOperationCount);
    if (input.code.size() > RequireUnsigned(
            RequireObject(request.at("limits"), "limits").at("source_bytes"), "source_bytes")) {
        Invalid("DYNARMIC_SOURCE_BYTES", "source bytes exceed the request limit");
    }

    const json::array& locations = RequireArray(request.at("source_locations"), "source_locations");
    if (locations.size() != 1) {
        Unsupported("DYNARMIC_SOURCE_SHAPE_UNSUPPORTED", "the frozen pilot requires one source location");
    }
    const json::object& location = RequireObject(locations[0], "source_location");
    RequireExactKeys(location, {"instruction_id", "mode", "pc", "width"}, "source_location");
    input.instruction_id = RequireString(location.at("instruction_id"), "instruction_id");
    input.entry_pc = RequireU32(location.at("pc"), "pc");
    if (RequireString(location.at("mode"), "mode") != "arm" ||
        RequireUnsigned(location.at("width"), "width") != 32 || input.entry_pc % 4 != 0 ||
        input.entry_pc > std::numeric_limits<std::uint32_t>::max() - 4) {
        Unsupported("DYNARMIC_SOURCE_LOCATION_UNSUPPORTED", "source location is outside the ARM32 pilot");
    }

    const json::object& payload = RequireObject(request.at("payload"), "payload");
    RequireExactKeys(payload, {"allowed_exit_ids", "architecture_version", "cpsr", "fpscr"}, "payload");
    if (RequireString(payload.at("architecture_version"), "architecture_version") != "v7") {
        Unsupported("DYNARMIC_ARCHITECTURE_UNSUPPORTED", "only the frozen ARMv7 pilot is supported");
    }
    input.cpsr = RequireU32(payload.at("cpsr"), "cpsr");
    input.fpscr = RequireU32(payload.at("fpscr"), "fpscr");
    if ((input.cpsr & (1U << 5)) != 0 || (input.cpsr & 0x1FU) != 0x10U) {
        Unsupported("DYNARMIC_SOURCE_MODE_UNSUPPORTED", "the frozen pilot requires ARM user mode");
    }
    if ((input.fpscr & ~kSupportedFpscrMask) != 0) {
        Unsupported("DYNARMIC_FPSCR_MODE_UNSUPPORTED", "FPSCR mode is outside the frozen pilot");
    }
    const json::array& exits = RequireArray(payload.at("allowed_exit_ids"), "allowed_exit_ids");
    if (exits.size() != 1 || !exits[0].is_string() || exits[0].as_string() != "fallthrough") {
        Unsupported("DYNARMIC_EXIT_UNSUPPORTED", "the frozen pilot requires one fallthrough exit");
    }
    const std::uint32_t word = ReadLe32(input.code, 0);
    constexpr std::uint32_t mask = 0xFFB00F50U;
    const std::uint32_t opcode = word & mask;
    if (opcode != 0xEE300A00U && opcode != 0xEE300A40U && opcode != 0xEE200A00U) {
        Unsupported("DYNARMIC_OPCODE_UNSUPPORTED", "instruction is outside scalar vadd/vsub/vmul f32");
    }
    return input;
}

class TranslationCallbacks final : public Dynarmic::A32::TranslateCallbacks {
public:
    explicit TranslationCallbacks(const TranslationInput& value)
            : input(value), fallthrough(value.entry_pc + 4) {}

    std::optional<std::uint32_t> MemoryReadCode(VAddr address) override {
        if (address != input.entry_pc) {
            Invalid("DYNARMIC_EXTRA_CODE_READ", "frontend read outside the declared source set");
        }
        ++code_reads;
        return ReadLe32(input.code, 0);
    }

    bool PreCodeReadHook(bool is_thumb, VAddr pc, Dynarmic::A32::IREmitter& ir) override {
        if (is_thumb) Unsupported("DYNARMIC_SOURCE_MODE_UNSUPPORTED", "Thumb is outside the frozen pilot");
        if (pc == input.entry_pc && translated == 0) return true;
        if (pc == fallthrough && translated == 1) {
            ir.SetTerm(Dynarmic::IR::Term::LinkBlock{ir.current_location});
            return false;
        }
        Invalid("DYNARMIC_EXTRA_CODE_READ", "frontend advanced outside the declared source set");
    }

    void PreCodeTranslationHook(bool is_thumb, VAddr pc, Dynarmic::A32::IREmitter&) override {
        if (is_thumb || pc != input.entry_pc || translated != 0) {
            Invalid("DYNARMIC_ORIGIN_MISMATCH", "frontend origin does not match the declared source instruction");
        }
        ++translated;
    }

    std::uint64_t GetTicksForCode(bool, VAddr pc, std::uint32_t instruction) override {
        if (pc != input.entry_pc || instruction != ReadLe32(input.code, 0)) {
            Invalid("DYNARMIC_SOURCE_BYTES_MISMATCH", "frontend bytes do not match the request");
        }
        return 1;
    }

    const TranslationInput& input;
    std::uint32_t fallthrough;
    std::size_t code_reads{};
    std::size_t translated{};
};

json::object ValueReference(const Dynarmic::IR::Value& value,
                            const std::unordered_map<const Dynarmic::IR::Inst*, std::string>& ids) {
    json::object result;
    if (value.IsImmediate()) {
        if (value.GetType() == Dynarmic::IR::Type::A32ExtReg) {
            const auto reg = value.GetA32ExtRegRef();
            if (!Dynarmic::A32::IsSingleExtReg(reg)) {
                Unsupported("DYNARMIC_IR_OPERATION_UNSUPPORTED", "frontend used a non-scalar extension register");
            }
            result["kind"] = "s_register";
            result["value"] = Dynarmic::A32::RegNumber(reg);
            return result;
        }
        Invalid("DYNARMIC_IR_VALUE_INVALID", "frontend emitted an unexpected immediate");
    }
    const auto found = ids.find(value.GetInst());
    if (found == ids.end()) Invalid("DYNARMIC_IR_USE_BEFORE_DEF", "frontend IR value is not defined before use");
    result["kind"] = "value";
    result["value"] = found->second;
    return result;
}

json::object Translate(const TranslationInput& input) {
    Dynarmic::A32::PSR cpsr{input.cpsr};
    Dynarmic::A32::FPSCR fpscr{input.fpscr};
    const Dynarmic::A32::LocationDescriptor location{input.entry_pc, cpsr, fpscr};
    Dynarmic::IR::Block block{location};
    TranslationCallbacks callbacks{input};
    Dynarmic::A32::Translate(
        block, location, &callbacks,
        Dynarmic::A32::TranslationOptions{Dynarmic::A32::ArchVersion::v7, false, true});
    if (callbacks.translated != 1 || callbacks.code_reads != 1 ||
        Dynarmic::A32::LocationDescriptor{block.EndLocation()}.PC() != input.entry_pc + 4 ||
        block.GetCondition() != Dynarmic::IR::Cond::AL) {
        Invalid("DYNARMIC_IR_SOURCE_COVER", "frontend did not translate the exact declared instruction");
    }

    const auto terminal = block.GetTerminal();
    const auto* leaf = std::get_if<Dynarmic::IR::Term::LeafTerminal>(&terminal);
    const auto* link = leaf == nullptr ? nullptr : std::get_if<Dynarmic::IR::Term::LinkBlock>(leaf);
    if (link == nullptr || Dynarmic::A32::LocationDescriptor{link->next}.PC() != input.entry_pc + 4) {
        Invalid("DYNARMIC_IR_EXIT_INVALID", "frontend terminal is not the declared fallthrough");
    }

    std::unordered_map<const Dynarmic::IR::Inst*, std::string> ids;
    std::size_t ordinal = 0;
    for (const auto& inst : block.Instructions()) {
        ids.emplace(&inst, "op-" + std::to_string(++ordinal));
    }
    if (ordinal == 0 || ordinal > input.operation_limit) {
        Invalid("DYNARMIC_IR_OPERATION_LIMIT", "frontend operation count is invalid");
    }

    json::array operations;
    for (const auto& inst : block.Instructions()) {
        const auto opcode = inst.GetOpcode();
        if (opcode != Dynarmic::IR::Opcode::A32GetExtendedRegister32 &&
            opcode != Dynarmic::IR::Opcode::FPAdd32 &&
            opcode != Dynarmic::IR::Opcode::FPSub32 &&
            opcode != Dynarmic::IR::Opcode::FPMul32 &&
            opcode != Dynarmic::IR::Opcode::A32SetExtendedRegister32) {
            Unsupported("DYNARMIC_IR_OPERATION_UNSUPPORTED",
                        "frontend emitted an operation outside the frozen lowering set");
        }
        json::object operation;
        operation["id"] = ids.at(&inst);
        if (opcode == Dynarmic::IR::Opcode::A32GetExtendedRegister32) {
            operation["kind"] = "A32GetExtendedRegister32";
        } else if (opcode == Dynarmic::IR::Opcode::A32SetExtendedRegister32) {
            operation["kind"] = "A32SetExtendedRegister32";
        } else {
            operation["kind"] = Dynarmic::IR::GetNameOf(opcode);
        }
        operation["type"] = Dynarmic::IR::GetNameOf(inst.GetType());
        json::array operands;
        for (std::size_t index = 0; index < inst.NumArgs(); ++index) {
            operands.emplace_back(ValueReference(inst.GetArg(index), ids));
        }
        operation["operands"] = std::move(operands);
        operation["origins"] = json::array{input.instruction_id};
        operations.emplace_back(std::move(operation));
    }

    json::object source;
    source["instruction_id"] = input.instruction_id;
    source["pc"] = input.entry_pc;
    source["mode"] = "arm";
    source["width"] = 32;
    source["bytes"] = [&] {
        static constexpr char hex[] = "0123456789abcdef";
        std::string encoded;
        for (const auto byte : input.code) {
            encoded.push_back(hex[byte >> 4]);
            encoded.push_back(hex[byte & 15]);
        }
        return encoded;
    }();
    json::object terminal_record;
    terminal_record["kind"] = "fallthrough";
    terminal_record["exit_id"] = "fallthrough";
    terminal_record["target_pc"] = input.entry_pc + 4;
    terminal_record["origins"] = json::array{input.instruction_id};
    json::object graph;
    graph["schema_version"] = 1;
    graph["profile"] = "compat32-scalar-f32-v1";
    graph["source_instructions"] = json::array{std::move(source)};
    graph["operations"] = std::move(operations);
    graph["terminal"] = std::move(terminal_record);
    graph["entry_pc"] = input.entry_pc;
    graph["end_pc"] = input.entry_pc + 4;
    graph["condition"] = "al";
    graph["memory_effects"] = json::array{};
    graph["runtime_effects"] = json::array{};
    json::object payload;
    payload["graph"] = std::move(graph);
    return payload;
}

std::string ExceptionName(Dynarmic::A32::Exception exception) {
    switch (exception) {
    case Dynarmic::A32::Exception::UndefinedInstruction: return "undefined_instruction";
    case Dynarmic::A32::Exception::UnpredictableInstruction: return "unpredictable_instruction";
    case Dynarmic::A32::Exception::DecodeError: return "decode_error";
    case Dynarmic::A32::Exception::SendEvent: return "send_event";
    case Dynarmic::A32::Exception::SendEventLocal: return "send_event_local";
    case Dynarmic::A32::Exception::WaitForInterrupt: return "wait_for_interrupt";
    case Dynarmic::A32::Exception::WaitForEvent: return "wait_for_event";
    case Dynarmic::A32::Exception::Yield: return "yield";
    case Dynarmic::A32::Exception::Breakpoint: return "breakpoint";
    case Dynarmic::A32::Exception::PreloadData: return "preload_data";
    case Dynarmic::A32::Exception::PreloadDataWithIntentToWrite: return "preload_data_write";
    case Dynarmic::A32::Exception::PreloadInstruction: return "preload_instruction";
    case Dynarmic::A32::Exception::NoExecuteFault: return "no_execute";
    }
    return "unknown_exception";
}

class PilotCallbacks final : public Dynarmic::A32::UserCallbacks {
public:
    explicit PilotCallbacks(const ExecutionInput& input)
            : base(input.entry_pc), fallthrough(input.entry_pc + 4), code(input.code),
              ticks_remaining(input.guest_steps) {}

    std::optional<std::uint32_t> MemoryReadCode(VAddr address) override {
        if (address == base) return ReadLe32(code, 0);
        return std::nullopt;
    }

    std::uint8_t MemoryRead8(VAddr address) override { Fault("memory_read", address); return 0; }
    std::uint16_t MemoryRead16(VAddr address) override { Fault("memory_read", address); return 0; }
    std::uint32_t MemoryRead32(VAddr address) override { Fault("memory_read", address); return 0; }
    std::uint64_t MemoryRead64(VAddr address) override { Fault("memory_read", address); return 0; }
    void MemoryWrite8(VAddr address, std::uint8_t) override { Fault("memory_write", address); }
    void MemoryWrite16(VAddr address, std::uint16_t) override { Fault("memory_write", address); }
    void MemoryWrite32(VAddr address, std::uint32_t) override { Fault("memory_write", address); }
    void MemoryWrite64(VAddr address, std::uint64_t) override { Fault("memory_write", address); }
    void CallSVC(std::uint32_t) override { Fault("svc", base); }

    void ExceptionRaised(VAddr pc, Dynarmic::A32::Exception exception) override {
        if (exception == Dynarmic::A32::Exception::NoExecuteFault && pc == fallthrough) {
            reached_fallthrough = true;
            if (jit != nullptr) jit->HaltExecution();
            return;
        }
        Fault(ExceptionName(exception), pc);
    }

    void AddTicks(std::uint64_t ticks) override {
        ticks_used += ticks;
        ticks_remaining = ticks >= ticks_remaining ? 0 : ticks_remaining - ticks;
    }
    std::uint64_t GetTicksRemaining() override { return ticks_remaining; }

    void Attach(Dynarmic::A32::Jit& value) { jit = &value; }

    std::uint32_t base;
    std::uint32_t fallthrough;
    std::vector<std::uint8_t> code;
    std::uint64_t ticks_remaining;
    std::uint64_t ticks_used{};
    bool reached_fallthrough{};
    std::optional<std::string> fault_kind;
    std::uint32_t fault_pc{};

private:
    void Fault(std::string kind, std::uint32_t pc) {
        if (!fault_kind) {
            fault_kind = std::move(kind);
            fault_pc = pc;
        }
        if (jit != nullptr) jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    }

    Dynarmic::A32::Jit* jit{};
};

json::array ToArray(const std::array<std::uint32_t, 16>& values) {
    json::array result;
    result.reserve(values.size());
    for (const std::uint32_t value : values) result.emplace_back(value);
    return result;
}

json::array ToArray(const std::array<std::uint32_t, 64>& values) {
    json::array result;
    result.reserve(values.size());
    for (const std::uint32_t value : values) result.emplace_back(value);
    return result;
}

json::object Execute(const ExecutionInput& input) {
    PilotCallbacks callbacks(input);
    Dynarmic::A32::UserConfig config{};
    config.callbacks = &callbacks;
    config.arch_version = Dynarmic::A32::ArchVersion::v7;
    config.code_cache_size = 8U * 1024U * 1024U;
    config.enable_cycle_counting = true;
    config.always_little_endian = true;
    config.check_halt_on_memory_access = true;

    Dynarmic::A32::Jit jit(config);
    callbacks.Attach(jit);
    jit.Reset();
    jit.Regs() = input.registers;
    jit.ExtRegs() = input.extension_registers;
    jit.SetCpsr(input.cpsr);
    jit.SetFpscr(input.fpscr);
    jit.ClearExclusiveState();
    jit.Run();

    auto registers = jit.Regs();
    std::optional<std::string> fault_kind = callbacks.fault_kind;
    std::uint32_t exit_pc = callbacks.fault_pc;
    if (!fault_kind && !callbacks.reached_fallthrough) {
        fault_kind = "guest_step_limit";
        exit_pc = registers[15];
    }
    if (!fault_kind) {
        exit_pc = callbacks.fallthrough;
        registers[15] = exit_pc;
    }
    json::object payload;
    payload["executor_identity"] = "dynarmic-a32-v1";
    payload["entry_pc"] = input.entry_pc;
    payload["exit_id"] = fault_kind ? "fault:" + *fault_kind : "fallthrough";
    payload["exit_pc"] = exit_pc;
    payload["registers"] = ToArray(registers);
    payload["extension_registers"] = ToArray(jit.ExtRegs());
    payload["cpsr"] = jit.Cpsr();
    payload["fpscr"] = jit.Fpscr();
    payload["memory_effects"] = json::array{};
    payload["runtime_effects"] = json::array{};
    payload["guest_ticks"] = callbacks.ticks_used;
    if (fault_kind) {
        json::object fault;
        fault["kind"] = *fault_kind;
        fault["pc"] = exit_pc;
        payload["fault"] = std::move(fault);
    }
    return payload;
}

json::object Envelope(std::string_view operation, std::string_view request_label,
                      std::string_view status, json::object payload) {
    json::object response;
    response["protocol_schema_version"] = 1;
    response["contract_version"] = "dynarmic-bridge-v1";
    response["operation"] = operation;
    response["request_label"] = request_label;
    response["status"] = status;
    response["payload"] = std::move(payload);
    return response;
}

json::object Handshake() {
    json::object limits;
    limits["source_bytes"] = kMaximumSourceBytes;
    limits["mapped_bytes"] = kMaximumMappedBytes;
    limits["operation_count"] = kMaximumOperationCount;
    limits["output_bytes"] = kMaximumOutputBytes;
    limits["guest_steps"] = kMaximumGuestSteps;
    limits["wall_time_ms"] = kMaximumWallTimeMs;
    json::object features;
    features["flags"] = true;
    features["fpscr"] = true;
    features["vector_state"] = true;
    features["memory_effects"] = false;
    features["faults"] = true;
    features["callbacks"] = false;
    features["origin_instrumentation"] = true;
    json::object result;
    result["protocol_schema_version"] = 1;
    result["contract_version"] = "dynarmic-bridge-v1";
    result["helper_build"] = ARMPORT_DYNARMIC_HELPER_BUILD;
    result["upstream_revision"] = ARMPORT_DYNARMIC_UPSTREAM_REVISION;
    result["host_architecture"] = "aarch64";
    result["supported_operations"] = json::array{"execute_a32", "translate_a32"};
    result["guest_modes"] = json::array{"arm"};
    result["architecture_versions"] = json::array{"v7"};
    result["observations"] = json::array{"registers", "extension_registers", "cpsr", "fpscr", "exit", "fault"};
    result["limits"] = std::move(limits);
    result["translation_profiles"] = json::array{"compat32"};
    result["features"] = std::move(features);
    return result;
}

bool ReadFrame(std::string& payload) {
    std::array<unsigned char, 4> header{};
    std::cin.read(reinterpret_cast<char*>(header.data()), header.size());
    if (std::cin.gcount() == 0 && std::cin.eof()) return false;
    if (std::cin.gcount() != static_cast<std::streamsize>(header.size())) {
        throw std::runtime_error("truncated frame header");
    }
    const std::size_t size = static_cast<std::size_t>(header[0]) << 24 |
                             static_cast<std::size_t>(header[1]) << 16 |
                             static_cast<std::size_t>(header[2]) << 8 |
                             static_cast<std::size_t>(header[3]);
    if (size == 0 || size > kMaximumFrameBytes) throw std::runtime_error("invalid frame size");
    payload.resize(size);
    std::cin.read(payload.data(), static_cast<std::streamsize>(size));
    if (std::cin.gcount() != static_cast<std::streamsize>(size)) {
        throw std::runtime_error("truncated frame payload");
    }
    return true;
}

void WriteFrame(const json::value& value) {
    const std::string payload = json::serialize(value);
    if (payload.empty() || payload.size() > kMaximumFrameBytes) throw std::runtime_error("response frame exceeds bound");
    const std::uint32_t size = static_cast<std::uint32_t>(payload.size());
    const std::array<unsigned char, 4> header{
        static_cast<unsigned char>(size >> 24), static_cast<unsigned char>(size >> 16),
        static_cast<unsigned char>(size >> 8), static_cast<unsigned char>(size)};
    std::cout.write(reinterpret_cast<const char*>(header.data()), header.size());
    std::cout.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    std::cout.flush();
}

}  // namespace

int main() {
    try {
        WriteFrame(Handshake());
        std::string frame;
        while (ReadFrame(frame)) {
            std::string operation = "execute_a32";
            std::string request_label = "invalid-request";
            try {
                boost::system::error_code error;
                json::value parsed = json::parse(frame, error);
                if (error || !parsed.is_object()) Invalid("DYNARMIC_REQUEST_JSON", "request is not a JSON object");
                const json::object& request = parsed.as_object();
                if (const json::value* value = request.if_contains("operation"); value && value->is_string()) {
                    if (value->as_string().size() <= 32) operation = std::string(value->as_string());
                }
                if (const json::value* value = request.if_contains("request_label"); value && value->is_string()) {
                    if (value->as_string().size() <= 128) request_label = std::string(value->as_string());
                }
                if (operation == "execute_a32") {
                    const ExecutionInput input = ParseRequest(request);
                    json::object payload = Execute(input);
                    const bool fault = payload.contains("fault");
                    WriteFrame(Envelope(operation, request_label, fault ? "execution_fault" : "ok", std::move(payload)));
                } else if (operation == "translate_a32") {
                    const TranslationInput input = ParseTranslationRequest(request);
                    WriteFrame(Envelope(operation, request_label, "ok", Translate(input)));
                } else {
                    Unsupported("DYNARMIC_OPERATION_UNSUPPORTED", "operation is not implemented");
                }
            } catch (const RequestError& error) {
                json::object payload;
                payload["reason_code"] = error.code;
                payload["label"] = error.label;
                WriteFrame(Envelope(operation, request_label, error.status, std::move(payload)));
            } catch (const std::exception&) {
                json::object payload;
                payload["reason_code"] = "DYNARMIC_INTERNAL_ERROR";
                payload["label"] = "native helper failed while handling the request";
                WriteFrame(Envelope(operation, request_label, "internal_error", std::move(payload)));
            }
            frame.clear();
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "dynarmic bridge fatal: " << error.what() << '\n';
        return 2;
    }
}
