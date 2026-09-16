// Setup-only smoke target. It validates that the approved Dynarmic library can
// be compiled, linked, constructed, reset, and run through one tiny A32 code
// sequence on the host. It does not define any ARMport translation/verifier
// semantics beyond this setup smoke.
#include <array>
#include <optional>

#include <dynarmic/interface/A32/a32.h>

namespace {

class SmokeCallbacks final : public Dynarmic::A32::UserCallbacks {
public:
    using VAddr = Dynarmic::A32::VAddr;

    std::optional<std::uint32_t> MemoryReadCode(VAddr vaddr) override {
        if (vaddr < code.size() * sizeof(code[0])) {
            return code[vaddr / sizeof(code[0])];
        }
        return 0xEAFFFFFE;  // B .
    }

    std::uint8_t MemoryRead8(VAddr) override { return 0; }
    std::uint16_t MemoryRead16(VAddr) override { return 0; }
    std::uint32_t MemoryRead32(VAddr) override { return 0; }
    std::uint64_t MemoryRead64(VAddr) override { return 0; }

    void MemoryWrite8(VAddr, std::uint8_t) override {}
    void MemoryWrite16(VAddr, std::uint16_t) override {}
    void MemoryWrite32(VAddr, std::uint32_t) override {}
    void MemoryWrite64(VAddr, std::uint64_t) override {}

    void CallSVC(std::uint32_t) override {}
    void ExceptionRaised(VAddr, Dynarmic::A32::Exception) override {}

    void AddTicks(std::uint64_t ticks) override {
        ticks_left = ticks > ticks_left ? 0 : ticks_left - ticks;
    }
    std::uint64_t GetTicksRemaining() override { return ticks_left; }

    std::array<std::uint32_t, 2> code{0xE3A0002A, 0xEAFFFFFE};  // MOV r0, #42; B .
    std::uint64_t ticks_left = 0;
};

}  // namespace

int main() {
    SmokeCallbacks callbacks;
    Dynarmic::A32::UserConfig config{};
    config.callbacks = &callbacks;
    config.code_cache_size = 8 * 1024 * 1024;
    config.enable_cycle_counting = true;

    Dynarmic::A32::Jit jit(config);
    jit.SetCpsr(0x000001D0);  // ARM state, user mode
    jit.Regs()[15] = 0;
    callbacks.ticks_left = 2;
    jit.Run();
    const bool translated = jit.Regs()[0] == 42;
    jit.Reset();
    return translated ? 0 : 1;
}
