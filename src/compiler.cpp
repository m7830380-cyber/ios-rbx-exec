#include "compiler.hpp"
#include "offsets.hpp"

#include "Luau/Bytecode.h"
#include "Luau/BytecodeBuilder.h"
#include "Luau/BytecodeUtils.h"
#include "Luau/Compiler.h"

#include <cstdint>

namespace alterror {
namespace {

class RobloxBytecodeEncoder final : public Luau::BytecodeEncoder {
public:
    void encode(uint32_t* data, size_t count) override {
        for (size_t i = 0; i < count;) {
            const uint8_t canon_op = static_cast<uint8_t>(LUAU_INSN_OP(data[i]));
            const uint8_t wire_op = static_cast<uint8_t>(
                (static_cast<uint32_t>(canon_op) * rbx::offsets::luau::encode_key) & 0xffu);
            data[i] = (data[i] & ~0xffu) | wire_op;
            const int step = Luau::getOpLength(static_cast<LuauOpcode>(canon_op));
            i += static_cast<size_t>(step > 0 ? step : 1);
        }
    }
};

} // namespace

bool compile_luau(const std::string& source, std::string& out_or_err) {
    Luau::CompileOptions opts;
    opts.optimizationLevel = 1;
    opts.debugLevel = 1;
    opts.typeInfoLevel = 0;

    RobloxBytecodeEncoder encoder;
    std::string bc = Luau::compile(source, opts, {}, &encoder);
    if (bc.empty()) {
        out_or_err = "empty compiler output";
        return false;
    }
    if (static_cast<uint8_t>(bc[0]) == 0) {
        out_or_err = bc.size() > 1 ? bc.substr(1) : "unknown Luau compile error";
        return false;
    }

    out_or_err = std::move(bc);
    return true;
}

} // namespace alterror
