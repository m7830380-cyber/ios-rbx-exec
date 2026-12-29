#include "compiler.hpp"
#include "offsets.hpp"

#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"
#include "Luau/Compiler.h"

#include <cstdint>
#include <cstring>

namespace alterror {
namespace {

bool read_varint(const std::string& buf, size_t& pos, uint32_t& out) noexcept {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (pos < buf.size() && shift < 35) {
        const uint8_t b = static_cast<uint8_t>(buf[pos++]);
        result |= static_cast<uint32_t>(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

bool encode_roblox_opcodes(std::string& bc) noexcept {
    size_t pos = 0;
    if (bc.size() < 2) {
        return false;
    }

    const uint8_t version = static_cast<uint8_t>(bc[pos++]);
    if (version < 3) {
        return false;
    }

    uint8_t types_version = 0;
    if (version >= 4) {
        if (pos >= bc.size()) return false;
        types_version = static_cast<uint8_t>(bc[pos++]);
    }

    // String table
    uint32_t string_count = 0;
    if (!read_varint(bc, pos, string_count)) return false;
    for (uint32_t i = 0; i < string_count; ++i) {
        uint32_t len = 0;
        if (!read_varint(bc, pos, len) || len > bc.size() - pos) return false;
        pos += len;
    }

    // Userdata type name table (typesVersion == 3)
    if (types_version == 3) {
        while (pos < bc.size()) {
            const uint8_t idx = static_cast<uint8_t>(bc[pos++]);
            if (idx == 0) break;
            uint32_t name_ref = 0;
            if (!read_varint(bc, pos, name_ref)) return false;
        }
    }

    uint32_t proto_count = 0;
    if (!read_varint(bc, pos, proto_count)) return false;

    for (uint32_t p = 0; p < proto_count; ++p) {
        uint32_t proto_size = 0;
        size_t proto_end = 0;
        if (version >= 12) {
            if (!read_varint(bc, pos, proto_size) || proto_size > bc.size() - pos) {
                return false;
            }
            proto_end = pos + proto_size;
        } else {
            return false; // Luau::compile targets LBC_VERSION_TARGET >= 12
        }

        // maxstacksize, numparams, numupvalues, isvararg, flags
        if (pos + 5 > proto_end) return false;
        pos += 5;

        // typeinfo block
        if (types_version >= 1) {
            uint32_t typeinfo_size = 0;
            if (!read_varint(bc, pos, typeinfo_size) || typeinfo_size > proto_end - pos) {
                return false;
            }
            pos += typeinfo_size;
        }

        // instruction stream
        uint32_t insn_count = 0;
        if (!read_varint(bc, pos, insn_count)) return false;
        const size_t insn_bytes = static_cast<size_t>(insn_count) * sizeof(uint32_t);
        if (insn_bytes > proto_end - pos) return false;

        for (uint32_t pc = 0; pc < insn_count;) {
            uint32_t insn = 0;
            std::memcpy(&insn, bc.data() + pos + static_cast<size_t>(pc) * 4, sizeof(uint32_t));
            const uint8_t canon_op = static_cast<uint8_t>(LUAU_INSN_OP(insn));
            const uint8_t wire_op = static_cast<uint8_t>(
                (static_cast<uint32_t>(canon_op) * rbx::offsets::luau::encode_key) & 0xffu);
            insn = (insn & ~0xffu) | wire_op;
            std::memcpy(&bc[pos + static_cast<size_t>(pc) * 4], &insn, sizeof(uint32_t));

            const int step = Luau::getOpLength(static_cast<LuauOpcode>(canon_op));
            pc += static_cast<uint32_t>(step > 0 ? step : 1);
        }

        pos = proto_end;
    }

    return true;
}

} // namespace

bool compile_luau(const std::string& source, std::string& out_or_err) {
    static const char* const kMutableGlobals[] = {
        "Game", "Workspace", "game", "plugin", "script", "shared", "workspace", "_G", nullptr
    };
    Luau::CompileOptions opts;
    opts.optimizationLevel = 1;
    opts.debugLevel = 1;
    opts.typeInfoLevel = 0;
    opts.mutableGlobals = kMutableGlobals;

    std::string bc = Luau::compile(source, opts);
    if (bc.empty()) {
        out_or_err = "empty compiler output";
        return false;
    }
    if (static_cast<uint8_t>(bc[0]) == 0) {
        out_or_err = bc.size() > 1 ? bc.substr(1) : "unknown Luau compile error";
        return false;
    }
    if (!encode_roblox_opcodes(bc)) {
        out_or_err = "failed to encode compiled Luau bytecode";
        return false;
    }

    out_or_err = std::move(bc);
    return true;
}

} // namespace alterror
