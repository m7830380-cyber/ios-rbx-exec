#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace alterror {

// Constant representation used by both bytecode-backed and live-Proto decompilation.
struct DecompConstant {
    enum class Kind : uint8_t {
        Nil = 0,
        Boolean,
        Number,
        String,
        Import,
        Table,
        Closure,
        Vector,
    };

    Kind kind = Kind::Nil;
    bool bool_val = false;
    double num_val = 0.0;
    double vec_val[4] = {0.0, 0.0, 0.0, 0.0};
    std::string str_val;
    std::vector<std::string> import_path;
    std::vector<uint32_t> table_keys;   // constant indices for DUPTABLE / TABLE_WITH_CONSTANTS
    std::vector<uint32_t> table_vals;   // optional constant indices for TABLE_WITH_CONSTANTS
    uint32_t closure_proto_idx = 0;
};

struct DecompProto {
    uint8_t maxstacksize = 0;
    uint8_t numparams = 0;
    uint8_t numupvalues = 0;
    uint8_t is_vararg = 0;
    uint8_t flags = 0;
    int32_t linedefined = 0;
    std::string debugname;
    std::vector<uint32_t> code;
    std::vector<DecompConstant> k;
    std::vector<uint32_t> child_protos; // indices into DecompModule::protos
    std::vector<std::string> upvalue_names;
};

struct DecompModule {
    uint8_t version = 0;
    uint32_t main_proto = 0;
    std::vector<std::string> strings;
    std::vector<DecompProto> protos;
};

// Parses Luau bytecode (v3..v14) into a DecompModule. If decode_wire_opcodes is true,
// decodes Roblox wire opcodes via canon_op = (wire_op * 203) & 0xff.
bool parse_luau_bytecode(const std::string& bc,
                         bool decode_wire_opcodes,
                         DecompModule& out,
                         std::string& err);

// Decompiles a populated DecompModule into valid, readable Luau source code.
std::string decompile_module(const DecompModule& mod);

// Parses and decompiles serialized Luau bytecode in one call.
std::string decompile_luau_bytecode(const std::string& bc, bool decode_wire_opcodes);

} // namespace alterror
