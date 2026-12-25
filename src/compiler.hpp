#pragma once

#include <string>

namespace alterror {

// Compiles Luau source into Roblox-encoded bytecode (wire_op = (op * 227) & 0xff).
// If compilation fails, returns false and sets out_or_err to the human-readable error message.
bool compile_luau(const std::string& source, std::string& out_or_err);

} // namespace alterror
