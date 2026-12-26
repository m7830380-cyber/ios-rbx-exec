#pragma once

#include <cstddef>
#include <cstdint>

namespace alterror {

// Installs all UNC / executor globals onto L_vm (idempotent per ScriptContext/VM).
void install_executor_env(uintptr_t base, void* L_vm);

// Applies getgenv() as the environment (fenv) of the closure at stack top (-1) on L_thread.
void apply_executor_env(uintptr_t base, void* L_thread);

// Sets L_thread's LUA_GLOBALSINDEX (getfenv(0)) to getgenv().
void apply_executor_thread_env(uintptr_t base, void* L_thread);

// Loads compiled Luau bytecode (with Roblox wire opcodes) onto L, bypassing the 280-byte signature gate.
int load_luau_bytecode(uintptr_t base, void* L, const char* chunk, const char* data, size_t size);

// Returns true when L_vm's DataModel is an active game VM (not the LuaApp home shell).
bool is_game_datamodel(uintptr_t base, void* L_vm);

} // namespace alterror
