#pragma once

#include <cstdint>

namespace alterror {

// Installs all UNC / executor globals onto L_vm (idempotent per ScriptContext/VM).
void install_executor_env(uintptr_t base, void* L_vm);

// Applies getgenv() as the environment (fenv) of the closure at stack top (-1) on L_thread.
void apply_executor_env(uintptr_t base, void* L_thread);

} // namespace alterror
