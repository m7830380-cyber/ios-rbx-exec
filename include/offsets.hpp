#pragma once

#include <cstddef>
#include <cstdint>

namespace rbx::offsets {

// Target: com.roblox.robloxmobile 2.750.2040 (RobloxLib arm64)
// All image offsets are relative to the RobloxLib __TEXT base (add ASLR slide).

namespace task_scheduler {
    inline constexpr uintptr_t singleton_ptr   = 0x67d37a0; // TaskScheduler**
    inline constexpr uintptr_t singleton_guard = 0x67d37a8;
    inline constexpr size_t    struct_size     = 0x208;
    inline constexpr size_t    mutex_offset    = 0x98;
    inline constexpr size_t    jobs_begin      = 0xd0;      // vector<shared_ptr<Job>> (stride 0x10)
    inline constexpr size_t    jobs_end        = 0xd8;
    inline constexpr size_t    job_stride      = 0x10;

    inline constexpr uintptr_t job_ctor        = 0x2b98134;
    inline constexpr size_t    job_name        = 0x18;
}

namespace whsj {
    inline constexpr uintptr_t ctor            = 0x2469200;
    inline constexpr uintptr_t step            = 0x2469404;
    inline constexpr size_t    datamodel_sp    = 0x1b0;     // shared_ptr<DataModel>
    inline constexpr size_t    script_ctx_slot = 0x1f0;     // -> 0x3d7a598 -> 0x3d7bd90
    inline constexpr uintptr_t get_sc_stage1   = 0x3d7a598;
    inline constexpr uintptr_t get_sc_stage2   = 0x3d7bd90;
}

namespace script_context {
    inline constexpr uintptr_t get_from_state  = 0x24140d8; // getScriptContext(lua_State*)
    inline constexpr uintptr_t global_state_fn = 0x2478c10; // G = ScriptContext + 0xf0 + idx * 0x320

    inline constexpr size_t    extraspace_off  = 0x60;      // lua_State + 0x60 -> ExtraSpace
    inline constexpr size_t    shared_es_off   = 0x18;      // ExtraSpace + 0x18 -> SharedExtraSpace
    inline constexpr size_t    es_sc_off       = 0x28;      // SharedExtraSpace + 0x28 -> ScriptContext*

    inline constexpr size_t    gs_base         = 0xf0;
    inline constexpr size_t    gs_stride       = 0x320;
    inline constexpr size_t    gs_lua_state    = 0x210;     // pointer-obfuscated lua_State*
}

namespace luau {
    inline constexpr uintptr_t rbx_luavm_load  = 0x23db380;
    inline constexpr uintptr_t compile         = 0x272e40c;
    inline constexpr uintptr_t load            = 0x18d2930; // luau_load
    inline constexpr uintptr_t lua_resume      = 0x18bf16c;
    inline constexpr uintptr_t lua_newthread   = 0x18af96c;
    inline constexpr uintptr_t lua_pushcclosk  = 0x18b1294; // lua_pushcclosurek
    inline constexpr uintptr_t lua_pcall       = 0x18b2770;
    inline constexpr uintptr_t stdout_printf   = 0x2771e3c; // RBX::StandardOut::printf
}

namespace instance {
    inline constexpr size_t    class_desc      = 0x18;      // ClassDescriptor->name at +0x8
    inline constexpr size_t    class_name      = 0x8;
    inline constexpr size_t    parent          = 0x60;
    inline constexpr size_t    children        = 0x70;
    inline constexpr uintptr_t children_helper = 0xea45d4;
    inline constexpr size_t    roblox_locked   = 0x95;
}

inline uintptr_t deobfuscate_lua_state(uintptr_t global_state) noexcept {
    const uintptr_t ptr_addr = global_state + script_context::gs_lua_state;
    const uint32_t lo = *reinterpret_cast<const uint32_t*>(ptr_addr) - static_cast<uint32_t>(ptr_addr);
    const uint32_t hi = *reinterpret_cast<const uint32_t*>(ptr_addr + 4) - static_cast<uint32_t>(ptr_addr);
    return (static_cast<uintptr_t>(hi) << 32) | lo;
}

} // namespace rbx::offsets
