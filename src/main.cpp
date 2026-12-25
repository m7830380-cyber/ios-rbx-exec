#include "offsets.hpp"

#include <cstdint>
#include <cstring>
#include <mach-o/dyld.h>

namespace {

uintptr_t find_robloxlib_slide() noexcept {
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (name && std::strstr(name, "RobloxLib.framework/RobloxLib") != nullptr) {
            return static_cast<uintptr_t>(_dyld_get_image_vmaddr_slide(i));
        }
    }
    return 0;
}

template <typename T>
inline T as_ptr(uintptr_t slide, uintptr_t offset) noexcept {
    return reinterpret_cast<T>(slide + offset);
}

using lua_State = void;
using lua_newthread_fn = lua_State* (*)(lua_State* L);
using lua_resume_fn    = int (*)(lua_State* L, lua_State* from, int narg);
using lua_pcall_fn     = int (*)(lua_State* L, int nargs, int nresults, int errfunc);
using stdout_printf_fn = void (*)(int type, const char* fmt, ...);

uintptr_t g_slide = 0;

void init_runtime() {
    g_slide = find_robloxlib_slide();
    if (g_slide == 0) {
        return;
    }

    auto* print_fn = as_ptr<stdout_printf_fn>(g_slide, rbx::offsets::luau::stdout_printf);
    if (print_fn) {
        print_fn(0, "[rbx-exec] RobloxLib slide: 0x%llx", static_cast<unsigned long long>(g_slide));
    }
}

} // namespace

__attribute__((constructor))
static void rbx_exec_entry() {
    init_runtime();
}
