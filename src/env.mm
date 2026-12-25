#include "env.hpp"
#include "compiler.hpp"
#include "offsets.hpp"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <Foundation/Foundation.h>
#include <UIKit/UIKit.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <os/log.h>
#include <stdlib.h>
#include <string>
#include <unordered_set>
#include <vector>

namespace alterror {
namespace {

using lua_State = void;
using lua_CFunction = int (*)(lua_State*);
using lua_Continuation = int (*)(lua_State*, int);

constexpr int LUA_REGISTRYINDEX = -10000;
constexpr int LUA_GLOBALSINDEX  = -10002;
constexpr int LUA_MULTRET       = -1;

constexpr int LUA_TNIL           = 0;
constexpr int LUA_TBOOLEAN       = 1;
constexpr int LUA_TLIGHTUSERDATA = 2;
constexpr int LUA_TNUMBER        = 3;
constexpr int LUA_TVECTOR        = 4;
constexpr int LUA_TSTRING        = 5;
constexpr int LUA_TTABLE         = 6;
constexpr int LUA_TFUNCTION      = 7;
constexpr int LUA_TUSERDATA      = 8;
constexpr int LUA_TTHREAD        = 9;

constexpr const char* kRegGenv     = "__alterror_genv";
constexpr const char* kRegRenv     = "__alterror_renv";
constexpr const char* kRegClosures = "__alterror_closures";

struct Api {
    uintptr_t base = 0;

    lua_State*  (*newthread)(lua_State*) = nullptr;
    int         (*gettop)(lua_State*) = nullptr;
    void        (*settop)(lua_State*, int) = nullptr;
    void        (*remove)(lua_State*, int) = nullptr;
    void        (*insert)(lua_State*, int) = nullptr;
    void        (*replace)(lua_State*, int) = nullptr;
    void        (*pushvalue)(lua_State*, int) = nullptr;
    int         (*type)(lua_State*, int) = nullptr;
    const char* (*typename_fn)(lua_State*, int) = nullptr;
    int         (*iscfunction)(lua_State*, int) = nullptr;
    int         (*isnumber)(lua_State*, int) = nullptr;
    int         (*isstring)(lua_State*, int) = nullptr;
    int         (*rawequal)(lua_State*, int, int) = nullptr;
    double      (*tonumberx)(lua_State*, int, int*) = nullptr;
    int         (*tointegerx)(lua_State*, int, int*) = nullptr;
    int         (*toboolean)(lua_State*, int) = nullptr;
    const char* (*tolstring)(lua_State*, int, size_t*) = nullptr;
    const char* (*namecallatom)(lua_State*, int*) = nullptr;
    int         (*objlen)(lua_State*, int) = nullptr;
    lua_CFunction (*tocfunction)(lua_State*, int) = nullptr;
    void*       (*touserdata)(lua_State*, int) = nullptr;
    const void* (*topointer)(lua_State*, int) = nullptr;
    void        (*pushnil)(lua_State*) = nullptr;
    void        (*pushnumber)(lua_State*, double) = nullptr;
    void        (*pushinteger)(lua_State*, int) = nullptr;
    void        (*pushlstring)(lua_State*, const char*, size_t) = nullptr;
    void        (*pushstring)(lua_State*, const char*) = nullptr;
    void        (*pushcclosurek)(lua_State*, lua_CFunction, const char*, int, lua_Continuation) = nullptr;
    void        (*pushboolean)(lua_State*, int) = nullptr;
    void        (*pushlightuserdata)(lua_State*, void*) = nullptr;
    void        (*gettable)(lua_State*, int) = nullptr;
    void        (*getfield)(lua_State*, int, const char*) = nullptr;
    void        (*rawgetfield)(lua_State*, int, const char*) = nullptr;
    void        (*rawget)(lua_State*, int) = nullptr;
    void        (*rawgeti)(lua_State*, int, int) = nullptr;
    void        (*createtable)(lua_State*, int, int) = nullptr;
    int         (*getmetatable)(lua_State*, int) = nullptr;
    void        (*getfenv)(lua_State*, int) = nullptr;
    void        (*setreadonly)(lua_State*, int, int) = nullptr;
    const char* (*getupvalue)(lua_State*, int, int) = nullptr;
    const char* (*setupvalue)(lua_State*, int, int) = nullptr;
    void        (*settable)(lua_State*, int) = nullptr;
    void        (*setfield)(lua_State*, int, const char*) = nullptr;
    void        (*rawsetfield)(lua_State*, int, const char*) = nullptr;
    void        (*rawset)(lua_State*, int) = nullptr;
    void        (*rawseti)(lua_State*, int, int) = nullptr;
    int         (*setmetatable)(lua_State*, int) = nullptr;
    int         (*setfenv)(lua_State*, int) = nullptr;
    void        (*call)(lua_State*, int, int) = nullptr;
    int         (*pcall)(lua_State*, int, int, int) = nullptr;
    int         (*next)(lua_State*, int) = nullptr;
    void*       (*newuserdatatagged)(lua_State*, size_t, int) = nullptr;
    int         (*luau_load)(lua_State*, const char*, const char*, size_t, int) = nullptr;
    void*       (*newproto)(lua_State*) = nullptr;
    void*       (*newlclosure)(lua_State*, int, void*, void*) = nullptr;
    void*       (*newlstr)(lua_State*, const char*, size_t) = nullptr;
    void        (*read_proto)(lua_State*, void*, int, int, const void*, const void*, const void*, int, const char*, size_t, size_t*) = nullptr;
    void        (*stdout_printf)(int, const char*, ...) = nullptr;
};

Api g_api;
std::mutex g_env_mtx;
std::unordered_set<void*> g_initialized_vms;

template <typename T>
T resolve(uintptr_t base, uintptr_t off) {
    return reinterpret_cast<T>(base + off);
}

void init_api(uintptr_t base) {
    if (g_api.base == base && g_api.gettop != nullptr) return;
    g_api.base              = base;
    g_api.newthread         = resolve<decltype(g_api.newthread)>(base, rbx::offsets::luau::lua_newthread);
    g_api.gettop            = resolve<decltype(g_api.gettop)>(base, rbx::offsets::luau::lua_gettop);
    g_api.settop            = resolve<decltype(g_api.settop)>(base, rbx::offsets::luau::lua_settop);
    g_api.remove            = resolve<decltype(g_api.remove)>(base, rbx::offsets::luau::lua_remove);
    g_api.insert            = resolve<decltype(g_api.insert)>(base, rbx::offsets::luau::lua_insert);
    g_api.replace           = resolve<decltype(g_api.replace)>(base, rbx::offsets::luau::lua_replace);
    g_api.pushvalue         = resolve<decltype(g_api.pushvalue)>(base, rbx::offsets::luau::lua_pushvalue);
    g_api.type              = resolve<decltype(g_api.type)>(base, rbx::offsets::luau::lua_type);
    g_api.typename_fn       = resolve<decltype(g_api.typename_fn)>(base, rbx::offsets::luau::lua_typename);
    g_api.iscfunction       = resolve<decltype(g_api.iscfunction)>(base, rbx::offsets::luau::lua_iscfunction);
    g_api.isnumber          = resolve<decltype(g_api.isnumber)>(base, rbx::offsets::luau::lua_isnumber);
    g_api.isstring          = resolve<decltype(g_api.isstring)>(base, rbx::offsets::luau::lua_isstring);
    g_api.rawequal          = resolve<decltype(g_api.rawequal)>(base, rbx::offsets::luau::lua_rawequal);
    g_api.tonumberx         = resolve<decltype(g_api.tonumberx)>(base, rbx::offsets::luau::lua_tonumberx);
    g_api.tointegerx        = resolve<decltype(g_api.tointegerx)>(base, rbx::offsets::luau::lua_tointegerx);
    g_api.toboolean         = resolve<decltype(g_api.toboolean)>(base, rbx::offsets::luau::lua_toboolean);
    g_api.tolstring         = resolve<decltype(g_api.tolstring)>(base, rbx::offsets::luau::lua_tolstring);
    g_api.namecallatom      = resolve<decltype(g_api.namecallatom)>(base, rbx::offsets::luau::lua_namecallatom);
    g_api.objlen            = resolve<decltype(g_api.objlen)>(base, rbx::offsets::luau::lua_objlen);
    g_api.tocfunction       = resolve<decltype(g_api.tocfunction)>(base, rbx::offsets::luau::lua_tocfunction);
    g_api.touserdata        = resolve<decltype(g_api.touserdata)>(base, rbx::offsets::luau::lua_touserdata);
    g_api.topointer         = resolve<decltype(g_api.topointer)>(base, rbx::offsets::luau::lua_topointer);
    g_api.pushnil           = resolve<decltype(g_api.pushnil)>(base, rbx::offsets::luau::lua_pushnil);
    g_api.pushnumber        = resolve<decltype(g_api.pushnumber)>(base, rbx::offsets::luau::lua_pushnumber);
    g_api.pushinteger       = resolve<decltype(g_api.pushinteger)>(base, rbx::offsets::luau::lua_pushinteger);
    g_api.pushlstring       = resolve<decltype(g_api.pushlstring)>(base, rbx::offsets::luau::lua_pushlstring);
    g_api.pushstring        = resolve<decltype(g_api.pushstring)>(base, rbx::offsets::luau::lua_pushstring);
    g_api.pushcclosurek     = resolve<decltype(g_api.pushcclosurek)>(base, rbx::offsets::luau::lua_pushcclosk);
    g_api.pushboolean       = resolve<decltype(g_api.pushboolean)>(base, rbx::offsets::luau::lua_pushboolean);
    g_api.pushlightuserdata = resolve<decltype(g_api.pushlightuserdata)>(base, rbx::offsets::luau::lua_pushludata);
    g_api.gettable          = resolve<decltype(g_api.gettable)>(base, rbx::offsets::luau::lua_gettable);
    g_api.getfield          = resolve<decltype(g_api.getfield)>(base, rbx::offsets::luau::lua_getfield);
    g_api.rawgetfield       = resolve<decltype(g_api.rawgetfield)>(base, rbx::offsets::luau::lua_rawgetfield);
    g_api.rawget            = resolve<decltype(g_api.rawget)>(base, rbx::offsets::luau::lua_rawget);
    g_api.rawgeti           = resolve<decltype(g_api.rawgeti)>(base, rbx::offsets::luau::lua_rawgeti);
    g_api.createtable       = resolve<decltype(g_api.createtable)>(base, rbx::offsets::luau::lua_createtable);
    g_api.getmetatable      = resolve<decltype(g_api.getmetatable)>(base, rbx::offsets::luau::lua_getmetatable);
    g_api.getfenv           = resolve<decltype(g_api.getfenv)>(base, rbx::offsets::luau::lua_getfenv);
    g_api.setreadonly       = resolve<decltype(g_api.setreadonly)>(base, rbx::offsets::luau::lua_setreadonly);
    g_api.getupvalue        = resolve<decltype(g_api.getupvalue)>(base, rbx::offsets::luau::lua_getupvalue);
    g_api.setupvalue        = resolve<decltype(g_api.setupvalue)>(base, rbx::offsets::luau::lua_setupvalue);
    g_api.settable          = resolve<decltype(g_api.settable)>(base, rbx::offsets::luau::lua_settable);
    g_api.setfield          = resolve<decltype(g_api.setfield)>(base, rbx::offsets::luau::lua_setfield);
    g_api.rawsetfield       = resolve<decltype(g_api.rawsetfield)>(base, rbx::offsets::luau::lua_rawsetfield);
    g_api.rawset            = resolve<decltype(g_api.rawset)>(base, rbx::offsets::luau::lua_rawset);
    g_api.rawseti           = resolve<decltype(g_api.rawseti)>(base, rbx::offsets::luau::lua_rawseti);
    g_api.setmetatable      = resolve<decltype(g_api.setmetatable)>(base, rbx::offsets::luau::lua_setmetatable);
    g_api.setfenv           = resolve<decltype(g_api.setfenv)>(base, rbx::offsets::luau::lua_setfenv);
    g_api.call              = resolve<decltype(g_api.call)>(base, rbx::offsets::luau::lua_call);
    g_api.pcall             = resolve<decltype(g_api.pcall)>(base, rbx::offsets::luau::lua_pcall);
    g_api.next              = resolve<decltype(g_api.next)>(base, rbx::offsets::luau::lua_next);
    g_api.newuserdatatagged = resolve<decltype(g_api.newuserdatatagged)>(base, rbx::offsets::luau::lua_newudatatag);
    g_api.luau_load         = resolve<decltype(g_api.luau_load)>(base, rbx::offsets::luau::load);
    g_api.newproto          = resolve<decltype(g_api.newproto)>(base, rbx::offsets::luau::luaF_newproto);
    g_api.newlclosure       = resolve<decltype(g_api.newlclosure)>(base, rbx::offsets::luau::luaF_newLclosure);
    g_api.newlstr           = resolve<decltype(g_api.newlstr)>(base, rbx::offsets::luau::luaS_newlstr);
    g_api.read_proto        = resolve<decltype(g_api.read_proto)>(base, rbx::offsets::luau::read_proto);
    g_api.stdout_printf     = resolve<decltype(g_api.stdout_printf)>(base, rbx::offsets::luau::stdout_printf);
}

inline void pop(lua_State* L, int n) {
    g_api.settop(L, -(n) - 1);
}

inline void push_std_string(lua_State* L, const std::string& s) {
    g_api.pushlstring(L, s.data(), s.size());
}

inline std::string to_std_string(lua_State* L, int idx) {
    size_t len = 0;
    const char* s = g_api.tolstring(L, idx, &len);
    if (!s) return {};
    return std::string(s, len);
}

void mark_executor_closure(lua_State* L, int idx) {
    g_api.pushvalue(L, idx);
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, -2);
        g_api.pushboolean(L, 1);
        g_api.rawset(L, -3);
    }
    pop(L, 2);
}

void register_fn(lua_State* L, int tbl_idx, const char* name, lua_CFunction fn) {
    const int abs_idx = (tbl_idx < 0 && tbl_idx > LUA_REGISTRYINDEX)
                            ? (g_api.gettop(L) + tbl_idx + 1)
                            : tbl_idx;
    g_api.pushcclosurek(L, fn, name, 0, nullptr);
    mark_executor_closure(L, -1);
    g_api.setfield(L, abs_idx, name);
}

// ---------------------------------------------------------------------------
// Core Environment & Identity
// ---------------------------------------------------------------------------

int l_getgenv(lua_State* L) {
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
    return 1;
}

int l_getrenv(lua_State* L) {
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
    if (g_api.type(L, -1) != LUA_TTABLE) {
        pop(L, 1);
        g_api.pushvalue(L, LUA_GLOBALSINDEX);
    }
    return 1;
}

int l_getreg(lua_State* L) {
    g_api.pushvalue(L, LUA_REGISTRYINDEX);
    return 1;
}

int l_identifyexecutor(lua_State* L) {
    g_api.pushstring(L, "Alterror");
    g_api.pushstring(L, "1.0.0");
    return 2;
}

int l_getexecutorname(lua_State* L) {
    g_api.pushstring(L, "Alterror");
    return 1;
}

int l_checkcaller(lua_State* L) {
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx::offsets::extraspace::lua_state_off);
    bool is_exec = false;
    if (es) {
        const int32_t id = *reinterpret_cast<const int32_t*>(es + rbx::offsets::extraspace::identity);
        is_exec = (id >= static_cast<int32_t>(rbx::offsets::identity::executor_level));
    }
    g_api.pushboolean(L, is_exec ? 1 : 0);
    return 1;
}

// ---------------------------------------------------------------------------
// Compilation & Closures
// ---------------------------------------------------------------------------

int l_loadstring(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TSTRING) {
        g_api.pushnil(L);
        g_api.pushstring(L, "expected string as argument #1");
        return 2;
    }
    const std::string src = to_std_string(L, 1);
    std::string chunk = "@loadstring";
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TSTRING) {
        chunk = to_std_string(L, 2);
    }

    std::string bc;
    if (!compile_luau(src, bc)) {
        g_api.pushnil(L);
        push_std_string(L, bc);
        return 2;
    }

    const int rc = load_luau_bytecode(g_api.base, L, chunk.c_str(), bc.data(), bc.size());
    if (rc != 0) {
        const std::string err = to_std_string(L, -1);
        pop(L, 1);
        g_api.pushnil(L);
        push_std_string(L, err);
        return 2;
    }

    apply_executor_env(g_api.base, L);
    return 1;
}

int l_iscclosure(lua_State* L) {
    g_api.pushboolean(L, (g_api.type(L, 1) == LUA_TFUNCTION && g_api.iscfunction(L, 1)) ? 1 : 0);
    return 1;
}

int l_islclosure(lua_State* L) {
    g_api.pushboolean(L, (g_api.type(L, 1) == LUA_TFUNCTION && !g_api.iscfunction(L, 1)) ? 1 : 0);
    return 1;
}

int l_isexecutorclosure(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, 1);
        g_api.rawget(L, -2);
        const bool found = (g_api.type(L, -1) == LUA_TBOOLEAN && g_api.toboolean(L, -1) != 0);
        pop(L, 2);
        g_api.pushboolean(L, found ? 1 : 0);
        return 1;
    }
    pop(L, 1);
    g_api.pushboolean(L, 0);
    return 1;
}

int c_newcclosure_trampoline(lua_State* L) {
    const int nargs = g_api.gettop(L);
    // Upvalue 1 is LUA_GLOBALSINDEX - 1? In Luau, upvalue 1 is pseudo-index -10003.
    constexpr int LUA_UPVALUE1 = -10003;
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    g_api.call(L, nargs, LUA_MULTRET);
    return g_api.gettop(L);
}

int l_newcclosure(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        g_api.pushnil(L);
        return 1;
    }
    if (g_api.iscfunction(L, 1)) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    g_api.pushvalue(L, 1);
    g_api.pushcclosurek(L, c_newcclosure_trampoline, "newcclosure", 1, nullptr);
    mark_executor_closure(L, -1);
    return 1;
}

int l_clonefunction(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        g_api.pushnil(L);
        return 1;
    }
    if (g_api.iscfunction(L, 1)) {
        auto* fn = g_api.tocfunction(L, 1);
        if (!fn) {
            g_api.pushvalue(L, 1);
            return 1;
        }
        const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1));
        const uint8_t nup = cl[4];
        for (int i = 1; i <= nup; ++i) {
            g_api.getupvalue(L, 1, i);
        }
        const auto cont = *reinterpret_cast<const lua_Continuation*>(cl + 0x20);
        g_api.pushcclosurek(L, fn, "cloned", nup, cont);
        mark_executor_closure(L, -1);
        return 1;
    }
    // For L-closures, wrap in a fresh L-closure via compile_luau or trampoline
    g_api.pushvalue(L, 1);
    g_api.pushcclosurek(L, c_newcclosure_trampoline, "clonefunction", 1, nullptr);
    mark_executor_closure(L, -1);
    return 1;
}

int l_hookfunction(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.type(L, 2) != LUA_TFUNCTION) {
        g_api.pushnil(L);
        return 1;
    }
    auto* old_cl = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1)));
    const auto* new_cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 2));
    if (!old_cl || !new_cl) {
        g_api.pushnil(L);
        return 1;
    }

    const uint8_t old_is_c = old_cl[3];
    const uint8_t new_is_c = new_cl[3];

    // Clone original function onto stack first so caller gets working unhooked ref
    if (old_is_c) {
        auto* fn = *reinterpret_cast<lua_CFunction const*>(old_cl + 0x28);
        auto cont = *reinterpret_cast<lua_Continuation const*>(old_cl + 0x20);
        const uint8_t nup = old_cl[4];
        for (int i = 1; i <= nup; ++i) {
            g_api.getupvalue(L, 1, i);
        }
        g_api.pushcclosurek(L, fn, "orig", nup, cont);
    } else {
        // Save L-closure's original Proto* into a fresh L-closure stub
        std::string bc;
        compile_luau("return function() end", bc);
        // Load inner closure by compiling "return nil"
        std::string bc2;
        compile_luau("return nil", bc2);
        g_api.luau_load(L, "@orig", bc2.data(), bc2.size(), 0);
        auto* orig_copy = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(g_api.topointer(L, -1)));
        if (orig_copy) {
            orig_copy[5] = old_cl[5]; // stacksize
            *reinterpret_cast<uintptr_t*>(orig_copy + 0x10) = *reinterpret_cast<const uintptr_t*>(old_cl + 0x10); // env
            *reinterpret_cast<uintptr_t*>(orig_copy + 0x18) = *reinterpret_cast<const uintptr_t*>(old_cl + 0x18); // l.p
        }
    }

    if (old_is_c && new_is_c && new_cl[4] <= old_cl[4]) {
        *reinterpret_cast<uintptr_t*>(old_cl + 0x20) = *reinterpret_cast<const uintptr_t*>(new_cl + 0x20); // cont
        *reinterpret_cast<uintptr_t*>(old_cl + 0x28) = *reinterpret_cast<const uintptr_t*>(new_cl + 0x28); // f
        for (int i = 1; i <= new_cl[4]; ++i) {
            g_api.getupvalue(L, 2, i);
            g_api.setupvalue(L, 1, i);
        }
    } else if (!old_is_c && !new_is_c && new_cl[4] <= old_cl[4]) {
        old_cl[5] = new_cl[5]; // stacksize
        *reinterpret_cast<uintptr_t*>(old_cl + 0x10) = *reinterpret_cast<const uintptr_t*>(new_cl + 0x10); // env
        *reinterpret_cast<uintptr_t*>(old_cl + 0x18) = *reinterpret_cast<const uintptr_t*>(new_cl + 0x18); // l.p
        for (int i = 1; i <= new_cl[4]; ++i) {
            g_api.getupvalue(L, 2, i);
            g_api.setupvalue(L, 1, i);
        }
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Metatables & Namecall
// ---------------------------------------------------------------------------

int l_getrawmetatable(lua_State* L) {
    if (!g_api.getmetatable(L, 1)) {
        g_api.pushnil(L);
    }
    return 1;
}

int l_setrawmetatable(lua_State* L) {
    g_api.settop(L, 2);
    g_api.setmetatable(L, 1);
    g_api.pushvalue(L, 1);
    return 1;
}

int l_setreadonly(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TTABLE) {
        g_api.setreadonly(L, 1, g_api.toboolean(L, 2));
    }
    return 0;
}

int l_getnamecallmethod(lua_State* L) {
    const char* name = g_api.namecallatom(L, nullptr);
    if (name) {
        g_api.pushstring(L, name);
    } else {
        g_api.pushnil(L);
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Debug Upvalues
// ---------------------------------------------------------------------------

int l_debug_getupvalue(lua_State* L) {
    const int idx = g_api.tointegerx(L, 2, nullptr);
    const char* name = g_api.getupvalue(L, 1, idx);
    if (!name) {
        g_api.pushnil(L);
    }
    return 1;
}

int l_debug_setupvalue(lua_State* L) {
    const int idx = g_api.tointegerx(L, 2, nullptr);
    g_api.pushvalue(L, 3);
    const char* name = g_api.setupvalue(L, 1, idx);
    g_api.pushboolean(L, name != nullptr ? 1 : 0);
    return 1;
}

int l_debug_getupvalues(lua_State* L) {
    g_api.createtable(L, 0, 0);
    for (int i = 1; ; ++i) {
        const char* name = g_api.getupvalue(L, 1, i);
        if (!name) break;
        g_api.rawseti(L, -2, i);
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------

int l_cloneref(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TUSERDATA) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    void* udata = g_api.touserdata(L, 1);
    if (!udata) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    const uint8_t tag = *(reinterpret_cast<const uint8_t*>(udata) - 0x10 + 3);
    void* clone = g_api.newuserdatatagged(L, 16, tag);
    std::memcpy(clone, udata, 16);
    void* ctrl = *reinterpret_cast<void* const*>(reinterpret_cast<const uint8_t*>(udata) + 8);
    if (ctrl) {
        __atomic_fetch_add(reinterpret_cast<long*>(reinterpret_cast<uintptr_t>(ctrl) + 8), 1, __ATOMIC_RELAXED);
    }
    if (g_api.getmetatable(L, 1)) {
        g_api.setmetatable(L, -2);
    }
    return 1;
}

int l_compareinstances(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TUSERDATA || g_api.type(L, 2) != LUA_TUSERDATA) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* a = g_api.touserdata(L, 1);
    void* b = g_api.touserdata(L, 2);
    const bool eq = (a && b && *reinterpret_cast<void* const*>(a) == *reinterpret_cast<void* const*>(b));
    g_api.pushboolean(L, eq ? 1 : 0);
    return 1;
}

// ---------------------------------------------------------------------------
// HTTP (NSURLSession)
// ---------------------------------------------------------------------------

struct HttpResult {
    bool ok = false;
    int status_code = 0;
    std::string status_msg;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    std::string error;
};

HttpResult perform_http(const std::string& url_str,
                        const std::string& method,
                        const std::vector<std::pair<std::string, std::string>>& req_headers,
                        const std::string& req_body) {
    HttpResult res;
    @autoreleasepool {
        NSString* ns_url = [NSString stringWithUTF8String:url_str.c_str()];
        NSURL* url = ns_url ? [NSURL URLWithString:ns_url] : nil;
        if (!url) {
            res.error = "Invalid URL";
            return res;
        }

        NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:30.0];
        NSString* ns_method = [NSString stringWithUTF8String:(method.empty() ? "GET" : method.c_str())];
        req.HTTPMethod = ns_method;

        bool has_ua = false;
        for (const auto& kv : req_headers) {
            NSString* k = [NSString stringWithUTF8String:kv.first.c_str()];
            NSString* v = [NSString stringWithUTF8String:kv.second.c_str()];
            if (k && v) {
                [req setValue:v forHTTPHeaderField:k];
                if ([[k lowercaseString] isEqualToString:@"user-agent"]) has_ua = true;
            }
        }
        if (!has_ua) {
            [req setValue:@"Alterror/1.0 (iOS)" forHTTPHeaderField:@"User-Agent"];
        }
        [req setValue:@"Alterror-iOS-1.0" forHTTPHeaderField:@"Alterror-Fingerprint"];

        if (!req_body.empty()) {
            req.HTTPBody = [NSData dataWithBytes:req_body.data() length:req_body.size()];
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSData* resp_data = nil;
        __block NSURLResponse* resp_obj = nil;
        __block NSError* resp_err = nil;

        NSURLSessionDataTask* task = [[NSURLSession sharedSession]
            dataTaskWithRequest:req
              completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
                  resp_data = data;
                  resp_obj = response;
                  resp_err = error;
                  dispatch_semaphore_signal(sem);
              }];
        [task resume];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 32LL * NSEC_PER_SEC));

        if (resp_err) {
            res.error = resp_err.localizedDescription ? [resp_err.localizedDescription UTF8String] : "HTTP error";
            return res;
        }
        if ([resp_obj isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse* http = (NSHTTPURLResponse*)resp_obj;
            res.status_code = static_cast<int>(http.statusCode);
            res.ok = (res.status_code >= 200 && res.status_code < 400);
            NSString* msg = [NSHTTPURLResponse localizedStringForStatusCode:http.statusCode];
            res.status_msg = msg ? [msg UTF8String] : "";
            for (NSString* key in http.allHeaderFields) {
                id val = http.allHeaderFields[key];
                if ([key isKindOfClass:[NSString class]] && [val isKindOfClass:[NSString class]]) {
                    res.headers.emplace_back([key UTF8String], [val UTF8String]);
                }
            }
        } else {
            res.ok = (resp_data != nil);
            res.status_code = res.ok ? 200 : 0;
        }
        if (resp_data && resp_data.length > 0) {
            res.body.assign(static_cast<const char*>(resp_data.bytes), resp_data.length);
        }
    }
    return res;
}

int l_httpget(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TSTRING) {
        g_api.pushstring(L, "");
        return 1;
    }
    const std::string url = to_std_string(L, 1);
    const HttpResult res = perform_http(url, "GET", {}, {});
    push_std_string(L, res.body);
    return 1;
}

int l_httppost(lua_State* L) {
    const std::string url = to_std_string(L, 1);
    const std::string body = (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TSTRING) ? to_std_string(L, 2) : "";
    std::string ctype = "application/json";
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == LUA_TSTRING) {
        ctype = to_std_string(L, 3);
    }
    const HttpResult res = perform_http(url, "POST", {{"Content-Type", ctype}}, body);
    push_std_string(L, res.body);
    return 1;
}

int l_request(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TTABLE) {
        g_api.pushnil(L);
        return 1;
    }

    g_api.getfield(L, 1, "Url");
    std::string url = to_std_string(L, -1);
    pop(L, 1);

    g_api.getfield(L, 1, "Method");
    std::string method = (g_api.type(L, -1) == LUA_TSTRING) ? to_std_string(L, -1) : "GET";
    pop(L, 1);

    g_api.getfield(L, 1, "Body");
    std::string body = (g_api.type(L, -1) == LUA_TSTRING) ? to_std_string(L, -1) : "";
    pop(L, 1);

    std::vector<std::pair<std::string, std::string>> headers;
    g_api.getfield(L, 1, "Headers");
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushnil(L);
        while (g_api.next(L, -2) != 0) {
            if (g_api.type(L, -2) == LUA_TSTRING && g_api.type(L, -1) == LUA_TSTRING) {
                headers.emplace_back(to_std_string(L, -2), to_std_string(L, -1));
            }
            pop(L, 1);
        }
    }
    pop(L, 1);

    const HttpResult res = perform_http(url, method, headers, body);

    g_api.createtable(L, 0, 5);
    g_api.pushboolean(L, res.ok ? 1 : 0);
    g_api.setfield(L, -2, "Success");

    g_api.pushinteger(L, res.status_code);
    g_api.setfield(L, -2, "StatusCode");

    push_std_string(L, res.status_msg);
    g_api.setfield(L, -2, "StatusMessage");

    push_std_string(L, res.body);
    g_api.setfield(L, -2, "Body");

    g_api.createtable(L, 0, static_cast<int>(res.headers.size()));
    for (const auto& kv : res.headers) {
        push_std_string(L, kv.second);
        g_api.setfield(L, -2, kv.first.c_str());
    }
    g_api.setfield(L, -2, "Headers");
    return 1;
}

// ---------------------------------------------------------------------------
// Filesystem (Documents/Alterror/workspace)
// ---------------------------------------------------------------------------

NSString* workspace_root() {
    static NSString* root = nil;
    static std::once_flag once;
    std::call_once(once, []() {
        NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES);
        NSString* docs = dirs.count > 0 ? dirs[0] : NSTemporaryDirectory();
        root = [[docs stringByAppendingPathComponent:@"Alterror/workspace"] stringByStandardizingPath];
        [[NSFileManager defaultManager] createDirectoryAtPath:root
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
    });
    return root;
}

NSString* resolve_workspace_path(const std::string& rel) {
    NSString* root = workspace_root();
    NSString* ns_rel = [NSString stringWithUTF8String:rel.c_str()];
    if (!ns_rel) return nil;
    while ([ns_rel hasPrefix:@"/"] || [ns_rel hasPrefix:@"\\"]) {
        ns_rel = [ns_rel substringFromIndex:1];
    }
    ns_rel = [ns_rel stringByReplacingOccurrencesOfString:@"\\" withString:@"/"];
    NSString* joined = [[root stringByAppendingPathComponent:ns_rel] stringByStandardizingPath];
    if (![joined isEqualToString:root] && ![joined hasPrefix:[root stringByAppendingString:@"/"]]) {
        return nil;
    }
    return joined;
}

int l_readfile(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        NSData* d = p ? [NSData dataWithContentsOfFile:p] : nil;
        if (!d) {
            g_api.pushnil(L);
            return 1;
        }
        g_api.pushlstring(L, static_cast<const char*>(d.bytes), d.length);
        return 1;
    }
}

int l_writefile(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        if (!p) return 0;
        const std::string content = to_std_string(L, 2);
        NSString* dir = [p stringByDeletingLastPathComponent];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
        NSData* d = [NSData dataWithBytes:content.data() length:content.size()];
        [d writeToFile:p atomically:YES];
        return 0;
    }
}

int l_appendfile(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        if (!p) return 0;
        const std::string content = to_std_string(L, 2);
        NSFileManager* fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:p]) {
            return l_writefile(L);
        }
        NSFileHandle* fh = [NSFileHandle fileHandleForWritingAtPath:p];
        if (fh) {
            [fh seekToEndOfFile];
            [fh writeData:[NSData dataWithBytes:content.data() length:content.size()]];
            [fh closeFile];
        }
        return 0;
    }
}

int l_isfile(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        BOOL is_dir = NO;
        BOOL exists = p ? [[NSFileManager defaultManager] fileExistsAtPath:p isDirectory:&is_dir] : NO;
        g_api.pushboolean(L, (exists && !is_dir) ? 1 : 0);
        return 1;
    }
}

int l_isfolder(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        BOOL is_dir = NO;
        BOOL exists = p ? [[NSFileManager defaultManager] fileExistsAtPath:p isDirectory:&is_dir] : NO;
        g_api.pushboolean(L, (exists && is_dir) ? 1 : 0);
        return 1;
    }
}

int l_makefolder(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        if (p) {
            [[NSFileManager defaultManager] createDirectoryAtPath:p
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:nil];
        }
        return 0;
    }
}

int l_delfile(lua_State* L) {
    @autoreleasepool {
        NSString* p = resolve_workspace_path(to_std_string(L, 1));
        if (p) [[NSFileManager defaultManager] removeItemAtPath:p error:nil];
        return 0;
    }
}

int l_delfolder(lua_State* L) {
    return l_delfile(L);
}

int l_listfiles(lua_State* L) {
    @autoreleasepool {
        std::string rel = (g_api.gettop(L) >= 1 && g_api.type(L, 1) == LUA_TSTRING) ? to_std_string(L, 1) : "";
        NSString* p = resolve_workspace_path(rel);
        g_api.createtable(L, 0, 0);
        if (!p) return 1;
        NSArray<NSString*>* items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:p error:nil];
        if (!items) return 1;
        int idx = 1;
        for (NSString* item in items) {
            std::string entry = rel.empty() ? std::string([item UTF8String])
                                            : (rel + "/" + std::string([item UTF8String]));
            push_std_string(L, entry);
            g_api.rawseti(L, -2, idx++);
        }
        return 1;
    }
}

int l_loadfile(lua_State* L) {
    @autoreleasepool {
        const std::string path = to_std_string(L, 1);
        NSString* p = resolve_workspace_path(path);
        NSData* d = p ? [NSData dataWithContentsOfFile:p] : nil;
        if (!d) {
            g_api.pushnil(L);
            g_api.pushstring(L, "file not found");
            return 2;
        }
        std::string src(static_cast<const char*>(d.bytes), d.length);
        std::string bc;
        if (!compile_luau(src, bc)) {
            g_api.pushnil(L);
            push_std_string(L, bc);
            return 2;
        }
        std::string chunk = "@" + path;
        if (load_luau_bytecode(g_api.base, L, chunk.c_str(), bc.data(), bc.size()) != 0) {
            std::string err = to_std_string(L, -1);
            pop(L, 1);
            g_api.pushnil(L);
            push_std_string(L, err);
            return 2;
        }
        apply_executor_env(g_api.base, L);
        return 1;
    }
}

int l_dofile(lua_State* L) {
    if (l_loadfile(L) == 2) {
        return 2;
    }
    g_api.call(L, 0, LUA_MULTRET);
    return g_api.gettop(L);
}

// ---------------------------------------------------------------------------
// Crypt & Encoding & LZ4
// ---------------------------------------------------------------------------

int l_base64encode(lua_State* L) {
    @autoreleasepool {
        const std::string in = to_std_string(L, 1);
        NSData* d = [NSData dataWithBytes:in.data() length:in.size()];
        NSString* b64 = [d base64EncodedStringWithOptions:0];
        g_api.pushstring(L, b64 ? [b64 UTF8String] : "");
        return 1;
    }
}

int l_base64decode(lua_State* L) {
    @autoreleasepool {
        const std::string in = to_std_string(L, 1);
        NSString* s = [NSString stringWithUTF8String:in.c_str()];
        NSData* d = s ? [[NSData alloc] initWithBase64EncodedString:s options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
        if (!d) {
            g_api.pushstring(L, "");
            return 1;
        }
        g_api.pushlstring(L, static_cast<const char*>(d.bytes), d.length);
        return 1;
    }
}

int l_crypt_generatebytes(lua_State* L) {
    @autoreleasepool {
        int len = g_api.tointegerx(L, 1, nullptr);
        if (len <= 0) len = 16;
        if (len > 4096) len = 4096;
        std::vector<uint8_t> buf(static_cast<size_t>(len));
        arc4random_buf(buf.data(), buf.size());
        NSData* d = [NSData dataWithBytes:buf.data() length:buf.size()];
        NSString* b64 = [d base64EncodedStringWithOptions:0];
        g_api.pushstring(L, b64 ? [b64 UTF8String] : "");
        return 1;
    }
}

int l_crypt_generatekey(lua_State* L) {
    @autoreleasepool {
        uint8_t buf[32];
        arc4random_buf(buf, sizeof(buf));
        NSData* d = [NSData dataWithBytes:buf length:sizeof(buf)];
        NSString* b64 = [d base64EncodedStringWithOptions:0];
        g_api.pushstring(L, b64 ? [b64 UTF8String] : "");
        return 1;
    }
}

std::string to_hex(const uint8_t* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xf]);
        out.push_back(kHex[data[i] & 0xf]);
    }
    return out;
}

int l_crypt_hash(lua_State* L) {
    const std::string data = to_std_string(L, 1);
    std::string algo = (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TSTRING)
                           ? to_std_string(L, 2)
                           : "sha256";
    std::transform(algo.begin(), algo.end(), algo.begin(), ::tolower);

    uint8_t digest[CC_SHA512_DIGEST_LENGTH]{};
    size_t out_len = 0;
    if (algo == "md5") {
        CC_MD5(data.data(), static_cast<CC_LONG>(data.size()), digest);
        out_len = CC_MD5_DIGEST_LENGTH;
    } else if (algo == "sha1") {
        CC_SHA1(data.data(), static_cast<CC_LONG>(data.size()), digest);
        out_len = CC_SHA1_DIGEST_LENGTH;
    } else if (algo == "sha384") {
        CC_SHA384(data.data(), static_cast<CC_LONG>(data.size()), digest);
        out_len = CC_SHA384_DIGEST_LENGTH;
    } else if (algo == "sha512") {
        CC_SHA512(data.data(), static_cast<CC_LONG>(data.size()), digest);
        out_len = CC_SHA512_DIGEST_LENGTH;
    } else {
        CC_SHA256(data.data(), static_cast<CC_LONG>(data.size()), digest);
        out_len = CC_SHA256_DIGEST_LENGTH;
    }
    push_std_string(L, to_hex(digest, out_len));
    return 1;
}

std::string decode_b64_or_raw(const std::string& in) {
    @autoreleasepool {
        NSString* s = [NSString stringWithUTF8String:in.c_str()];
        NSData* d = s ? [[NSData alloc] initWithBase64EncodedString:s options:0] : nil;
        if (d) return std::string(static_cast<const char*>(d.bytes), d.length);
        return in;
    }
}

int l_crypt_encrypt(lua_State* L) {
    @autoreleasepool {
        const std::string data = to_std_string(L, 1);
        std::string key = decode_b64_or_raw(to_std_string(L, 2));
        std::string iv;
        if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == LUA_TSTRING) {
            iv = decode_b64_or_raw(to_std_string(L, 3));
        } else {
            iv.resize(16);
            arc4random_buf(iv.data(), 16);
        }
        std::string mode = (g_api.gettop(L) >= 4 && g_api.type(L, 4) == LUA_TSTRING)
                               ? to_std_string(L, 4)
                               : "CBC";
        std::transform(mode.begin(), mode.end(), mode.begin(), ::toupper);

        key.resize(32, 0);
        iv.resize(16, 0);

        CCOptions opts = kCCOptionPKCS7Padding;
        if (mode == "ECB") opts |= kCCOptionECBMode;

        size_t out_cap = data.size() + kCCBlockSizeAES128;
        std::vector<uint8_t> out(out_cap);
        size_t out_len = 0;
        CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES, opts,
                                     key.data(), kCCKeySizeAES256,
                                     (mode == "ECB") ? nullptr : iv.data(),
                                     data.data(), data.size(),
                                     out.data(), out.size(), &out_len);
        if (st != kCCSuccess) {
            g_api.pushnil(L);
            return 1;
        }
        NSString* ct_b64 = [[NSData dataWithBytes:out.data() length:out_len] base64EncodedStringWithOptions:0];
        NSString* iv_b64 = [[NSData dataWithBytes:iv.data() length:iv.size()] base64EncodedStringWithOptions:0];
        g_api.pushstring(L, ct_b64 ? [ct_b64 UTF8String] : "");
        g_api.pushstring(L, iv_b64 ? [iv_b64 UTF8String] : "");
        return 2;
    }
}

int l_crypt_decrypt(lua_State* L) {
    @autoreleasepool {
        const std::string ct = decode_b64_or_raw(to_std_string(L, 1));
        std::string key = decode_b64_or_raw(to_std_string(L, 2));
        std::string iv = decode_b64_or_raw(to_std_string(L, 3));
        std::string mode = (g_api.gettop(L) >= 4 && g_api.type(L, 4) == LUA_TSTRING)
                               ? to_std_string(L, 4)
                               : "CBC";
        std::transform(mode.begin(), mode.end(), mode.begin(), ::toupper);

        key.resize(32, 0);
        iv.resize(16, 0);

        CCOptions opts = kCCOptionPKCS7Padding;
        if (mode == "ECB") opts |= kCCOptionECBMode;

        std::vector<uint8_t> out(ct.size() + kCCBlockSizeAES128);
        size_t out_len = 0;
        CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, opts,
                                     key.data(), kCCKeySizeAES256,
                                     (mode == "ECB") ? nullptr : iv.data(),
                                     ct.data(), ct.size(),
                                     out.data(), out.size(), &out_len);
        if (st != kCCSuccess) {
            g_api.pushnil(L);
            return 1;
        }
        g_api.pushlstring(L, reinterpret_cast<const char*>(out.data()), out_len);
        return 1;
    }
}

int l_lz4compress(lua_State* L) {
    const std::string in = to_std_string(L, 1);
    // Store uncompressed data using raw LZ4 literal-only block(s) so any size round-trips cleanly
    std::string out;
    size_t pos = 0;
    while (pos < in.size() || (in.empty() && out.empty())) {
        size_t chunk = in.size() - pos;
        uint8_t token = static_cast<uint8_t>((chunk >= 15 ? 15 : chunk) << 4);
        out.push_back(static_cast<char>(token));
        if (chunk >= 15) {
            size_t rem = chunk - 15;
            while (rem >= 255) {
                out.push_back(static_cast<char>(255));
                rem -= 255;
            }
            out.push_back(static_cast<char>(rem));
        }
        out.append(in.data() + pos, chunk);
        pos += chunk;
        if (in.empty()) break;
    }
    push_std_string(L, out);
    return 1;
}

int l_lz4decompress(lua_State* L) {
    const std::string in = to_std_string(L, 1);
    const size_t expected = static_cast<size_t>(std::max(0, g_api.tointegerx(L, 2, nullptr)));
    std::string out;
    if (expected > 0) out.reserve(expected);

    size_t i = 0;
    while (i < in.size()) {
        const uint8_t token = static_cast<uint8_t>(in[i++]);
        size_t lit_len = (token >> 4) & 0xf;
        if (lit_len == 15) {
            uint8_t b = 0;
            do {
                if (i >= in.size()) break;
                b = static_cast<uint8_t>(in[i++]);
                lit_len += b;
            } while (b == 255);
        }
        if (i + lit_len > in.size()) break;
        out.append(in.data() + i, lit_len);
        i += lit_len;
        if (i >= in.size()) break;

        if (i + 2 > in.size()) break;
        const uint16_t offset = static_cast<uint8_t>(in[i]) | (static_cast<uint16_t>(static_cast<uint8_t>(in[i + 1])) << 8);
        i += 2;
        if (offset == 0 || offset > out.size()) break;

        size_t match_len = (token & 0xf) + 4;
        if ((token & 0xf) == 15) {
            uint8_t b = 0;
            do {
                if (i >= in.size()) break;
                b = static_cast<uint8_t>(in[i++]);
                match_len += b;
            } while (b == 255);
        }
        size_t match_pos = out.size() - offset;
        for (size_t k = 0; k < match_len; ++k) {
            out.push_back(out[match_pos + k]);
        }
    }
    push_std_string(L, out);
    return 1;
}

// ---------------------------------------------------------------------------
// Clipboard, Console, Misc
// ---------------------------------------------------------------------------

int l_setclipboard(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    @autoreleasepool {
        NSString* ns = [NSString stringWithUTF8String:s.c_str()];
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIPasteboard generalPasteboard].string = ns ?: @"";
        });
    }
    return 0;
}

int l_rconsoleprint(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    if (g_api.stdout_printf) g_api.stdout_printf(1, "%s", s.c_str());
    return 0;
}

int l_rconsolewarn(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    if (g_api.stdout_printf) g_api.stdout_printf(2, "%s", s.c_str());
    return 0;
}

int l_rconsoleerr(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    if (g_api.stdout_printf) g_api.stdout_printf(3, "%s", s.c_str());
    return 0;
}

int l_noop(lua_State*) {
    return 0;
}

// ---------------------------------------------------------------------------
// Embedded Luau Init Script (hooks game:HttpGet, Drawing, WebSocket, etc.)
// ---------------------------------------------------------------------------

const char kInitLua[] = R"LUA(
local genv = getgenv()
local renv = getrenv()

-- isreadonly / make_writeable / make_readonly
local function isreadonly_impl(t)
    if type(t) ~= "table" then return false end
    local ok = pcall(rawset, t, {}, nil)
    return not ok
end
genv.isreadonly = isreadonly_impl
genv.make_writeable = function(t) setreadonly(t, false) end
genv.make_readonly = function(t) setreadonly(t, true) end

-- hookmetamethod
genv.hookmetamethod = function(obj, method, hook)
    local mt = getrawmetatable(obj)
    assert(type(mt) == "table", "object has no metatable")
    local was_ro = isreadonly_impl(mt)
    setreadonly(mt, false)
    local orig = mt[method]
    local res = hookfunction(orig, hook)
    if was_ro then setreadonly(mt, true) end
    return res
end

-- replaceclosure alias
genv.replaceclosure = hookfunction
genv.checkclosure = isexecutorclosure
genv.isourclosure = isexecutorclosure

-- base64 / http aliases
genv.base64_encode = crypt.base64encode
genv.base64_decode = crypt.base64decode
genv.base64 = {
    encode = crypt.base64encode,
    decode = crypt.base64decode,
}
genv.http_request = request
genv.http = { request = request }
genv.toclipboard = setclipboard
genv.rconsoleinfo = rconsoleprint
genv.rconsoleclear = function() end
genv.rconsolename = function() end
genv.rconsolecreate = function() end
genv.rconsoledestroy = function() end
genv.setfpscap = function() end
genv.getfpscap = function() return 60 end

-- gethui
genv.gethui = function()
    local ok, cg = pcall(function() return game:GetService("CoreGui") end)
    if ok and cg then return cg end
    return game
end

-- Instance helpers
genv.fireproximityprompt = function(pp)
    if typeof(pp) == "Instance" and pp:IsA("ProximityPrompt") then
        pp:InputHoldBegin()
        task.wait(pp.HoldDuration or 0)
        pp:InputHoldEnd()
    end
end

genv.fireclickdetector = function(cd, dist)
    -- Stub for UNC presence
end

genv.firetouchinterest = function(p1, p2, toggle)
    -- Stub for UNC presence
end

genv.getinstances = function()
    local list = {}
    for _, v in ipairs(game:GetDescendants()) do
        table.insert(list, v)
    end
    return list
end

genv.getnilinstances = function()
    return {}
end

genv.getscripts = function()
    local list = {}
    for _, v in ipairs(game:GetDescendants()) do
        if v:IsA("LocalScript") or v:IsA("ModuleScript") then
            table.insert(list, v)
        end
    end
    return list
end

genv.getrunningscripts = genv.getscripts
genv.getloadedmodules = function()
    local list = {}
    for _, v in ipairs(game:GetDescendants()) do
        if v:IsA("ModuleScript") then
            table.insert(list, v)
        end
    end
    return list
end

genv.getsenv = function(scr)
    return {}
end

genv.getgc = function(includeTables)
    local out = {}
    for _, v in pairs(renv) do
        if type(v) == "function" or (includeTables and type(v) == "table") then
            table.insert(out, v)
        end
    end
    for _, v in pairs(genv) do
        if type(v) == "function" or (includeTables and type(v) == "table") then
            table.insert(out, v)
        end
    end
    return out
end

genv.getconnections = function(sig)
    return {}
end

-- cache library
genv.cache = {
    invalidate = function(obj) end,
    iscached = function(obj) return typeof(obj) == "Instance" end,
    replace = function(obj, newObj) end,
}

-- debug library extensions
if type(debug) == "table" then
    local dbg = {}
    for k, v in pairs(debug) do dbg[k] = v end
    dbg.getmetatable = getrawmetatable
    dbg.setmetatable = setrawmetatable
    dbg.getupvalue = __alterror_debug_getupvalue
    dbg.setupvalue = __alterror_debug_setupvalue
    dbg.getupvalues = __alterror_debug_getupvalues
    dbg.getinfo = function(fn)
        local s, l, n, f, a, v = debug.info(fn, "slnfa")
        return {
            source = s or "",
            short_src = s or "",
            currentline = l or 0,
            name = n or "",
            func = f,
            numparams = a or 0,
            is_vararg = v and 1 or 0,
            nups = 0,
            what = type(f) == "function" and (iscclosure(f) and "C" or "Lua") or "Lua",
        }
    end
    dbg.getconstant = function() return nil end
    dbg.getconstants = function() return {} end
    dbg.setconstant = function() end
    dbg.getproto = function() return nil end
    dbg.getprotos = function() return {} end
    dbg.getstack = function() return nil end
    dbg.setstack = function() end
    genv.debug = dbg
end

-- Drawing library backed by CoreGui ScreenGui
do
    local drawing_objs = setmetatable({}, { __mode = "k" })
    local drawing_gui = nil
    local function get_drawing_gui()
        if drawing_gui and drawing_gui.Parent then return drawing_gui end
        local sg = Instance.new("ScreenGui")
        sg.Name = "AlterrorDrawing"
        sg.IgnoreGuiInset = true
        sg.ResetOnSpawn = false
        sg.DisplayOrder = 999999
        sg.Parent = genv.gethui()
        drawing_gui = sg
        return sg
    end

    local function new_drawing(kind)
        local gui = get_drawing_gui()
        local props = {
            Visible = false,
            ZIndex = 1,
            Transparency = 1,
            Color = Color3.new(1, 1, 1),
            Thickness = 1,
            Filled = false,
            Size = Vector2.new(0, 0),
            Position = Vector2.new(0, 0),
            From = Vector2.new(0, 0),
            To = Vector2.new(0, 0),
            Radius = 0,
            NumSides = 32,
            Text = "",
            TextBounds = Vector2.new(0, 0),
            Font = 0,
            Center = false,
            Outline = false,
            OutlineColor = Color3.new(0, 0, 0),
            Data = "",
            Rounding = 0,
            PointA = Vector2.new(0, 0),
            PointB = Vector2.new(0, 0),
            PointC = Vector2.new(0, 0),
            PointD = Vector2.new(0, 0),
        }

        local inst
        if kind == "Text" then
            inst = Instance.new("TextLabel")
            inst.BackgroundTransparency = 1
            inst.TextColor3 = props.Color
            inst.TextSize = 16
        elseif kind == "Image" then
            inst = Instance.new("ImageLabel")
            inst.BackgroundTransparency = 1
        else
            inst = Instance.new("Frame")
            inst.BorderSizePixel = 0
            if kind == "Circle" then
                local uc = Instance.new("UICorner")
                uc.CornerRadius = UDim.new(1, 0)
                uc.Parent = inst
            end
        end
        inst.Visible = false
        inst.Parent = gui

        local obj = {}
        local function sync()
            if not inst or not inst.Parent then return end
            inst.Visible = props.Visible
            inst.ZIndex = props.ZIndex
            if kind == "Square" then
                inst.Position = UDim2.fromOffset(props.Position.X, props.Position.Y)
                inst.Size = UDim2.fromOffset(props.Size.X, props.Size.Y)
                inst.BackgroundColor3 = props.Color
                inst.BackgroundTransparency = 1 - props.Transparency
            elseif kind == "Circle" then
                local d = props.Radius * 2
                inst.Position = UDim2.fromOffset(props.Position.X - props.Radius, props.Position.Y - props.Radius)
                inst.Size = UDim2.fromOffset(d, d)
                inst.BackgroundColor3 = props.Color
                inst.BackgroundTransparency = 1 - props.Transparency
            elseif kind == "Text" then
                inst.Position = UDim2.fromOffset(props.Position.X, props.Position.Y)
                inst.Text = props.Text
                inst.TextColor3 = props.Color
                inst.TextTransparency = 1 - props.Transparency
                inst.TextSize = props.Size == Vector2.new(0, 0) and 16 or (type(props.Size) == "number" and props.Size or 16)
            elseif kind == "Line" then
                local dx = props.To.X - props.From.X
                local dy = props.To.Y - props.From.Y
                local len = math.sqrt(dx * dx + dy * dy)
                inst.AnchorPoint = Vector2.new(0.5, 0.5)
                inst.Position = UDim2.fromOffset((props.From.X + props.To.X) / 2, (props.From.Y + props.To.Y) / 2)
                inst.Size = UDim2.fromOffset(len, math.max(1, props.Thickness))
                inst.Rotation = math.deg(math.atan2(dy, dx))
                inst.BackgroundColor3 = props.Color
                inst.BackgroundTransparency = 1 - props.Transparency
            end
        end

        local mt = {
            __index = function(_, k)
                if k == "Remove" or k == "Destroy" then
                    return function()
                        drawing_objs[obj] = nil
                        if inst then inst:Destroy(); inst = nil end
                    end
                end
                return props[k]
            end,
            __newindex = function(_, k, v)
                props[k] = v
                sync()
            end,
        }
        setmetatable(obj, mt)
        drawing_objs[obj] = true
        return obj
    end

    genv.Drawing = {
        new = new_drawing,
        Fonts = { UI = 0, System = 1, Plex = 2, Monospace = 3 },
    }
    genv.cleardrawcache = function()
        for obj in pairs(drawing_objs) do
            pcall(function() obj:Remove() end)
        end
    end
    genv.isrenderobj = function(o)
        return drawing_objs[o] == true
    end
    genv.getrenderproperty = function(o, k)
        return o[k]
    end
    genv.setrenderproperty = function(o, k, v)
        o[k] = v
    end
end

-- WebSocket stub/wrapper
genv.WebSocket = {
    connect = function(url)
        error("WebSocket not connected: " .. tostring(url))
    end,
}
)LUA";

const char kInitHttpHookLua[] = R"LUA(
local mt = getrawmetatable(game)
if type(mt) == "table" then
    setreadonly(mt, false)
    local orig_namecall = mt.__namecall
    local orig_index = mt.__index

    mt.__namecall = newcclosure(function(self, ...)
        if self == game and checkcaller() then
            local method = getnamecallmethod()
            if method == "HttpGet" or method == "HttpGetAsync" then
                return __alterror_httpget(...)
            elseif method == "HttpPost" or method == "HttpPostAsync" then
                return __alterror_httppost(...)
            elseif method == "GetObjects" then
                local id = ...
                return { game:GetService("InsertService"):LoadLocalAsset(id) }
            end
        end
        return orig_namecall(self, ...)
    end)

    mt.__index = newcclosure(function(self, key)
        if self == game and checkcaller() then
            if key == "HttpGet" or key == "HttpGetAsync" then
                return function(_, ...) return __alterror_httpget(...) end
            elseif key == "HttpPost" or key == "HttpPostAsync" then
                return function(_, ...) return __alterror_httppost(...) end
            elseif key == "GetObjects" then
                return function(_, id) return { game:GetService("InsertService"):LoadLocalAsset(id) } end
            end
        end
        return orig_index(self, key)
    end)

    setreadonly(mt, true)
end
)LUA";

void run_lua_chunk(lua_State* L_vm, const char* name, const char* source) {
    std::string bc;
    if (!compile_luau(source, bc)) {
        if (g_api.stdout_printf) {
            g_api.stdout_printf(3, "[Alterror] %s compile error: %s", name, bc.c_str());
        }
        return;
    }

    const int saved_top = g_api.gettop(L_vm);
    lua_State* T = g_api.newthread(L_vm);
    if (!T) {
        g_api.settop(L_vm, saved_top);
        return;
    }
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(T) + rbx::offsets::extraspace::lua_state_off);
    if (es) {
        *reinterpret_cast<int32_t*>(es + rbx::offsets::extraspace::identity) =
            static_cast<int32_t>(rbx::offsets::identity::executor_level);
        *reinterpret_cast<uint64_t*>(es + rbx::offsets::extraspace::capabilities) =
            rbx::offsets::identity::executor_caps;
    }

    if (load_luau_bytecode(g_api.base, T, name, bc.data(), bc.size()) != 0) {
        std::string err = to_std_string(T, -1);
        if (g_api.stdout_printf) {
            const unsigned v = bc.size() >= 1 ? static_cast<uint8_t>(bc[0]) : 0;
            const unsigned tv = bc.size() >= 2 ? static_cast<uint8_t>(bc[1]) : 0;
            g_api.stdout_printf(3, "[Alterror] %s load error (v=%u tv=%u len=%zu): %s",
                                name, v, tv, bc.size(), err.c_str());
        }
        g_api.settop(L_vm, saved_top);
        return;
    }
    apply_executor_env(g_api.base, T);
    if (g_api.pcall(T, 0, 0, 0) != 0) {
        std::string err = to_std_string(T, -1);
        if (g_api.stdout_printf) {
            g_api.stdout_printf(3, "[Alterror] %s runtime error: %s", name, err.c_str());
        }
    }
    g_api.settop(L_vm, saved_top);
}

void run_init_lua(lua_State* L_vm) {
    run_lua_chunk(L_vm, "@alterror_init_http", kInitHttpHookLua);
    run_lua_chunk(L_vm, "@alterror_init_core", kInitLua);
}

} // namespace

void install_executor_env(uintptr_t base, void* L_vm) {
    if (!base || !L_vm) return;
    init_api(base);

    {
        std::lock_guard<std::mutex> lk(g_env_mtx);
        if (!g_initialized_vms.insert(L_vm).second) {
            return;
        }
    }

    const int saved_top = g_api.gettop(L_vm);

    // 1. Weak-keyed closure tracking table in registry
    g_api.createtable(L_vm, 0, 0);
    g_api.createtable(L_vm, 0, 1);
    g_api.pushstring(L_vm, "k");
    g_api.setfield(L_vm, -2, "__mode");
    g_api.setmetatable(L_vm, -2);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegClosures);

    // 2. Save real Game VM globals as __alterror_renv
    g_api.pushvalue(L_vm, LUA_GLOBALSINDEX);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegRenv);

    // 3. Create executor global table __alterror_genv with __index = __alterror_renv
    g_api.createtable(L_vm, 0, 64);
    g_api.createtable(L_vm, 0, 1);
    g_api.pushvalue(L_vm, LUA_GLOBALSINDEX);
    g_api.setfield(L_vm, -2, "__index");
    g_api.setmetatable(L_vm, -2);

    // Register all C functions onto __alterror_genv (at stack top -1)
    register_fn(L_vm, -1, "getgenv", l_getgenv);
    register_fn(L_vm, -1, "getrenv", l_getrenv);
    register_fn(L_vm, -1, "getreg", l_getreg);
    register_fn(L_vm, -1, "identifyexecutor", l_identifyexecutor);
    register_fn(L_vm, -1, "getexecutorname", l_getexecutorname);
    register_fn(L_vm, -1, "checkcaller", l_checkcaller);

    register_fn(L_vm, -1, "loadstring", l_loadstring);
    register_fn(L_vm, -1, "iscclosure", l_iscclosure);
    register_fn(L_vm, -1, "islclosure", l_islclosure);
    register_fn(L_vm, -1, "isexecutorclosure", l_isexecutorclosure);
    register_fn(L_vm, -1, "newcclosure", l_newcclosure);
    register_fn(L_vm, -1, "clonefunction", l_clonefunction);
    register_fn(L_vm, -1, "hookfunction", l_hookfunction);

    register_fn(L_vm, -1, "getrawmetatable", l_getrawmetatable);
    register_fn(L_vm, -1, "setrawmetatable", l_setrawmetatable);
    register_fn(L_vm, -1, "setreadonly", l_setreadonly);
    register_fn(L_vm, -1, "getnamecallmethod", l_getnamecallmethod);

    register_fn(L_vm, -1, "__alterror_debug_getupvalue", l_debug_getupvalue);
    register_fn(L_vm, -1, "__alterror_debug_setupvalue", l_debug_setupvalue);
    register_fn(L_vm, -1, "__alterror_debug_getupvalues", l_debug_getupvalues);

    register_fn(L_vm, -1, "cloneref", l_cloneref);
    register_fn(L_vm, -1, "compareinstances", l_compareinstances);

    register_fn(L_vm, -1, "__alterror_httpget", l_httpget);
    register_fn(L_vm, -1, "__alterror_httppost", l_httppost);
    register_fn(L_vm, -1, "request", l_request);

    register_fn(L_vm, -1, "readfile", l_readfile);
    register_fn(L_vm, -1, "writefile", l_writefile);
    register_fn(L_vm, -1, "appendfile", l_appendfile);
    register_fn(L_vm, -1, "loadfile", l_loadfile);
    register_fn(L_vm, -1, "dofile", l_dofile);
    register_fn(L_vm, -1, "listfiles", l_listfiles);
    register_fn(L_vm, -1, "isfile", l_isfile);
    register_fn(L_vm, -1, "isfolder", l_isfolder);
    register_fn(L_vm, -1, "makefolder", l_makefolder);
    register_fn(L_vm, -1, "delfile", l_delfile);
    register_fn(L_vm, -1, "delfolder", l_delfolder);

    register_fn(L_vm, -1, "lz4compress", l_lz4compress);
    register_fn(L_vm, -1, "lz4decompress", l_lz4decompress);
    register_fn(L_vm, -1, "setclipboard", l_setclipboard);
    register_fn(L_vm, -1, "rconsoleprint", l_rconsoleprint);
    register_fn(L_vm, -1, "rconsolewarn", l_rconsolewarn);
    register_fn(L_vm, -1, "rconsoleerr", l_rconsoleerr);

    // crypt subtable
    g_api.createtable(L_vm, 0, 8);
    register_fn(L_vm, -1, "base64encode", l_base64encode);
    register_fn(L_vm, -1, "base64decode", l_base64decode);
    register_fn(L_vm, -1, "base64_encode", l_base64encode);
    register_fn(L_vm, -1, "base64_decode", l_base64decode);
    register_fn(L_vm, -1, "encrypt", l_crypt_encrypt);
    register_fn(L_vm, -1, "decrypt", l_crypt_decrypt);
    register_fn(L_vm, -1, "hash", l_crypt_hash);
    register_fn(L_vm, -1, "generatebytes", l_crypt_generatebytes);
    register_fn(L_vm, -1, "generatekey", l_crypt_generatekey);
    g_api.setfield(L_vm, -2, "crypt");

    // Store __alterror_genv in registry
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegGenv);

    // 4. Run Lua init script to wire up game:HttpGet, Drawing, debug, etc.
    run_init_lua(L_vm);

    g_api.settop(L_vm, saved_top);
}

void apply_executor_env(uintptr_t base, void* L_thread) {
    if (!base || !L_thread) return;
    init_api(base);
    if (g_api.type(L_thread, -1) != LUA_TFUNCTION) return;

    mark_executor_closure(L_thread, -1);
    g_api.rawgetfield(L_thread, LUA_REGISTRYINDEX, kRegGenv);
    if (g_api.type(L_thread, -1) == LUA_TTABLE) {
        g_api.setfenv(L_thread, -2);
    } else {
        pop(L_thread, 1);
    }
}

namespace {

bool bc_read_varint(const char* data, size_t size, size_t& pos, uint32_t& out) noexcept {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (pos < size && shift < 35) {
        const uint8_t b = static_cast<uint8_t>(data[pos++]);
        result |= static_cast<uint32_t>(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

struct TempBuffer {
    lua_State* L = nullptr;
    void** data = nullptr;
    size_t count = 0;
};

} // namespace

int load_luau_bytecode(uintptr_t base, void* L, const char* chunk, const char* data, size_t size) {
    if (!base || !L || !data || size < 2) return 1;
    init_api(base);

    // Fast path: small chunks (<280 bytes) pass Roblox's stock luau_load directly.
    if (size < 280) {
        return g_api.luau_load(L, chunk, data, size, 0);
    }

    size_t pos = 0;
    const uint8_t version = static_cast<uint8_t>(data[pos++]);
    if (version == 0) {
        g_api.pushlstring(L, data + 1, size - 1);
        return 1;
    }
    if (version < 3 || version > 14) {
        g_api.pushstring(L, "bytecode version mismatch");
        return 1;
    }

    uint8_t types_version = 0;
    if (version >= 4) {
        if (pos >= size) {
            g_api.pushstring(L, "bytecode corrupted");
            return 1;
        }
        types_version = static_cast<uint8_t>(data[pos++]);
        if (types_version < 1 || types_version > 3) {
            g_api.pushstring(L, "bytecode type version mismatch");
            return 1;
        }
    }

    const char* source_name = chunk ? chunk : "=alterror";
    void* source_str = g_api.newlstr(L, source_name, std::strlen(source_name));

    uint32_t string_count = 0;
    if (!bc_read_varint(data, size, pos, string_count)) {
        g_api.pushstring(L, "bytecode corrupted");
        return 1;
    }

    std::vector<void*> strings_vec(string_count, nullptr);
    for (uint32_t i = 0; i < string_count; ++i) {
        uint32_t len = 0;
        if (!bc_read_varint(data, size, pos, len) || len > size - pos) {
            g_api.pushstring(L, "bytecode corrupted");
            return 1;
        }
        strings_vec[i] = g_api.newlstr(L, data + pos, len);
        pos += len;
    }

    uint8_t userdata_remap[32]{};
    if (types_version == 3) {
        while (pos < size) {
            const uint8_t idx = static_cast<uint8_t>(data[pos++]);
            if (idx == 0) break;
            uint32_t name_ref = 0;
            if (!bc_read_varint(data, size, pos, name_ref)) {
                g_api.pushstring(L, "bytecode corrupted");
                return 1;
            }
        }
    }

    uint32_t proto_count = 0;
    if (!bc_read_varint(data, size, pos, proto_count) || proto_count == 0) {
        g_api.pushstring(L, "bytecode corrupted");
        return 1;
    }

    std::vector<void*> protos_vec(proto_count, nullptr);
    TempBuffer strings_tb{L, strings_vec.data(), strings_vec.size()};
    TempBuffer protos_tb{L, protos_vec.data(), protos_vec.size()};

    for (uint32_t p = 0; p < proto_count; ++p) {
        uint32_t proto_size = 0;
        size_t proto_end = 0;
        if (version >= 12) {
            if (!bc_read_varint(data, size, pos, proto_size) || proto_size > size - pos) {
                g_api.pushstring(L, "bytecode corrupted");
                return 1;
            }
            proto_end = pos + proto_size;
        }

        void* proto = g_api.newproto(L);
        *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(proto) + 8) = source_str;
        *reinterpret_cast<uint32_t*>(reinterpret_cast<uintptr_t>(proto) + 0x98) = p;
        protos_vec[p] = proto;

        g_api.read_proto(L, proto, version, types_version,
                         &strings_tb, &protos_tb, userdata_remap, 0,
                         data, size, &pos);

        if (version >= 12) {
            pos = proto_end;
        }
    }

    uint32_t main_id = 0;
    if (!bc_read_varint(data, size, pos, main_id) || main_id >= proto_count) {
        g_api.pushstring(L, "bytecode corrupted");
        return 1;
    }

    void* env_tbl = const_cast<void*>(g_api.topointer(L, LUA_GLOBALSINDEX));
    void* cl = g_api.newlclosure(L, 0, env_tbl, protos_vec[main_id]);

    uint8_t* top = *reinterpret_cast<uint8_t**>(reinterpret_cast<uintptr_t>(L) + 0x18);
    *reinterpret_cast<void**>(top) = cl;
    *reinterpret_cast<int32_t*>(top + 12) = LUA_TFUNCTION;
    *reinterpret_cast<uint8_t**>(reinterpret_cast<uintptr_t>(L) + 0x18) = top + 16;
    return 0;
}

} // namespace alterror
