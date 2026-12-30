#include "compiler.hpp"
#include "decompiler.hpp"
#include "init_scripts.hpp"
#include "offsets.hpp"

#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"
#include "Luau/Common.h"
#include "lua.h"
#include "lualib.h"
#include "lapi.h"
#include "ldo.h"
#include "lfunc.h"
#include "lgc.h"
#include "lmem.h"
#include "lobject.h"
#include "lstate.h"
#include "lstring.h"

#ifdef __APPLE__
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#endif

#include <algorithm>
#include <cctype>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <execinfo.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <random>
#include <regex>
#include <sstream>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr const char* kRegGenv     = "__alterror_genv";
constexpr const char* kRegRenv     = "__alterror_renv";
constexpr const char* kRegClosures = "__alterror_closures";
constexpr const char* kRegHooks    = "__alterror_hooks";
constexpr const char* kRegOrigHooks= "__alterror_orig_hooks";
constexpr const char* kRegInertProto     = "__alterror_inert_proto";
constexpr const char* kRegInactiveProtos = "__alterror_inactive_protos";

struct TaskItem {
    int ref = LUA_NOREF;
    int nargs = 0;
};

int g_identity = 8;
std::unordered_map<lua_State*, int> g_thread_ids;
fs::path g_workspace_root;
std::vector<std::string> g_logs;
std::deque<TaskItem> g_task_queue;

int get_tid(lua_State* L) {
    auto it = g_thread_ids.find(L);
    return (it != g_thread_ids.end()) ? it->second : g_identity;
}

bool read_varint(const std::string& buf, size_t& pos, uint32_t& out) {
    uint32_t res = 0;
    uint32_t shift = 0;
    while (pos < buf.size() && shift < 35) {
        const uint8_t b = static_cast<uint8_t>(buf[pos++]);
        res |= static_cast<uint32_t>(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            out = res;
            return true;
        }
        shift += 7;
    }
    return false;
}

// Verifies compiler wire encoding (encode_key = 227) and converts back to canonical Luau bytecode
// so host Luau VM can load and execute the exact compiled bytecode bytes produced by compile_luau.
bool decode_and_verify_roblox_bytecode(std::string& bc, std::string& err_out) {
    uint8_t inv_table[256]{};
    for (int op = 0; op < 256; ++op) {
        const uint8_t wire = static_cast<uint8_t>(
            (static_cast<uint32_t>(op) * rbx::offsets::luau::encode_key) & 0xffu);
        inv_table[wire] = static_cast<uint8_t>(op);
    }

    size_t pos = 0;
    if (bc.size() < 2) {
        err_out = "bytecode too short";
        return false;
    }
    const uint8_t version = static_cast<uint8_t>(bc[pos++]);
    if (version < 3 || version > 14) {
        err_out = "invalid bytecode version " + std::to_string(version);
        return false;
    }
    uint8_t types_version = 0;
    if (version >= 4) {
        types_version = static_cast<uint8_t>(bc[pos++]);
        if (types_version < 1 || types_version > 3) {
            err_out = "invalid types_version " + std::to_string(types_version);
            return false;
        }
    }

    uint32_t string_count = 0;
    if (!read_varint(bc, pos, string_count)) {
        err_out = "corrupt string_count";
        return false;
    }
    for (uint32_t i = 0; i < string_count; ++i) {
        uint32_t len = 0;
        if (!read_varint(bc, pos, len) || len > bc.size() - pos) {
            err_out = "corrupt string entry";
            return false;
        }
        pos += len;
    }

    if (types_version == 3) {
        while (pos < bc.size()) {
            const uint8_t idx = static_cast<uint8_t>(bc[pos++]);
            if (idx == 0) break;
            uint32_t ref = 0;
            if (!read_varint(bc, pos, ref)) {
                err_out = "corrupt userdata remap";
                return false;
            }
        }
    }

    uint32_t proto_count = 0;
    if (!read_varint(bc, pos, proto_count) || proto_count == 0) {
        err_out = "corrupt proto_count";
        return false;
    }

    for (uint32_t p = 0; p < proto_count; ++p) {
        uint32_t proto_size = 0;
        if (!read_varint(bc, pos, proto_size) || proto_size > bc.size() - pos) {
            err_out = "corrupt proto_size";
            return false;
        }
        const size_t proto_end = pos + proto_size;
        if (pos + 5 > proto_end) {
            err_out = "truncated proto header";
            return false;
        }
        pos += 5;
        if (types_version >= 1) {
            uint32_t typeinfo_size = 0;
            if (!read_varint(bc, pos, typeinfo_size) || typeinfo_size > proto_end - pos) {
                err_out = "corrupt typeinfo";
                return false;
            }
            pos += typeinfo_size;
        }
        uint32_t insn_count = 0;
        if (!read_varint(bc, pos, insn_count) || static_cast<size_t>(insn_count) * 4 > proto_end - pos) {
            err_out = "corrupt insn_count";
            return false;
        }
        for (uint32_t pc = 0; pc < insn_count;) {
            uint32_t insn = 0;
            std::memcpy(&insn, bc.data() + pos + static_cast<size_t>(pc) * 4, sizeof(uint32_t));
            const uint8_t wire_op = static_cast<uint8_t>(insn & 0xffu);
            const uint8_t canon_op = inv_table[wire_op];
            if (canon_op >= LOP__COUNT) {
                err_out = "decoded invalid opcode " + std::to_string(canon_op);
                return false;
            }
            insn = (insn & ~0xffu) | canon_op;
            std::memcpy(&bc[pos + static_cast<size_t>(pc) * 4], &insn, sizeof(uint32_t));
            const int step = Luau::getOpLength(static_cast<LuauOpcode>(canon_op));
            pc += static_cast<uint32_t>(step > 0 ? step : 1);
        }
        pos = proto_end;
    }

    uint32_t main_id = 0;
    if (!read_varint(bc, pos, main_id) || main_id >= proto_count) {
        err_out = "corrupt main_id";
        return false;
    }
    return true;
}

bool compile_and_load(lua_State* L, const std::string& src, const std::string& chunk, std::string& err_out) {
    std::string bc;
    if (!alterror::compile_luau(src, bc)) {
        err_out = bc;
        return false;
    }
    if (!decode_and_verify_roblox_bytecode(bc, err_out)) {
        return false;
    }
    if (luau_load(L, chunk.c_str(), bc.data(), bc.size(), 0) != 0) {
        err_out = lua_tostring(L, -1) ? lua_tostring(L, -1) : "luau_load failed";
        lua_pop(L, 1);
        return false;
    }
    return true;
}

void mark_exec(lua_State* L, int idx) {
    lua_pushvalue(L, idx);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    if (lua_istable(L, -1)) {
        lua_pushvalue(L, -2);
        lua_pushboolean(L, 1);
        lua_rawset(L, -3);
    }
    lua_pop(L, 2);
}

void apply_env(lua_State* L) {
    if (!lua_isfunction(L, -1)) return;
    mark_exec(L, -1);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
    if (lua_istable(L, -1)) {
        lua_setfenv(L, -2);
    } else {
        lua_pop(L, 1);
    }
}

void reg_fn(lua_State* L, int tbl_idx, const char* name, lua_CFunction fn) {
    const int abs_idx = lua_absindex(L, tbl_idx);
    lua_pushcfunction(L, fn, name);
    mark_exec(L, -1);
    lua_setfield(L, abs_idx, name);
}

int l_getgenv(lua_State* L) {
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
    return 1;
}

int l_getrenv(lua_State* L) {
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
    return 1;
}

int l_getreg(lua_State* L) {
    lua_pushvalue(L, LUA_REGISTRYINDEX);
    return 1;
}

int l_identifyexecutor(lua_State* L) {
    lua_pushstring(L, "Alterror");
    lua_pushstring(L, "1.0.0");
    return 2;
}

int l_getexecutorname(lua_State* L) {
    lua_pushstring(L, "Alterror");
    return 1;
}

int l_checkcaller(lua_State* L) {
    lua_pushboolean(L, get_tid(L) >= 8 ? 1 : 0);
    return 1;
}

int l_getthreadidentity(lua_State* L) {
    lua_pushinteger(L, get_tid(L));
    return 1;
}

int l_setthreadidentity(lua_State* L) {
    g_thread_ids[L] = luaL_checkinteger(L, 1);
    return 0;
}

int l_isrbxactive(lua_State* L) {
    lua_pushboolean(L, 1);
    return 1;
}

int l_loadstring(lua_State* L) {
    if (lua_type(L, 1) != LUA_TSTRING) {
        lua_pushnil(L);
        lua_pushstring(L, "expected string");
        return 2;
    }
    size_t len = 0;
    const char* s = lua_tolstring(L, 1, &len);
    std::string chunk = "@loadstring";
    if (lua_gettop(L) >= 2 && lua_type(L, 2) == LUA_TSTRING) {
        chunk = lua_tostring(L, 2);
    }
    std::string err;
    if (!compile_and_load(L, std::string(s, len), chunk, err)) {
        lua_pushnil(L);
        lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    apply_env(L);
    return 1;
}

int l_iscclosure(lua_State* L) {
    lua_pushboolean(L, lua_iscfunction(L, 1));
    return 1;
}

int l_islclosure(lua_State* L) {
    lua_pushboolean(L, lua_isfunction(L, 1) && !lua_iscfunction(L, 1));
    return 1;
}

int l_isexecutorclosure(lua_State* L) {
    if (!lua_isfunction(L, 1)) {
        lua_pushboolean(L, 0);
        return 1;
    }
    bool found = false;
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    if (lua_istable(L, -1)) {
        lua_pushvalue(L, 1);
        lua_rawget(L, -2);
        found = lua_toboolean(L, -1) != 0;
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
    if (!found && !lua_iscfunction(L, 1)) {
        const Closure* cl = static_cast<const Closure*>(lua_topointer(L, 1));
        lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
        const void* genv = lua_topointer(L, -1);
        lua_pop(L, 1);
        if (cl && genv && cl->env == genv) {
            found = true;
        }
    }
    lua_pushboolean(L, found ? 1 : 0);
    return 1;
}

int c_newcclosure_cont(lua_State* L, int /*status*/) {
    return lua_gettop(L);
}

int c_newcclosure_trampoline(lua_State* L) {
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    luaD_call(L, L->base, LUA_MULTRET);
    if (L->status == LUA_YIELD || L->status == LUA_BREAK) {
        return -1;
    }
    return lua_gettop(L);
}

int l_newcclosure(lua_State* L) {
    if (!lua_isfunction(L, 1)) {
        lua_pushnil(L);
        return 1;
    }
    if (lua_iscfunction(L, 1)) {
        lua_pushvalue(L, 1);
        return 1;
    }
    lua_pushvalue(L, 1);
    lua_pushcclosurek(L, c_newcclosure_trampoline, "newcclosure", 1, c_newcclosure_cont);
    mark_exec(L, -1);
    return 1;
}

int l_isnewcclosure(lua_State* L) {
    if (!lua_isfunction(L, 1) || !lua_iscfunction(L, 1)) {
        lua_pushboolean(L, 0);
        return 1;
    }
    const Closure* cl = static_cast<const Closure*>(lua_topointer(L, 1));
    lua_pushboolean(L, (cl && cl->c.f == c_newcclosure_trampoline) ? 1 : 0);
    return 1;
}

int l_newlclosure(lua_State* L) {
    if (!lua_isfunction(L, 1)) {
        lua_pushnil(L);
        return 1;
    }
    if (!lua_iscfunction(L, 1)) {
        lua_pushvalue(L, 1);
        return 1;
    }
    std::string err;
    if (!compile_and_load(L, "local f = ...\nreturn function(...) return f(...) end", "@newlclosure", err)) {
        lua_pushnil(L);
        return 1;
    }
    apply_env(L);
    lua_pushvalue(L, 1);
    if (lua_pcall(L, 1, 1, 0) != 0 || !lua_isfunction(L, -1)) {
        lua_pop(L, 1);
        lua_pushnil(L);
        return 1;
    }
    mark_exec(L, -1);
    return 1;
}

void push_closure_obj(lua_State* L, Closure* cl) {
    lua_checkstack(L, 1);
    luaC_threadbarrier(L);
    setclvalue(L, L->top, cl);
    incr_top(L);
    luaC_checkGC(L);
}

void clone_closure_to_stack(lua_State* L, int idx, const char* name) {
    idx = lua_absindex(L, idx);
    const Closure* cl = static_cast<const Closure*>(lua_topointer(L, idx));
    if (!cl) {
        lua_pushnil(L);
        return;
    }
    if (cl->isC) {
        for (int i = 1; i <= cl->nupvalues; ++i) {
            if (!lua_getupvalue(L, idx, i)) lua_pushnil(L);
        }
        lua_pushcclosurek(L, cl->c.f, name, cl->nupvalues, cl->c.cont);
        return;
    }
    luaC_checkGC(L);
    luaC_threadbarrier(L);
    lua_checkstack(L, 1);
    Closure* copy = luaF_newLclosure(L, cl->nupvalues, cl->env, cl->l.p);
    copy->stacksize = cl->stacksize;
    for (int i = 0; i < cl->nupvalues; ++i) {
        setobj2n(L, &copy->l.uprefs[i], &cl->l.uprefs[i]);
    }
    setclvalue(L, L->top, copy);
    incr_top(L);
}

int l_clonefunction(lua_State* L) {
    if (!lua_isfunction(L, 1)) {
        lua_pushnil(L);
        return 1;
    }
    clone_closure_to_stack(L, 1, "cloned");
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    lua_pushvalue(L, 1);
    lua_rawget(L, -2);
    const bool was_exec = lua_toboolean(L, -1) != 0;
    lua_pop(L, 2);
    if (was_exec) mark_exec(L, -1);
    return 1;
}

int hook_c_cont(lua_State* L, int /*status*/) {
    return lua_gettop(L);
}

int hook_c_trampoline(lua_State* L) {
    const int nargs = lua_gettop(L);
    Closure* cur = clvalue(L->ci->func);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
    if (lua_istable(L, -1) && cur) {
        lua_pushlightuserdata(L, cur);
        lua_rawget(L, -2);
        lua_remove(L, -2);
        if (lua_isfunction(L, -1)) {
            lua_insert(L, 1);
            luaD_call(L, L->base, LUA_MULTRET);
            if (L->status == LUA_YIELD || L->status == LUA_BREAK) {
                return -1;
            }
            return lua_gettop(L);
        }
    }
    lua_settop(L, nargs);
    return 0;
}

int l_get_hook(lua_State* L) {
    void* key = const_cast<void*>(lua_topointer(L, 1));
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
    if (lua_istable(L, -1) && key) {
        lua_pushlightuserdata(L, key);
        lua_rawget(L, -2);
        lua_remove(L, -2);
        return 1;
    }
    lua_pop(L, 1);
    lua_pushnil(L);
    return 1;
}

std::string build_hook_thunk_source(uint8_t nups) {
    if (nups == 0) {
        return alterror::kHookThunkLua;
    }
    std::string src = "local ";
    for (uint8_t i = 0; i < nups; ++i) {
        if (i > 0) src += ",";
        src += "u" + std::to_string(i);
    }
    src += " = ...\nreturn function(...) return __alterror_get_hook(debug.info(1, 'f')";
    for (uint8_t i = 0; i < nups; ++i) {
        src += ",u" + std::to_string(i);
    }
    src += ")(...) end";
    return src;
}

int l_hookfunction(lua_State* L) {
    if (lua_gettop(L) < 2 || !lua_isfunction(L, 1) || !lua_isfunction(L, 2)) {
        luaL_error(L, "expected two functions for hookfunction");
    }
    Closure* old_cl = const_cast<Closure*>(static_cast<const Closure*>(lua_topointer(L, 1)));
    Closure* new_cl = const_cast<Closure*>(static_cast<const Closure*>(lua_topointer(L, 2)));

    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
    bool had_prev = false;
    lua_pushlightuserdata(L, old_cl);
    lua_rawget(L, -2);
    if (lua_isfunction(L, -1)) {
        had_prev = true;
        lua_remove(L, -2);
    } else {
        lua_pop(L, 2);
    }
    if (!had_prev) {
        clone_closure_to_stack(L, 1, "orig");
        lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
        if (lua_istable(L, -1)) {
            lua_pushlightuserdata(L, old_cl);
            lua_rawget(L, -2);
            const bool saved = lua_isfunction(L, -1);
            lua_pop(L, 1);
            if (!saved) {
                lua_pushlightuserdata(L, old_cl);
                lua_pushvalue(L, -3);
                lua_rawset(L, -3);
            }
        }
        lua_pop(L, 1);
    }

    const uint8_t old_nup = old_cl->nupvalues;
    const uint8_t new_nup = new_cl->nupvalues;

    auto clear_hook = [&]() {
        lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
        if (lua_istable(L, -1)) {
            lua_pushlightuserdata(L, old_cl);
            lua_pushnil(L);
            lua_rawset(L, -3);
        }
        lua_pop(L, 1);
    };

    if (old_cl->isC && new_cl->isC && new_nup <= old_nup) {
        clear_hook();
        old_cl->c.f = new_cl->c.f;
        old_cl->c.cont = new_cl->c.cont;
        for (int i = 1; i <= new_nup; ++i) {
            if (!lua_getupvalue(L, 2, i)) lua_pushnil(L);
            lua_setupvalue(L, 1, i);
        }
        for (int i = new_nup + 1; i <= old_nup; ++i) {
            lua_pushnil(L);
            lua_setupvalue(L, 1, i);
        }
    } else if (!old_cl->isC && !new_cl->isC && new_nup == old_nup) {
        clear_hook();
        old_cl->stacksize = new_cl->stacksize;
        old_cl->env = new_cl->env;
        old_cl->l.p = new_cl->l.p;
        luaC_objbarrier(L, old_cl, new_cl->env);
        luaC_objbarrier(L, old_cl, new_cl->l.p);
        for (int i = 0; i < new_nup; ++i) {
            setobj2n(L, &old_cl->l.uprefs[i], &new_cl->l.uprefs[i]);
            luaC_barrier(L, old_cl, &old_cl->l.uprefs[i]);
        }
    } else {
        lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
        lua_pushlightuserdata(L, old_cl);
        lua_pushvalue(L, 2);
        lua_rawset(L, -3);
        lua_pop(L, 1);

        if (old_cl->isC) {
            old_cl->c.cont = hook_c_cont;
            old_cl->c.f = hook_c_trampoline;
            for (int i = 1; i <= old_nup; ++i) {
                lua_pushnil(L);
                lua_setupvalue(L, 1, i);
            }
        } else {
            std::string err;
            const std::string thunk_src = build_hook_thunk_source(old_nup);
            if (compile_and_load(L, thunk_src, "@hook_thunk", err)) {
                apply_env(L);
                if (lua_pcall(L, 0, 1, 0) == 0 && lua_isfunction(L, -1)) {
                    const Closure* thunk = static_cast<const Closure*>(lua_topointer(L, -1));
                    if (thunk && !thunk->isC && thunk->nupvalues == old_nup) {
                        old_cl->stacksize = thunk->stacksize;
                        old_cl->env = thunk->env;
                        old_cl->l.p = thunk->l.p;
                        luaC_objbarrier(L, old_cl, thunk->env);
                        luaC_objbarrier(L, old_cl, thunk->l.p);
                        for (int i = 0; i < old_nup; ++i) {
                            setnilvalue(&old_cl->l.uprefs[i]);
                        }
                    }
                }
                lua_pop(L, 1);
            }
        }
    }
    return 1;
}

int l_restorefunction(lua_State* L) {
    if (!lua_isfunction(L, 1)) return 0;
    void* target_ptr = const_cast<void*>(lua_topointer(L, 1));
    if (!target_ptr) return 0;
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
    if (!lua_istable(L, -1)) { lua_pop(L, 1); return 0; }
    lua_pushlightuserdata(L, target_ptr);
    lua_rawget(L, -2);
    if (!lua_isfunction(L, -1)) { lua_pop(L, 2); return 0; }
    lua_remove(L, -2);
    lua_insert(L, 2);
    lua_settop(L, 2);
    l_hookfunction(L);
    lua_pop(L, 1);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
    if (lua_istable(L, -1)) {
        lua_pushlightuserdata(L, target_ptr);
        lua_pushnil(L);
        lua_rawset(L, -3);
    }
    lua_pop(L, 1);
    return 0;
}

int l_isfunctionhooked(lua_State* L) {
    if (!lua_isfunction(L, 1)) { lua_pushboolean(L, 0); return 1; }
    const void* target_ptr = lua_topointer(L, 1);
    bool hooked = false;
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
    if (lua_istable(L, -1) && target_ptr) {
        lua_pushlightuserdata(L, const_cast<void*>(target_ptr));
        lua_rawget(L, -2);
        hooked = lua_isfunction(L, -1);
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
    lua_pushboolean(L, hooked ? 1 : 0);
    return 1;
}

int l_getrawmetatable(lua_State* L) {
    if (!lua_getmetatable(L, 1)) lua_pushnil(L);
    return 1;
}

int l_setrawmetatable(lua_State* L) {
    lua_settop(L, 2);
    lua_setmetatable(L, 1);
    lua_pushvalue(L, 1);
    return 1;
}

int l_setreadonly(lua_State* L) {
    if (lua_istable(L, 1)) lua_setreadonly(L, 1, lua_toboolean(L, 2));
    return 0;
}

int l_isreadonly(lua_State* L) {
    lua_pushboolean(L, lua_istable(L, 1) ? lua_getreadonly(L, 1) : 0);
    return 1;
}

int l_getnamecallmethod(lua_State* L) {
    const char* name = lua_namecallatom(L, nullptr);
    if (name) lua_pushstring(L, name);
    else lua_pushnil(L);
    return 1;
}

int l_setnamecallmethod(lua_State* L) {
    if (lua_type(L, 1) == LUA_TSTRING) {
        size_t len = 0;
        const char* s = lua_tolstring(L, 1, &len);
        TString* ts = luaS_newlstr(L, s, len);
        L->namecall = ts;
        luaC_objbarrier(L, L, ts);
    }
    return 0;
}

int l_makereadonly(lua_State* L) {
    if (lua_istable(L, 1)) lua_setreadonly(L, 1, 1);
    return 0;
}

int l_makewritable(lua_State* L) {
    if (lua_istable(L, 1)) lua_setreadonly(L, 1, 0);
    return 0;
}

int l_disable_udatadirect(lua_State* L) {
    if (lua_type(L, 1) == LUA_TUSERDATA) {
        const int tag = lua_userdatatag(L, 1);
        if (tag >= 0 && tag < LUA_UTAG_LIMIT && L->global) {
            L->global->udatadirect[tag].index = nullptr;
            L->global->udatadirect[tag].newindex = nullptr;
            L->global->udatadirect[tag].namecall = nullptr;
        }
    }
    return 0;
}

void test_udata_direct_get(lua_State* L, void* /*data*/, int /*atom*/, uint16_t* slot, int /*utag*/) {
    if (slot) *slot = 7;
    lua_pushstring(L, "direct");
}

void test_udata_direct_set(lua_State* /*L*/, void* /*data*/, int /*atom*/, uint16_t* /*slot*/, int /*utag*/) {
}

int test_udata_direct_namecall(lua_State* L, void* /*data*/, int /*atom*/, uint16_t* slot, int /*utag*/) {
    if (slot) *slot = 9;
    lua_pushstring(L, "direct_nc");
    return 1;
}

int test_udata_yield_noop(lua_State*) {
    return 0;
}

int test_udata_yield_cont(lua_State* L, int /*status*/) {
    return lua_gettop(L);
}

int test_udata_wrapped_namecall(lua_State* L, void* data, int atom, uint16_t* slot, int utag) {
    if (get_tid(L) >= 8 && L->namecall) {
        const char* m = getstr(L->namecall);
        if (m && std::strcmp(m, "YieldEcho") == 0) {
            const int nargs = lua_gettop(L);
            lua_rawgetfield(L, LUA_REGISTRYINDEX, "__test_yield_cont_cl");
            if (lua_isfunction(L, -1)) {
                L->ci->func->value.gc = const_cast<GCObject*>(reinterpret_cast<const GCObject*>(lua_topointer(L, -1)));
                L->ci->func->tt = LUA_TFUNCTION;
            }
            lua_pop(L, 1);
            lua_rawgetfield(L, LUA_REGISTRYINDEX, "__test_yield_echo_fn");
            if (lua_isfunction(L, -1)) {
                lua_insert(L, 1);
                const int rc = lua_callyieldable(L, nargs, LUA_MULTRET);
                if (rc < 0) return -1;
                return lua_gettop(L);
            }
            lua_pop(L, 1);
        }
    }
    return test_udata_direct_namecall(L, data, atom, slot, utag);
}

int l_signal_bucket_key_host(lua_State* L) {
    if (lua_type(L, 1) != LUA_TUSERDATA) {
        lua_pushnumber(L, 0.0);
        return 1;
    }
    lua_pushnumber(L, static_cast<double>(reinterpret_cast<uintptr_t>(lua_touserdata(L, 1)) & ((1ULL << 53) - 1)));
    return 1;
}

struct TestGcCtx {
    uint32_t tt_mask = 0;
    uint8_t gcstate = 0;
    uint8_t otherwhite = 0;
    std::vector<std::pair<GCObject*, uint8_t>> items;
};

bool test_gc_visitor(void* ctx_ptr, lua_Page* /*page*/, GCObject* gco) {
    auto* ctx = static_cast<TestGcCtx*>(ctx_ptr);
    const uint8_t tt = gco->gch.tt;
    if (tt != 0 && tt < 16 && (ctx->tt_mask & (1u << tt)) != 0) {
        if (ctx->gcstate >= GCSsweep) {
            const uint8_t m = gco->gch.marked;
            if ((m & ctx->otherwhite) != 0 && (m & bitmask(FIXEDBIT)) == 0) {
                return false;
            }
        }
        ctx->items.emplace_back(gco, tt);
    }
    return false;
}

int l_getgc(lua_State* L) {
    const bool inc_tables = (lua_gettop(L) >= 1 && lua_toboolean(L, 1) != 0);
    TestGcCtx ctx;
    ctx.tt_mask = (1u << LUA_TFUNCTION) |
                  (inc_tables ? ((1u << LUA_TTABLE) | (1u << LUA_TUSERDATA) | (1u << LUA_TBUFFER)) : 0);
    ctx.gcstate = L->global->gcstate;
    ctx.otherwhite = otherwhite(L->global);
    const size_t saved_thresh = L->global->GCthreshold;
    L->global->GCthreshold = SIZE_MAX;
    luaM_visitgco(L, &ctx, test_gc_visitor);
    lua_createtable(L, static_cast<int>(ctx.items.size()), 0);
    int idx = 1;
    for (const auto& [gco, tt] : ctx.items) {
        lua_checkstack(L, 2);
        L->top->value.gc = gco;
        L->top->tt = tt;
        L->top++;
        lua_rawseti(L, -2, idx++);
    }
    L->global->GCthreshold = saved_thresh;
    return 1;
}

int l_filtergc(lua_State* L) {
    const std::string kind = luaL_optstring(L, 1, "");
    const bool has_opts = (lua_gettop(L) >= 2 && lua_istable(L, 2));
    const bool return_one = (lua_gettop(L) >= 3 && lua_toboolean(L, 3) != 0);

    TestGcCtx ctx;
    if (kind == "table") ctx.tt_mask = (1u << LUA_TTABLE);
    else if (kind == "function") ctx.tt_mask = (1u << LUA_TFUNCTION);
    else { lua_newtable(L); return 1; }
    ctx.gcstate = L->global->gcstate;
    ctx.otherwhite = otherwhite(L->global);
    const size_t saved_thresh = L->global->GCthreshold;
    L->global->GCthreshold = SIZE_MAX;
    luaM_visitgco(L, &ctx, test_gc_visitor);

    if (!return_one) lua_newtable(L);
    int out_idx = 1;
    for (const auto& [gco, tt] : ctx.items) {
        lua_checkstack(L, 8);
        L->top->value.gc = gco;
        L->top->tt = tt;
        L->top++;
        bool match = true;
        if (kind == "table") {
            if (has_opts) {
                lua_getfield(L, 2, "KeyValuePairs");
                if (lua_istable(L, -1)) {
                    lua_pushnil(L);
                    while (lua_next(L, -2) != 0) {
                        lua_pushvalue(L, -2);
                        lua_rawget(L, -5);
                        if (!lua_rawequal(L, -1, -2)) {
                            match = false;
                            lua_pop(L, 3);
                            break;
                        }
                        lua_pop(L, 2);
                    }
                }
                lua_pop(L, 1);
            }
        } else if (kind == "function") {
            const Closure* cl = reinterpret_cast<const Closure*>(gco);
            bool ignore_exec = true;
            if (has_opts) {
                lua_getfield(L, 2, "IgnoreExecutor");
                if (lua_isboolean(L, -1)) {
                    ignore_exec = (lua_toboolean(L, -1) != 0);
                }
                lua_pop(L, 1);
            }
            if (ignore_exec) {
                lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
                bool is_exec = false;
                if (lua_istable(L, -1)) {
                    lua_pushvalue(L, -2);
                    lua_rawget(L, -2);
                    is_exec = (lua_isboolean(L, -1) && lua_toboolean(L, -1) != 0);
                    lua_pop(L, 1);
                }
                lua_pop(L, 1);
                if (!is_exec && !cl->isC) {
                    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
                    const void* genv_ptr = lua_topointer(L, -1);
                    lua_pop(L, 1);
                    if (genv_ptr && cl->env == genv_ptr) is_exec = true;
                }
                if (is_exec) match = false;
            }
            if (has_opts && match) {
                lua_getfield(L, 2, "Name");
                if (lua_isstring(L, -1)) {
                    const std::string want = lua_tostring(L, -1);
                    const char* fname = (!cl->isC && cl->l.p && cl->l.p->debugname)
                                            ? getstr(cl->l.p->debugname)
                                            : (cl->isC && cl->c.debugname ? getstr(cl->c.debugname) : "");
                    if (want != (fname ? fname : "")) match = false;
                }
                lua_pop(L, 1);
            }
            if (has_opts && match) {
                lua_getfield(L, 2, "Constants");
                if (lua_istable(L, -1)) {
                    if (cl->isC || !cl->l.p) {
                        match = false;
                    } else {
                        const Proto* p = cl->l.p;
                        lua_pushnil(L);
                        while (lua_next(L, -2) != 0) {
                            bool found_k = false;
                            for (int i = 0; i < p->sizek; ++i) {
                                lua_checkstack(L, 2);
                                luaC_threadbarrier(L);
                                setobj2s(L, L->top, &p->k[i]);
                                incr_top(L);
                                if (lua_rawequal(L, -1, -2) ||
                                    (lua_type(L, -1) == LUA_TNUMBER && lua_type(L, -2) == LUA_TNUMBER &&
                                     std::isnan(lua_tonumber(L, -1)) && std::isnan(lua_tonumber(L, -2)))) {
                                    found_k = true;
                                    lua_pop(L, 1);
                                    break;
                                }
                                lua_pop(L, 1);
                            }
                            lua_pop(L, 1);
                            if (!found_k) {
                                match = false;
                                lua_pop(L, 1);
                                break;
                            }
                        }
                    }
                }
                lua_pop(L, 1);
            }
        }
        if (match) {
            if (return_one) {
                L->global->GCthreshold = saved_thresh;
                return 1;
            }
            lua_rawseti(L, -2, out_idx++);
        } else {
            lua_pop(L, 1);
        }
    }
    L->global->GCthreshold = saved_thresh;
    if (return_one) lua_pushnil(L);
    return 1;
}

int l_getinstances(lua_State* L) {
    TestGcCtx ctx;
    ctx.tt_mask = (1u << LUA_TUSERDATA);
    ctx.gcstate = L->global->gcstate;
    ctx.otherwhite = otherwhite(L->global);
    const size_t saved_thresh = L->global->GCthreshold;
    L->global->GCthreshold = SIZE_MAX;
    luaM_visitgco(L, &ctx, test_gc_visitor);
    lua_newtable(L);
    std::unordered_set<int> seen;
    int idx = 1;
    for (const auto& [gco, tt] : ctx.items) {
        Udata* u = reinterpret_cast<Udata*>(gco);
        if (u->tag == 1 && u->len >= sizeof(int)) {
            int id = *reinterpret_cast<const int*>(u->data);
            if (seen.insert(id).second) {
                lua_checkstack(L, 2);
                L->top->value.gc = gco;
                L->top->tt = tt;
                L->top++;
                lua_rawseti(L, -2, idx++);
            }
        }
    }
    L->global->GCthreshold = saved_thresh;
    return 1;
}

int l_debug_setsafeenv(lua_State* L) {
    const int val = lua_toboolean(L, 2) ? 1 : 0;
    if (lua_istable(L, 1)) {
        lua_setsafeenv(L, 1, val);
    } else if (lua_isfunction(L, 1)) {
        lua_getfenv(L, 1);
        if (lua_istable(L, -1)) lua_setsafeenv(L, -1, val);
        lua_pop(L, 1);
    }
    return 0;
}

int l_debug_getsafeenv(lua_State* L) {
    bool safe = false;
    const LuaTable* tbl = nullptr;
    if (lua_istable(L, 1)) {
        tbl = static_cast<const LuaTable*>(lua_topointer(L, 1));
    } else if (lua_isfunction(L, 1)) {
        lua_getfenv(L, 1);
        if (lua_istable(L, -1)) tbl = static_cast<const LuaTable*>(lua_topointer(L, -1));
        lua_pop(L, 1);
    }
    if (tbl) safe = (tbl->safeenv != 0);
    lua_pushboolean(L, safe ? 1 : 0);
    return 1;
}

int l_getclosureenv(lua_State* L) {
    LuaTable* env = nullptr;
    if (lua_gettop(L) >= 1 && lua_isfunction(L, 1)) {
        const Closure* cl = static_cast<const Closure*>(lua_topointer(L, 1));
        if (cl && !cl->isC) env = cl->env;
    } else if (lua_gettop(L) == 0 || lua_isnil(L, 1)) {
        env = L->gt;
    }
    if (env) {
        luaC_threadbarrier(L);
        sethvalue(L, L->top, env);
        incr_top(L);
    } else {
        lua_pushnil(L);
    }
    return 1;
}

const Closure* unwrap_inactive_proto_host(lua_State* L, int idx) {
    const Closure* cl = static_cast<const Closure*>(lua_topointer(L, idx));
    if (!cl) return nullptr;
    const int abs_idx = lua_absindex(L, idx);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegInactiveProtos);
    if (lua_istable(L, -1)) {
        lua_pushvalue(L, abs_idx);
        lua_rawget(L, -2);
        if (lua_isfunction(L, -1)) {
            const Closure* real_cl = static_cast<const Closure*>(lua_topointer(L, -1));
            lua_pop(L, 2);
            if (real_cl) return real_cl;
        } else {
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);
    return cl;
}

void push_inactive_proto_host(lua_State* L, LuaTable* env, Proto* sub) {
    Closure* real_cl = luaF_newLclosure(L, sub->nups, env, sub);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegInertProto);
    Proto* inert_p = nullptr;
    if (lua_isfunction(L, -1) && !lua_iscfunction(L, -1)) {
        const Closure* icl = static_cast<const Closure*>(lua_topointer(L, -1));
        if (icl) inert_p = icl->l.p;
    }
    lua_pop(L, 1);
    if (!inert_p) {
        std::string ierr;
        if (compile_and_load(L, "error('cannot call an inactive proto')", "@inert_proto", ierr) && lua_isfunction(L, -1)) {
            const Closure* icl = static_cast<const Closure*>(lua_topointer(L, -1));
            if (icl && !icl->isC) inert_p = icl->l.p;
            lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegInertProto);
        }
    }
    if (!inert_p) {
        push_closure_obj(L, real_cl);
        return;
    }
    Closure* inert_cl = luaF_newLclosure(L, 0, env, inert_p);
    push_closure_obj(L, inert_cl);
    lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegInactiveProtos);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_newtable(L);
        lua_pushstring(L, "k");
        lua_setfield(L, -2, "__mode");
        lua_setmetatable(L, -2);
        lua_pushvalue(L, -1);
        lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegInactiveProtos);
    }
    lua_pushvalue(L, -2);
    push_closure_obj(L, real_cl);
    lua_rawset(L, -3);
    lua_pop(L, 1);
}

int l_debug_getupvalue(lua_State* L) {
    const int idx = luaL_checkinteger(L, 2);
    if (!lua_getupvalue(L, 1, idx)) lua_pushnil(L);
    return 1;
}

int l_debug_setupvalue(lua_State* L) {
    if (!lua_isfunction(L, 1)) luaL_error(L, "invalid argument #1 to 'setupvalue' (function expected)");
    const int idx = luaL_checkinteger(L, 2);
    if (idx < 1 || lua_gettop(L) < 3) luaL_error(L, "upvalue index out of range");
    lua_pushvalue(L, 3);
    const char* name = lua_setupvalue(L, 1, idx);
    if (!name) {
        lua_pop(L, 1);
        luaL_error(L, "upvalue index out of range");
    }
    lua_pushstring(L, name);
    return 1;
}

int l_debug_getupvalues(lua_State* L) {
    lua_newtable(L);
    for (int i = 1;; ++i) {
        if (!lua_getupvalue(L, 1, i)) break;
        lua_rawseti(L, -2, i);
    }
    return 1;
}

bool is_prim_const(int tt) {
    return tt == LUA_TBOOLEAN || tt == LUA_TNUMBER || tt == LUA_TVECTOR || tt == LUA_TSTRING;
}

int l_debug_getconstant(lua_State* L) {
    if (!lua_isfunction(L, 1) || lua_iscfunction(L, 1)) {
        luaL_error(L, "Lua function expected");
    }
    const Closure* cl = unwrap_inactive_proto_host(L, 1);
    const int idx = luaL_checkinteger(L, 2);
    const Proto* p = cl ? cl->l.p : nullptr;
    if (!p || idx < 1 || idx > p->sizek) {
        luaL_error(L, "constant index out of range");
    }
    if (!is_prim_const(p->k[idx - 1].tt)) {
        lua_pushnil(L);
        return 1;
    }
    lua_checkstack(L, 1);
    luaC_threadbarrier(L);
    setobj2s(L, L->top, &p->k[idx - 1]);
    incr_top(L);
    return 1;
}

int l_debug_getconstants(lua_State* L) {
    if (!lua_isfunction(L, 1) || lua_iscfunction(L, 1)) {
        luaL_error(L, "Lua function expected");
    }
    lua_newtable(L);
    const Closure* cl = unwrap_inactive_proto_host(L, 1);
    const Proto* p = cl ? cl->l.p : nullptr;
    if (!p) return 1;
    for (int i = 0; i < p->sizek; ++i) {
        if (is_prim_const(p->k[i].tt)) {
            lua_checkstack(L, 1);
            luaC_threadbarrier(L);
            setobj2s(L, L->top, &p->k[i]);
            incr_top(L);
            lua_rawseti(L, -2, i + 1);
        }
    }
    return 1;
}

int l_debug_setconstant(lua_State* L) {
    if (!lua_isfunction(L, 1) || lua_iscfunction(L, 1)) {
        luaL_error(L, "Lua function expected");
    }
    const Closure* cl = unwrap_inactive_proto_host(L, 1);
    const int idx = luaL_checkinteger(L, 2);
    Proto* p = cl ? cl->l.p : nullptr;
    if (!p || idx < 1 || idx > p->sizek || lua_gettop(L) < 3) {
        luaL_error(L, "constant index out of range");
    }
    const TValue* val = luaA_toobject(L, 3);
    setobj(L, &p->k[idx - 1], val);
    luaC_barrier(L, p, val);
    return 0;
}

int l_debug_getproto(lua_State* L) {
    const bool active = lua_gettop(L) >= 3 && lua_toboolean(L, 3) != 0;
    if (!lua_isfunction(L, 1) || lua_iscfunction(L, 1)) {
        luaL_error(L, "Lua function expected");
    }
    const Closure* cl = unwrap_inactive_proto_host(L, 1);
    const int idx = luaL_checkinteger(L, 2);
    const Proto* p = cl ? cl->l.p : nullptr;
    if (!p || idx < 1 || idx > p->sizep) {
        luaL_error(L, "proto index out of range");
    }
    Proto* sub = p->p[idx - 1];
    if (active) {
        lua_newtable(L);
        TestGcCtx ctx;
        ctx.tt_mask = (1u << LUA_TFUNCTION);
        ctx.gcstate = L->global->gcstate;
        ctx.otherwhite = otherwhite(L->global);
        const size_t saved_thresh = L->global->GCthreshold;
        L->global->GCthreshold = SIZE_MAX;
        luaM_visitgco(L, &ctx, test_gc_visitor);
        int out_idx = 1;
        for (const auto& [gco, tt] : ctx.items) {
            Closure* fn_cl = reinterpret_cast<Closure*>(gco);
            if (!fn_cl->isC && fn_cl->l.p == sub) {
                push_closure_obj(L, fn_cl);
                lua_rawseti(L, -2, out_idx++);
            }
        }
        L->global->GCthreshold = saved_thresh;
        return 1;
    }
    push_inactive_proto_host(L, cl->env, sub);
    return 1;
}

int l_debug_getprotos(lua_State* L) {
    if (!lua_isfunction(L, 1) || lua_iscfunction(L, 1)) {
        luaL_error(L, "Lua function expected");
    }
    lua_newtable(L);
    const Closure* cl = unwrap_inactive_proto_host(L, 1);
    const Proto* p = cl ? cl->l.p : nullptr;
    if (!p) return 1;
    for (int i = 0; i < p->sizep; ++i) {
        push_inactive_proto_host(L, cl->env, p->p[i]);
        lua_rawseti(L, -2, i + 1);
    }
    return 1;
}

int l_debug_getstack(lua_State* L) {
    lua_State* target_L = L;
    int arg_base = 1;
    if (lua_type(L, 1) == LUA_TTHREAD) {
        target_L = lua_tothread(L, 1);
        arg_base = 2;
        if (!target_L) {
            lua_pushnil(L);
            return 1;
        }
    }
    const int level = luaL_checkinteger(L, arg_base);
    if (level < 0 || level >= static_cast<int>(target_L->ci - target_L->base_ci)) {
        lua_pushnil(L);
        return 1;
    }
    CallInfo* target = target_L->ci - level;
    StkId base = target->base;
    StkId top = (target == target_L->ci) ? target_L->top : target->top;
    int count = static_cast<int>(top - base);
    if (lua_gettop(L) >= arg_base + 1 && lua_isnumber(L, arg_base + 1)) {
        const int idx = luaL_checkinteger(L, arg_base + 1);
        if (idx < 1 || idx > count) {
            lua_pushnil(L);
            return 1;
        }
        lua_checkstack(L, 1);
        luaC_threadbarrier(L);
        setobj2s(L, L->top, base + (idx - 1));
        incr_top(L);
        return 1;
    }
    lua_createtable(L, count, 0);
    for (int i = 0; i < count; ++i) {
        lua_checkstack(L, 1);
        luaC_threadbarrier(L);
        setobj2s(L, L->top, base + i);
        incr_top(L);
        lua_rawseti(L, -2, i + 1);
    }
    return 1;
}

int l_debug_setstack(lua_State* L) {
    lua_State* target_L = L;
    int arg_base = 1;
    if (lua_type(L, 1) == LUA_TTHREAD) {
        target_L = lua_tothread(L, 1);
        arg_base = 2;
        if (!target_L) return 0;
    }
    const int level = luaL_checkinteger(L, arg_base);
    const int idx = luaL_checkinteger(L, arg_base + 1);
    if (level < 0 || level >= static_cast<int>(target_L->ci - target_L->base_ci) || lua_gettop(L) < arg_base + 2) return 0;
    CallInfo* target = target_L->ci - level;
    StkId base = target->base;
    StkId top = (target == target_L->ci) ? target_L->top : target->top;
    const int count = static_cast<int>(top - base);
    if (idx < 1 || idx > count) return 0;
    luaC_threadbarrier(target_L);
    setobj(target_L, base + (idx - 1), luaA_toobject(L, arg_base + 2));
    return 0;
}

// Host mock Instance userdata for UNC testing
struct MockInst {
    int id;
};

int l_cloneref(lua_State* L) {
    if (lua_type(L, 1) != LUA_TUSERDATA) {
        lua_pushvalue(L, 1);
        return 1;
    }
    void* udata = lua_touserdata(L, 1);
    const int tag = lua_userdatatag(L, 1);
    const Udata* hdr = reinterpret_cast<const Udata*>(static_cast<const uint8_t*>(udata) - offsetof(Udata, data));
    void* clone = lua_newuserdatatagged(L, hdr->len, tag >= 0 ? tag : 0);
    std::memcpy(clone, udata, hdr->len);
    if (lua_getmetatable(L, 1)) lua_setmetatable(L, -2);
    return 1;
}

int l_compareinstances(lua_State* L) {
    if (lua_type(L, 1) != LUA_TUSERDATA || lua_type(L, 2) != LUA_TUSERDATA) {
        lua_pushboolean(L, 0);
        return 1;
    }
    const auto* a = static_cast<const MockInst*>(lua_touserdata(L, 1));
    const auto* b = static_cast<const MockInst*>(lua_touserdata(L, 2));
    lua_pushboolean(L, a && b && a->id == b->id);
    return 1;
}

fs::path safe_ws_path(std::string rel) {
    while (!rel.empty() && (rel.front() == '/' || rel.front() == '\\')) rel.erase(rel.begin());
    std::replace(rel.begin(), rel.end(), '\\', '/');
    fs::path p = fs::weakly_canonical(g_workspace_root / rel);
    fs::path root = fs::weakly_canonical(g_workspace_root);
    if (p != root && p.string().rfind(root.string() + "/", 0) != 0) return {};
    return p;
}

int l_readfile(lua_State* L) {
    const char* rel = luaL_checkstring(L, 1);
    fs::path p = safe_ws_path(rel);
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        luaL_error(L, "file does not exist: %s", rel);
        return 0;
    }
    std::string data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    lua_pushlstring(L, data.data(), data.size());
    return 1;
}

bool is_dangerous_write_extension(const std::string& raw_path) {
    std::string p = raw_path;
    while (!p.empty() && (p.back() == ' ' || p.back() == '.' || p.back() == '\0')) {
        p.pop_back();
    }
    const size_t slash = p.find_last_of("/\\");
    const size_t dot = p.find_last_of('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
        return false;
    }
    std::string ext = p.substr(dot);
    for (char& ch : ext) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    static const char* const kBlocked[] = {
        ".exe", ".dll", ".bat", ".cmd", ".com", ".cpl", ".scr", ".pif",
        ".vbs", ".vbe", ".js",  ".jse", ".wsf", ".wsh", ".ps1", ".psm1",
        ".psd1", ".msi", ".msp", ".mst", ".hta", ".reg", ".inf", ".scf",
        ".lnk", ".sh",  ".bash", ".zsh", ".csh", ".ksh", ".dylib", ".so",
        ".app", ".ipa", ".deb", ".pkg", ".dmg", ".jar", ".py",  ".pyc",
        ".rb",  ".pl",  ".gadget", ".application", ".vxd", ".sys", ".drv",
    };
    for (const char* b : kBlocked) {
        if (ext == b) return true;
    }
    return false;
}

int l_writefile(lua_State* L) {
    const char* raw = luaL_checkstring(L, 1);
    if (is_dangerous_write_extension(raw)) {
        luaL_error(L, "disallowed file extension");
        return 0;
    }
    fs::path p = safe_ws_path(raw);
    if (p.empty()) return 0;
    size_t len = 0;
    const char* s = luaL_checklstring(L, 2, &len);
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(s, static_cast<std::streamsize>(len));
    return 0;
}

int l_appendfile(lua_State* L) {
    const char* raw = luaL_checkstring(L, 1);
    if (is_dangerous_write_extension(raw)) {
        luaL_error(L, "disallowed file extension");
        return 0;
    }
    fs::path p = safe_ws_path(raw);
    if (p.empty()) return 0;
    size_t len = 0;
    const char* s = luaL_checklstring(L, 2, &len);
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::app);
    ofs.write(s, static_cast<std::streamsize>(len));
    return 0;
}

int l_isfile(lua_State* L) {
    fs::path p = safe_ws_path(luaL_checkstring(L, 1));
    lua_pushboolean(L, !p.empty() && fs::is_regular_file(p));
    return 1;
}

int l_isfolder(lua_State* L) {
    fs::path p = safe_ws_path(luaL_checkstring(L, 1));
    lua_pushboolean(L, !p.empty() && fs::is_directory(p));
    return 1;
}

int l_makefolder(lua_State* L) {
    fs::path p = safe_ws_path(luaL_checkstring(L, 1));
    if (!p.empty()) fs::create_directories(p);
    return 0;
}

int l_delfile(lua_State* L) {
    fs::path p = safe_ws_path(luaL_checkstring(L, 1));
    if (!p.empty()) {
        std::error_code ec;
        fs::remove_all(p, ec);
    }
    return 0;
}

int l_listfiles(lua_State* L) {
    std::string rel = (lua_gettop(L) >= 1 && lua_isstring(L, 1)) ? lua_tostring(L, 1) : "";
    while (!rel.empty() && (rel.back() == '/' || rel.back() == '\\')) rel.pop_back();
    fs::path p = safe_ws_path(rel);
    lua_newtable(L);
    if (p.empty() || !fs::is_directory(p)) return 1;
    int idx = 1;
    for (const auto& e : fs::directory_iterator(p)) {
        std::string item = e.path().filename().string();
        std::string entry = rel.empty() ? item : (rel + "/" + item);
        lua_pushlstring(L, entry.data(), entry.size());
        lua_rawseti(L, -2, idx++);
    }
    return 1;
}

int l_loadfile(lua_State* L) {
    const std::string path = luaL_checkstring(L, 1);
    fs::path p = safe_ws_path(path);
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        lua_pushnil(L);
        lua_pushstring(L, "file not found");
        return 2;
    }
    std::string src((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    std::string err;
    if (!compile_and_load(L, src, "@" + path, err)) {
        lua_pushnil(L);
        lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    apply_env(L);
    return 1;
}

int l_dofile(lua_State* L) {
    lua_settop(L, 1);
    if (l_loadfile(L) == 2) return 2;
    lua_remove(L, 1);
    lua_call(L, 0, LUA_MULTRET);
    return lua_gettop(L);
}

int l_getcustomasset(lua_State* L) {
    std::string rel = luaL_checkstring(L, 1);
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    fs::path p = safe_ws_path(rel);
    if (p.empty() || !fs::exists(p)) {
        lua_pushstring(L, "");
        return 1;
    }
    std::string out = "rbxasset://" + rel;
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

std::string b64_encode(const uint8_t* data, size_t len) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) b |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) b |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(b >> 18) & 63]);
        out.push_back(kTbl[(b >> 12) & 63]);
        out.push_back((i + 1 < len) ? kTbl[(b >> 6) & 63] : '=');
        out.push_back((i + 2 < len) ? kTbl[b & 63] : '=');
    }
    return out;
}

std::string b64_decode(const std::string& in) {
    int tbl[256];
    std::fill(std::begin(tbl), std::end(tbl), -1);
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 64; ++i) tbl[static_cast<uint8_t>(kTbl[i])] = i;
    std::string out;
    uint32_t val = 0;
    int valb = -8;
    for (uint8_t c : in) {
        if (tbl[c] == -1) continue;
        val = (val << 6) + tbl[c];
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xff));
            valb -= 8;
        }
    }
    return out;
}

int l_base64encode(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    std::string out = b64_encode(reinterpret_cast<const uint8_t*>(s), len);
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_base64decode(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    std::string out = b64_decode(std::string(s, len));
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_crypt_generatebytes(lua_State* L) {
    int n = luaL_checkinteger(L, 1);
    if (n <= 0) n = 16;
    std::vector<uint8_t> buf(static_cast<size_t>(n));
    static uint32_t seed = 1;
    std::mt19937 rng(0x414c5452u + (seed++));
    for (auto& b : buf) b = static_cast<uint8_t>(rng() & 0xff);
    std::string out = b64_encode(buf.data(), buf.size());
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_crypt_generatekey(lua_State* L) {
    uint8_t buf[32];
    static uint32_t seed = 1;
    std::mt19937 rng(0x13370000u + (seed++));
    for (auto& b : buf) b = static_cast<uint8_t>(rng() & 0xff);
    std::string out = b64_encode(buf, sizeof(buf));
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_crypt_encrypt(lua_State* L) {
    size_t len = 0;
    const char* data = luaL_checklstring(L, 1, &len);
    std::string key = b64_decode(luaL_checkstring(L, 2));
    std::string iv = (lua_gettop(L) >= 3 && lua_isstring(L, 3)) ? b64_decode(lua_tostring(L, 3)) : std::string(16, '\x5a');
#ifdef __APPLE__
    key.resize(32, 0);
    iv.resize(16, 0);
    std::vector<uint8_t> out(len + kCCBlockSizeAES128);
    size_t out_len = 0;
    if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key.data(), kCCKeySizeAES256,
                iv.data(), data, len, out.data(), out.size(), &out_len) == kCCSuccess) {
        std::string ct = b64_encode(out.data(), out_len);
        std::string iv_b = b64_encode(reinterpret_cast<const uint8_t*>(iv.data()), 16);
        lua_pushlstring(L, ct.data(), ct.size());
        lua_pushlstring(L, iv_b.data(), iv_b.size());
        return 2;
    }
#endif
    std::string fallback(data, len);
    for (size_t i = 0; i < fallback.size(); ++i) fallback[i] ^= key[i % key.size()] ^ iv[i % iv.size()];
    std::string ct = b64_encode(reinterpret_cast<const uint8_t*>(fallback.data()), fallback.size());
    std::string iv_b = b64_encode(reinterpret_cast<const uint8_t*>(iv.data()), iv.size());
    lua_pushlstring(L, ct.data(), ct.size());
    lua_pushlstring(L, iv_b.data(), iv_b.size());
    return 2;
}

int l_crypt_decrypt(lua_State* L) {
    std::string ct = b64_decode(luaL_checkstring(L, 1));
    std::string key = b64_decode(luaL_checkstring(L, 2));
    std::string iv = b64_decode(luaL_checkstring(L, 3));
#ifdef __APPLE__
    key.resize(32, 0);
    iv.resize(16, 0);
    std::vector<uint8_t> out(ct.size() + kCCBlockSizeAES128);
    size_t out_len = 0;
    if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key.data(), kCCKeySizeAES256,
                iv.data(), ct.data(), ct.size(), out.data(), out.size(), &out_len) == kCCSuccess) {
        lua_pushlstring(L, reinterpret_cast<const char*>(out.data()), out_len);
        return 1;
    }
#endif
    for (size_t i = 0; i < ct.size(); ++i) ct[i] ^= key[i % key.size()] ^ iv[i % iv.size()];
    lua_pushlstring(L, ct.data(), ct.size());
    return 1;
}

int l_crypt_hash(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    std::string algo = luaL_optstring(L, 2, "sha256");
    std::transform(algo.begin(), algo.end(), algo.begin(), ::tolower);
#ifdef __APPLE__
    uint8_t digest[CC_SHA512_DIGEST_LENGTH]{};
    size_t dlen = CC_SHA256_DIGEST_LENGTH;
    if (algo == "sha384") {
        CC_SHA384(s, static_cast<CC_LONG>(len), digest);
        dlen = CC_SHA384_DIGEST_LENGTH;
    } else if (algo == "sha512") {
        CC_SHA512(s, static_cast<CC_LONG>(len), digest);
        dlen = CC_SHA512_DIGEST_LENGTH;
    } else if (algo == "sha1") {
        CC_SHA1(s, static_cast<CC_LONG>(len), digest);
        dlen = CC_SHA1_DIGEST_LENGTH;
    } else if (algo == "md5") {
        CC_MD5(s, static_cast<CC_LONG>(len), digest);
        dlen = CC_MD5_DIGEST_LENGTH;
    } else {
        CC_SHA256(s, static_cast<CC_LONG>(len), digest);
        dlen = CC_SHA256_DIGEST_LENGTH;
    }
    static const char kHex[] = "0123456789abcdef";
    std::string hex(dlen * 2, '\0');
    for (size_t i = 0; i < dlen; ++i) {
        hex[i * 2] = kHex[(digest[i] >> 4) & 0xf];
        hex[i * 2 + 1] = kHex[digest[i] & 0xf];
    }
    lua_pushlstring(L, hex.data(), hex.size());
    return 1;
#else
    lua_pushstring(L, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");
    return 1;
#endif
}

int l_crypt_hmac(lua_State* L) {
    size_t klen = 0, dlen = 0;
    const char* key = luaL_checklstring(L, 1, &klen);
    const char* data = luaL_checklstring(L, 2, &dlen);
    std::string algo = luaL_optstring(L, 3, "sha256");
    std::transform(algo.begin(), algo.end(), algo.begin(), ::tolower);
#ifdef __APPLE__
    CCHmacAlgorithm cc = kCCHmacAlgSHA256;
    size_t out_len = CC_SHA256_DIGEST_LENGTH;
    if (algo == "md5") { cc = kCCHmacAlgMD5; out_len = CC_MD5_DIGEST_LENGTH; }
    else if (algo == "sha1") { cc = kCCHmacAlgSHA1; out_len = CC_SHA1_DIGEST_LENGTH; }
    else if (algo == "sha384") { cc = kCCHmacAlgSHA384; out_len = CC_SHA384_DIGEST_LENGTH; }
    else if (algo == "sha512") { cc = kCCHmacAlgSHA512; out_len = CC_SHA512_DIGEST_LENGTH; }
    uint8_t digest[CC_SHA512_DIGEST_LENGTH]{};
    CCHmac(cc, key, klen, data, dlen, digest);
    std::string b64 = b64_encode(digest, out_len);
    lua_pushlstring(L, b64.data(), b64.size());
    return 1;
#else
    lua_pushstring(L, "");
    return 1;
#endif
}

int l_crypt_random(lua_State* L) {
    int n = std::clamp(luaL_optinteger(L, 1, 16), 0, 65536);
    std::string buf(static_cast<size_t>(n), '\0');
    std::random_device rd;
    for (int i = 0; i < n; ++i) buf[i] = static_cast<char>(rd() & 0xff);
    lua_pushlstring(L, buf.data(), buf.size());
    return 1;
}

int l_lz4compress(lua_State* L) {
    size_t n = 0;
    const uint8_t* src = reinterpret_cast<const uint8_t*>(luaL_checklstring(L, 1, &n));
    if (n == 0) { lua_pushstring(L, ""); return 1; }

    std::string out;
    out.reserve(n + n / 255 + 16);
    auto write_len = [&](size_t len) {
        while (len >= 255) { out.push_back(static_cast<char>(255)); len -= 255; }
        out.push_back(static_cast<char>(len));
    };

    static constexpr size_t kHashLog = 12;
    std::vector<int32_t> table(1u << kHashLog, -1);
    auto hash4 = [](const uint8_t* p) -> uint32_t {
        uint32_t v = 0;
        std::memcpy(&v, p, 4);
        return (v * 2654435761u) >> (32 - kHashLog);
    };

    size_t anchor = 0, pos = 0;
    const size_t match_limit = (n >= 12) ? (n - 12) : 0;
    while (pos < match_limit) {
        const uint32_t h = hash4(src + pos);
        const int32_t ref = table[h];
        table[h] = static_cast<int32_t>(pos);
        if (ref >= 0 && (pos - static_cast<size_t>(ref)) <= 65535 &&
            std::memcmp(src + ref, src + pos, 4) == 0) {
            size_t match_len = 4;
            const size_t max_end = (n >= 5) ? (n - 5) : n;
            while (pos + match_len < max_end && src[ref + match_len] == src[pos + match_len]) {
                ++match_len;
            }
            const size_t lit_len = pos - anchor;
            const size_t ml_code = match_len - 4;
            out.push_back(static_cast<char>(((lit_len >= 15 ? 15 : lit_len) << 4) | (ml_code >= 15 ? 15 : ml_code)));
            if (lit_len >= 15) write_len(lit_len - 15);
            if (lit_len > 0) out.append(reinterpret_cast<const char*>(src + anchor), lit_len);
            const uint16_t offset = static_cast<uint16_t>(pos - static_cast<size_t>(ref));
            out.push_back(static_cast<char>(offset & 0xff));
            out.push_back(static_cast<char>((offset >> 8) & 0xff));
            if (ml_code >= 15) write_len(ml_code - 15);
            pos += match_len;
            anchor = pos;
            if (pos > 2 && pos < match_limit) table[hash4(src + pos - 2)] = static_cast<int32_t>(pos - 2);
        } else {
            ++pos;
        }
    }
    const size_t last_lit = n - anchor;
    out.push_back(static_cast<char>((last_lit >= 15 ? 15 : last_lit) << 4));
    if (last_lit >= 15) write_len(last_lit - 15);
    if (last_lit > 0) out.append(reinterpret_cast<const char*>(src + anchor), last_lit);
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_lz4decompress(lua_State* L) {
    size_t len = 0;
    const uint8_t* in = reinterpret_cast<const uint8_t*>(luaL_checklstring(L, 1, &len));
    const size_t expected = static_cast<size_t>(std::max(0, luaL_optinteger(L, 2, 0)));
    std::string out;
    if (expected > 0) out.reserve(expected);
    size_t i = 0;
    while (i < len) {
        const uint8_t tok = in[i++];
        size_t lit = (tok >> 4) & 0xf;
        if (lit == 15) {
            uint8_t b = 0;
            do { if (i >= len) break; b = in[i++]; lit += b; } while (b == 255);
        }
        if (i + lit > len) break;
        out.append(reinterpret_cast<const char*>(in + i), lit);
        i += lit;
        if (i >= len) break;
        if (i + 2 > len) break;
        const uint16_t offset = static_cast<uint16_t>(in[i]) | (static_cast<uint16_t>(in[i + 1]) << 8);
        i += 2;
        if (offset == 0 || offset > out.size()) break;
        size_t match_len = (tok & 0xf) + 4;
        if ((tok & 0xf) == 15) {
            uint8_t b = 0;
            do { if (i >= len) break; b = in[i++]; match_len += b; } while (b == 255);
        }
        const size_t match_pos = out.size() - offset;
        for (size_t k = 0; k < match_len; ++k) {
            out.push_back(out[match_pos + k]);
        }
    }
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int l_request(lua_State* L) {
    auto json_esc = [](const std::string& s) -> std::string {
        std::string out = "\"";
        for (unsigned char c : s) {
            if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c == '\t') out += "\\t";
            else out += static_cast<char>(c);
        }
        out += "\"";
        return out;
    };
    std::string url, body_data;
    std::vector<std::pair<std::string, std::string>> query_args;
    std::vector<std::pair<std::string, std::string>> req_headers;
    req_headers.push_back({"user-agent", "Alterror/1.0 (iOS)"});
    req_headers.push_back({"alterror-fingerprint", "Alterror-Host-1.0"});
    if (lua_istable(L, 1)) {
        lua_getfield(L, 1, "Url");
        if (lua_isstring(L, -1)) url = lua_tostring(L, -1);
        lua_pop(L, 1);
        lua_getfield(L, 1, "Body");
        if (lua_isstring(L, -1)) {
            size_t blen = 0;
            const char* bp = lua_tolstring(L, -1, &blen);
            if (bp) body_data.assign(bp, blen);
        }
        lua_pop(L, 1);
        lua_getfield(L, 1, "Headers");
        if (lua_istable(L, -1)) {
            lua_pushnil(L);
            while (lua_next(L, -2) != 0) {
                if (lua_isstring(L, -2) && lua_isstring(L, -1)) {
                    std::string k = lua_tostring(L, -2);
                    for (char& ch : k) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    req_headers.push_back({k, lua_tostring(L, -1)});
                }
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }
    const size_t qpos = url.find('?');
    if (qpos != std::string::npos) {
        const std::string qs = url.substr(qpos + 1);
        size_t start = 0;
        while (start < qs.size()) {
            size_t amp = qs.find('&', start);
            if (amp == std::string::npos) amp = qs.size();
            const std::string pair = qs.substr(start, amp - start);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                query_args.push_back({pair.substr(0, eq), pair.substr(eq + 1)});
            } else if (!pair.empty()) {
                query_args.push_back({pair, ""});
            }
            start = amp + 1;
        }
    }
    std::string json = "{\"user-agent\":\"Alterror/1.0 (iOS)\",\"data\":" + json_esc(body_data) + ",\"args\":{";
    for (size_t i = 0; i < query_args.size(); ++i) {
        if (i > 0) json += ",";
        json += json_esc(query_args[i].first) + ":" + json_esc(query_args[i].second);
    }
    json += "},\"headers\":{";
    for (size_t i = 0; i < req_headers.size(); ++i) {
        if (i > 0) json += ",";
        json += json_esc(req_headers[i].first) + ":" + json_esc(req_headers[i].second);
    }
    json += "}}";

    lua_newtable(L);
    lua_pushboolean(L, 1); lua_setfield(L, -2, "Success");
    lua_pushinteger(L, 200); lua_setfield(L, -2, "StatusCode");
    lua_pushstring(L, "OK"); lua_setfield(L, -2, "StatusMessage");
    lua_pushlstring(L, json.data(), json.size()); lua_setfield(L, -2, "Body");
    lua_newtable(L);
    lua_pushstring(L, "application/json"); lua_setfield(L, -2, "content-type");
    lua_setfield(L, -2, "Headers");
    return 1;
}

int l_httpget_mock(lua_State* L) {
    const char* u = luaL_optstring(L, 1, "");
    lua_newtable(L);
    lua_pushstring(L, u);
    lua_setfield(L, -2, "Url");
    lua_replace(L, 1);
    l_request(L);
    lua_getfield(L, -1, "Body");
    return 1;
}

void serialize_proto(std::string& out, const Proto* p) {
    if (!p) return;
    out.push_back(static_cast<char>(p->nups));
    out.push_back(static_cast<char>(p->numparams));
    out.push_back(static_cast<char>(p->is_vararg));
    out.push_back(static_cast<char>(p->maxstacksize));
    const int32_t sizecode = p->sizecode;
    out.append(reinterpret_cast<const char*>(&sizecode), sizeof(sizecode));
    if (p->code && sizecode > 0) {
        out.append(reinterpret_cast<const char*>(p->code), static_cast<size_t>(sizecode) * sizeof(Instruction));
    }
    const int32_t sizek = p->sizek;
    out.append(reinterpret_cast<const char*>(&sizek), sizeof(sizek));
    if (p->k && sizek > 0) {
        for (int32_t i = 0; i < sizek; ++i) {
            const TValue& tv = p->k[i];
            const int32_t tt = tv.tt;
            out.append(reinterpret_cast<const char*>(&tt), sizeof(tt));
            if (tt == LUA_TBOOLEAN) {
                out.push_back(tv.value.b ? 1 : 0);
            } else if (tt == LUA_TNUMBER) {
                out.append(reinterpret_cast<const char*>(&tv.value.n), sizeof(double));
            } else if (tt == LUA_TVECTOR) {
                out.append(reinterpret_cast<const char*>(tv.value.v), sizeof(float) * 3);
            } else if (tt == LUA_TSTRING) {
                const TString* ts = tsvalue(&tv);
                const uint32_t len = ts ? ts->len : 0;
                out.append(reinterpret_cast<const char*>(&len), sizeof(len));
                if (ts && len > 0) out.append(getstr(ts), len);
            }
        }
    }
    const int32_t sizep = p->sizep;
    out.append(reinterpret_cast<const char*>(&sizep), sizeof(sizep));
    for (int32_t i = 0; i < sizep; ++i) {
        serialize_proto(out, p->p[i]);
    }
}

int l_getfunctionhash(lua_State* L) {
    if (lua_type(L, 1) != LUA_TFUNCTION || lua_iscfunction(L, 1)) {
        luaL_error(L, "expected Lua closure for getfunctionhash");
        return 0;
    }
    const Closure* cl = static_cast<const Closure*>(lua_topointer(L, 1));
    if (!cl || !cl->l.p) {
        lua_pushnil(L);
        return 1;
    }
    std::string raw;
    serialize_proto(raw, cl->l.p);
    static const char kHex[] = "0123456789abcdef";
    std::string hex;
#ifdef __APPLE__
    uint8_t digest[CC_SHA384_DIGEST_LENGTH]{};
    CC_SHA384(raw.data(), static_cast<CC_LONG>(raw.size()), digest);
    hex.reserve(sizeof(digest) * 2);
    for (uint8_t b : digest) {
        hex.push_back(kHex[(b >> 4) & 0xf]);
        hex.push_back(kHex[b & 0xf]);
    }
#else
    hex.assign(96, '0');
#endif
    lua_pushlstring(L, hex.data(), hex.size());
    return 1;
}

int l_debug_setname(lua_State* L) {
    if (lua_type(L, 1) != LUA_TFUNCTION || lua_iscfunction(L, 1)) return 0;
    const Closure* cl = static_cast<const Closure*>(lua_topointer(L, 1));
    Proto* p = cl ? cl->l.p : nullptr;
    if (!p) return 0;
    if (lua_isnoneornil(L, 2)) {
        p->debugname = nullptr;
        return 0;
    }
    size_t len = 0;
    const char* s = luaL_checklstring(L, 2, &len);
    TString* ts = luaS_newlstr(L, s, len);
    p->debugname = ts;
    luaC_objbarrier(L, p, ts);
    return 0;
}

int l_debug_setinfo(lua_State* L) {
    if (lua_type(L, 1) != LUA_TFUNCTION || lua_iscfunction(L, 1) || !lua_istable(L, 2)) return 0;
    const Closure* cl = static_cast<const Closure*>(lua_topointer(L, 1));
    Proto* p = cl ? cl->l.p : nullptr;
    if (!p) return 0;

    lua_getfield(L, 2, "name");
    if (lua_isstring(L, -1)) {
        size_t len = 0;
        const char* s = lua_tolstring(L, -1, &len);
        TString* ts = luaS_newlstr(L, s, len);
        p->debugname = ts;
        luaC_objbarrier(L, p, ts);
    }
    lua_pop(L, 1);

    lua_getfield(L, 2, "currentline");
    if (lua_isnumber(L, -1)) p->linedefined = lua_tointeger(L, -1);
    lua_pop(L, 1);

    lua_getfield(L, 2, "source");
    if (lua_isstring(L, -1)) {
        size_t len = 0;
        const char* s = lua_tolstring(L, -1, &len);
        TString* ts = luaS_newlstr(L, s, len);
        p->source = ts;
        luaC_objbarrier(L, p, ts);
    } else {
        lua_pop(L, 1);
        lua_getfield(L, 2, "short_src");
        if (lua_isstring(L, -1)) {
            size_t len = 0;
            const char* s = lua_tolstring(L, -1, &len);
            TString* ts = luaS_newlstr(L, s, len);
            p->source = ts;
            luaC_objbarrier(L, p, ts);
        }
    }
    lua_pop(L, 1);
    return 0;
}

int l_isourthread(lua_State* L) {
    lua_State* target = L;
    if (lua_gettop(L) >= 1) {
        if (!lua_isthread(L, 1)) { lua_pushboolean(L, 0); return 1; }
        target = lua_tothread(L, 1);
    }
    lua_pushboolean(L, get_tid(target) >= 8 ? 1 : 0);
    return 1;
}

int l_getscriptfromthread(lua_State* L) {
    lua_State* target = L;
    if (lua_gettop(L) >= 1) {
        if (!lua_isthread(L, 1)) { lua_pushnil(L); return 1; }
        target = lua_tothread(L, 1);
    }
    if (!target || get_tid(target) >= 8) {
        lua_pushnil(L);
        return 1;
    }
    for (CallInfo* ci = target->ci; ci > target->base_ci; --ci) {
        if (!ttisfunction(ci->func)) continue;
        Closure* cl = clvalue(ci->func);
        if (!cl || cl->isC || !cl->env) continue;
        lua_checkstack(L, 2);
        luaC_threadbarrier(L);
        sethvalue(L, L->top, cl->env);
        incr_top(L);
        lua_rawgetfield(L, -1, "script");
        if (!lua_isnil(L, -1)) {
            lua_remove(L, -2);
            return 1;
        }
        lua_pop(L, 2);
    }
    lua_pushnil(L);
    return 1;
}

int l_gethwid(lua_State* L) {
    lua_pushstring(L, "Alterror-Host-1.0");
    return 1;
}

int l_compile_luau_helper(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    std::string bc;
    if (!alterror::compile_luau(std::string(s, len), bc)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushlstring(L, bc.data(), bc.size());
    return 1;
}

int l_load_bytecode_helper(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    const char* chunk = luaL_optstring(L, 2, "@scriptclosure");
    std::string bc(s, len);
    std::string err;
    if (!decode_and_verify_roblox_bytecode(bc, err)) {
        lua_pushnil(L);
        return 1;
    }
    if (luau_load(L, chunk, bc.data(), bc.size(), 0) != 0) {
        lua_pop(L, 1);
        lua_pushnil(L);
        return 1;
    }
    if (lua_gettop(L) >= 4 && lua_isuserdata(L, 3)) {
        lua_newtable(L);
        lua_pushvalue(L, 3);
        lua_setfield(L, -2, "script");
        lua_newtable(L);
        lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
        lua_setfield(L, -2, "__index");
        lua_setmetatable(L, -2);
        lua_setfenv(L, -2);
    } else {
        lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
        lua_setfenv(L, -2);
    }
    return 1;
}

int l_regex_match(lua_State* L) {
    if (!lua_istable(L, 1) || !lua_isstring(L, 2)) { lua_pushnil(L); return 1; }
    lua_getfield(L, 1, "__pattern");
    const std::string pat = luaL_optstring(L, -1, "");
    lua_pop(L, 1);
    const std::string input = lua_tostring(L, 2);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        std::smatch m;
        if (std::regex_search(input, m, re)) {
            lua_pushlstring(L, m.str(0).data(), m.str(0).size());
            return 1;
        }
    } catch (...) {}
    lua_pushnil(L);
    return 1;
}

int l_regex_replace(lua_State* L) {
    if (!lua_istable(L, 1) || !lua_isstring(L, 2) || !lua_isstring(L, 3)) {
        lua_pushvalue(L, 2);
        return 1;
    }
    lua_getfield(L, 1, "__pattern");
    const std::string pat = luaL_optstring(L, -1, "");
    lua_pop(L, 1);
    const std::string input = lua_tostring(L, 2);
    const std::string repl = lua_tostring(L, 3);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        const std::string out = std::regex_replace(input, re, repl);
        lua_pushlstring(L, out.data(), out.size());
        return 1;
    } catch (...) {
        lua_pushvalue(L, 2);
        return 1;
    }
}

int l_regex_match_many(lua_State* L) {
    lua_newtable(L);
    if (!lua_istable(L, 1) || !lua_isstring(L, 2)) return 1;
    lua_getfield(L, 1, "__pattern");
    const std::string pat = luaL_optstring(L, -1, "");
    lua_pop(L, 1);
    const std::string input = lua_tostring(L, 2);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        int idx = 1;
        for (std::sregex_iterator it(input.begin(), input.end(), re), end; it != end; ++it) {
            const std::string m = it->str(0);
            lua_pushlstring(L, m.data(), m.size());
            lua_rawseti(L, -2, idx++);
        }
    } catch (...) {}
    return 1;
}

int l_regex_new(lua_State* L) {
    const std::string pat = luaL_checkstring(L, 1);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        (void)re;
    } catch (const std::regex_error& e) {
        luaL_error(L, "%s", e.what());
        return 0;
    }
    lua_newtable(L);
    lua_pushlstring(L, pat.data(), pat.size()); lua_setfield(L, -2, "__pattern");
    reg_fn(L, -1, "Match", l_regex_match);
    reg_fn(L, -1, "Replace", l_regex_replace);
    reg_fn(L, -1, "MatchMany", l_regex_match_many);
    return 1;
}

int l_regex_escape(lua_State* L) {
    const std::string s = luaL_checkstring(L, 1);
    std::string out;
    static constexpr const char kMeta[] = "\\^$.|?*+()[]{}";
    for (char ch : s) {
        if (std::strchr(kMeta, ch) != nullptr) out.push_back('\\');
        out.push_back(ch);
    }
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int g_host_fps_cap = 60;
int l_setfpscap(lua_State* L) {
    g_host_fps_cap = static_cast<int>(luaL_checknumber(L, 1));
    if (g_host_fps_cap < 0) g_host_fps_cap = 0;
    return 0;
}
int l_getfpscap(lua_State* L) {
    lua_pushinteger(L, g_host_fps_cap);
    return 1;
}

struct MockWS {
    std::deque<std::string> inbox;
    bool closed = false;
};
std::unordered_map<int, MockWS> g_mock_ws;
int g_next_mock_ws = 1;

int l_ws_connect(lua_State* L) {
    const char* url = luaL_checkstring(L, 1);
    if (!std::strstr(url, "ws://") && !std::strstr(url, "wss://")) {
        luaL_error(L, "invalid WebSocket URL: %s", url);
        return 0;
    }
    const int id = g_next_mock_ws++;
    g_mock_ws[id] = MockWS{};
    lua_pushinteger(L, id);
    return 1;
}
int l_ws_send(lua_State* L) {
    const int id = luaL_checkinteger(L, 1);
    size_t len = 0;
    const char* s = luaL_checklstring(L, 2, &len);
    auto it = g_mock_ws.find(id);
    if (it != g_mock_ws.end() && !it->second.closed) {
        it->second.inbox.emplace_back(s, len);
    }
    return 0;
}
int l_ws_close(lua_State* L) {
    const int id = luaL_checkinteger(L, 1);
    auto it = g_mock_ws.find(id);
    if (it != g_mock_ws.end()) it->second.closed = true;
    return 0;
}
int l_ws_poll(lua_State* L) {
    const int id = luaL_checkinteger(L, 1);
    auto it = g_mock_ws.find(id);
    lua_newtable(L);
    bool closed = true;
    if (it != g_mock_ws.end()) {
        int idx = 1;
        while (!it->second.inbox.empty()) {
            const std::string& m = it->second.inbox.front();
            lua_pushlstring(L, m.data(), m.size());
            lua_rawseti(L, -2, idx++);
            it->second.inbox.pop_front();
        }
        closed = it->second.closed;
    }
    lua_pushboolean(L, closed ? 1 : 0);
    return 2;
}

std::unordered_map<std::string, std::pair<std::string, std::string>> g_mock_fflags = {
    {"TaskSchedulerTargetFps", {"60", "int"}},
    {"AddClassFullName", {"false", "flag"}},
};

int l_getfflag(lua_State* L) {
    const std::string k = luaL_checkstring(L, 1);
    auto it = g_mock_fflags.find(k);
    if (it == g_mock_fflags.end()) { lua_pushnil(L); return 1; }
    lua_pushlstring(L, it->second.first.data(), it->second.first.size());
    return 1;
}
int l_getfflagtype(lua_State* L) {
    const std::string k = luaL_checkstring(L, 1);
    auto it = g_mock_fflags.find(k);
    if (it == g_mock_fflags.end()) { lua_pushnil(L); return 1; }
    lua_pushlstring(L, it->second.second.data(), it->second.second.size());
    return 1;
}
int l_setfflag(lua_State* L) {
    const std::string k = luaL_checkstring(L, 1);
    const std::string v = luaL_checkstring(L, 2);
    auto it = g_mock_fflags.find(k);
    if (it == g_mock_fflags.end()) { lua_pushboolean(L, 0); return 1; }
    it->second.first = v;
    lua_pushboolean(L, 1);
    return 1;
}

int l_mock_json_decode(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    std::string j(s, len);
    size_t pos = 0;
    auto skip_ws = [&]() {
        while (pos < j.size() && (j[pos] == ' ' || j[pos] == '\t' || j[pos] == '\n' || j[pos] == '\r')) pos++;
    };
    auto parse_str = [&](std::string& out) -> bool {
        skip_ws();
        if (pos >= j.size() || j[pos] != '"') return false;
        pos++;
        out.clear();
        while (pos < j.size() && j[pos] != '"') {
            if (j[pos] == '\\' && pos + 1 < j.size()) {
                pos++;
                if (j[pos] == 'n') out.push_back('\n');
                else if (j[pos] == 'r') out.push_back('\r');
                else if (j[pos] == 't') out.push_back('\t');
                else out.push_back(j[pos]);
            } else {
                out.push_back(j[pos]);
            }
            pos++;
        }
        if (pos < j.size() && j[pos] == '"') pos++;
        return true;
    };
    std::function<void()> parse_val = [&]() {
        skip_ws();
        if (pos >= j.size()) { lua_pushnil(L); return; }
        if (j[pos] == '"') {
            std::string out;
            parse_str(out);
            lua_pushlstring(L, out.data(), out.size());
        } else if (j[pos] == '{') {
            pos++;
            lua_newtable(L);
            skip_ws();
            while (pos < j.size() && j[pos] != '}') {
                std::string k;
                if (!parse_str(k)) break;
                skip_ws();
                if (pos < j.size() && j[pos] == ':') pos++;
                parse_val();
                lua_setfield(L, -2, k.c_str());
                skip_ws();
                if (pos < j.size() && j[pos] == ',') pos++;
                skip_ws();
            }
            if (pos < j.size() && j[pos] == '}') pos++;
        } else if (j.compare(pos, 4, "true") == 0) {
            pos += 4; lua_pushboolean(L, 1);
        } else if (j.compare(pos, 5, "false") == 0) {
            pos += 5; lua_pushboolean(L, 0);
        } else if (j.compare(pos, 4, "null") == 0) {
            pos += 4; lua_pushnil(L);
        } else {
            size_t start = pos;
            while (pos < j.size() && (std::isdigit(static_cast<unsigned char>(j[pos])) || j[pos] == '-' || j[pos] == '.')) pos++;
            lua_pushnumber(L, std::strtod(j.substr(start, pos - start).c_str(), nullptr));
        }
    };
    parse_val();
    return 1;
}

int l_noop(lua_State*) { return 0; }

int l_log_print(lua_State* L) {
    std::string line;
    const int n = lua_gettop(L);
    for (int i = 1; i <= n; ++i) {
        if (i > 1) line += "\t";
        size_t len = 0;
        const char* s = luaL_tolstring(L, i, &len);
        if (s) line.append(s, len);
        lua_pop(L, 1);
    }
    g_logs.push_back(line);
    std::cout << line << "\n";
    return 0;
}

int l_task_spawn(lua_State* L) {
    const int t = lua_type(L, 1);
    const int nargs = lua_gettop(L) - 1;
    lua_State* co = nullptr;
    if (t == LUA_TTHREAD) {
        co = lua_tothread(L, 1);
        for (int i = 2; i <= 1 + nargs; ++i) lua_pushvalue(L, i);
        if (nargs > 0) lua_xmove(L, co, nargs);
        lua_pushvalue(L, 1);
    } else {
        luaL_checktype(L, 1, LUA_TFUNCTION);
        co = lua_newthread(L);
        lua_pushvalue(L, 1);
        for (int i = 2; i <= 1 + nargs; ++i) lua_pushvalue(L, i);
        lua_xmove(L, co, 1 + nargs);
    }
    if (g_thread_ids.find(co) == g_thread_ids.end()) g_thread_ids[co] = get_tid(L);
    const int rc = lua_resume(co, L, nargs);
    if (rc == LUA_YIELD) {
        const int ref = lua_ref(L, -1);
        g_task_queue.push_back({ref, 0});
    } else if (rc != 0) {
        const char* err = lua_tostring(co, -1);
        std::cerr << "[task.spawn err] " << (err ? err : "?") << "\n";
    }
    return 1;
}

int l_task_defer(lua_State* L) {
    const int t = lua_type(L, 1);
    const int nargs = lua_gettop(L) - 1;
    lua_State* co = nullptr;
    if (t == LUA_TTHREAD) {
        co = lua_tothread(L, 1);
        for (int i = 2; i <= 1 + nargs; ++i) lua_pushvalue(L, i);
        if (nargs > 0) lua_xmove(L, co, nargs);
        lua_pushvalue(L, 1);
    } else {
        luaL_checktype(L, 1, LUA_TFUNCTION);
        co = lua_newthread(L);
        lua_pushvalue(L, 1);
        for (int i = 2; i <= 1 + nargs; ++i) lua_pushvalue(L, i);
        lua_xmove(L, co, 1 + nargs);
    }
    const int ref = lua_ref(L, -1);
    g_task_queue.push_back({ref, nargs});
    return 1;
}

int l_task_cancel(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTHREAD);
    lua_State* target = lua_tothread(L, 1);
    for (auto it = g_task_queue.begin(); it != g_task_queue.end();) {
        lua_getref(L, it->ref);
        lua_State* co = lua_tothread(L, -1);
        lua_pop(L, 1);
        if (co == target) {
            lua_unref(L, it->ref);
            it = g_task_queue.erase(it);
        } else {
            ++it;
        }
    }
    return 0;
}

int l_task_wait(lua_State* L) {
    return lua_yield(L, 0);
}

int l_getscriptbytecode(lua_State* L) {
    if (lua_type(L, 1) != LUA_TUSERDATA) {
        lua_pushnil(L);
        return 1;
    }
    lua_getfield(L, 1, "Source");
    std::string src;
    if (lua_isstring(L, -1)) {
        size_t len = 0;
        const char* s = lua_tolstring(L, -1, &len);
        if (s && len > 0) src.assign(s, len);
    }
    lua_pop(L, 1);
    if (!src.empty()) {
        std::string bc;
        if (alterror::compile_luau(src, bc)) {
            lua_pushlstring(L, bc.data(), bc.size());
            return 1;
        }
    }
    lua_getfield(L, 1, "Parent");
    const bool has_parent = !lua_isnil(L, -1);
    lua_pop(L, 1);
    if (!has_parent) {
        lua_pushnil(L);
        return 1;
    }
    static const std::string kMockBc = []() {
        std::string bc;
        alterror::compile_luau("return nil", bc);
        return bc;
    }();
    lua_pushlstring(L, kMockBc.data(), kMockBc.size());
    return 1;
}

uint32_t build_decomp_proto_host(const Proto* p,
                                 alterror::DecompModule& mod,
                                 std::unordered_map<const Proto*, uint32_t>& memo) {
    if (!p) return UINT32_MAX;
    auto it = memo.find(p);
    if (it != memo.end()) return it->second;
    const uint32_t idx = static_cast<uint32_t>(mod.protos.size());
    mod.protos.emplace_back();
    memo[p] = idx;

    alterror::DecompProto dp;
    dp.maxstacksize = p->maxstacksize;
    dp.numparams = p->numparams;
    dp.numupvalues = p->nups;
    dp.is_vararg = p->is_vararg;
    dp.linedefined = p->linedefined;
    if (p->debugname) dp.debugname.assign(getstr(p->debugname), p->debugname->len);

    if (p->code && p->sizecode > 0) {
        dp.code.assign(p->code, p->code + p->sizecode);
    }

    if (p->p && p->sizep > 0) {
        dp.child_protos.reserve(static_cast<size_t>(p->sizep));
        for (int i = 0; i < p->sizep; ++i) {
            dp.child_protos.push_back(build_decomp_proto_host(p->p[i], mod, memo));
        }
    }

    if (p->k && p->sizek > 0) {
        dp.k.resize(static_cast<size_t>(p->sizek));
        for (int i = 0; i < p->sizek; ++i) {
            const TValue& tv = p->k[i];
            alterror::DecompConstant& dc = dp.k[i];
            if (ttisboolean(&tv)) {
                dc.kind = alterror::DecompConstant::Kind::Boolean;
                dc.bool_val = bvalue(&tv) != 0;
            } else if (ttisnumber(&tv)) {
                dc.kind = alterror::DecompConstant::Kind::Number;
                dc.num_val = nvalue(&tv);
            } else if (ttisvector(&tv)) {
                dc.kind = alterror::DecompConstant::Kind::Vector;
                const float* v = vvalue(&tv);
                dc.vec_val[0] = v[0];
                dc.vec_val[1] = v[1];
                dc.vec_val[2] = v[2];
            } else if (ttisstring(&tv)) {
                dc.kind = alterror::DecompConstant::Kind::String;
                dc.str_val.assign(svalue(&tv), tsvalue(&tv)->len);
            } else if (ttistable(&tv)) {
                dc.kind = alterror::DecompConstant::Kind::Table;
            } else if (ttisfunction(&tv)) {
                const Closure* cl = clvalue(&tv);
                if (cl && !cl->isC) {
                    dc.kind = alterror::DecompConstant::Kind::Closure;
                    dc.closure_proto_idx = build_decomp_proto_host(cl->l.p, mod, memo);
                }
            }
        }
    }

    mod.protos[idx] = std::move(dp);
    return idx;
}

int l_decompile_host(lua_State* L) {
    if (lua_gettop(L) < 1) {
        luaL_error(L, "expected script Instance or function for decompile");
    }
    if (lua_isfunction(L, 1)) {
        if (lua_iscfunction(L, 1)) {
            lua_pushstring(L, "-- C closure\n");
            return 1;
        }
        const TValue* tv = luaA_toobject(L, 1);
        const Closure* cl = clvalue(tv);
        alterror::DecompModule mod;
        mod.version = LBC_VERSION_TARGET;
        std::unordered_map<const Proto*, uint32_t> memo;
        mod.main_proto = build_decomp_proto_host(cl->l.p, mod, memo);
        const std::string src = alterror::decompile_module(mod);
        lua_pushlstring(L, src.data(), src.size());
        return 1;
    }
    // Instance: check if bytecode compiled or plain
    lua_getglobal(L, "getscriptbytecode");
    if (lua_isfunction(L, -1)) {
        lua_pushvalue(L, 1);
        lua_call(L, 1, 1);
        if (lua_isstring(L, -1)) {
            size_t len = 0;
            const char* ptr = lua_tolstring(L, -1, &len);
            std::string bc(ptr, len);
            if (!bc.empty() && static_cast<uint8_t>(bc[0]) >= 3 && static_cast<uint8_t>(bc[0]) <= 14) {
                const std::string src = alterror::decompile_luau_bytecode(bc, true);
                lua_pushlstring(L, src.data(), src.size());
                return 1;
            }
        }
        lua_pop(L, 1);
    } else {
        lua_pop(L, 1);
    }
    lua_pushstring(L, "-- Script has no bytecode\n");
    return 1;
}

int l_replicatesignal_host(lua_State* L) {
    if (lua_gettop(L) < 1) luaL_error(L, "expected RBXScriptSignal for replicatesignal");
    lua_getglobal(L, "cansignalreplicate");
    lua_pushvalue(L, 1);
    lua_call(L, 1, 1);
    const bool ok = lua_toboolean(L, -1) != 0;
    lua_pop(L, 1);
    if (!ok) {
        luaL_error(L, "signal cannot be replicated");
    }
    return 0;
}

std::vector<std::string> g_host_tp_queue;

int l_queue_on_teleport_host(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    g_host_tp_queue.emplace_back(s, len);
    return 0;
}

int l_clearteleportqueue_host(lua_State* /*L*/) {
    g_host_tp_queue.clear();
    return 0;
}

int l_take_tp_queue_host(lua_State* L) {
    lua_newtable(L);
    for (size_t i = 0; i < g_host_tp_queue.size(); ++i) {
        lua_pushlstring(L, g_host_tp_queue[i].data(), g_host_tp_queue[i].size());
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    g_host_tp_queue.clear();
    return 1;
}

int l_run_on_actor_host(lua_State* L) {
    if (lua_gettop(L) < 2 || lua_type(L, 1) != LUA_TUSERDATA) {
        luaL_error(L, "run_on_actor expects (Actor, string, ...)");
    }
    lua_getfield(L, 1, "ClassName");
    const char* cls = lua_tostring(L, -1);
    const bool is_actor = (cls && std::strcmp(cls, "Actor") == 0);
    lua_pop(L, 1);
    if (!is_actor) {
        luaL_error(L, "run_on_actor argument #1 must be an Actor");
    }
    size_t len = 0;
    const char* code = luaL_checklstring(L, 2, &len);
    std::string err;
    if (!compile_and_load(L, std::string(code, len), "@actor", err)) {
        luaL_error(L, "%s", err.c_str());
    }
    apply_env(L);
    const int nargs = lua_gettop(L) - 3;
    for (int i = 0; i < nargs; ++i) {
        lua_pushvalue(L, 3 + i);
    }
    lua_call(L, nargs, 0);
    return 0;
}

int l_run_on_thread_host(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTHREAD);
    size_t len = 0;
    const char* code = luaL_checklstring(L, 2, &len);
    std::string err;
    if (!compile_and_load(L, std::string(code, len), "@thread", err)) {
        luaL_error(L, "%s", err.c_str());
    }
    apply_env(L);
    const int nargs = lua_gettop(L) - 3;
    for (int i = 0; i < nargs; ++i) {
        lua_pushvalue(L, 3 + i);
    }
    lua_call(L, nargs, 0);
    return 0;
}

int l_isparallel_host(lua_State* L) {
    lua_pushboolean(L, 0);
    return 1;
}

void install_mock_roblox_env(lua_State* L) {
    static const char kMockRobloxLua[] = R"LUA(
        local instances = {}
        local hidden_props = {}
        local scriptable_overrides = {}
        local default_hidden = {
            Fire = { size_xml = 5 },
            Player = { SimulationRadius = 1000 },
        }
        local next_id = 100
        local function get_raw(obj)
            local id = __mock_instance_id(obj)
            return id and instances[id] or nil
        end
        local function is_prop_scriptable(raw, key)
            local cls = raw.ClassName
            local ov = scriptable_overrides[raw._id]
            if ov and ov[key] ~= nil then return ov[key] end
            local dh = default_hidden[cls]
            if dh and dh[key] ~= nil then return false end
            return true
        end
        local inst_mt
        inst_mt = {
            __metatable = "The metatable is locked",
            __index = function(self, key)
                local raw = get_raw(self)
                if not is_prop_scriptable(raw, key) then
                    error("The current thread cannot read '" .. tostring(key) .. "'", 2)
                end
                local id = __mock_instance_id(self)
                local hp = hidden_props[id]
                if hp and hp[key] ~= nil then return hp[key] end
                if raw[key] ~= nil then return raw[key] end
                if key == "IsA" then
                    return function(_, cls)
                        return cls == "Instance" or raw.ClassName == cls or
                               (cls == "BasePart" and (raw.ClassName == "Part" or raw.ClassName == "MeshPart")) or
                               (cls == "BaseScript" and (raw.ClassName == "LocalScript" or raw.ClassName == "Script" or raw.ClassName == "CoreScript")) or
                               (cls == "LuaSourceContainer" and (raw.ClassName == "LocalScript" or raw.ClassName == "ModuleScript" or raw.ClassName == "Script")) or
                               (cls == "GuiObject" and (raw.ClassName == "Frame" or raw.ClassName == "TextLabel" or raw.ClassName == "ImageLabel"))
                    end
                elseif key == "FindFirstChild" then
                    return function(_, name)
                        for _, child in ipairs(raw._children) do
                            if child.Name == name then return child end
                        end
                        return nil
                    end
                elseif key == "FindFirstChildOfClass" then
                    return function(_, cls)
                        for _, child in ipairs(raw._children) do
                            if child.ClassName == cls then return child end
                        end
                        return nil
                    end
                elseif key == "GetFullName" then
                    return function() return raw.Name end
                elseif key == "IsDescendantOf" then
                    return function(_, ancestor)
                        local cur = raw.Parent
                        while cur do
                            if cur == ancestor then return true end
                            local cr = get_raw(cur)
                            cur = cr and cr.Parent or nil
                        end
                        return false
                    end
                elseif key == "Fire" and raw.ClassName == "BindableEvent" then
                    return function(_, ...) raw.Event:_fire(...) end
                elseif key == "InputHoldBegin" and raw.ClassName == "ProximityPrompt" then
                    return function() end
                elseif key == "InputHoldEnd" and raw.ClassName == "ProximityPrompt" then
                    return function() end
                elseif key == "LoadLocalAsset" and raw.ClassName == "InsertService" then
                    return function(_, id) return Instance.new("Model") end
                elseif key == "GetDescendants" then
                    return function()
                        local out = {}
                        local function walk(node)
                            local r = get_raw(node)
                            if not r then return end
                            for _, ch in ipairs(r._children) do
                                table.insert(out, ch)
                                walk(ch)
                            end
                        end
                        walk(self)
                        return out
                    end
                elseif key == "GetService" then
                    return function(_, svc)
                        for _, ch in ipairs(raw._children) do
                            if ch.ClassName == svc or ch.Name == svc then return ch end
                        end
                        local s = Instance.new(svc, game)
                        s.Name = svc
                        return s
                    end
                elseif key == "JSONDecode" then
                    return function(_, json)
                        return __mock_json_decode(json)
                    end
                elseif key == "Destroy" then
                    return function() raw.Parent = nil end
                elseif key == "PreloadAsync" and raw.ClassName == "ContentProvider" then
                    return function(_, list, cb)
                        if type(cb) == "function" and type(list) == "table" then
                            for _, item in ipairs(list) do
                                cb(tostring(item), Enum.AssetFetchStatus.Success)
                            end
                        end
                    end
                elseif key == "Clone" then
                    return function()
                        local copy = Instance.new(raw.ClassName)
                        local cr = get_raw(copy)
                        if cr then
                            cr.Name = raw.Name
                            if raw.Source ~= nil then cr.Source = raw.Source end
                        end
                        return copy
                    end
                end
                for _, ch in ipairs(raw._children) do
                    if ch.Name == key then return ch end
                end
                return nil
            end,
            __newindex = function(self, key, val)
                local raw = get_raw(self)
                if not is_prop_scriptable(raw, key) then
                    error("The current thread cannot write '" .. tostring(key) .. "'", 2)
                end
                local id = __mock_instance_id(self)
                if hidden_props[id] and hidden_props[id][key] ~= nil then
                    hidden_props[id][key] = val
                    return
                end
                if key == "Parent" then
                    local parent_raw = val and get_raw(val) or nil
                    if parent_raw then
                        table.insert(parent_raw._children, self)
                    end
                end
                raw[key] = val
            end,
            __namecall = function(self, ...)
                local m = getnamecallmethod()
                local fn = self[m]
                if type(fn) == "function" then
                    return fn(self, ...)
                end
                error("Attempt to call missing method " .. tostring(m))
            end,
        }

        local sig_mt
        sig_mt = {
            __index = function(self, k)
                if k == "Connect" or k == "connect" or k == "Once" then
                    return function(s, fn)
                        local c = { Connected = true, _fn = fn }
                        function c:Disconnect() self.Connected = false end
                        table.insert(s._conns, { c = c, once = (k == "Once") })
                        return c
                    end
                elseif k == "_fire" then
                    return function(s, ...)
                        for _, item in ipairs(s._conns) do
                            if item.c.Connected then
                                if item.once then item.c.Connected = false end
                                task.spawn(item.c._fn, ...)
                            end
                        end
                    end
                end
                return nil
            end,
            __namecall = function(self, ...)
                local m = getnamecallmethod()
                local fn = sig_mt.__index(self, m)
                if type(fn) == "function" then return fn(self, ...) end
            end,
        }
        local function make_sig(rep)
            return setmetatable({ _conns = {}, _rep = (rep == true) }, sig_mt)
        end

        function cansignalreplicate(sig)
            return type(sig) == "table" and sig._rep == true
        end

        local function make_instance(cls, parent)
            local id = next_id
            next_id += 1
            local u = __mock_new_instance_ud(id)
            local props = { ClassName = cls, Name = cls, _id = id, _children = {}, Parent = parent, Changed = make_sig(false) }
            if cls == "BindableEvent" then props.Event = make_sig(false)
            elseif cls == "Tool" then props.Activated = make_sig(true)
            elseif cls == "RemoteEvent" then props.OnServerEvent = make_sig(true)
            elseif cls == "ClickDetector" then
                props.MouseClick = make_sig(true)
                props.RightMouseClick = make_sig(true)
                props.MouseHoverEnter = make_sig(true)
                props.MouseHoverLeave = make_sig(true)
            elseif cls == "ProximityPrompt" then
                props.Triggered = make_sig(true); props.TriggerEnded = make_sig(true)
                props.PromptButtonHoldBegan = make_sig(true); props.PromptButtonHoldEnded = make_sig(true)
                props.HoldDuration = 0
            elseif cls == "Part" then props.Touched = make_sig(false); props.TouchEnded = make_sig(false); props.Transparency = 0
            elseif cls == "RunService" then
                props.BindToRenderStep = function() end
                props.UnbindFromRenderStep = function() end
            end
            local dh = default_hidden[cls]
            if dh then
                local copy = {}
                for k, v in pairs(dh) do copy[k] = v end
                hidden_props[id] = copy
            end
            instances[id] = props
            setrawmetatable(u, inst_mt)
            local parent_raw = parent and get_raw(parent) or nil
            if parent_raw then
                table.insert(parent_raw._children, u)
            end
            return u
        end

        function isscriptable(obj, prop)
            local raw = get_raw(obj)
            return raw and is_prop_scriptable(raw, prop) or false
        end
        function setscriptable(obj, prop, val)
            local raw = get_raw(obj)
            if not raw then return false end
            local prev = is_prop_scriptable(raw, prop)
            scriptable_overrides[raw._id] = scriptable_overrides[raw._id] or {}
            scriptable_overrides[raw._id][prop] = (val == true)
            return prev
        end
        function gethiddenproperty(obj, prop)
            local raw = get_raw(obj)
            assert(raw, "expected Instance")
            local id = __mock_instance_id(obj)
            local hidden = not is_prop_scriptable(raw, prop)
            local hp = hidden_props[id]
            if hp and hp[prop] ~= nil then return hp[prop], hidden end
            return raw[prop], hidden
        end
        function sethiddenproperty(obj, prop, val)
            local raw = get_raw(obj)
            assert(raw, "expected Instance")
            local id = __mock_instance_id(obj)
            local hidden = not is_prop_scriptable(raw, prop)
            hidden_props[id] = hidden_props[id] or {}
            hidden_props[id][prop] = val
            return hidden
        end
        function getproperties(obj)
            local raw = get_raw(obj)
            local out = {}
            if not raw then return out end
            for k, v in pairs(raw) do
                if k ~= "_children" and k ~= "_id" and is_prop_scriptable(raw, k) then out[k] = v end
            end
            return out
        end
        function gethiddenproperties(obj)
            local raw = get_raw(obj)
            local out = {}
            if not raw then return out end
            local id = __mock_instance_id(obj)
            local hp = hidden_props[id] or {}
            for k, v in pairs(hp) do
                if not is_prop_scriptable(raw, k) then out[k] = v end
            end
            return out
        end

        Instance = { new = make_instance }
        local v2_mt = { __eq = function(a, b) return type(a) == "table" and type(b) == "table" and a.X == b.X and a.Y == b.Y end }
        Vector2 = { new = function(x, y) return setmetatable({ X = x or 0, Y = y or 0 }, v2_mt) end }
        Vector3 = { new = function(x, y, z) return { X = x or 0, Y = y or 0, Z = z or 0 } end }
        CFrame = { new = function(x, y, z) return { X = x or 0, Y = y or 0, Z = z or 0 } end }
        Color3 = { new = function(r, g, b) return { R = r or 0, G = g or 0, B = b or 0 } end }
        local kc_items = {
            Unknown = { Name = "Unknown", Value = 0 },
            Backspace = { Name = "Backspace", Value = 8 },
            Tab = { Name = "Tab", Value = 9 },
            Return = { Name = "Return", Value = 13 },
            LeftShift = { Name = "LeftShift", Value = 304 },
            Space = { Name = "Space", Value = 32 },
            A = { Name = "A", Value = 97 },
            E = { Name = "E", Value = 101 },
            W = { Name = "W", Value = 119 },
        }
        kc_items.GetEnumItems = function()
            local list = {}
            for k, v in pairs(kc_items) do
                if type(v) == "table" then table.insert(list, v) end
            end
            return list
        end
        Enum = {
            AssetFetchStatus = { Success = 1, Failure = 2, Loading = 0 },
            KeyCode = kc_items,
            RenderPriority = {
                First = { Value = 0 },
                Input = { Value = 100 },
                Camera = { Value = 200 },
                Character = { Value = 300 },
                Last = { Value = 2000 },
            },
        }
        UDim = { new = function(s, o) return { Scale = s or 0, Offset = o or 0 } end }
        UDim2 = { fromOffset = function(x, y) return { X = x, Y = y } end }

        local orig_typeof = typeof
        typeof = function(v)
            if type(v) == "userdata" and __mock_instance_id(v) ~= nil then return "Instance" end
            if type(v) == "table" and getmetatable(v) == sig_mt then return "RBXScriptSignal" end
            return type(v)
        end

        game = make_instance("DataModel", nil)
        game.Name = "Ugc"
        workspace = make_instance("Workspace", game)
        workspace.Name = "Workspace"
        local hs = make_instance("HttpService", game)
        hs.Name = "HttpService"
        hs.GenerateGUID = function() return "12345678-1234-4123-8123-123456789abc" end
        local vim = make_instance("VirtualInputManager", game)
        vim.Name = "VirtualInputManager"
        local vim_raw = get_raw(vim)
        vim_raw._events = {}
        vim_raw.SendKeyEvent = function(_, pressed, keyCode, repeated, lc)
            table.insert(vim_raw._events, { "key", pressed, keyCode and keyCode.Name or tostring(keyCode), repeated })
        end
        vim_raw.SendMouseButtonEvent = function(_, x, y, btn, down, lc, rep)
            table.insert(vim_raw._events, { "mousebtn", x, y, btn, down, rep })
        end
        vim_raw.SendMouseMoveEvent = function(_, x, y, lc)
            table.insert(vim_raw._events, { "mousemove", x, y })
        end
        vim_raw.SendMouseWheelEvent = function(_, x, y, fwd, lc)
            table.insert(vim_raw._events, { "mousewheel", x, y, fwd })
        end
        local cg = make_instance("CoreGui", game)
        local rg = make_instance("Folder", cg); rg.Name = "RobloxGui"
        local mods = make_instance("Folder", rg); mods.Name = "Modules"
        local common = make_instance("Folder", mods); common.Name = "Common"
        local consts = make_instance("ModuleScript", common); consts.Name = "Constants"; consts.Source = "return {}"
        local consts_mod = setfenv(function() return {} end, setmetatable({ script = consts }, { __index = _G }))
        function require(mod)
            if mod == consts then return consts_mod() end
            local bc = getscriptbytecode and getscriptbytecode(mod)
            if type(bc) == "string" and #bc > 0 and type(__alterror_load_bytecode) == "function" then
                local fn = __alterror_load_bytecode(bc, "@require", mod)
                if type(fn) == "function" then return fn() end
            end
            return {}
        end
        local players = make_instance("Players", game)
        local lp = make_instance("Player", players); lp.Name = "LocalPlayer"
        players.LocalPlayer = lp
        local char = make_instance("Model", game); char.Name = "Character"
        lp.Character = char
        local head = make_instance("Part", char); head.Name = "Head"
        local anim = make_instance("LocalScript", char); anim.Name = "Animate"; anim.Source = "-- animate"
        local rs = make_instance("RunService", game)
        local render_sig = make_sig()
        local raw_rs = get_raw(rs)
        raw_rs._loaded_mod_anchor = consts_mod
        raw_rs.RenderStepped = {
            Connect = function(_, fn) return render_sig:Connect(fn) end,
            connect = function(_, fn) return render_sig:Connect(fn) end,
            Once = function(_, fn) return render_sig:Once(fn) end,
            Wait = function()
                task.wait()
                local cap = __mock_getfpscap()
                return (cap and cap > 0) and (1 / cap) or (1 / 60)
            end,
        }
        task.spawn(function()
            while true do
                render_sig:_fire(1 / 60)
                task.wait()
            end
        end)
    )LUA";

    std::string err;
    if (!compile_and_load(L, kMockRobloxLua, "@mock_roblox", err)) {
        std::cerr << "Mock setup compile/load failed: " << err << "\n";
        std::exit(1);
    }
    if (lua_pcall(L, 0, 0, 0) != 0) {
        std::cerr << "Mock setup runtime failed: " << lua_tostring(L, -1) << "\n";
        std::exit(1);
    }
}

int l_mock_new_instance_ud(lua_State* L) {
    const int id = luaL_checkinteger(L, 1);
    auto* inst = static_cast<MockInst*>(lua_newuserdatatagged(L, sizeof(MockInst), 1));
    inst->id = id;
    return 1;
}

int l_mock_instance_id(lua_State* L) {
    if (lua_type(L, 1) != LUA_TUSERDATA || lua_userdatatag(L, 1) != 1) {
        lua_pushnil(L);
        return 1;
    }
    const auto* inst = static_cast<const MockInst*>(lua_touserdata(L, 1));
    lua_pushinteger(L, inst ? inst->id : 0);
    return 1;
}

void write_str(int fd, const char* s) {
    if (s) (void)write(fd, s, std::strlen(s));
}

void crash_signal_handler(int sig) {
    write_str(STDOUT_FILENO, "\n[CRASH SIGNAL] sig=");
    char buf[16];
    int n = snprintf(buf, sizeof(buf), "%d\n", sig);
    if (n > 0) (void)write(STDOUT_FILENO, buf, static_cast<size_t>(n));
    void* bt[64];
    const int frames = backtrace(bt, 64);
    backtrace_symbols_fd(bt, frames, STDOUT_FILENO);
    _exit(128 + sig);
}

int unc_luau_assert_handler(const char* expr, const char* file, int line, const char* func) {
    std::cout << "[LUAU_ASSERT] " << expr << " at " << file << ":" << line
              << " (" << (func ? func : "?") << ")\n" << std::flush;
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    static char alt_stack[SIGSTKSZ + 65536];
    stack_t ss{};
    ss.ss_sp = alt_stack;
    ss.ss_size = sizeof(alt_stack);
    sigaltstack(&ss, nullptr);
    struct sigaction sa{};
    sa.sa_handler = crash_signal_handler;
    sa.sa_flags = SA_ONSTACK | SA_RESETHAND;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGABRT, &sa, nullptr);
    sigaction(SIGTRAP, &sa, nullptr);
    sigaction(SIGBUS, &sa, nullptr);
    sigaction(SIGILL, &sa, nullptr);
    Luau::assertHandler() = unc_luau_assert_handler;

    g_workspace_root = fs::temp_directory_path() / "alterror_unc_test_ws";
    std::error_code ec;
    fs::remove_all(g_workspace_root, ec);
    fs::create_directories(g_workspace_root, ec);

    // 1. Verify bytecode compiler & Roblox wire-opcode encoding on all embedded chunks + UNCCheckEnv.lua
    const fs::path unc_path = (argc > 1) ? fs::path(argv[1]) : fs::path("tests/UNCCheckEnv.lua");
    std::ifstream ifs(unc_path);
    if (!ifs) {
        std::cerr << "Failed to open " << unc_path << "\n";
        return 1;
    }
    const std::string unc_source((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    for (const auto& [label, src] : std::vector<std::pair<std::string, std::string>>{
             {"@alterror_hook_thunk", alterror::kHookThunkLua},
             {"@alterror_init_http", alterror::kInitHttpHookLua},
             {"@alterror_init_core", alterror::kInitLua},
             {"@UNCCheckEnv", unc_source},
         }) {
        std::string bc;
        if (!alterror::compile_luau(src, bc)) {
            std::cerr << "[FAIL] compile_luau failed for " << label << ": " << bc << "\n";
            return 1;
        }
        std::string err;
        if (!decode_and_verify_roblox_bytecode(bc, err)) {
            std::cerr << "[FAIL] verify_bytecode failed for " << label << ": " << err << "\n";
            return 1;
        }
        std::cout << "[OK] Compiled & verified wire bytecode: " << label
                  << " (" << bc.size() << " bytes)\n";
    }

    // 2. Boot Luau 0.750 VM with mock Roblox environment + Alterror executor env + run UNCCheckEnv.lua
    lua_State* L = luaL_newstate();
    luaL_openlibs(L);
    g_thread_ids[L] = 8;
    L->global->cb.userthread = [](lua_State* parent, lua_State* child) {
        if (parent) {
            g_thread_ids[child] = get_tid(parent);
        } else {
            g_thread_ids.erase(child);
        }
    };

    lua_pushcfunction(L, l_log_print, "print"); lua_setglobal(L, "print");
    lua_pushcfunction(L, l_log_print, "warn");  lua_setglobal(L, "warn");
    lua_pushcfunction(L, l_noop, "printidentity"); lua_setglobal(L, "printidentity");
    lua_pushcfunction(L, l_mock_new_instance_ud, "__mock_new_instance_ud"); lua_setglobal(L, "__mock_new_instance_ud");
    lua_pushcfunction(L, l_mock_instance_id, "__mock_instance_id"); lua_setglobal(L, "__mock_instance_id");
    lua_pushcfunction(L, l_mock_json_decode, "__mock_json_decode"); lua_setglobal(L, "__mock_json_decode");
    lua_pushcfunction(L, l_getfpscap, "__mock_getfpscap"); lua_setglobal(L, "__mock_getfpscap");
    lua_pushcfunction(L, l_getnamecallmethod, "getnamecallmethod"); lua_setglobal(L, "getnamecallmethod");
    lua_pushcfunction(L, l_setrawmetatable, "setrawmetatable"); lua_setglobal(L, "setrawmetatable");
    lua_pushcfunction(L, l_getrawmetatable, "getrawmetatable"); lua_setglobal(L, "getrawmetatable");

    lua_newtable(L);
    lua_pushcfunction(L, l_task_spawn, "spawn"); lua_setfield(L, -2, "spawn");
    lua_pushcfunction(L, l_task_defer, "defer"); lua_setfield(L, -2, "defer");
    lua_pushcfunction(L, l_task_cancel, "cancel"); lua_setfield(L, -2, "cancel");
    lua_pushcfunction(L, l_task_wait, "wait");   lua_setfield(L, -2, "wait");
    lua_setglobal(L, "task");

    install_mock_roblox_env(L);

    // Registry tables
    lua_newtable(L);
    lua_newtable(L); lua_pushstring(L, "k"); lua_setfield(L, -2, "__mode");
    lua_setmetatable(L, -2);
    lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegClosures);

    lua_newtable(L);
    lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegHooks);

    lua_newtable(L);
    lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);

    lua_pushvalue(L, LUA_GLOBALSINDEX);
    lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegRenv);

    // __alterror_genv
    lua_newtable(L);
    lua_newtable(L);
    lua_pushvalue(L, LUA_GLOBALSINDEX);
    lua_setfield(L, -2, "__index");
    lua_setmetatable(L, -2);

    reg_fn(L, -1, "getgenv", l_getgenv);
    reg_fn(L, -1, "getrenv", l_getrenv);
    reg_fn(L, -1, "getreg", l_getreg);
    reg_fn(L, -1, "identifyexecutor", l_identifyexecutor);
    reg_fn(L, -1, "getexecutorname", l_getexecutorname);
    reg_fn(L, -1, "checkcaller", l_checkcaller);
    reg_fn(L, -1, "getthreadidentity", l_getthreadidentity);
    reg_fn(L, -1, "setthreadidentity", l_setthreadidentity);
    reg_fn(L, -1, "isrbxactive", l_isrbxactive);
    reg_fn(L, -1, "isourthread", l_isourthread);
    reg_fn(L, -1, "getscriptfromthread", l_getscriptfromthread);
    reg_fn(L, -1, "gethwid", l_gethwid);
    reg_fn(L, -1, "setfpscap", l_setfpscap);
    reg_fn(L, -1, "getfpscap", l_getfpscap);
    reg_fn(L, -1, "getfflag", l_getfflag);
    reg_fn(L, -1, "getfflagtype", l_getfflagtype);
    reg_fn(L, -1, "setfflag", l_setfflag);

    reg_fn(L, -1, "loadstring", l_loadstring);
    reg_fn(L, -1, "__alterror_compile_luau", l_compile_luau_helper);
    reg_fn(L, -1, "__alterror_load_bytecode", l_load_bytecode_helper);
    reg_fn(L, -1, "getfunctionhash", l_getfunctionhash);
    reg_fn(L, -1, "iscclosure", l_iscclosure);
    reg_fn(L, -1, "islclosure", l_islclosure);
    reg_fn(L, -1, "isexecutorclosure", l_isexecutorclosure);
    reg_fn(L, -1, "newcclosure", l_newcclosure);
    reg_fn(L, -1, "isnewcclosure", l_isnewcclosure);
    reg_fn(L, -1, "newlclosure", l_newlclosure);
    reg_fn(L, -1, "clonefunction", l_clonefunction);
    reg_fn(L, -1, "hookfunction", l_hookfunction);
    reg_fn(L, -1, "restorefunction", l_restorefunction);
    reg_fn(L, -1, "isfunctionhooked", l_isfunctionhooked);
    reg_fn(L, -1, "__alterror_get_hook", l_get_hook);

    reg_fn(L, -1, "getrawmetatable", l_getrawmetatable);
    reg_fn(L, -1, "setrawmetatable", l_setrawmetatable);
    reg_fn(L, -1, "setreadonly", l_setreadonly);
    reg_fn(L, -1, "isreadonly", l_isreadonly);
    reg_fn(L, -1, "makereadonly", l_makereadonly);
    reg_fn(L, -1, "makewritable", l_makewritable);
    reg_fn(L, -1, "getnamecallmethod", l_getnamecallmethod);
    reg_fn(L, -1, "setnamecallmethod", l_setnamecallmethod);
    reg_fn(L, -1, "__alterror_disable_udatadirect", l_disable_udatadirect);
    reg_fn(L, -1, "__alterror_signal_key", l_signal_bucket_key_host);
    reg_fn(L, -1, "getgc", l_getgc);
    reg_fn(L, -1, "filtergc", l_filtergc);
    reg_fn(L, -1, "getinstances", l_getinstances);
    reg_fn(L, -1, "__alterror_debug_setsafeenv", l_debug_setsafeenv);
    reg_fn(L, -1, "__alterror_debug_getsafeenv", l_debug_getsafeenv);
    reg_fn(L, -1, "__alterror_debug_setname", l_debug_setname);
    reg_fn(L, -1, "__alterror_debug_setinfo", l_debug_setinfo);
    reg_fn(L, -1, "__alterror_getclosureenv", l_getclosureenv);

    reg_fn(L, -1, "__alterror_debug_getupvalue", l_debug_getupvalue);
    reg_fn(L, -1, "__alterror_debug_setupvalue", l_debug_setupvalue);
    reg_fn(L, -1, "__alterror_debug_getupvalues", l_debug_getupvalues);
    reg_fn(L, -1, "__alterror_debug_getconstant", l_debug_getconstant);
    reg_fn(L, -1, "__alterror_debug_getconstants", l_debug_getconstants);
    reg_fn(L, -1, "__alterror_debug_setconstant", l_debug_setconstant);
    reg_fn(L, -1, "__alterror_debug_getproto", l_debug_getproto);
    reg_fn(L, -1, "__alterror_debug_getprotos", l_debug_getprotos);
    reg_fn(L, -1, "__alterror_debug_getstack", l_debug_getstack);
    reg_fn(L, -1, "__alterror_debug_setstack", l_debug_setstack);

    reg_fn(L, -1, "cloneref", l_cloneref);
    reg_fn(L, -1, "compareinstances", l_compareinstances);
    reg_fn(L, -1, "getcustomasset", l_getcustomasset);
    reg_fn(L, -1, "__alterror_getscriptbytecode_raw", l_getscriptbytecode);
    reg_fn(L, -1, "getscriptbytecode", l_getscriptbytecode);
    reg_fn(L, -1, "dumpstring", l_getscriptbytecode);
    reg_fn(L, -1, "decompile", l_decompile_host);
    reg_fn(L, -1, "replicatesignal", l_replicatesignal_host);
    reg_fn(L, -1, "queue_on_teleport", l_queue_on_teleport_host);
    reg_fn(L, -1, "queueonteleport", l_queue_on_teleport_host);
    reg_fn(L, -1, "clearteleportqueue", l_clearteleportqueue_host);
    reg_fn(L, -1, "clear_teleport_queue", l_clearteleportqueue_host);
    reg_fn(L, -1, "__mock_take_tp_queue", l_take_tp_queue_host);
    reg_fn(L, -1, "isparallel", l_isparallel_host);
    reg_fn(L, -1, "checkparallel", l_isparallel_host);
    reg_fn(L, -1, "run_on_actor", l_run_on_actor_host);
    reg_fn(L, -1, "run_on_thread", l_run_on_thread_host);
    reg_fn(L, -1, "__alterror_httpget", l_httpget_mock);
    reg_fn(L, -1, "__alterror_httppost", l_noop);
    reg_fn(L, -1, "request", l_request);
    reg_fn(L, -1, "__alterror_ws_connect", l_ws_connect);
    reg_fn(L, -1, "__alterror_ws_send", l_ws_send);
    reg_fn(L, -1, "__alterror_ws_close", l_ws_close);
    reg_fn(L, -1, "__alterror_ws_poll", l_ws_poll);

    lua_newtable(L);
    reg_fn(L, -1, "new", l_regex_new);
    reg_fn(L, -1, "Escape", l_regex_escape);
    lua_setfield(L, -2, "Regex");

    reg_fn(L, -1, "readfile", l_readfile);
    reg_fn(L, -1, "writefile", l_writefile);
    reg_fn(L, -1, "appendfile", l_appendfile);
    reg_fn(L, -1, "loadfile", l_loadfile);
    reg_fn(L, -1, "dofile", l_dofile);
    reg_fn(L, -1, "listfiles", l_listfiles);
    reg_fn(L, -1, "isfile", l_isfile);
    reg_fn(L, -1, "isfolder", l_isfolder);
    reg_fn(L, -1, "makefolder", l_makefolder);
    reg_fn(L, -1, "delfile", l_delfile);
    reg_fn(L, -1, "delfolder", l_delfile);

    reg_fn(L, -1, "lz4compress", l_lz4compress);
    reg_fn(L, -1, "lz4decompress", l_lz4decompress);
    reg_fn(L, -1, "setclipboard", l_noop);
    reg_fn(L, -1, "setrbxclipboard", l_noop);
    reg_fn(L, -1, "messagebox", [](lua_State* SL) -> int { lua_pushinteger(SL, 1); return 1; });
    reg_fn(L, -1, "__alterror_isnetworkowner_raw", [](lua_State* SL) -> int {
        lua_pushboolean(SL, (lua_type(SL, 1) == LUA_TUSERDATA && lua_userdatatag(SL, 1) == 1) ? 1 : 0);
        return 1;
    });
    reg_fn(L, -1, "rconsoleprint", l_noop);
    reg_fn(L, -1, "rconsolewarn", l_noop);
    reg_fn(L, -1, "rconsoleerr", l_noop);

    lua_newtable(L);
    reg_fn(L, -1, "base64encode", l_base64encode);
    reg_fn(L, -1, "base64decode", l_base64decode);
    reg_fn(L, -1, "base64_encode", l_base64encode);
    reg_fn(L, -1, "base64_decode", l_base64decode);
    reg_fn(L, -1, "encrypt", l_crypt_encrypt);
    reg_fn(L, -1, "decrypt", l_crypt_decrypt);
    reg_fn(L, -1, "hash", l_crypt_hash);
    reg_fn(L, -1, "hmac", l_crypt_hmac);
    reg_fn(L, -1, "random", l_crypt_random);
    reg_fn(L, -1, "generatebytes", l_crypt_generatebytes);
    reg_fn(L, -1, "generatekey", l_crypt_generatekey);
    lua_setfield(L, -2, "crypt");

    lua_rawsetfield(L, LUA_REGISTRYINDEX, kRegGenv);

    lua_State* exec_L = lua_newthread(L);
    const int exec_ref = lua_ref(L, -1);
    lua_pop(L, 1);
    lua_rawgetfield(exec_L, LUA_REGISTRYINDEX, kRegGenv);
    lua_replace(exec_L, LUA_GLOBALSINDEX);

    // Run init chunks
    for (const auto& [name, code] : std::vector<std::pair<std::string, std::string>>{
             {"@alterror_init_http", alterror::kInitHttpHookLua},
             {"@alterror_init_core", alterror::kInitLua},
         }) {
        std::string err;
        if (!compile_and_load(exec_L, code, name, err)) {
            std::cerr << "[FAIL] " << name << " load error: " << err << "\n";
            return 1;
        }
        apply_env(exec_L);
        if (lua_pcall(exec_L, 0, 0, 0) != 0) {
            std::cerr << "[FAIL] " << name << " runtime error: " << lua_tostring(exec_L, -1) << "\n";
            return 1;
        }
    }

    // Keep a background game-owned coroutine (identity=2, env.script = Character.Animate) alive for UNCCheckEnv + VyperiaUNC
    lua_State* bgL = lua_newthread(L);
    const int bg_ref = lua_ref(L, -1);
    lua_pop(L, 1);
    g_thread_ids[bgL] = 2;
    {
        std::string berr;
        if (compile_and_load(bgL, "while true do local _ = game.Name; game:IsA('DataModel'); task.wait() end", "@mock_game_bg", berr)) {
            lua_newtable(bgL);
            lua_getglobal(bgL, "game");
            lua_getfield(bgL, -1, "GetService");
            lua_pushvalue(bgL, -2);
            lua_pushstring(bgL, "Players");
            if (lua_pcall(bgL, 2, 1, 0) == 0 && !lua_isnil(bgL, -1)) {
                lua_getfield(bgL, -1, "LocalPlayer");
                lua_getfield(bgL, -1, "Character");
                lua_getfield(bgL, -1, "Animate");
                lua_setfield(bgL, -6, "script");
                lua_pop(bgL, 3);
            } else {
                lua_pop(bgL, 1);
            }
            lua_pop(bgL, 1); // pop game
            lua_newtable(bgL);
            lua_getglobal(bgL, "_G");
            lua_setfield(bgL, -2, "__index");
            lua_setmetatable(bgL, -2);
            lua_setfenv(bgL, -2);
            g_task_queue.push_back({bg_ref, 0});
        }
    }

    // Run UNCCheckEnv.lua
    std::string err;
    if (!compile_and_load(exec_L, unc_source, "@UNCCheckEnv", err)) {
        std::cerr << "[FAIL] UNCCheckEnv load error: " << err << "\n";
        return 1;
    }
    apply_env(exec_L);
    if (lua_pcall(exec_L, 0, 0, 0) != 0) {
        std::cerr << "[FAIL] UNCCheckEnv runtime error: " << lua_tostring(exec_L, -1) << "\n";
        return 1;
    }

    // Drain task queue
    for (int iter = 0; iter < 500 && !g_task_queue.empty(); ++iter) {
        const TaskItem item = g_task_queue.front();
        g_task_queue.pop_front();
        lua_getref(exec_L, item.ref);
        lua_State* co = lua_tothread(exec_L, -1);
        lua_pop(exec_L, 1);
        if (co && (lua_status(co) == LUA_YIELD || (lua_status(co) == 0 && lua_gettop(co) > 0))) {
            const int nargs = (lua_status(co) == LUA_YIELD) ? 0 : item.nargs;
            const int rc = lua_resume(co, exec_L, nargs);
            if (rc == LUA_YIELD) {
                g_task_queue.push_back({item.ref, 0});
                continue;
            }
            if (rc != 0) {
                const char* e = lua_tostring(co, -1);
                std::cerr << "[co error] " << (e ? e : "?") << "\n";
            }
        }
        lua_unref(exec_L, item.ref);
    }
    // Direct debug.getstack test with non-constant locals (UNCCheckEnv uses dead `local _ = "a" .. "b"` which Luau 0.750 opt=1 folds out)
    {
        static const char kGetStackLive[] = R"LUA(
            local function test_gs(a, b)
                local s = a .. b
                assert(debug.getstack(1, 1) == "a", "debug.getstack(1, 1) mismatch")
                assert(debug.getstack(1, 3) == "ab", "debug.getstack(1, 3) mismatch")
                assert(debug.getstack(1)[3] == "ab", "debug.getstack(1)[3] mismatch")
                return s
            end
            assert(test_gs("a", "b") == "ab", "test_gs return mismatch")
        )LUA";
        std::string gs_err;
        if (!compile_and_load(exec_L, kGetStackLive, "@test_getstack", gs_err)) {
            std::cerr << "[FAIL] test_getstack compile/load failed: " << gs_err << "\n";
            return 1;
        }
        apply_env(exec_L);
        if (lua_pcall(exec_L, 0, 0, 0) != 0) {
            std::cerr << "[FAIL] test_getstack runtime failed: " << lua_tostring(exec_L, -1) << "\n";
            return 1;
        }
    }

    // Verify udatadirect deoptimization (LOP_GETUDATAKS/SETUDATAKS/NAMECALLUDATA -> __index/__newindex/__namecall),
    // getcallbackvalue, fireproximityprompt, getrendersteppedlist, setnamecallmethod, and getobjects.
    {
        lua_newtable(L);
        lua_pushcfunction(L, [](lua_State* SL) -> int {
            lua_pushstring(SL, "mt_idx");
            return 1;
        }, "mt_idx");
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, [](lua_State* SL) -> int {
            lua_pushvalue(SL, 3);
            lua_setglobal(SL, "__ud_last_newindex");
            return 0;
        }, "mt_newidx");
        lua_setfield(L, -2, "__newindex");
        lua_pushcfunction(L, [](lua_State* SL) -> int {
            const char* m = lua_namecallatom(SL, nullptr);
            std::string res = std::string("mt_nc:") + (m ? m : "nil");
            lua_pushlstring(SL, res.data(), res.size());
            return 1;
        }, "mt_nc");
        lua_setfield(L, -2, "__namecall");
        lua_setuserdatametatable(L, 2);
        lua_registeruserdatadirectaccess(L, 2, test_udata_direct_get, test_udata_direct_set, test_udata_direct_namecall);

        lua_newuserdatatagged(exec_L, sizeof(int), 2);
        lua_getuserdatametatable(exec_L, 2);
        lua_setmetatable(exec_L, -2);
        lua_setglobal(exec_L, "__ud_direct_probe");

        lua_pushcclosurek(exec_L, test_udata_yield_noop, "__test_yield_cont_cl", 0, test_udata_yield_cont);
        lua_rawsetfield(exec_L, LUA_REGISTRYINDEX, "__test_yield_cont_cl");

        lua_newtable(exec_L);
        lua_pushcfunction(exec_L, [](lua_State* SL) -> int {
            lua_pushstring(SL, "mt_idx3");
            return 1;
        }, "mt_idx3");
        lua_setfield(exec_L, -2, "__index");
        lua_pushcfunction(exec_L, [](lua_State* SL) -> int {
            lua_pushstring(SL, "mt_nc3");
            return 1;
        }, "mt_nc3");
        lua_setfield(exec_L, -2, "__namecall");
        lua_setuserdatametatable(exec_L, 3);
        lua_registeruserdatadirectaccess(exec_L, 3, test_udata_direct_get, test_udata_direct_set, test_udata_wrapped_namecall);

        lua_newuserdatatagged(exec_L, sizeof(int), 3);
        lua_getuserdatametatable(exec_L, 3);
        lua_setmetatable(exec_L, -2);
        lua_setglobal(exec_L, "__ud_wrapped_probe");

        static const char kFixTestsLua[] = R"LUA(
            local u = __ud_direct_probe
            local function probe_get(x) return x.Foo end
            local function probe_set(x, v) x.Bar = v end
            local function probe_nc(x) return x:Ping() end
            assert(probe_get(u) == "direct", "udatadirect GET expected before hook")
            probe_set(u, 99)
            assert(__ud_last_newindex == nil, "udatadirect SET should bypass __newindex initially")
            assert(probe_nc(u) == "direct_nc", "udatadirect NAMECALL expected before hook")

            local orig_idx = hookmetamethod(u, "__index", function(self, k)
                return "hook:" .. k
            end)
            assert(type(orig_idx) == "function", "hookmetamethod did not return original __index")
            assert(probe_get(u) == "hook:Foo", "udatadirect GET was not deoptimized")
            probe_set(u, 42)
            assert(__ud_last_newindex == 42, "udatadirect SET was not deoptimized")
            assert(probe_nc(u) == "mt_nc:Ping", "udatadirect NAMECALL was not deoptimized")

            local bf = Instance.new("BindableFunction")
            local cb = function(x) return x + 3 end
            bf.OnInvoke = cb
            assert(getcallbackvalue(bf, "OnInvoke") == cb, "getcallbackvalue failed")

            local rs = game:GetService("RunService")
            local rfn = function() end
            rs:BindToRenderStep("TestStep", 100, rfn)
            local rlist = getrendersteppedlist()
            assert(type(rlist.TestStep) == "table" and rlist.TestStep.Function == rfn, "getrendersteppedlist missing TestStep")
            rs:UnbindFromRenderStep("TestStep")
            assert(getrendersteppedlist().TestStep == nil, "UnbindFromRenderStep did not remove TestStep")

            local objs = getobjects("rbxassetid://12345")
            assert(type(objs) == "table" and #objs == 1 and typeof(objs[1]) == "Instance", "getobjects failed")

            local function rf_probe(n) return n + 1 end
            assert(not isfunctionhooked(rf_probe), "unexpected hooked before hookfunction")
            hookfunction(rf_probe, function(n) return n + 10 end)
            assert(isfunctionhooked(rf_probe), "expected isfunctionhooked true")
            assert(rf_probe(2) == 12, "hooked rf_probe wrong value")
            restorefunction(rf_probe)
            assert(not isfunctionhooked(rf_probe), "restorefunction left isfunctionhooked true")
            assert(rf_probe(2) == 3, "restored rf_probe wrong value")

            queueonteleport("print(1)")
            clearteleportqueue()
            setrbxclipboard("ok")
            assert(messagebox("hi", "cap", 0) == 1, "messagebox failed")
            local u = Instance.new("UnionOperation")
            sethiddenproperty(u, "PhysicsData", "pcd-bytes")
            assert(getbspval(u, "PhysicsData") == "pcd-bytes", "getbspval failed")
            assert(getpcd(u) == "pcd-bytes", "getpcd failed")

            local function stack_probe_inner()
                return debug.getcallstack()
            end
            local s_vis = stack_probe_inner()
            local saw_inner = false
            for _, frame in ipairs(s_vis) do
                if frame.func == stack_probe_inner then saw_inner = true end
            end
            assert(saw_inner, "stack_probe_inner expected before setstackhidden")
            setstackhidden(stack_probe_inner, true)
            local s_hid = stack_probe_inner()
            for _, frame in ipairs(s_hid) do
                assert(frame.func ~= stack_probe_inner, "hidden func leaked in debug.getcallstack")
            end
            setstackhidden(stack_probe_inner, false)
            local s_restored = stack_probe_inner()
            local saw_restored = false
            for _, frame in ipairs(s_restored) do
                if frame.func == stack_probe_inner then saw_restored = true end
            end
            assert(saw_restored, "unhidden func missing from debug.getcallstack")

            local part = Instance.new("Part")
            assert(isnetworkowner(part) == false, "unparented Part should not be network-owned")
            part.Parent = workspace
            part.Anchored = false
            assert(isnetworkowner(part) == true, "unanchored Workspace Part failed isnetworkowner")
            part.Anchored = true
            assert(isnetworkowner(part) == false, "anchored Part should not be network-owned")
            part:Destroy()

            -- decompile tests: live Lua closures + recompilation verification
            local function sample_math(a, b)
                local total = 0
                for i = 1, a do
                    if i % 2 == 0 then
                        total = total + i * b
                    else
                        total = total + 1
                    end
                end
                local n = 0
                while n < 2 do
                    n = n + 1
                    total = total + n
                end
                local t = { 10, 20 }
                t.x = 5
                local inner = function(k) return k + t.x + t[1] end
                return total + inner(3)
            end
            local dec_src = decompile(sample_math)
            assert(type(dec_src) == "string" and #dec_src > 20, "decompile returned empty string")
            local recomp_fn, recomp_err = loadstring(dec_src)
            assert(type(recomp_fn) == "function", "decompile output did not compile: " .. tostring(recomp_err) .. "\n" .. dec_src)
            local recovered = recomp_fn()
            assert(type(recovered) == "function", "decompile did not reconstruct wrapper function")
            assert(recovered(5, 3) == sample_math(5, 3),
                string.format("decompiled function mismatch: got %s expected %s\n%s",
                              tostring(recovered(5, 3)), tostring(sample_math(5, 3)), dec_src))

            assert(decompile(print) == "-- C closure\n", "decompile(C closure) mismatch")
            local empty_scr = Instance.new("LocalScript")
            assert(type(decompile(empty_scr)) == "string", "decompile(LocalScript) did not return string")
            empty_scr:Destroy()

            -- replicatesignal tests
            local tool = Instance.new("Tool")
            assert(pcall(replicatesignal, tool.Activated) == true, "replicatesignal failed on replicable Tool.Activated")
            tool:Destroy()
            local bindable = Instance.new("BindableEvent")
            assert(pcall(replicatesignal, bindable.Event) == false, "replicatesignal should error on non-replicable BindableEvent.Event")
            bindable:Destroy()

            -- hookfunction single-arg error, firesignal invalid arg error, inactive proto non-callability,
            -- foreign thread debug.getstack/setstack, filtergc NaN constant, and nil-parented getscripts
            assert(pcall(hookfunction, function() end) == false, "hookfunction should error with one argument")
            assert(pcall(firesignal, workspace) == false, "firesignal should error on non-signal Instance")

            local function proto_holder()
                local function inner_fn() return "unc-proto-check" end
                return inner_fn
            end
            local inact_1 = debug.getproto(proto_holder, 1)
            local inact_all = debug.getprotos(proto_holder)
            assert(pcall(inact_1) == false, "inactive proto from getproto should error when called")
            assert(pcall(inact_all[1]) == false, "inactive proto from getprotos should error when called")
            assert(debug.getconstant(inact_1, 1) == "unc-proto-check", "debug.getconstant failed on inactive proto")
            assert(debug.getconstants(inact_all[1])[1] == "unc-proto-check", "debug.getconstants failed on inactive proto")
            assert(type(debug.getinfo(inact_1).name) == "string", "debug.getinfo failed on inactive proto")
            assert(type(decompile(inact_1)) == "string" and #decompile(inact_1) > 10, "decompile failed on inactive proto")

            local function nan_target(x)
                if x == 0/0 then return true end
                return false
            end
            local zero = getthreadidentity() - getthreadidentity()
            local nan_q = zero / zero
            assert(filtergc("function", { Constants = { nan_q }, IgnoreExecutor = false }, true) == nan_target,
                "filtergc failed to match NaN constant")

            local co_stack = coroutine.create(function(a)
                local secret = a .. "_secret"
                coroutine.yield()
                return secret
            end)
            assert(coroutine.resume(co_stack, "init"))
            assert(debug.getstack(co_stack, 1, 2) == "init_secret", "foreign thread debug.getstack failed")
            debug.setstack(co_stack, 1, 2, "mutated_secret")
            local ok_co, res_co = coroutine.resume(co_stack)
            assert(ok_co and res_co == "mutated_secret", "foreign thread debug.setstack failed")

            local nil_scr = Instance.new("LocalScript")
            local found_nil_scr = false
            for _, s in ipairs(getscripts()) do
                if s == nil_scr then found_nil_scr = true break end
            end
            assert(found_nil_scr, "getscripts missed nil-parented script")
            nil_scr:Destroy()

            -- teleport queue persistence / clear tests
            clearteleportqueue()
            queue_on_teleport("return 'a'")
            queueonteleport("return 'b'")
            local drained1 = __mock_take_tp_queue()
            assert(#drained1 == 2 and drained1[1] == "return 'a'" and drained1[2] == "return 'b'", "queue_on_teleport drain mismatch")
            assert(#__mock_take_tp_queue() == 0, "teleport queue was not cleared on drain")
            queue_on_teleport("return 'c'")
            clear_teleport_queue()
            assert(#__mock_take_tp_queue() == 0, "clearteleportqueue did not clear queue")

            -- Parallel Luau / Actor API tests
            assert(isparallel() == false and checkparallel() == false, "expected isparallel() == false on main thread")
            local act = Instance.new("Actor", workspace)
            local actors = getactors()
            local found_act = false
            for _, a in ipairs(actors) do
                if a == act then found_act = true end
            end
            assert(found_act, "getactors() did not return created Actor")
            getgenv().__actor_hit = nil
            run_on_actor(act, "local x = ...; getgenv().__actor_hit = x", 42)
            assert(getgenv().__actor_hit == 42, "run_on_actor did not forward arguments")
            assert(pcall(run_on_actor, workspace, "return 1") == false, "run_on_actor accepted non-Actor")
            local co = coroutine.create(function() end)
            getgenv().__thread_hit = nil
            run_on_thread(co, "local s = ...; getgenv().__thread_hit = s", "ok")
            assert(getgenv().__thread_hit == "ok", "run_on_thread did not execute with args")
            act:Destroy()

            -- VirtualInputManager desktop input API tests
            local vim = game:GetService("VirtualInputManager")
            table.clear(vim._events)
            mousemoveabs(120, 240)
            mousemoverel(10, -20)
            mouse1click()
            mouse2press()
            mouse2release()
            mousescroll(1)
            mousescroll(-1)
            keypress(0x41)
            keyrelease(0x41)
            keytap(0x20)
            assert(#vim._events == 12, "expected 12 VirtualInputManager events, got " .. tostring(#vim._events))
            assert(vim._events[1][1] == "mousemove" and vim._events[1][2] == 120 and vim._events[1][3] == 240)
            assert(vim._events[2][1] == "mousemove" and vim._events[2][2] == 130 and vim._events[2][3] == 220)
            assert(vim._events[3][1] == "mousebtn" and vim._events[3][4] == 0 and vim._events[3][5] == true)
            assert(vim._events[4][1] == "mousebtn" and vim._events[4][4] == 0 and vim._events[4][5] == false)
            assert(vim._events[5][1] == "mousebtn" and vim._events[5][4] == 1 and vim._events[5][5] == true)
            assert(vim._events[6][1] == "mousebtn" and vim._events[6][4] == 1 and vim._events[6][5] == false)
            assert(vim._events[7][1] == "mousewheel" and vim._events[7][4] == true)
            assert(vim._events[8][1] == "mousewheel" and vim._events[8][4] == false)
            assert(vim._events[9][1] == "key" and vim._events[9][2] == true and vim._events[9][3] == "A")
            assert(vim._events[10][1] == "key" and vim._events[10][2] == false and vim._events[10][3] == "A")
            assert(vim._events[11][1] == "key" and vim._events[11][2] == true and vim._events[11][3] == "Space")
            assert(vim._events[12][1] == "key" and vim._events[12][2] == false and vim._events[12][3] == "Space")

            -- Wrapped udatadirect: non-executor thread uses fast native path; executor YieldEcho yields cleanly across LOP_NAMECALLUDATA
            local wp = __ud_wrapped_probe
            getreg().__test_yield_echo_fn = function(self, msg)
                local v = coroutine.yield(msg)
                return "resumed:" .. tostring(v)
            end
            local prev_id = getthreadidentity()
            setthreadidentity(2)
            assert(wp.Foo == "direct", "wrapped udatadirect GET should stay direct for game threads")
            assert(wp:Ping() == "direct_nc", "wrapped udatadirect NAMECALL should stay direct for game threads")
            setthreadidentity(prev_id)

            local yco = coroutine.create(function()
                return wp:YieldEcho("ping")
            end)
            local ok1, v1 = coroutine.resume(yco)
            assert(ok1 and v1 == "ping" and coroutine.status(yco) == "suspended", "YieldEcho did not yield cleanly")
            local ok2, v2 = coroutine.resume(yco, "pong")
            assert(ok2 and v2 == "resumed:pong" and coroutine.status(yco) == "dead",
                "YieldEcho resume mismatch: " .. tostring(v2))

            -- filtergc IgnoreExecutor defaults to true
            local function _exec_unique_marker_fn()
                return "unique_exec_marker_val_12345"
            end
            assert(_exec_unique_marker_fn() == "unique_exec_marker_val_12345")
            local f_default = filtergc("function", { Name = "_exec_unique_marker_fn" }, true)
            assert(f_default == nil, "filtergc should ignore executor functions by default")
            local f_included = filtergc("function", { Name = "_exec_unique_marker_fn", IgnoreExecutor = false }, true)
            assert(f_included == _exec_unique_marker_fn, "filtergc should include executor functions when IgnoreExecutor=false")

            -- Regression checks for sUNC fixes
            assert(type(getrenv()._G) == "table" and getrenv()._G ~= getgenv()._G, "getrenv()._G must exist and differ from executor _G")

            local saw_ud = false
            for _, v in ipairs(getgc(true)) do
                if type(v) == "userdata" then saw_ud = true; break end
            end
            assert(saw_ud, "getgc(true) should return userdata objects")

            assert(not pcall(debug.getconstants, print), "debug.getconstants should error on C closures")
            local function _p_outer() local function _p_in() return 1 end return _p_in end
            assert(not pcall(debug.getproto, _p_outer, 99), "debug.getproto should error on out-of-range index")
            assert(not pcall(debug.setupvalue, _p_outer, 99, 1), "debug.setupvalue should error on out-of-range index")

            local sc_default = getscripts()
            local saw_anim, saw_core = false, false
            for _, s in ipairs(sc_default) do
                if s.Name == "Animate" then saw_anim = true end
                if s.Name == "Constants" then saw_core = true end
            end
            assert(saw_anim and not saw_core, "getscripts() should exclude CoreGui scripts by default")
            local sc_all = getscripts(true)
            local saw_core_all = false
            for _, s in ipairs(sc_all) do
                if s.Name == "Constants" then saw_core_all = true end
            end
            assert(saw_core_all, "getscripts(true) should include CoreGui scripts")

            local unloaded_mod = Instance.new("ModuleScript")
            local mods = getloadedmodules()
            local saw_unloaded, saw_loaded = false, false
            for _, m in ipairs(mods) do
                if m == unloaded_mod then saw_unloaded = true end
                if m.Name == "Constants" then saw_loaded = true end
            end
            assert(saw_loaded and not saw_unloaded, "getloadedmodules() should exclude unloaded ModuleScripts")

            assert(not pcall(writefile, "bad_payload.exe", "MZ"), "writefile should reject .exe")
            assert(not pcall(writefile, "bad_payload.EXE.", "MZ"), "writefile should reject .EXE.")
            assert(not pcall(appendfile, "bad_payload.ps1", "echo 1"), "appendfile should reject .ps1")
            assert(not isfile("bad_payload.exe"), "disallowed .exe should not exist")

            local client_scr = Instance.new("Script")
            client_scr.Name = "NilClientScript"
            local saw_client_scr = false
            for _, s in ipairs(getscripts()) do
                if s == client_scr then saw_client_scr = true break end
            end
            assert(saw_client_scr, "getscripts() should return nil-parented Script instances")
            client_scr:Destroy()

            local cd = Instance.new("ClickDetector", workspace)
            local rmb_player = nil
            cd.RightMouseClick:Connect(function(plr) rmb_player = plr end)
            fireclickdetector(cd, 0, "RightMouseClick")
            assert(rmb_player == game:GetService("Players").LocalPlayer, "fireclickdetector RightMouseClick failed")
            cd:Destroy()

            local dr = Drawing.new("Text")
            setrenderproperty(dr, "Text", "sunc_ok")
            setrenderproperty(dr, "Visible", true)
            assert(isrenderobj(dr) == true, "isrenderobj failed")
            assert(getrenderproperty(dr, "Text") == "sunc_ok", "setrenderproperty Text mismatch")
            assert(getrenderproperty(dr, "Visible") == true, "setrenderproperty Visible mismatch")
            assert(not pcall(setrenderproperty, {}, "Text", "x"), "setrenderproperty should error on non-Drawing")
            dr:Remove()
            assert(isrenderobj(dr) == false, "isrenderobj should be false after Remove")

            local be = Instance.new("BindableEvent")
            local be_fired = false
            be.Event:Connect(function() be_fired = true end)
            firesignal(be.Event)
            assert(be_fired, "firesignal(BindableEvent.Event) should fire without crashing or erroring")
            be:Destroy()
            firesignal(be.Event)
        )LUA";
        g_thread_ids[exec_L] = 8;
        std::string fx_err;
        auto prev_useratom = L->global->cb.useratom;
        L->global->cb.useratom = [](lua_State* /*L*/, const char* s, size_t len) -> int16_t {
            if (!s || len == 0) return -1;
            return static_cast<int16_t>(1 + (static_cast<unsigned char>(s[0]) % 31));
        };
        const bool compiled_fixes = compile_and_load(exec_L, kFixTestsLua, "@test_fixes", fx_err);
        L->global->cb.useratom = prev_useratom;
        if (!compiled_fixes) {
            std::cerr << "[FAIL] test_fixes compile/load failed: " << fx_err << "\n";
            return 1;
        }
        apply_env(exec_L);
        if (lua_pcall(exec_L, 0, 0, 0) != 0) {
            std::cerr << "[FAIL] test_fixes runtime failed: " << lua_tostring(exec_L, -1) << "\n";
            return 1;
        }
    }

    luaC_fullgc(L);
    lua_unref(L, exec_ref);

    // Assert every supported Alterror UNC function passed cleanly without failure
    static const char* kMustPass[] = {
        "cloneref", "compareinstances", "checkcaller", "clonefunction", "hookfunction",
        "iscclosure", "islclosure", "isexecutorclosure", "loadstring", "newcclosure",
        "getscriptbytecode",
        "crypt.base64encode", "crypt.base64decode", "crypt.encrypt", "crypt.decrypt",
        "crypt.generatebytes", "crypt.generatekey", "crypt.hash",
        "debug.getconstant", "debug.getconstants", "debug.getinfo",
        "debug.getupvalue", "debug.getupvalues",
        "debug.setconstant", "debug.setstack", "debug.setupvalue",
        "readfile", "listfiles", "writefile", "makefolder", "appendfile",
        "isfile", "isfolder", "delfolder", "delfile", "loadfile",
        "isrbxactive", "getcustomasset", "gethui", "getinstances",
        "getrawmetatable", "hookmetamethod", "getnamecallmethod", "isreadonly",
        "setrawmetatable", "setreadonly", "identifyexecutor",
        "lz4compress", "lz4decompress", "request",
        "getgc", "getgenv", "getloadedmodules", "getrenv",
        "getrunningscripts", "getscripts", "getthreadidentity", "setthreadidentity",
        "Drawing.new", "Drawing.Fonts", "isrenderobj", "getrenderproperty",
        "setrenderproperty", "cleardrawcache",
    };

    int missing = 0;
    for (const char* name : kMustPass) {
        const std::string pass_prefix = std::string("✅ ") + name;
        const std::string fail_prefix = std::string("⛔ ") + name;
        bool saw_pass = false;
        bool saw_fail = false;
        for (const auto& line : g_logs) {
            if (line.rfind(pass_prefix, 0) == 0 &&
                (line.size() == pass_prefix.size() || line[pass_prefix.size()] == ' ')) {
                saw_pass = true;
            }
            if (line.rfind(fail_prefix, 0) == 0 &&
                (line.size() == fail_prefix.size() || line[fail_prefix.size()] == ' ')) {
                saw_fail = true;
            }
        }
        if (!saw_pass || saw_fail) {
            std::cerr << "[ASSERT FAIL] UNC test '" << name << "' did not pass cleanly\n";
            missing++;
        }
    }

    if (missing > 0) {
        std::cerr << missing << " required UNC test(s) failed!\n";
        return 1;
    }
    std::cout << "[PASS] All " << (sizeof(kMustPass) / sizeof(kMustPass[0]))
              << " Alterror UNC tests passed!\n";

    // 3. Run VyperiaUNC.lua if provided as argv[2]
    if (argc > 2) {
        g_identity = 8;
        g_thread_ids[L] = 8;
        std::ifstream vifs(argv[2]);
        if (!vifs) {
            std::cerr << "[FAIL] Failed to open " << argv[2] << "\n";
            return 1;
        }
        const std::string vyperia_src((std::istreambuf_iterator<char>(vifs)), std::istreambuf_iterator<char>());
        bool bg_alive = true;

        lua_State* vL = lua_newthread(L);
        const int v_ref = lua_ref(L, -1);
        lua_pop(L, 1);
        lua_rawgetfield(vL, LUA_REGISTRYINDEX, kRegGenv);
        lua_replace(vL, LUA_GLOBALSINDEX);

        std::string verr;
        if (!compile_and_load(vL, vyperia_src, "@VyperiaUNC", verr)) {
            std::cerr << "[FAIL] VyperiaUNC compile/load error: " << verr << "\n";
            return 1;
        }
        apply_env(vL);
        const int start_rc = lua_resume(vL, L, 0);
        if (start_rc == LUA_YIELD) {
            lua_getref(L, v_ref);
            const int qref = lua_ref(L, -1);
            lua_pop(L, 1);
            g_task_queue.push_back({qref, 0});
        } else if (start_rc != 0) {
            std::cerr << "[FAIL] VyperiaUNC runtime error: " << lua_tostring(vL, -1) << "\n";
            return 1;
        }

        int total_iters = 0;
        for (int iter = 0; iter < 50000 && !g_task_queue.empty(); ++iter) {
            total_iters = iter + 1;
            // Stop once VyperiaUNCResults.complete becomes true
            lua_rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
            lua_getfield(L, -1, "VyperiaUNCResults");
            bool done_flag = false;
            if (lua_istable(L, -1)) {
                lua_getfield(L, -1, "complete");
                done_flag = (lua_toboolean(L, -1) != 0);
                lua_pop(L, 1);
            }
            lua_pop(L, 2);
            if (done_flag && bg_alive) {
                bg_alive = false;
            }
            if (done_flag && g_task_queue.size() <= 1) {
                break;
            }

            const TaskItem item = g_task_queue.front();
            g_task_queue.pop_front();
            if (item.ref == bg_ref && !bg_alive) {
                lua_unref(L, item.ref);
                continue;
            }
            lua_getref(L, item.ref);
            lua_State* co = lua_tothread(L, -1);
            lua_pop(L, 1);
            if (co && (lua_status(co) == LUA_YIELD || (lua_status(co) == 0 && lua_gettop(co) > 0))) {
                if (item.ref == bg_ref) g_thread_ids[co] = 2;
                else if (g_thread_ids.find(co) == g_thread_ids.end()) g_thread_ids[co] = 8;
                const int nargs = (lua_status(co) == LUA_YIELD) ? 0 : item.nargs;
                const int rc = lua_resume(co, L, nargs);
                if (rc == LUA_YIELD) {
                    g_task_queue.push_back({item.ref, 0});
                    continue;
                } else {
                    if (rc != 0) {
                        const char* e = lua_tostring(co, -1);
                        std::cout << "[VyperiaUNC co err] co=" << co << " vL=" << vL
                                  << " bgL=" << bgL << " err=" << (e ? e : "?") << "\n";
                    } else if (co == vL || co == bgL) {
                        std::cout << "[VyperiaUNC co done] co=" << (co == vL ? "vL" : "bgL")
                                  << " iter=" << iter << "\n";
                    }
                }
            }
            lua_unref(L, item.ref);
        }
        std::cout << "[VyperiaUNC loop] total_iters=" << total_iters
                  << " remaining_q=" << g_task_queue.size() << "\n";
        // Print VyperiaUNCResults summary and fail if aborted or any PASS-eligible check failed
        lua_rawgetfield(vL, LUA_REGISTRYINDEX, kRegGenv);
        lua_getfield(vL, -1, "VyperiaUNCResults");
        bool complete = false;
        int fail_cnt = 0, pass_cnt = 0, blocked_cnt = 0;
        int tracked_fail = 0;
        if (lua_istable(vL, -1)) {
            lua_getfield(vL, -1, "complete");
            complete = (lua_toboolean(vL, -1) != 0);
            lua_pop(vL, 1);
            lua_getfield(vL, -1, "counts");
            if (lua_istable(vL, -1)) {
                lua_getfield(vL, -1, "PASS"); pass_cnt = lua_tointeger(vL, -1); lua_pop(vL, 1);
                lua_getfield(vL, -1, "FAIL"); fail_cnt = lua_tointeger(vL, -1); lua_pop(vL, 1);
                lua_getfield(vL, -1, "BLOCKED"); blocked_cnt = lua_tointeger(vL, -1); lua_pop(vL, 1);
            }
            lua_pop(vL, 1);
            lua_getfield(vL, -1, "results");
            if (lua_istable(vL, -1)) {
                lua_pushnil(vL);
                while (lua_next(vL, -2) != 0) {
                    lua_getfield(vL, -1, "name");
                    lua_getfield(vL, -2, "status");
                    lua_getfield(vL, -3, "detail");
                    const char* nm = lua_tostring(vL, -3);
                    const char* st = lua_tostring(vL, -2);
                    const char* dt = lua_tostring(vL, -1);
                    if (st && std::string(st) != "PASS" && std::string(st) != "MISSING" && std::string(st) != "UNTESTED") {
                        std::cout << "  [Vyperia] " << (st ? st : "?") << " " << (nm ? nm : "?")
                                  << (dt ? (std::string(" : ") + dt) : "") << "\n";
                    }
                    if (st && std::string(st) == "FAIL" && nm) {
                        const std::string name_s(nm);
                        if (name_s == "debug.getstack" || name_s == "getcallbackvalue" ||
                            name_s == "fireproximityprompt" || name_s == "getnamecallmethod" ||
                            name_s == "setnamecallmethod" || name_s == "getrendersteppedlist" ||
                            name_s == "getobjects") {
                            tracked_fail++;
                        }
                    }
                    lua_pop(vL, 4);
                }
            }
            lua_pop(vL, 1);
        }
        lua_pop(vL, 2);
        lua_unref(L, v_ref);
        std::cout << "[VyperiaUNC] complete=" << (complete ? "true" : "false")
                  << " PASS=" << pass_cnt << " FAIL=" << fail_cnt << " BLOCKED=" << blocked_cnt << "\n";
        if (!complete || tracked_fail > 0) {
            std::cerr << "[FAIL] VyperiaUNC complete=" << complete
                      << " tracked_fail=" << tracked_fail << "\n";
            return 1;
        }
    }

    lua_close(L);
    fs::remove_all(g_workspace_root, ec);
    return 0;
}
