#pragma once

#include <cstddef>
#include <cstdint>

namespace rbx::offsets {

// Target: com.roblox.robloxmobile 2.750.2040 (RobloxLib arm64, __TEXT vmaddr = 0x0)
// All image offsets are relative to the RobloxLib Mach-O base (add ASLR slide).

namespace task_scheduler {
    inline constexpr uintptr_t singleton_ptr   = 0x67d37a0; // TaskScheduler**
    inline constexpr uintptr_t singleton_guard = 0x67d37a8; // bit 0 = initialized
    inline constexpr uintptr_t lock_acquire    = 0x438a1a0; // unique_lock ctor(lock_buf[2], mutex*, 0)
    inline constexpr uintptr_t lock_release    = 0x438a128; // unique_lock dtor(lock_buf[2])

    inline constexpr size_t    struct_size     = 0x208;
    inline constexpr size_t    mutex_offset    = 0x98;
    inline constexpr size_t    jobs_begin      = 0xd0;      // vector<shared_ptr<Job>> (stride 0x10)
    inline constexpr size_t    jobs_end        = 0xd8;
    inline constexpr size_t    job_stride      = 0x10;

    inline constexpr uintptr_t job_ctor        = 0x2b98134;
    inline constexpr size_t    job_name        = 0x18;      // libc++ std::string
    inline constexpr size_t    fps_cap         = 0x114;     // int32_t FPS cap
    inline constexpr uintptr_t target_fps_fflag= 0x6513980; // int32_t DFInt::TaskSchedulerTargetFps
}

namespace reflection {
    inline constexpr uintptr_t rbx_name_lookup  = 0x2b4ea2c; // const RBX::Name* lookup(const char*, size_t)
    inline constexpr uintptr_t find_member      = 0x23c1aec; // MemberEntry* find(void* cd_1e0, const RBX::Name* const*)
    inline constexpr uintptr_t class_map           = 0x67803c0; // DenseHashMap<RBX::Name*, Creator*>
    inline constexpr size_t    cd_events           = 0x70;      // ClassDescriptor + 0x70 -> Events MemberDescriptorContainer
    inline constexpr size_t    cd_parent           = 0x1b8;     // ClassDescriptor* baseClass
    inline constexpr size_t    cd_subclasses_begin = 0x1c8;     // ClassDescriptor* const* derivedClasses.begin
    inline constexpr size_t    cd_subclasses_end   = 0x1d0;     // ClassDescriptor* const* derivedClasses.end
    inline constexpr uintptr_t cd_root             = 0x67800f0; // ClassDescriptor::rootClassDescriptor() (<<<ROOT>>>)
    inline constexpr size_t    cd_member_map       = 0x1e0;     // ClassDescriptor + 0x1e0
    inline constexpr size_t    desc_name        = 0x08;      // Descriptor + 0x8 -> const std::string*
    inline constexpr size_t    desc_owner       = 0x30;      // MemberDescriptor::owner ClassDescriptor*
    inline constexpr size_t    prop_flags       = 0xb2;      // uint16_t flags (bit 4 = 0x10 isScriptable)
    inline constexpr size_t    event_sig_begin  = 0x60;      // EventDescriptor + 0x60 -> ArgumentDescriptor* begin
    inline constexpr size_t    event_sig_end    = 0x68;      // EventDescriptor + 0x68 -> ArgumentDescriptor* end
    inline constexpr size_t    event_arg_stride = 0x70;      // sizeof(ArgumentDescriptor)
    inline constexpr size_t    arg_name         = 0x00;      // const RBX::Name* -> const std::string*
    inline constexpr size_t    arg_base_type    = 0x08;      // const TypeDescriptor*
    inline constexpr size_t    arg_obj_type     = 0x10;      // const ClassDescriptor* / ObjectType*
    inline constexpr uintptr_t type_bool        = 0x147ee78; // Reflection::Type::singleton<bool>()
    inline constexpr uintptr_t type_float       = 0x147ef48; // Reflection::Type::singleton<float>()
    inline constexpr uintptr_t type_int         = 0x147f018; // Reflection::Type::singleton<int>()
    inline constexpr uintptr_t type_int64       = 0x147f0e8; // Reflection::Type::singleton<int64_t>()
    inline constexpr uintptr_t type_double      = 0x147f1b8; // Reflection::Type::singleton<double>()
    inline constexpr uintptr_t text_end         = 0x5e64000;
    inline constexpr uintptr_t data_const_start = 0x5e64000;
    inline constexpr uintptr_t data_const_end   = 0x646c000;
}

namespace flog {
    inline constexpr uintptr_t var_registry_ptr  = 0x67d5140; // VariableRegistry**
    inline constexpr uintptr_t var_registry_find = 0x7af5c;     // Entry* find(VariableRegistry*, const std::string*)
    inline constexpr uintptr_t var_get_str       = 0x2be16f4;
    inline constexpr uintptr_t var_set_str       = 0x2be1734;
}

namespace whsj {
    inline constexpr uintptr_t vtable          = 0x62abd60; // primary vtable, 10 slots ([0..9]), RTTI at [-2..-1]
    inline constexpr size_t    vtable_step_idx = 9;         // +0x48
    inline constexpr size_t    vtable_slots    = 10;

    inline constexpr uintptr_t ctor            = 0x2469200;
    inline constexpr uintptr_t step            = 0x2469404; // int step(Job* self, void* stats)
    inline constexpr size_t    datamodel_sp    = 0x1b0;     // DataModel* (or child instance)
    inline constexpr size_t    script_ctx_slot = 0x1f0;     // dm + 0x1f0 -> get_sc_stage1
    inline constexpr uintptr_t get_sc_stage1   = 0x3d7a598; // void(shared_ptr<ScriptContext>* out, uintptr_t dm_1f0)
    inline constexpr uintptr_t get_sc_stage1_dtor = 0x3d7a5cc;
    inline constexpr uintptr_t get_sc_stage2   = 0x3d7bd90; // DataModel*(Instance* dm_or_child)
}

namespace script_context {
    inline constexpr uintptr_t get_from_state  = 0x24140d8; // ScriptContext*(lua_State*)
    inline constexpr uintptr_t get_global_state = 0x2478c10; // GlobalState*(ScriptContext + 0x180, int stateIndex)
    inline constexpr uintptr_t resume_fn       = 0x2451b8c;

    inline constexpr size_t    gs_subobj       = 0x180;     // ScriptContext + 0x180 (0x2350cc4)
    inline constexpr size_t    gs_base         = 0x260;     // ScriptContext + 0x180 + 0xe0 + idx * 0x320
    inline constexpr size_t    gs_stride       = 0x320;
    inline constexpr size_t    gs_lua_state    = 0x210;     // pointer-obfuscated lua_State*
}

namespace extraspace {
    inline constexpr size_t    lua_state_off   = 0x60;      // lua_State + 0x60 -> ExtraSpace*
    inline constexpr size_t    shared_es_off   = 0x18;      // ExtraSpace + 0x18 -> SharedExtraSpace*
    inline constexpr size_t    shared_sc_off   = 0x28;      // SharedExtraSpace + 0x28 -> ScriptContext*
    inline constexpr size_t    capabilities    = 0x40;      // uint64_t capabilities
    inline constexpr size_t    script_ptr      = 0x68;      // weak_ptr<BaseScript> ptr
    inline constexpr size_t    script_ctrl     = 0x70;      // weak_ptr<BaseScript> __shared_weak_count*
    inline constexpr size_t    identity        = 0x78;      // int32_t identity
    inline constexpr size_t    asset_id        = 0x80;      // int64_t assetId
}

namespace identity {
    inline constexpr uint32_t  executor_level  = 8;
    // id=8 default (0x200000000000003f) | ScriptContext::resume cap mask (0x003fffffffffff00)
    inline constexpr uint64_t  executor_caps   = 0x203fffffffffff3fULL;
    inline constexpr uintptr_t cap_table       = 0x4f192d0; // 13 qword entries for ids 1..13
}

namespace luau {
    inline constexpr uint8_t   encode_key      = 227;       // wire_op = (canon_op * 227) & 0xff

    inline constexpr uintptr_t rbx_luavm_load  = 0x23db380;
    inline constexpr uintptr_t load            = 0x18d2930; // int luau_load(lua_State*, const char* chunk, const char* data, size_t size, int env)
    inline constexpr uintptr_t lua_newthread   = 0x18af96c;
    inline constexpr uintptr_t lua_gettop      = 0x18afa78;
    inline constexpr uintptr_t lua_settop      = 0x18afa8c;
    inline constexpr uintptr_t lua_remove      = 0x18afbd0;
    inline constexpr uintptr_t lua_insert      = 0x18afc64;
    inline constexpr uintptr_t lua_replace     = 0x18afd1c;
    inline constexpr uintptr_t lua_pushvalue   = 0x18afe58;
    inline constexpr uintptr_t lua_type        = 0x18aff34;
    inline constexpr uintptr_t lua_typename    = 0x18affa8;
    inline constexpr uintptr_t lua_iscfunction = 0x18affcc;
    inline constexpr uintptr_t lua_isLfunction = 0x18b0048;
    inline constexpr uintptr_t lua_isnumber    = 0x18b00c4;
    inline constexpr uintptr_t lua_isstring    = 0x18b0148;
    inline constexpr uintptr_t lua_isuserdata  = 0x18b0168;
    inline constexpr uintptr_t lua_rawequal    = 0x18b01d0;
    inline constexpr uintptr_t lua_tonumberx   = 0x18b03b4;
    inline constexpr uintptr_t lua_tointegerx  = 0x18b0458;
    inline constexpr uintptr_t lua_toboolean   = 0x18b05a0;
    inline constexpr uintptr_t lua_tolstring   = 0x18b0620;
    inline constexpr uintptr_t lua_namecallatom= 0x18b092c;
    inline constexpr uintptr_t lua_objlen      = 0x18b0a00;
    inline constexpr uintptr_t lua_tocfunction = 0x18b0aac;
    inline constexpr uintptr_t lua_touserdata  = 0x18b0b28;
    inline constexpr uintptr_t lua_userdatatag = 0x18b0c38;
    inline constexpr uintptr_t lua_topointer   = 0x18b0da8;
    inline constexpr uintptr_t lua_pushnil     = 0x18b0e34;
    inline constexpr uintptr_t lua_pushnumber  = 0x18b0e9c;
    inline constexpr uintptr_t lua_pushinteger = 0x18b0f1c;
    inline constexpr uintptr_t lua_pushlstring = 0x18b10a4;
    inline constexpr uintptr_t lua_pushstring  = 0x18b116c;
    inline constexpr uintptr_t lua_pushcclosk  = 0x18b1294;
    inline constexpr uintptr_t lua_pushboolean = 0x18b13f8;
    inline constexpr uintptr_t lua_pushludata  = 0x18b1478;
    inline constexpr uintptr_t lua_pushthread  = 0x18b14fc;
    inline constexpr uintptr_t lua_gettable    = 0x18b1598;
    inline constexpr uintptr_t lua_getfield    = 0x18b1640;
    inline constexpr uintptr_t lua_rawgetfield = 0x18b1764;
    inline constexpr uintptr_t lua_rawget      = 0x18b1878;
    inline constexpr uintptr_t lua_rawgeti     = 0x18b1924;
    inline constexpr uintptr_t lua_createtable = 0x18b1b1c;
    inline constexpr uintptr_t lua_setreadonly = 0x18b1be4;
    inline constexpr uintptr_t lua_getreadonly = 0x18b1c60;
    inline constexpr uintptr_t lua_setsafeenv  = 0x18b1cbc;
    inline constexpr uintptr_t lua_getmetatable= 0x18b1d30;
    inline constexpr uintptr_t lua_getfenv     = 0x18b1e74;
    inline constexpr uintptr_t lua_settable    = 0x18b1f84;
    inline constexpr uintptr_t lua_setfield    = 0x18b2010;
    inline constexpr uintptr_t lua_rawsetfield = 0x18b20d8;
    inline constexpr uintptr_t lua_rawset      = 0x18b21e0;
    inline constexpr uintptr_t lua_rawseti     = 0x18b22c0;
    inline constexpr uintptr_t lua_setmetatable= 0x18b2498;
    inline constexpr uintptr_t lua_setfenv     = 0x18b259c;
    inline constexpr uintptr_t lua_call        = 0x18b266c;
    inline constexpr uintptr_t lua_callyieldable = 0x18b2710;
    inline constexpr uintptr_t lua_pcallyieldable = 0x18b2770; // requires active CClosure with cont; lua_pcall is LTO-stripped
    inline constexpr uintptr_t lua_getes       = 0x18b2c80;
    inline constexpr uintptr_t lua_error       = 0x18af6cc; // calls luaD_throw(L, LUA_ERRRUN)
    inline constexpr uintptr_t lua_next        = 0x18b2ed4;
    inline constexpr uintptr_t lua_concat      = 0x18b315c;
    inline constexpr uintptr_t lua_newudatatag = 0x18b3270;
    inline constexpr uintptr_t lua_getupvalue  = 0x18b34d4;
    inline constexpr uintptr_t lua_setupvalue  = 0x18b367c;
    inline constexpr uintptr_t luaD_growstack  = 0x18be8cc;
    inline constexpr uintptr_t luaD_call       = 0x18bec8c;
    inline constexpr uintptr_t lua_resume      = 0x18bf16c;
    inline constexpr uintptr_t luaD_pcall      = 0x18bf608;
    inline constexpr uintptr_t luaF_newproto   = 0x18bfa9c;
    inline constexpr uintptr_t luaF_newLclosure= 0x18bfe38;
    inline constexpr uintptr_t luaC_barrierf   = 0x18c1440;
    inline constexpr uintptr_t luaM_visitgco   = 0x18c72c4;
    inline constexpr uintptr_t luaS_newlstr    = 0x18c999c;
    inline constexpr uintptr_t read_proto      = 0x18d3788;

    inline constexpr uintptr_t task_defer      = 0x23f51c4; // int task.defer(lua_State*)
    inline constexpr uintptr_t task_spawn      = 0x23f5664; // int task.spawn(lua_State*)
    inline constexpr uintptr_t printidentity   = 0x23e8f7c;
    inline constexpr uintptr_t stdout_printf   = 0x2771e3c; // void RBX::StandardOut::printf(int type, const char* fmt, ...)
    inline constexpr uintptr_t push_lua_ref    = 0x24a84b4; // void push_lua_ref(const void* lua_ref, lua_State*)
    inline constexpr uintptr_t push_instance   = 0x23be888; // void pushInstance(lua_State*, const void* shared_ptr_pair)
}

namespace instance {
    inline constexpr size_t    class_desc      = 0x18;      // ClassDescriptor->name at +0x8
    inline constexpr size_t    class_name      = 0x8;
    inline constexpr size_t    parent          = 0x60;
    inline constexpr size_t    children        = 0x70;
    inline constexpr uintptr_t children_helper = 0xea45d4;
    inline constexpr size_t    roblox_locked   = 0x95;
}

namespace script_bytecode {
    inline constexpr uint8_t   decode_key             = 203;       // canon_op = (wire_op * 203) & 0xff (227^-1 mod 256)
    inline constexpr size_t    protected_string_off   = 0x108;     // ModuleScript ProtectedString offset
    inline constexpr size_t    localscript_ps_off     = 0x160;     // LocalScript remote/client ProtectedString offset
    inline constexpr size_t    basescript_ps_off      = 0xa0;      // BaseScript (Script / LocalScript) ProtectedString offset when flag == 1
    inline constexpr size_t    basescript_ps_flag     = 0xd0;      // BaseScript int32_t == 1
    inline constexpr size_t    corescript_ps_off      = 0xe8;      // CoreScript ProtectedString offset
    inline constexpr uintptr_t protected_string_view  = 0x2bef988; // BytecodeSpan(const SharedString*) -> {data, size}
    inline constexpr uintptr_t zstd_decompress        = 0x17c4678; // size_t(void* dst, size_t cap, const void* src, size_t sz)
}

namespace instance_cache {
    inline constexpr uintptr_t registry_key           = 0x23be848; // LuaBridge weak-"kvs" Instance cache registry key
}

namespace signal_rep {
    inline constexpr uintptr_t lua_to_variant         = 0x23754b4; // bool(lua_State*, int idx, Variant* out, int allow_table)
    inline constexpr uintptr_t vh_int                 = 0x353e4;   // Variant::ValueHolder<int>* singleton()
    inline constexpr uintptr_t vh_int64               = 0x9bae4;   // Variant::ValueHolder<int64_t>* singleton()
    inline constexpr uintptr_t vh_float               = 0xd35d4;   // Variant::ValueHolder<float>* singleton()
    inline constexpr uintptr_t event_args_build       = 0x35430;   // void(void* ea[3], Variant* begin, Variant* end, size_t count)
    inline constexpr uintptr_t event_args_destroy     = 0x34834;   // void(void** ea_ptr)
    inline constexpr uintptr_t event_vec_clear        = 0x34874;   // void(FakeVec* v, Variant* begin)
    inline constexpr uintptr_t raise_event_invocation = 0x2a758d0; // void(Instance*, const EventDescriptor*, const void* ea, const void* target16)
}

namespace network {
    inline constexpr size_t    part_primitive     = 0x168;     // PartInstance + 0x168 -> Primitive*
    inline constexpr uintptr_t get_root_primitive = 0x57e2dc;  // void* get_root_primitive(void* prim)
    inline constexpr uintptr_t get_receive_age    = 0x57e5ac;  // float get_receive_age(void* prim)
    inline constexpr uintptr_t owner_offset_fflag = 0x651b0f0; // bit 0 selects 0x1dc vs 0x258
    inline constexpr size_t    owner_peer_alt     = 0x1dc;     // uint32_t owner peerId (fflag=1)
    inline constexpr size_t    owner_peer_default = 0x258;     // uint32_t owner peerId (fflag=0)
    inline constexpr size_t    player_peer_id     = 0x788;     // Player + 0x788 -> uint32_t peerId
}

namespace actor {
    inline constexpr uintptr_t vm_facet             = 0x2350cc4; // void* VmCollectionFacet*(ScriptContext*) (sc + 0x180)
    inline constexpr uintptr_t get_actor_lua_state  = 0x2415d18; // lua_State*(ScriptContext*, const uint32_t* id, void** actor_ptr)
    inline constexpr uintptr_t get_global_state_ptr = 0x2484534; // GlobalState*(lua_State*) (es->shared + 0x30)
    inline constexpr size_t    gs_is_actor_vm       = 0x228;     // uint8_t bit 0 = belongs to Actor VM
    inline constexpr size_t    sc_parallel_ptr      = 0xf8;      // ScriptContext + 0xf8 -> parallel state ptr
    inline constexpr size_t    parallel_running_off = 0x555;     // uint8_t bit 0 = currently desynchronized / parallel
    inline constexpr size_t    vm_actor_vec         = 0x50;      // VmCollectionFacet + 0x50 -> GlobalState* vector
    inline constexpr size_t    vm_actor_guard       = 0x778;     // VmCollectionFacet + 0x778 -> ActorVmStatesGuard mutex
    inline constexpr size_t    gs_g_ref             = 0x238;     // GlobalState + 0x238 -> _G LuaTableRef
    inline constexpr size_t    gs_shared_ref        = 0x2a8;     // GlobalState + 0x2a8 -> shared LuaTableRef
}

namespace proximity_prompt {
    inline constexpr uintptr_t trigger              = 0x2e372b0; // void(void* pp)
    inline constexpr uintptr_t hold_begin           = 0x2e37b14; // void(void* pp)
    inline constexpr uintptr_t hold_end             = 0x2e37ce4; // void(void* pp)
}

namespace tags {
    inline constexpr size_t    inst_adj             = 0x58;      // Tags PropDesc expects Instance* + 0x58
    inline constexpr uintptr_t get_fn               = 0x2a85990; // BinaryString(x8) fn(inst + 0x58)
    inline constexpr uintptr_t set_fn               = 0x2a859b8; // void(inst + 0x58, const BinaryString*)
    inline constexpr uintptr_t binary_str_ctor      = 0x2bef548; // void(BinaryString* out, const std::string* s)
    inline constexpr uintptr_t binary_str_view      = 0x2bef82c; // const std::string*(const BinaryString* in)
    inline constexpr uintptr_t binary_str_dtor      = 0x1ddf90;  // void(BinaryString* obj)
}

namespace modulescript {
    inline constexpr size_t    inline_vm            = 0x120;     // ModuleScript + 0x120 -> single-VM GlobalState* (>= 8)
    inline constexpr size_t    inline_state         = 0x128;     // ModuleScript + 0x128 -> LoadedModuleState*
    inline constexpr size_t    multi_map            = 0x150;     // ModuleScript + 0x150 -> masked (& ~7ULL) map, bucket list at +0x10
    inline constexpr size_t    lms_loaded_off       = 0x02;      // uint8_t LoadedModuleState + 0x02 == 1
}

inline uintptr_t deobfuscate_lua_state(uintptr_t global_state) noexcept {
    const uintptr_t ptr_addr = global_state + script_context::gs_lua_state;
    const uint32_t lo = *reinterpret_cast<const uint32_t*>(ptr_addr) - static_cast<uint32_t>(ptr_addr);
    const uint32_t hi = *reinterpret_cast<const uint32_t*>(ptr_addr + 4) - static_cast<uint32_t>(ptr_addr);
    return (static_cast<uintptr_t>(hi) << 32) | lo;
}

} // namespace rbx::offsets
