# Roblox iOS `2.750.2040` (`RobloxLib`) Offsets

Target binary: `Payload/Roblox.app/Frameworks/RobloxLib.framework/RobloxLib`
- Architecture: `arm64` (Mach-O, `cputype = 0x100000c`, `cpusubtype = 0x0`, no PAC)
- `__TEXT` `vmaddr`: `0x0`
- Size: `110,889,408` bytes
- SHA-256: `b5b0390e251e4697b783e1f8951fa52ce602cda7943bdc2b37f7729c2ac0cbed`
- `__text`: `0x4000 .. 0x4dcb390`
- `__cstring`: `0x547dad0 .. 0x58277f0`
- `LC_FUNCTION_STARTS`: offset `0x6605d90`, size `546680` (`396,494` function starts)

All addresses below are **image-relative offsets** from the `RobloxLib` `__TEXT` base (`0x0`). Add the ASLR slide of `RobloxLib` at runtime.

---

## TaskScheduler & Jobs

| Symbol / Field | Offset | Notes |
|---|---|---|
| `TaskScheduler**` singleton | `0x67d37a0` | Init guard byte at `0x67d37a8` (bit 0 = initialized), `sizeof(TaskScheduler) = 0x208` |
| `TaskScheduler::Mutex` | `+0x98` | Lock helper `0x438a1a0`, unlock `0x438a128` |
| `TaskScheduler::jobs` begin | `+0xd0` | `std::vector<std::shared_ptr<Job>>` (stride `0x10`) |
| `TaskScheduler::jobs` end | `+0xd8` | |
| `TaskScheduler::Job::Job` | `0x2b98134` | |
| `Job::name` | `+0x18` | libc++ `std::string` inside `Job` |

### WaitingHybridScriptsJob

| Symbol / Field | Offset | Notes |
|---|---|---|
| `WaitingHybridScriptsJob` primary vtable | `0x62abd60` | 10 virtual slots `[0..9]` (RTTI at `[-2..-1]`) |
| `WaitingHybridScriptsJob::WaitingHybridScriptsJob` | `0x2469200` | |
| `WaitingHybridScriptsJob::step` | `0x2469404` | Vtable slot `9` (`+0x48`), returns `int` |
| `DataModel` pointer/weak slot | `+0x1b0` | Passed to `0x3d7bd90` -> root `DataModel*` |
| `ScriptContext` getter path | `+0x1f0` -> `0x3d7a598` (dtor `0x3d7a5cc`) | Returns `std::shared_ptr<ScriptContext>` |

---

## ScriptContext, GlobalState & ExtraSpace

| Symbol / Field | Offset | Notes |
|---|---|---|
| `getScriptContext(lua_State* L)` | `0x24140d8` | `L + 0x60` -> `ExtraSpace`, `+0x18` -> `SharedExtraSpace`, `+0x28` -> `ScriptContext*` |
| `getGlobalState(sc, idx)` | `0x2478c10` | `G = ScriptContext + 0xe0 + stateIndex * 0x320` (`0` = Game VM, `1` = CoreScript VM) |
| `GlobalState` -> `lua_State*` (obfuscated) | `+0x210` | `ptr_addr = G + 0x210` |
| `ExtraSpace::capabilities` | `+0x40` | `uint64_t` (e.g. `0x203fffffffffff3fULL`) |
| `ExtraSpace::identity` | `+0x78` | `int32_t` (and `int64_t assetId` at `+0x80`) |
| Capability lookup table | `0x4f192d0` | 13 entries for identity levels `1..13` |

### Pointer Deobfuscation (`GlobalState + 0x210` -> `lua_State*`)

```cpp
uintptr_t ptr_addr = reinterpret_cast<uintptr_t>(global_state) + 0x210;
uint32_t lo = *reinterpret_cast<const uint32_t*>(ptr_addr) - static_cast<uint32_t>(ptr_addr);
uint32_t hi = *reinterpret_cast<const uint32_t*>(ptr_addr + 4) - static_cast<uint32_t>(ptr_addr);
uintptr_t lua_state = (static_cast<uintptr_t>(hi) << 32) | lo;
```

---

## Luau VM / C API & Engine Builtins

- **Bytecode opcode encoding:** `wire_op = (canonical_op * 227) & 0xff` (`encodeKey = 227`).
- **`luau_load` header constraints:** bytecode version `[3..14]` or `100`; type version `[1..3]`. `Luau::Compiler` is stripped from client iOS builds, so bytecode is compiled externally or bundled with `encodeKey = 227` and loaded via `luau_load`.

| Function | Offset |
|---|---|
| `RBX::LuaVM::load` | `0x23db380` |
| `luau_load` | `0x18d2930` |
| `lua_newthread` | `0x18af96c` |
| `lua_gettop` | `0x18afa78` |
| `lua_settop` | `0x18afa8c` |
| `lua_type` | `0x18aff34` |
| `lua_tolstring` | `0x18b0620` |
| `lua_pushlstring` | `0x18b10a4` |
| `lua_pushcclosurek` | `0x18b1294` |
| `lua_gettable` | `0x18b1598` |
| `lua_getfield` | `0x18b1640` |
| `lua_setreadonly` | `0x18b1be4` |
| `lua_getreadonly` | `0x18b1c60` |
| `lua_getmetatable` | `0x18b1d30` |
| `lua_getfenv` | `0x18b1e74` |
| `lua_setfield` | `0x18b2010` |
| `lua_call` | `0x18b266c` |
| `lua_pcallyieldable` | `0x18b2770` |
| `lua_getupvalue` | `0x18b34d4` |
| `lua_setupvalue` | `0x18b367c` |
| `lua_topointer` | `0x18b0da8` |
| `readProto` | `0x18d3788` |
| `luaD_call` | `0x18bec8c` |
| `lua_resume` | `0x18bf16c` |
| `luaD_pcall` | `0x18bf608` |
| `task.defer` | `0x23f51c4` |
| `task.spawn` | `0x23f5664` |
| `printidentity` | `0x23e8f7c` |
| `RBX::StandardOut::printf` | `0x2771e3c` |

---

## Instance Layout

| Field / Helper | Offset | Notes |
|---|---|---|
| `Instance::ClassDescriptor` | `+0x18` | `ClassDescriptor->name` at `+0x8` |
| `Instance::Parent` | `+0x60` | |
| `Instance::Children` | `+0x70` | Helper at `0xea45d4` |
| `Instance::RobloxLocked` | `+0x95` | |
