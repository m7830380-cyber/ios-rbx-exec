# Roblox iOS `2.750.2040` (`RobloxLib`) Offsets

Target binary: `Payload/Roblox.app/Frameworks/RobloxLib.framework/RobloxLib`
- Architecture: `arm64` (Mach-O)
- Size: `110,889,408` bytes
- SHA-256: `b5b0390e251e4697b783e1f8951fa52ce602cda7943bdc2b37f7729c2ac0cbed`
- `__text`: `0x4000 .. 0x4dcb390`
- `__cstring`: `0x547dad0 .. 0x58277f0`
- `LC_FUNCTION_STARTS`: offset `0x6605d90`, size `546680` (`396,494` function starts)

All addresses below are **image-relative offsets** from the `__TEXT` base (`0x0`). Add the ASLR slide of `RobloxLib` at runtime.

---

## TaskScheduler & Jobs

| Symbol / Field | Offset | Notes |
|---|---|---|
| `TaskScheduler**` singleton | `0x67d37a0` | Init guard at `0x67d37a8`, `sizeof(TaskScheduler) = 0x208` |
| `TaskScheduler::Mutex` | `+0x98` | Relative to `TaskScheduler*` |
| `TaskScheduler::jobs` begin | `+0xd0` | Vector of `std::shared_ptr<Job>` (stride `0x10`) |
| `TaskScheduler::jobs` end | `+0xd8` | |
| `TaskScheduler::Job::Job` | `0x2b98134` | |
| `Job::name` | `+0x18` | `std::string` inside `Job` |

### WaitingHybridScriptsJob

| Symbol / Field | Offset | Notes |
|---|---|---|
| `WaitingHybridScriptsJob::WaitingHybridScriptsJob` | `0x2469200` | |
| `WaitingHybridScriptsJob::step` | `0x2469404` | |
| `DataModel` (`std::shared_ptr`) | `+0x1b0` | Relative to `WaitingHybridScriptsJob*` |
| `ScriptContext` getter path | `+0x1f0` -> `0x3d7a598` -> `0x3d7bd90` | |

---

## ScriptContext, GlobalState & ExtraSpace

| Symbol / Field | Offset | Notes |
|---|---|---|
| `getScriptContext(lua_State* L)` | `0x24140d8` | `L + 0x60` -> `ExtraSpace`, `+0x18` -> `SharedExtraSpace`, `+0x28` -> `ScriptContext*` |
| `ScriptContext` -> `GlobalState` | `0x2478c10` | `G = ScriptContext + 0xf0 + stateIndex * 0x320` |
| `GlobalState` -> `lua_State*` (obfuscated) | `+0x210` | `ptr_addr = G + 0x210` |

### Pointer Deobfuscation (`GlobalState + 0x210` -> `lua_State*`)

```cpp
uintptr_t ptr_addr = reinterpret_cast<uintptr_t>(global_state) + 0x210;
uint32_t lo = *reinterpret_cast<const uint32_t*>(ptr_addr) - static_cast<uint32_t>(ptr_addr);
uint32_t hi = *reinterpret_cast<const uint32_t*>(ptr_addr + 4) - static_cast<uint32_t>(ptr_addr);
uintptr_t lua_state = (static_cast<uintptr_t>(hi) << 32) | lo;
```

---

## Luau VM / C API & Engine Builtins

| Function | Offset |
|---|---|
| `RBX::LuaVM::load` | `0x23db380` |
| `Luau::compile` | `0x272e40c` |
| `luau_load` | `0x18d2930` |
| `lua_resume` | `0x18bf16c` |
| `lua_newthread` | `0x18af96c` |
| `lua_pushcclosurek` | `0x18b1294` |
| `lua_pcall` | `0x18b2770` |
| `RBX::StandardOut::printf` | `0x2771e3c` |

---

## Instance Layout

| Field / Helper | Offset | Notes |
|---|---|---|
| `Instance::ClassDescriptor` | `+0x18` | `ClassDescriptor->name` at `+0x8` |
| `Instance::Parent` | `+0x60` | |
| `Instance::Children` | `+0x70` | Helper at `0xea45d4` |
| `Instance::RobloxLocked` | `+0x95` | |
