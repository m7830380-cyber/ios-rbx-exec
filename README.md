# Alterror (`ios-rbx-exec`)

iOS `arm64` Luau execution dylib for `com.roblox.robloxmobile` `2.750.2040` (`RobloxLib`), designed for TrollFools / TrollStore injection on iOS 16.2 (`arm64`, non-PAC).

## Contents
- [`include/offsets.hpp`](include/offsets.hpp) — Verified `2.750.2040` image-relative offsets and `lua_State*` deobfuscation.
- [`docs/offsets-2.750.2040.md`](docs/offsets-2.750.2040.md) — Struct layout and bytecode encoding reference (`encodeKey = 227`).
- [`src/compiler.cpp`](src/compiler.cpp) — Upstream Luau compiler integration with wire opcode permutation (`op * 227`).
- [`src/runtime.cpp`](src/runtime.cpp) — `WaitingHybridScriptsJob` heap vtable hook, `ScriptContext` + `GlobalState` resolver, `ExtraSpace` identity/capability assignment (`level = 8`), `task.defer` execution scheduler, `/Documents/Alterror/autoexec/*.lua` loader, and local HTTP endpoint (`http://127.0.0.1:6969`).
- [`.github/workflows/build.yml`](.github/workflows/build.yml) — `macos-15` GitHub Actions workflow building and `ldid`-signing `libalterror.dylib`.
