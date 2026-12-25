# ios-rbx-exec

iOS `arm64` dylib scaffold and verified `RobloxLib` (`com.roblox.robloxmobile` `2.750.2040`) offsets, configured for GitHub Actions iOS builds.

## Contents
- [`include/offsets.hpp`](include/offsets.hpp) — `2.750.2040` image-relative offsets and `lua_State*` pointer deobfuscation helper.
- [`docs/offsets-2.750.2040.md`](docs/offsets-2.750.2040.md) — full offset and struct layout reference.
- [`src/main.cpp`](src/main.cpp) — iOS dylib constructor with `RobloxLib` ASLR slide lookup.
- [`.github/workflows/build.yml`](.github/workflows/build.yml) — `macos-15` GitHub Actions workflow building and `ldid`-signing `librbxexec.dylib`.

## Build (macOS / GitHub Actions)
```sh
make
ldid -S build/librbxexec.dylib
```
