SDK       := $(shell xcrun --sdk iphoneos --show-sdk-path)
CXX       := xcrun --sdk iphoneos clang++
LUAU_DIR  ?= vendor/luau
TARGET    := build/libalterror.dylib

LUAU_INCS := -I$(LUAU_DIR)/Common/include \
             -I$(LUAU_DIR)/Ast/include \
             -I$(LUAU_DIR)/Bytecode/include \
             -I$(LUAU_DIR)/Compiler/include

LUAU_SRCS := $(wildcard $(LUAU_DIR)/Common/src/*.cpp) \
             $(wildcard $(LUAU_DIR)/Ast/src/*.cpp) \
             $(wildcard $(LUAU_DIR)/Bytecode/src/*.cpp) \
             $(wildcard $(LUAU_DIR)/Compiler/src/*.cpp)

APP_SRCS  := src/main.cpp src/runtime.cpp src/compiler.cpp
OBJS      := $(patsubst %.cpp,build/obj/%.o,$(APP_SRCS) $(LUAU_SRCS)) build/obj/src/ui.o build/obj/src/env.o

CXXFLAGS  := -std=c++17 -O2 -Wall -Wextra -arch arm64 \
             -isysroot $(SDK) -miphoneos-version-min=15.0 \
             -Iinclude -Isrc $(LUAU_INCS) -fPIC
LUAU_FLAGS := -std=c++17 -O2 -w -arch arm64 \
              -isysroot $(SDK) -miphoneos-version-min=15.0 \
              $(LUAU_INCS) -fPIC
LDFLAGS   := -dynamiclib -arch arm64 -isysroot $(SDK) \
             -miphoneos-version-min=15.0 \
             -install_name @rpath/libalterror.dylib \
             -framework Foundation -framework UIKit -framework QuartzCore -framework CoreGraphics

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $(TARGET))
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)

build/obj/src/ui.o: src/ui.mm src/ui.hpp src/runtime.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -fobjc-arc -c $< -o $@

build/obj/src/env.o: src/env.mm src/env.hpp src/compiler.hpp include/offsets.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -fobjc-arc -c $< -o $@

build/obj/src/runtime.o: src/runtime.cpp include/offsets.hpp src/compiler.hpp src/runtime.hpp src/ui.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -x objective-c++ -c $< -o $@

build/obj/src/%.o: src/%.cpp include/offsets.hpp src/compiler.hpp src/runtime.hpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

build/obj/$(LUAU_DIR)/%.o: $(LUAU_DIR)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(LUAU_FLAGS) -c $< -o $@

clean:
	rm -rf build
