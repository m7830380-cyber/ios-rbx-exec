SDK      := $(shell xcrun --sdk iphoneos --show-sdk-path)
CXX      := xcrun --sdk iphoneos clang++
TARGET   := build/librbxexec.dylib

CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -arch arm64 \
            -isysroot $(SDK) -miphoneos-version-min=15.0 \
            -Iinclude -fPIC
LDFLAGS  := -dynamiclib -arch arm64 -isysroot $(SDK) \
            -miphoneos-version-min=15.0 \
            -install_name @rpath/librbxexec.dylib \
            -framework Foundation

SRCS := src/main.cpp

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS) include/offsets.hpp
	@mkdir -p $(dir $(TARGET))
	$(CXX) $(CXXFLAGS) $(SRCS) -o $@ $(LDFLAGS)

clean:
	rm -rf build
