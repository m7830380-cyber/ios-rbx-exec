#include "runtime.hpp"
#include "compiler.hpp"
#include "env.hpp"
#include "offsets.hpp"
#include "ui.hpp"

#include <Foundation/Foundation.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mutex>
#include <netinet/in.h>
#include <os/log.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ucontext.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <vector>

#if defined(__APPLE__) && defined(__arm64__)
#include <mach/arm/thread_status.h>
#endif

namespace alterror {
namespace {

using lua_State = void;

using stdout_printf_fn     = void (*)(int type, const char* fmt, ...);
using lock_acquire_fn      = void (*)(void* lock_buf, void* mutex_ptr, int mode);
using lock_release_fn      = void (*)(void* lock_buf);
using whsj_step_fn         = int (*)(void* job, void* stats);
using get_sc_stage1_fn     = void (*)(void* out_sp, uintptr_t dm_1f0);
using get_sc_stage1_dtor_fn= void (*)(void* sp);
using get_sc_stage2_fn     = void* (*)(void* dm_or_child);

using luau_load_fn         = int (*)(lua_State* L, const char* chunkname, const char* data, size_t size, int env);
using lua_newthread_fn     = lua_State* (*)(lua_State* L);
using lua_gettop_fn        = int (*)(lua_State* L);
using lua_settop_fn        = void (*)(lua_State* L, int idx);
using lua_tolstring_fn     = const char* (*)(lua_State* L, int idx, size_t* len);
using task_defer_fn        = int (*)(lua_State* L);

struct PendingScript {
    std::string source;
    std::string chunk_name;
};

struct alignas(16) ScriptContextResult {
    void*   datamodel = nullptr;
    void*   sc_ptr    = nullptr;
    void*   sc_ctrl   = nullptr;
    void*   pad0      = nullptr;
    uint8_t valid     = 0;
    uint8_t pad1[31]{};
};
static_assert(sizeof(ScriptContextResult) == 64);

std::atomic<uintptr_t> g_base{0};
std::atomic<uintptr_t> g_alterror_base{0};
std::atomic<const char*> g_last_api_breadcrumb{"none"};
std::atomic<bool>      g_attached{false};
std::atomic<void*>     g_hooked_job{nullptr};
std::atomic<void*>     g_active_sc{nullptr};
std::atomic<uint64_t>  g_step_count{0};
std::atomic<uintptr_t> g_last_sc{0};
std::atomic<uintptr_t> g_last_ctrl{0};
std::atomic<long>      g_last_owners{-999};
std::atomic<uintptr_t> g_last_l0{0};
std::atomic<uintptr_t> g_last_l1{0};
std::atomic<uint64_t>  g_queued_count{0};
std::atomic<bool>      g_has_queued_scripts{false};
std::atomic<void*>     g_installed_lvm{nullptr};
std::atomic<uint64_t>  g_executed_count{0};
std::atomic<int>       g_last_defer_rc{-999};
std::atomic<size_t>    g_last_len{0};
std::string            g_last_chunk;
char                   g_last_chunk_cstr[128]{"none"};
char                   g_live_log_path[1024]{};
char                   g_prev_log_path[1024]{};
char                   g_crash_log_path[1024]{};
int                    g_live_log_fd = -1;
std::mutex             g_live_log_mtx;
std::atomic_flag       g_crash_handling = ATOMIC_FLAG_INIT;
bool                   g_prev_crash_exists = false;
NSUncaughtExceptionHandler* g_prev_objc_handler = nullptr;
whsj_step_fn           g_orig_whsj_step = nullptr;
uintptr_t              g_custom_vtable[16]{};
std::once_flag         g_vtable_init_once;

std::mutex                 g_queue_mtx;
std::deque<PendingScript>  g_script_queue;
std::unordered_set<void*>  g_seen_script_contexts;
std::mutex                 g_tp_queue_mtx;
std::vector<std::string>   g_teleport_queue;

os_log_t log_handle() {
    static os_log_t log = os_log_create("com.alterror.runtime", "Alterror");
    return log;
}

template <typename T>
inline T fn_at(uintptr_t base, uintptr_t offset) noexcept {
    return reinterpret_cast<T>(base + offset);
}

bool ts_is_ready(uintptr_t base) noexcept {
    if (base == 0) return false;
    const auto* guard = reinterpret_cast<const uint8_t*>(
        base + rbx::offsets::task_scheduler::singleton_guard);
    return (*guard & 1u) != 0;
}

void write_all_raw(int fd, const char* data, size_t len) noexcept {
    if (fd < 0 || !data || len == 0) return;
    size_t off = 0;
    while (off < len) {
        const ssize_t n = ::write(fd, data + off, len - off);
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
}

void write_str_raw(int fd, const char* s) noexcept {
    if (!s) return;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    write_all_raw(fd, s, n);
}

void write_u64_hex_raw(int fd, uint64_t val) noexcept {
    static constexpr char kHex[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i) {
        buf[2 + i] = kHex[(val >> ((15 - i) * 4)) & 0xfu];
    }
    write_all_raw(fd, buf, sizeof(buf));
}

void write_u64_dec_raw(int fd, uint64_t val) noexcept {
    char buf[24];
    int i = 23;
    if (val == 0) {
        write_all_raw(fd, "0", 1);
        return;
    }
    while (val > 0 && i >= 0) {
        buf[i--] = static_cast<char>('0' + (val % 10));
        val /= 10;
    }
    write_all_raw(fd, buf + i + 1, static_cast<size_t>(23 - i));
}

const char* sig_name_raw(int sig) noexcept {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV";
        case SIGBUS:  return "SIGBUS";
        case SIGABRT: return "SIGABRT";
        case SIGILL:  return "SIGILL";
        case SIGTRAP: return "SIGTRAP";
        case SIGFPE:  return "SIGFPE";
        default:      return "UNKNOWN";
    }
}

void write_addr_with_offsets_raw(int fd, const char* label, uintptr_t addr,
                                 uintptr_t rbx_base, uintptr_t alt_base) noexcept {
    write_str_raw(fd, label);
    write_u64_hex_raw(fd, addr);
    if (rbx_base && addr >= rbx_base && addr - rbx_base < 0x10000000ULL) {
        write_str_raw(fd, " (RobloxLib+");
        write_u64_hex_raw(fd, addr - rbx_base);
        write_str_raw(fd, ")");
    } else if (alt_base && addr >= alt_base && addr - alt_base < 0x2000000ULL) {
        write_str_raw(fd, " (libalterror+");
        write_u64_hex_raw(fd, addr - alt_base);
        write_str_raw(fd, ")");
    }
    write_str_raw(fd, "\n");
}

void crash_signal_handler(int sig, siginfo_t* info, void* uctx) {
    if (g_crash_handling.test_and_set(std::memory_order_acquire)) {
        ::raise(sig);
        return;
    }

    const uintptr_t rbx_base = g_base.load(std::memory_order_relaxed);
    const uintptr_t alt_base = g_alterror_base.load(std::memory_order_relaxed);
    const char* last_api = g_last_api_breadcrumb.load(std::memory_order_relaxed);

    auto emit_report = [&](int fd) {
        if (fd < 0) return;
        write_str_raw(fd, "\n=== ALTERROR CRASH REPORT ===\n");
        write_str_raw(fd, "signal: ");
        write_str_raw(fd, sig_name_raw(sig));
        write_str_raw(fd, " (");
        write_u64_dec_raw(fd, static_cast<uint64_t>(sig));
        write_str_raw(fd, "), si_code=");
        write_u64_dec_raw(fd, info ? static_cast<uint64_t>(info->si_code) : 0ULL);
        write_str_raw(fd, ", fault_addr=");
        write_u64_hex_raw(fd, info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0ULL);
        write_str_raw(fd, "\n");

        write_str_raw(fd, "last_api: ");
        write_str_raw(fd, last_api ? last_api : "null");
        write_str_raw(fd, ", last_chunk: ");
        write_str_raw(fd, g_last_chunk_cstr);
        write_str_raw(fd, ", attached=");
        write_u64_dec_raw(fd, g_attached.load(std::memory_order_relaxed) ? 1 : 0);
        write_str_raw(fd, ", steps=");
        write_u64_dec_raw(fd, g_step_count.load(std::memory_order_relaxed));
        write_str_raw(fd, ", executed=");
        write_u64_dec_raw(fd, g_executed_count.load(std::memory_order_relaxed));
        write_str_raw(fd, "\n");

        write_str_raw(fd, "RobloxLib base: ");
        write_u64_hex_raw(fd, rbx_base);
        write_str_raw(fd, " | libalterror base: ");
        write_u64_hex_raw(fd, alt_base);
        write_str_raw(fd, "\n");

#if defined(__APPLE__) && defined(__arm64__)
        if (uctx) {
            auto* uc = reinterpret_cast<ucontext_t*>(uctx);
            if (uc->uc_mcontext) {
                const auto& ss = uc->uc_mcontext->__ss;
                const uintptr_t pc = static_cast<uintptr_t>(arm_thread_state64_get_pc(ss));
                const uintptr_t lr = static_cast<uintptr_t>(arm_thread_state64_get_lr(ss));
                const uintptr_t sp = static_cast<uintptr_t>(arm_thread_state64_get_sp(ss));
                const uintptr_t fp = static_cast<uintptr_t>(arm_thread_state64_get_fp(ss));
                write_addr_with_offsets_raw(fd, "pc: ", pc, rbx_base, alt_base);
                write_addr_with_offsets_raw(fd, "lr: ", lr, rbx_base, alt_base);
                write_addr_with_offsets_raw(fd, "sp: ", sp, 0, 0);
                write_addr_with_offsets_raw(fd, "fp: ", fp, 0, 0);
                for (int r = 0; r < 8; ++r) {
                    write_str_raw(fd, "x");
                    write_u64_dec_raw(fd, static_cast<uint64_t>(r));
                    write_str_raw(fd, "=");
                    write_u64_hex_raw(fd, ss.__x[r]);
                    write_str_raw(fd, (r == 3 || r == 7) ? "\n" : " ");
                }
            }
        }
#else
        (void)uctx;
#endif

        void* frames[32]{};
        const int nframes = ::backtrace(frames, 32);
        write_str_raw(fd, "backtrace:\n");
        for (int i = 0; i < nframes; ++i) {
            write_str_raw(fd, "  #");
            write_u64_dec_raw(fd, static_cast<uint64_t>(i));
            write_addr_with_offsets_raw(fd, " ", reinterpret_cast<uintptr_t>(frames[i]), rbx_base, alt_base);
        }
        if (nframes > 0) {
            ::backtrace_symbols_fd(frames, nframes, fd);
        }
        write_str_raw(fd, "=== END CRASH REPORT ===\n");
    };

    if (g_crash_log_path[0] != '\0') {
        const int cfd = ::open(g_crash_log_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (cfd >= 0) {
            emit_report(cfd);
            ::fsync(cfd);
            ::close(cfd);
        }
    }
    if (g_live_log_fd >= 0) {
        emit_report(g_live_log_fd);
        ::fsync(g_live_log_fd);
    }

    ::kill(::getpid(), sig);
}

void uncaught_objc_exception_handler(NSException* ex) {
    @autoreleasepool {
        std::ostringstream oss;
        oss << "\n=== ALTERROR NSException ===\n"
            << "name: " << (ex.name ? [ex.name UTF8String] : "?") << "\n"
            << "reason: " << (ex.reason ? [ex.reason UTF8String] : "?") << "\n"
            << "last_api: " << (g_last_api_breadcrumb.load(std::memory_order_relaxed) ?: "none") << "\n"
            << "last_chunk: " << g_last_chunk_cstr << "\n";
        for (NSString* sym in ex.callStackSymbols) {
            oss << "  " << [sym UTF8String] << "\n";
        }
        oss << "=== END NSException ===\n";
        const std::string s = oss.str();
        if (g_crash_log_path[0] != '\0') {
            const int cfd = ::open(g_crash_log_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (cfd >= 0) {
                write_all_raw(cfd, s.data(), s.size());
                ::fsync(cfd);
                ::close(cfd);
            }
        }
        record_live_log(s.data(), s.size());
    }
    if (g_prev_objc_handler) {
        g_prev_objc_handler(ex);
    }
}

void init_crash_and_live_logging() {
    @autoreleasepool {
        Dl_info dli{};
        if (::dladdr(reinterpret_cast<const void*>(&start_runtime), &dli) && dli.dli_fbase) {
            g_alterror_base.store(reinterpret_cast<uintptr_t>(dli.dli_fbase), std::memory_order_release);
        }

        NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES);
        NSString* docs = (dirs && dirs.count > 0) ? dirs[0] : NSTemporaryDirectory();
        NSString* ws = [[docs stringByAppendingPathComponent:@"Alterror/workspace"] stringByStandardizingPath];
        NSFileManager* fm = [NSFileManager defaultManager];
        [fm createDirectoryAtPath:ws withIntermediateDirectories:YES attributes:nil error:nil];

        NSString* live_p = [ws stringByAppendingPathComponent:@"alterror_live.log"];
        NSString* prev_p = [ws stringByAppendingPathComponent:@"alterror_prev.log"];
        NSString* crash_p = [ws stringByAppendingPathComponent:@"alterror_crash.txt"];

        std::snprintf(g_live_log_path, sizeof(g_live_log_path), "%s", [live_p UTF8String]);
        std::snprintf(g_prev_log_path, sizeof(g_prev_log_path), "%s", [prev_p UTF8String]);
        std::snprintf(g_crash_log_path, sizeof(g_crash_log_path), "%s", [crash_p UTF8String]);

        struct stat st{};
        if (::stat(g_live_log_path, &st) == 0 && st.st_size > 0) {
            ::rename(g_live_log_path, g_prev_log_path);
        }
        g_prev_crash_exists = (::stat(g_crash_log_path, &st) == 0 && st.st_size > 0);
        g_live_log_fd = ::open(g_live_log_path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    }

    struct sigaction sa{};
    sa.sa_sigaction = &crash_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    static constexpr int kCrashSigs[] = { SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGTRAP, SIGFPE };
    for (int s : kCrashSigs) {
        ::sigaction(s, &sa, nullptr);
    }

    g_prev_objc_handler = NSGetUncaughtExceptionHandler();
    NSSetUncaughtExceptionHandler(&uncaught_objc_exception_handler);
}

std::string read_file_to_string(const char* path) {
    if (!path || path[0] == '\0') return {};
    const int fd = ::open(path, O_RDONLY);
    if (fd < 0) return {};
    std::string out;
    char buf[4096];
    ssize_t n = 0;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
        if (out.size() > 1024 * 1024) break;
    }
    ::close(fd);
    return out;
}

void rbx_log(int level, const char* msg) {
    if (msg) {
        record_live_log(msg, std::strlen(msg));
    }
    os_log_with_type(log_handle(), OS_LOG_TYPE_DEFAULT, "%{public}s", msg);
    const uintptr_t base = g_base.load(std::memory_order_acquire);
    if (ts_is_ready(base)) {
        auto* printf_fn = fn_at<stdout_printf_fn>(base, rbx::offsets::luau::stdout_printf);
        printf_fn(level, "%s", msg);
    }
}

uintptr_t find_robloxlib_base() noexcept {
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (name && std::strstr(name, "RobloxLib.framework/RobloxLib") != nullptr) {
            return reinterpret_cast<uintptr_t>(_dyld_get_image_header(i));
        }
    }
    return 0;
}

std::string read_libcpp_string(uintptr_t addr) noexcept {
    const auto* raw = reinterpret_cast<const uint8_t*>(addr);
    const int8_t tag = static_cast<int8_t>(raw[0x17]);
    if (tag >= 0) {
        const size_t len = static_cast<size_t>(tag);
        if (len > 22) return {};
        return std::string(reinterpret_cast<const char*>(raw), len);
    }
    const char* ptr = *reinterpret_cast<const char* const*>(addr);
    const size_t len = *reinterpret_cast<const size_t*>(addr + 8);
    if (!ptr || len > 4096) return {};
    return std::string(ptr, len);
}

void set_thread_identity(lua_State* L, uint32_t level, uint64_t caps) noexcept {
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx::offsets::extraspace::lua_state_off);
    if (!es) return;
    *reinterpret_cast<int32_t*>(es + rbx::offsets::extraspace::identity) = static_cast<int32_t>(level);
    *reinterpret_cast<uint64_t*>(es + rbx::offsets::extraspace::capabilities) = caps;
}

void load_autoexec_scripts() {
    @autoreleasepool {
        NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES);
        if (!dirs || dirs.count == 0) return;

        NSString* autoexec_dir = [[dirs firstObject] stringByAppendingPathComponent:@"Alterror/autoexec"];
        NSFileManager* fm = [NSFileManager defaultManager];
        [fm createDirectoryAtPath:autoexec_dir
            withIntermediateDirectories:YES
                             attributes:nil
                                  error:nil];

        NSArray<NSString*>* files = [fm contentsOfDirectoryAtPath:autoexec_dir error:nil];
        if (!files) return;

        NSArray<NSString*>* sorted = [files sortedArrayUsingSelector:@selector(compare:)];
        for (NSString* file in sorted) {
            if (![file hasSuffix:@".lua"] && ![file hasSuffix:@".luau"]) continue;
            NSString* full = [autoexec_dir stringByAppendingPathComponent:file];
            NSData* data = [NSData dataWithContentsOfFile:full];
            if (!data || data.length == 0) continue;

            std::string src(static_cast<const char*>(data.bytes), data.length);
            std::string chunk = "@" + std::string([file UTF8String]);
            enqueue_script(std::move(src), std::move(chunk));
        }
    }
}

void execute_on_vm(uintptr_t base, lua_State* L_vm, const PendingScript& job) {
    set_last_api_breadcrumb("execute_on_vm");
    std::string bytecode;
    if (!compile_luau(job.source, bytecode)) {
        std::string msg = "[Alterror] Compile error (" + job.chunk_name + "): " + bytecode;
        rbx_log(3, msg.c_str());
        return;
    }

    auto* p_gettop      = fn_at<lua_gettop_fn>(base, rbx::offsets::luau::lua_gettop);
    auto* p_settop      = fn_at<lua_settop_fn>(base, rbx::offsets::luau::lua_settop);
    auto* p_newthread   = fn_at<lua_newthread_fn>(base, rbx::offsets::luau::lua_newthread);
    auto* p_tolstring   = fn_at<lua_tolstring_fn>(base, rbx::offsets::luau::lua_tolstring);
    auto* p_task_spawn  = fn_at<task_defer_fn>(base, rbx::offsets::luau::task_spawn);
    auto* p_task_defer  = fn_at<task_defer_fn>(base, rbx::offsets::luau::task_defer);

    const int saved_top = p_gettop(L_vm);
    lua_State* T = p_newthread(L_vm);
    if (!T) {
        p_settop(L_vm, saved_top);
        rbx_log(3, "[Alterror] lua_newthread returned null");
        return;
    }

    set_thread_identity(T, rbx::offsets::identity::executor_level,
                        rbx::offsets::identity::executor_caps);
    apply_executor_thread_env(base, T);

    const int load_rc = load_luau_bytecode(base, T, job.chunk_name.c_str(), bytecode.data(), bytecode.size());
    if (load_rc != 0) {
        const char* err = p_tolstring(T, -1, nullptr);
        std::string msg = "[Alterror] luau_load error (" + job.chunk_name + "): " +
                          (err ? err : "unknown error");
        rbx_log(3, msg.c_str());
        p_settop(L_vm, saved_top);
        return;
    }

    apply_executor_env(base, T);
    const int defer_rc = p_task_spawn ? p_task_spawn(T) : p_task_defer(T);
    g_last_defer_rc.store(defer_rc, std::memory_order_relaxed);
    g_executed_count.fetch_add(1, std::memory_order_relaxed);
    p_settop(L_vm, saved_top);

    if (job.chunk_name != "@alterror_init") {
        std::ostringstream oss;
        oss << "[Alterror] Scheduled " << job.chunk_name
            << " (" << job.source.size() << " bytes, defer_rc=" << defer_rc
            << ", sc=0x" << std::hex << g_last_sc.load(std::memory_order_relaxed) << ")";
        rbx_log(1, oss.str().c_str());
    }
}

void* resolve_script_context(uintptr_t /*base*/, void* job) noexcept {
    // WaitingHybridScriptsJob +0x1b0 holds ScriptContext* and +0x1b8 holds its libc++ __shared_weak_count*.
    const auto job_addr = reinterpret_cast<uintptr_t>(job);
    void* sc = *reinterpret_cast<void* const*>(job_addr + rbx::offsets::whsj::datamodel_sp);
    void* ctrl = *reinterpret_cast<void* const*>(job_addr + rbx::offsets::whsj::datamodel_sp + 8);
    if (!sc || !ctrl) {
        g_last_sc.store(reinterpret_cast<uintptr_t>(sc), std::memory_order_relaxed);
        g_last_ctrl.store(reinterpret_cast<uintptr_t>(ctrl), std::memory_order_relaxed);
        return nullptr;
    }

    // libc++ __shared_weak_count::__shared_owners_ at +0x8 is >= 0 while at least one shared_ptr owns it.
    const long owners = __atomic_load_n(
        reinterpret_cast<const long*>(reinterpret_cast<uintptr_t>(ctrl) + 8),
        __ATOMIC_ACQUIRE);
    if (owners < 0) {
        g_last_owners.store(owners, std::memory_order_relaxed);
        return nullptr;
    }

    void* active = g_active_sc.load(std::memory_order_relaxed);
    if (!active || sc == active) {
        if (g_last_sc.load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(sc)) {
            g_last_sc.store(reinterpret_cast<uintptr_t>(sc), std::memory_order_relaxed);
        }
        if (g_last_ctrl.load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(ctrl)) {
            g_last_ctrl.store(reinterpret_cast<uintptr_t>(ctrl), std::memory_order_relaxed);
        }
        if (g_last_owners.load(std::memory_order_relaxed) != owners) {
            g_last_owners.store(owners, std::memory_order_relaxed);
        }
    }
    return sc;
}

int hooked_whsj_step(void* job, void* stats) {
    g_step_count.fetch_add(1, std::memory_order_relaxed);

    const uintptr_t base = g_base.load(std::memory_order_acquire);
    void* sc = base ? resolve_script_context(base, job) : nullptr;
    void* active = g_active_sc.load(std::memory_order_acquire);
    lua_State* L_vm = nullptr;
    if (sc) {
        const uintptr_t gs0 = reinterpret_cast<uintptr_t>(sc) + rbx::offsets::script_context::gs_base;
        const uintptr_t l_addr = rbx::offsets::deobfuscate_lua_state(gs0);
        if (!active || active == sc) {
            const uintptr_t l1_addr = rbx::offsets::deobfuscate_lua_state(
                gs0 + rbx::offsets::script_context::gs_stride);
            if (g_last_l0.load(std::memory_order_relaxed) != l_addr) {
                g_last_l0.store(l_addr, std::memory_order_relaxed);
            }
            if (g_last_l1.load(std::memory_order_relaxed) != l1_addr) {
                g_last_l1.store(l1_addr, std::memory_order_relaxed);
            }
        }
        if (l_addr >= 0x100000000ULL && l_addr < 0x10000000000ULL && (l_addr & 0x7ULL) == 0) {
            L_vm = reinterpret_cast<lua_State*>(l_addr);
        }
    }

    if (!L_vm) {
        return g_orig_whsj_step ? g_orig_whsj_step(job, stats) : 1;
    }

    if (!g_attached.load(std::memory_order_relaxed)) {
        g_attached.store(true, std::memory_order_release);
    }

    bool is_new_sc = false;
    {
        std::lock_guard<std::mutex> lk(g_queue_mtx);
        if (g_seen_script_contexts.insert(sc).second) {
            is_new_sc = true;
            g_script_queue.push_back({
                "print('[Alterror] Attached to Roblox Game VM!')\n"
                "printidentity()\n"
                "warn('[Alterror] HTTP server listening on http://127.0.0.1:6969')\n",
                "@alterror_init"
            });
            g_has_queued_scripts.store(true, std::memory_order_release);
        }
    }
    if (is_new_sc) {
        g_active_sc.store(sc, std::memory_order_release);
        g_last_sc.store(reinterpret_cast<uintptr_t>(sc), std::memory_order_relaxed);
        rbx_log(1, "[Alterror] Hooked active ScriptContext Game VM");
        if (g_prev_crash_exists) {
            rbx_log(2, "[Alterror] Previous crash log saved: alterror_crash.txt (run setclipboard(readfile('alterror_crash.txt')))");
        }
        load_autoexec_scripts();
        const int rc = g_orig_whsj_step ? g_orig_whsj_step(job, stats) : 1;
        install_executor_env(base, L_vm);
        g_installed_lvm.store(L_vm, std::memory_order_release);
        if (is_game_datamodel(base, L_vm)) {
            std::vector<std::string> tp_scripts;
            {
                std::lock_guard<std::mutex> tp_lk(g_tp_queue_mtx);
                if (!g_teleport_queue.empty()) {
                    tp_scripts.swap(g_teleport_queue);
                }
            }
            for (size_t i = 0; i < tp_scripts.size(); ++i) {
                enqueue_script(std::move(tp_scripts[i]),
                               "@alterror_teleport_" + std::to_string(i + 1));
            }
        }
        std::deque<PendingScript> batch;
        if (g_has_queued_scripts.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lk(g_queue_mtx);
            if (!g_script_queue.empty()) batch.swap(g_script_queue);
            g_has_queued_scripts.store(false, std::memory_order_release);
        }
        for (const auto& item : batch) {
            execute_on_vm(base, L_vm, item);
        }
        return rc;
    }

    // Only drain user scripts on the most recently attached ScriptContext (Ugc Game VM, not background LuaApp)
    if (active && active != sc) {
        return g_orig_whsj_step ? g_orig_whsj_step(job, stats) : 1;
    }

    // Fast path when no scripts are queued and env is already installed on this L_vm.
    if (g_installed_lvm.load(std::memory_order_acquire) != L_vm) {
        install_executor_env(base, L_vm);
        g_installed_lvm.store(L_vm, std::memory_order_release);
    }
    if (g_has_queued_scripts.load(std::memory_order_acquire)) {
        std::deque<PendingScript> batch;
        {
            std::lock_guard<std::mutex> lk(g_queue_mtx);
            if (!g_script_queue.empty()) {
                batch.swap(g_script_queue);
            }
            g_has_queued_scripts.store(false, std::memory_order_release);
        }
        for (const auto& item : batch) {
            execute_on_vm(base, L_vm, item);
        }
    }

    return g_orig_whsj_step ? g_orig_whsj_step(job, stats) : 1;
}

void install_whsj_vtable_hook(uintptr_t base, void* job) {
    std::call_once(g_vtable_init_once, [base]() {
        const auto* orig = reinterpret_cast<const uintptr_t*>(base + rbx::offsets::whsj::vtable);
        // Copy RTTI entries [-2..-1] and 10 virtual function slots [0..9]
        for (size_t i = 0; i < 2 + rbx::offsets::whsj::vtable_slots; ++i) {
            g_custom_vtable[i] = orig[static_cast<std::ptrdiff_t>(i) - 2];
        }
        g_orig_whsj_step = reinterpret_cast<whsj_step_fn>(orig[rbx::offsets::whsj::vtable_step_idx]);
        g_custom_vtable[2 + rbx::offsets::whsj::vtable_step_idx] =
            reinterpret_cast<uintptr_t>(&hooked_whsj_step);
    });

    auto* vptr_slot = reinterpret_cast<uintptr_t*>(job);
    const uintptr_t orig_vt = base + rbx::offsets::whsj::vtable;
    const uintptr_t hook_vt = reinterpret_cast<uintptr_t>(&g_custom_vtable[2]);
    if (__atomic_load_n(vptr_slot, __ATOMIC_RELAXED) == orig_vt) {
        __atomic_store_n(vptr_slot, hook_vt, __ATOMIC_RELEASE);
        g_hooked_job.store(job, std::memory_order_release);
        rbx_log(1, "[Alterror] Installed WaitingHybridScriptsJob vtable hook");
    }
}

std::vector<void*> find_unhooked_whsj_jobs(uintptr_t base) {
    std::vector<void*> jobs;
    if (!ts_is_ready(base)) return jobs;
    const uintptr_t ts = *reinterpret_cast<const uintptr_t*>(
        base + rbx::offsets::task_scheduler::singleton_ptr);
    if (!ts) return jobs;

    uint64_t lock_buf[2]{};
    auto* lock_acq = fn_at<lock_acquire_fn>(base, rbx::offsets::task_scheduler::lock_acquire);
    auto* lock_rel = fn_at<lock_release_fn>(base, rbx::offsets::task_scheduler::lock_release);
    lock_acq(lock_buf, reinterpret_cast<void*>(ts + rbx::offsets::task_scheduler::mutex_offset), 0);

    const uintptr_t orig_vt = base + rbx::offsets::whsj::vtable;
    const uintptr_t begin = *reinterpret_cast<const uintptr_t*>(
        ts + rbx::offsets::task_scheduler::jobs_begin);
    const uintptr_t end = *reinterpret_cast<const uintptr_t*>(
        ts + rbx::offsets::task_scheduler::jobs_end);

    if (begin && end >= begin && (end - begin) < 0x10000) {
        for (uintptr_t it = begin; it < end; it += rbx::offsets::task_scheduler::job_stride) {
            void* job = *reinterpret_cast<void* const*>(it);
            if (!job) continue;
            if (__atomic_load_n(reinterpret_cast<const uintptr_t*>(job), __ATOMIC_RELAXED) != orig_vt) {
                continue;
            }
            const std::string name = read_libcpp_string(
                reinterpret_cast<uintptr_t>(job) + rbx::offsets::task_scheduler::job_name);
            if (name.rfind("WaitingHybridScriptsJob", 0) == 0) {
                jobs.push_back(job);
            }
        }
    }

    lock_rel(lock_buf);
    return jobs;
}

void monitor_loop() {
    uintptr_t base = 0;
    for (int i = 0; i < 200; ++i) {
        base = find_robloxlib_base();
        if (base != 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!base) {
        os_log_error(log_handle(), "[Alterror] Failed to locate RobloxLib base");
        return;
    }
    g_base.store(base, std::memory_order_release);

    os_log_with_type(log_handle(), OS_LOG_TYPE_DEFAULT,
                     "[Alterror] Initialized, RobloxLib base = 0x%llx",
                     static_cast<unsigned long long>(base));

    uint64_t stall_ticks = 0;
    uint64_t stall_start_steps = 0;
    uint64_t last_reported_queued = 0;

    while (true) {
        for (void* job : find_unhooked_whsj_jobs(base)) {
            install_whsj_vtable_hook(base, job);
        }

        size_t pending_count = 0;
        if (g_has_queued_scripts.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lk(g_queue_mtx);
            pending_count = g_script_queue.size();
        }
        const uint64_t q = g_queued_count.load(std::memory_order_relaxed);
        const uint64_t e = g_executed_count.load(std::memory_order_relaxed);
        if (pending_count > 0 && q != last_reported_queued) {
            if (stall_ticks == 0) {
                stall_start_steps = g_step_count.load(std::memory_order_relaxed);
            }
            ++stall_ticks;
            if (stall_ticks >= 4) {
                last_reported_queued = q;
                const uint64_t s2 = g_step_count.load(std::memory_order_relaxed);
                void* job = g_hooked_job.load(std::memory_order_acquire);
                uintptr_t vptr = 0;
                if (job) {
                    vptr = __atomic_load_n(reinterpret_cast<const uintptr_t*>(job), __ATOMIC_RELAXED);
                }
                std::ostringstream oss;
                oss << "[Alterror] Queue stalled: queued=" << q
                    << " exec=" << e
                    << " steps=" << stall_start_steps << "->" << s2
                    << " sc=0x" << std::hex << g_last_sc.load(std::memory_order_relaxed)
                    << " owners=" << std::dec << g_last_owners.load(std::memory_order_relaxed)
                    << " l0=0x" << std::hex << g_last_l0.load(std::memory_order_relaxed)
                    << " job=0x" << reinterpret_cast<uintptr_t>(job)
                    << " vptr=0x" << vptr
                    << " hook_vt=0x" << reinterpret_cast<uintptr_t>(&g_custom_vtable[2]);
                rbx_log(3, oss.str().c_str());
                stall_ticks = 0;
            }
        } else {
            stall_ticks = 0;
        }

        const int sleep_ms = (!is_attached() || pending_count > 0) ? 50 : 500;
        std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
    }
}

std::string read_http_request(int fd) {
    std::string data;
    char buf[4096];
    ssize_t n = 0;
    size_t header_end = std::string::npos;
    size_t content_length = 0;

    while ((n = ::recv(fd, buf, sizeof(buf), 0)) > 0) {
        data.append(buf, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
            header_end = data.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                std::string headers = data.substr(0, header_end);
                std::string lower = headers;
                std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
                size_t cl_pos = lower.find("content-length:");
                if (cl_pos != std::string::npos) {
                    content_length = static_cast<size_t>(std::strtoull(lower.c_str() + cl_pos + 15, nullptr, 10));
                    if (content_length > 2 * 1024 * 1024) content_length = 2 * 1024 * 1024;
                }
            }
        }
        if (header_end != std::string::npos && data.size() >= header_end + 4 + content_length) {
            break;
        }
        if (data.size() > 2 * 1024 * 1024) break;
    }
    return data;
}

void send_http_response(int fd, int status, const char* content_type, const std::string& body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status << (status == 200 ? " OK" : " Bad Request") << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    const std::string resp = oss.str();
    ::send(fd, resp.data(), resp.size(), 0);
}

void http_server_loop() {
    int srv = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return;

    int yes = 1;
    ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(6969);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(srv, 8) != 0) {
        ::close(srv);
        return;
    }

    while (true) {
        int client = ::accept(srv, nullptr, nullptr);
        if (client < 0) continue;

        int nosig = 1;
        ::setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));

        const std::string req = read_http_request(client);
        const size_t header_end = req.find("\r\n\r\n");
        const std::string head = header_end == std::string::npos ? req : req.substr(0, header_end);
        const std::string body = header_end == std::string::npos ? "" : req.substr(header_end + 4);

        if (head.rfind("POST /execute", 0) == 0) {
            if (!body.empty()) {
                enqueue_script(body, "@alterror_http");
                send_http_response(client, 200, "application/json", "{\"queued\":true}");
            } else {
                send_http_response(client, 400, "application/json", "{\"error\":\"empty body\"}");
            }
        } else if (head.rfind("GET /log", 0) == 0) {
            send_http_response(client, 200, "text/plain; charset=utf-8", read_file_to_string(g_live_log_path));
        } else if (head.rfind("GET /prevlog", 0) == 0) {
            send_http_response(client, 200, "text/plain; charset=utf-8", read_file_to_string(g_prev_log_path));
        } else if (head.rfind("GET /crash", 0) == 0) {
            send_http_response(client, 200, "text/plain; charset=utf-8", read_file_to_string(g_crash_log_path));
        } else if (head.rfind("GET /status", 0) == 0) {
            std::string last_chunk;
            size_t q_pending = 0;
            {
                std::lock_guard<std::mutex> lk(g_queue_mtx);
                last_chunk = g_last_chunk;
                q_pending = g_script_queue.size();
            }
            std::ostringstream oss;
            oss << "{\"name\":\"Alterror\",\"version\":\"2.750.2040\",\"attached\":"
                << (g_attached.load(std::memory_order_acquire) ? "true" : "false")
                << ",\"steps\":" << std::dec << g_step_count.load(std::memory_order_relaxed)
                << ",\"queued\":" << g_queued_count.load(std::memory_order_relaxed)
                << ",\"pending\":" << q_pending
                << ",\"executed\":" << g_executed_count.load(std::memory_order_relaxed)
                << ",\"last_defer_rc\":" << g_last_defer_rc.load(std::memory_order_relaxed)
                << ",\"last_len\":" << g_last_len.load(std::memory_order_relaxed)
                << ",\"last_chunk\":\"" << last_chunk << "\""
                << ",\"job\":\"0x" << std::hex << reinterpret_cast<uintptr_t>(g_hooked_job.load(std::memory_order_relaxed)) << "\""
                << ",\"sc\":\"0x" << g_last_sc.load(std::memory_order_relaxed) << "\""
                << ",\"ctrl\":\"0x" << g_last_ctrl.load(std::memory_order_relaxed) << "\""
                << ",\"owners\":" << std::dec << g_last_owners.load(std::memory_order_relaxed)
                << ",\"l0\":\"0x" << std::hex << g_last_l0.load(std::memory_order_relaxed) << "\""
                << ",\"l1\":\"0x" << g_last_l1.load(std::memory_order_relaxed) << "\""
                << "}";
            send_http_response(client, 200, "application/json", oss.str());
        } else {
            static const char kHtml[] =
                "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>Alterror</title><style>body{background:#111;color:#eee;font-family:-apple-system,sans-serif;padding:16px}"
                "textarea{width:100%;height:220px;background:#1c1c1e;color:#fff;border:1px solid #333;border-radius:8px;padding:10px;font-family:monospace}"
                "button{margin-top:10px;padding:10px 18px;background:#0a84ff;color:#fff;border:0;border-radius:8px;font-size:16px}</style></head>"
                "<body><h3>Alterror (2.750.2040)</h3>"
                "<textarea id='s'>print('[Alterror] hello from iOS!')\nprintidentity()</textarea><br>"
                "<button onclick=\"fetch('/execute',{method:'POST',body:document.getElementById('s').value})\">Execute</button>"
                "</body></html>";
            send_http_response(client, 200, "text/html; charset=utf-8", kHtml);
        }

        ::close(client);
    }
}

} // namespace

void start_runtime() {
    static std::once_flag started;
    std::call_once(started, []() {
        init_crash_and_live_logging();
        std::thread(monitor_loop).detach();
        std::thread(http_server_loop).detach();
        start_ui();
    });
}

void enqueue_script(std::string source, std::string chunk_name) {
    const size_t len = source.size();
    const bool is_init = (chunk_name == "@alterror_init");
    const std::string chunk_copy = chunk_name;
    {
        std::lock_guard<std::mutex> lk(g_queue_mtx);
        g_last_chunk = chunk_copy;
        std::snprintf(g_last_chunk_cstr, sizeof(g_last_chunk_cstr), "%s", chunk_copy.c_str());
        g_last_len.store(len, std::memory_order_relaxed);
        g_queued_count.fetch_add(1, std::memory_order_relaxed);
        g_script_queue.push_back({std::move(source), std::move(chunk_name)});
        g_has_queued_scripts.store(true, std::memory_order_release);
    }
    if (!is_init) {
        std::string msg = "[Alterror] Queued " + chunk_copy + " (" + std::to_string(len) +
                          " bytes, attached=" + (is_attached() ? "1" : "0") +
                          ", steps=" + std::to_string(g_step_count.load(std::memory_order_relaxed)) + ")";
        rbx_log(1, msg.c_str());
    }
}

void enqueue_teleport_script(std::string source) {
    std::lock_guard<std::mutex> lk(g_tp_queue_mtx);
    g_teleport_queue.push_back(std::move(source));
}

void clear_teleport_queue() {
    std::lock_guard<std::mutex> lk(g_tp_queue_mtx);
    g_teleport_queue.clear();
}

bool is_attached() {
    return g_attached.load(std::memory_order_acquire);
}

void record_live_log(const char* text, size_t len) noexcept {
    if (!text || len == 0 || g_live_log_fd < 0) return;
    std::lock_guard<std::mutex> lk(g_live_log_mtx);
    write_all_raw(g_live_log_fd, text, len);
    if (text[len - 1] != '\n') {
        write_all_raw(g_live_log_fd, "\n", 1);
    }
}

void set_last_api_breadcrumb(const char* name) noexcept {
    g_last_api_breadcrumb.store(name ? name : "none", std::memory_order_relaxed);
}

} // namespace alterror
