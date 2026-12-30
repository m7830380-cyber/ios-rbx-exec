#include "env.hpp"
#include "compiler.hpp"
#include "decompiler.hpp"
#include "init_scripts.hpp"
#include "offsets.hpp"
#include "runtime.hpp"

#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Foundation/Foundation.h>
#include <UIKit/UIKit.h>
#include <mach/mach.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <os/log.h>
#include <regex>
#include <stdlib.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

@interface AlterrorWSClient : NSObject <NSURLSessionWebSocketDelegate>
@property (nonatomic, strong) NSURLSession* session;
@property (nonatomic, strong) NSURLSessionWebSocketTask* task;
@property (nonatomic, assign) BOOL opened;
@property (nonatomic, assign) BOOL closed;
@property (nonatomic, copy) NSString* errText;
- (BOOL)connectWithURL:(NSURL*)url timeoutSeconds:(double)timeout;
- (void)sendText:(NSString*)text;
- (void)closeConnection;
- (void)drainMessages:(std::vector<std::string>&)outMsgs isClosed:(BOOL*)outClosed;
@end

@implementation AlterrorWSClient {
    dispatch_semaphore_t _openSem;
    std::mutex _mtx;
    std::deque<std::string> _inbox;
}

- (instancetype)init {
    if ((self = [super init])) {
        _openSem = dispatch_semaphore_create(0);
    }
    return self;
}

- (BOOL)connectWithURL:(NSURL*)url timeoutSeconds:(double)timeout {
    NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    _session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
    _task = [_session webSocketTaskWithURL:url];
    [_task resume];
    [self receiveLoop];
    const long waitRes = dispatch_semaphore_wait(
        _openSem, dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(timeout * NSEC_PER_SEC)));
    if (waitRes != 0 || !_opened || _closed) {
        if (!_errText) _errText = @"WebSocket handshake failed";
        return NO;
    }
    return YES;
}

- (void)receiveLoop {
    __weak AlterrorWSClient* weakSelf = self;
    [_task receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage* message, NSError* error) {
        __strong AlterrorWSClient* strongSelf = weakSelf;
        if (!strongSelf) return;
        if (error) {
            std::lock_guard<std::mutex> lk(strongSelf->_mtx);
            if (!strongSelf.errText) strongSelf.errText = error.localizedDescription;
            strongSelf.closed = YES;
            return;
        }
        if (message) {
            std::string payload;
            if (message.type == NSURLSessionWebSocketMessageTypeString && message.string) {
                payload = [message.string UTF8String];
            } else if (message.type == NSURLSessionWebSocketMessageTypeData && message.data) {
                payload.assign(static_cast<const char*>(message.data.bytes), message.data.length);
            }
            {
                std::lock_guard<std::mutex> lk(strongSelf->_mtx);
                strongSelf->_inbox.push_back(std::move(payload));
            }
        }
        [strongSelf receiveLoop];
    }];
}

- (void)sendText:(NSString*)text {
    if (!_task || _closed) return;
    NSURLSessionWebSocketMessage* msg = [[NSURLSessionWebSocketMessage alloc] initWithString:(text ?: @"")];
    [_task sendMessage:msg completionHandler:^(NSError* error) {
        if (error) {
            std::lock_guard<std::mutex> lk(self->_mtx);
            self.errText = error.localizedDescription;
        }
    }];
}

- (void)closeConnection {
    {
        std::lock_guard<std::mutex> lk(_mtx);
        _closed = YES;
    }
    [_task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
    [_session finishTasksAndInvalidate];
}

- (void)drainMessages:(std::vector<std::string>&)outMsgs isClosed:(BOOL*)outClosed {
    std::lock_guard<std::mutex> lk(_mtx);
    while (!_inbox.empty()) {
        outMsgs.push_back(std::move(_inbox.front()));
        _inbox.pop_front();
    }
    if (outClosed) *outClosed = _closed;
}

- (void)URLSession:(NSURLSession*)session
      webSocketTask:(NSURLSessionWebSocketTask*)webSocketTask
didOpenWithProtocol:(NSString*)protocol {
    (void)session;
    (void)webSocketTask;
    (void)protocol;
    _opened = YES;
    dispatch_semaphore_signal(_openSem);
}

- (void)URLSession:(NSURLSession*)session
      webSocketTask:(NSURLSessionWebSocketTask*)webSocketTask
   didCloseWithCode:(NSURLSessionWebSocketCloseCode)closeCode
             reason:(NSData*)reason {
    (void)session;
    (void)webSocketTask;
    (void)closeCode;
    (void)reason;
    {
        std::lock_guard<std::mutex> lk(_mtx);
        _closed = YES;
    }
    dispatch_semaphore_signal(_openSem);
}

- (void)URLSession:(NSURLSession*)session
              task:(NSURLSessionTask*)task
didCompleteWithError:(NSError*)error {
    (void)session;
    (void)task;
    if (error) {
        std::lock_guard<std::mutex> lk(_mtx);
        if (!_errText) _errText = error.localizedDescription;
        _closed = YES;
    }
    dispatch_semaphore_signal(_openSem);
}
@end

namespace alterror {
void set_proto_caps_recursive(void* proto) noexcept;
namespace {

using lua_State = void;
using lua_CFunction = int (*)(lua_State*);
using lua_Continuation = int (*)(lua_State*, int);

constexpr int LUA_REGISTRYINDEX = -10000;
constexpr int LUA_GLOBALSINDEX  = -10002;
constexpr int LUA_MULTRET       = -1;

constexpr int LUA_TNONE          = -1;
constexpr int LUA_TNIL           = 0;
constexpr int LUA_TBOOLEAN       = 1;
constexpr int LUA_TNUMBER        = 3;
constexpr int LUA_TVECTOR        = 4;
constexpr int LUA_TSTRING        = 5;
constexpr int LUA_TTABLE         = 6;
constexpr int LUA_TFUNCTION      = 7;
constexpr int LUA_TUSERDATA      = 8;
constexpr int LUA_TTHREAD        = 9;
constexpr int LUA_TBUFFER        = 10;

constexpr const char* kRegGenv     = "__alterror_genv";
constexpr const char* kRegRenv     = "__alterror_renv";
constexpr const char* kRegClosures = "__alterror_closures";
constexpr const char* kRegOurThreads = "__alterror_our_threads";
constexpr const char* kRegHooks    = "__alterror_hooks";
constexpr const char* kRegOrigHooks= "__alterror_orig_hooks";
constexpr const char* kRegInertProto     = "__alterror_inert_proto";
constexpr const char* kRegInactiveProtos = "__alterror_inactive_protos";
constexpr const char* kRegYieldCont        = "__alterror_reg_yield_cont";
constexpr const char* kRegHttpGetFn        = "__alterror_reg_httpget_fn";
constexpr const char* kRegHttpPostFn       = "__alterror_reg_httppost_fn";
constexpr const char* kRegGetObjectsFn     = "__alterror_reg_getobjects_fn";
constexpr const char* kRegWrapSigConnectFn = "__alterror_reg_wrap_sig_connect_fn";
constexpr const char* kRegWrapSigIndexFn   = "__alterror_reg_wrap_sig_index_fn";
constexpr const char* kRegRenderSteps      = "__alterror_render_steps";
constexpr const char* kRegCallbacks        = "__alterror_callbacks";
constexpr const char* kRegOrigDebugInfo    = "__alterror_reg_orig_debug_info";

struct TempBuffer {
    lua_State* L = nullptr;
    void** data = nullptr;
    size_t count = 0;
};

struct StringsAccessor {
    lua_State* L = nullptr;
    TempBuffer* buf = nullptr;
    void* owner_proto = nullptr;
};

struct ProtosAccessor {
    TempBuffer* all_protos = nullptr;
    void* unk_08 = nullptr;
    void* unk_10 = nullptr;
    TempBuffer hash_tb{};
};

// Verified offsets inside RobloxLib 2.750.2040 Luau structs
namespace rbx_struct {
    constexpr size_t state_namecall   = 0x08;
    constexpr size_t state_global     = 0x18;
    constexpr size_t state_base       = 0x20;
    constexpr size_t state_ci         = 0x30;
    constexpr size_t state_top        = 0x38;
    constexpr size_t state_stack      = 0x40;
    constexpr size_t state_base_ci    = 0x50;
    constexpr size_t state_gt         = 0x68;

    constexpr size_t ci_size          = 0x30;
    constexpr size_t ci_base          = 0x00;
    constexpr size_t ci_func          = 0x10;
    constexpr size_t ci_top           = 0x18;

    constexpr size_t gc_marked        = 0x02;
    constexpr uint8_t bit_black       = 0x04;
    constexpr uint8_t bit_white       = 0x03;
    constexpr uint8_t bit_fixed       = 0x08;
    constexpr size_t global_gcstate   = 0x29;
    constexpr size_t global_curwhite  = 0x2a;
    constexpr size_t global_gcthresh  = 0x38;
    constexpr size_t global_udatadirect   = 0x930;
    constexpr size_t udatadirect_size     = 0x48;
    constexpr size_t udatadirect_indextm  = 0x00;
    constexpr size_t udatadirect_newindextm = 0x10;
    constexpr size_t udatadirect_namecalltm = 0x20;
    constexpr size_t udatadirect_index    = 0x30;
    constexpr size_t udatadirect_newindex = 0x38;
    constexpr size_t udatadirect_namecall = 0x40;
    constexpr int    utag_limit           = 128;

    constexpr size_t cl_isC           = 0x03;
    constexpr size_t cl_stacksize     = 0x04;
    constexpr size_t cl_nupvalues     = 0x05;
    constexpr size_t cl_env           = 0x10;
    constexpr size_t cl_l_p           = 0x18;
    constexpr size_t cl_l_uprefs      = 0x20;
    constexpr size_t cl_c_debugname   = 0x18;
    constexpr size_t cl_c_cont        = 0x20;
    constexpr size_t cl_c_f           = 0x28;

    constexpr size_t table_safeenv    = 0x05;

    constexpr size_t proto_maxstacksize = 0x03;
    constexpr size_t proto_numparams    = 0x04;
    constexpr size_t proto_is_vararg    = 0x05;
    constexpr size_t proto_nups         = 0x06;
    constexpr size_t proto_source       = 0x08;
    constexpr size_t proto_userdata     = 0x28;
    constexpr size_t proto_code         = 0x68;
    constexpr size_t proto_debugname    = 0x48;
    constexpr size_t proto_k            = 0x60;
    constexpr size_t proto_p            = 0x90;
    constexpr size_t proto_id           = 0x98;
    constexpr size_t proto_sizep        = 0x9c;
    constexpr size_t proto_sizek        = 0xa8;
    constexpr size_t proto_linedefined  = 0xb0;
    constexpr size_t proto_sizecode     = 0xb4;
    constexpr size_t proto_bc_id2       = 0xcc;
    constexpr size_t global_bc_id_off   = 0x5588;

    constexpr size_t tstr_len           = 0x14;
    constexpr size_t tstr_data          = 0x18;

    constexpr size_t tvalue_size        = 16;
    constexpr size_t tvalue_tt_off      = 12;
}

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
    void        (*pushlightuserdatatagged)(lua_State*, void*, int) = nullptr;
    void        (*gettable)(lua_State*, int) = nullptr;
    void        (*getfield)(lua_State*, int, const char*) = nullptr;
    void        (*rawgetfield)(lua_State*, int, const char*) = nullptr;
    void        (*rawget)(lua_State*, int) = nullptr;
    void        (*rawgeti)(lua_State*, int, int) = nullptr;
    void        (*createtable)(lua_State*, int, int) = nullptr;
    int         (*getmetatable)(lua_State*, int) = nullptr;
    void        (*getfenv)(lua_State*, int) = nullptr;
    void        (*setreadonly)(lua_State*, int, int) = nullptr;
    int         (*getreadonly)(lua_State*, int) = nullptr;
    void        (*setsafeenv)(lua_State*, int, int) = nullptr;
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
    int         (*callyieldable)(lua_State*, int, int) = nullptr;
    void        (*error)(lua_State*) = nullptr;
    int         (*userdatatag)(lua_State*, int) = nullptr;
    void        (*visitgco)(lua_State*, void*, bool (*)(void*, void*, void*)) = nullptr;
    void        (*luaD_call)(lua_State*, void*, int) = nullptr;
    int         (*luaD_pcall)(lua_State*, void (*)(lua_State*, void*), void*, ptrdiff_t, ptrdiff_t) = nullptr;
    int         (*next)(lua_State*, int) = nullptr;
    void*       (*newuserdatatagged)(lua_State*, size_t, int) = nullptr;
    int         (*luau_load)(lua_State*, const char*, const char*, size_t, int) = nullptr;
    void*       (*newproto)(lua_State*) = nullptr;
    void*       (*newlclosure)(lua_State*, int, void*, void*) = nullptr;
    void*       (*newlstr)(lua_State*, const char*, size_t) = nullptr;
    void        (*barrierf)(lua_State*, void*, void*) = nullptr;
    void        (*read_proto)(lua_State*, void*, int, int, const uint8_t*, const StringsAccessor*, const ProtosAccessor*, void*, void*, const char*, size_t*) = nullptr;
    void        (*stdout_printf)(int, const char*, ...) = nullptr;
    void        (*push_lua_ref)(const void*, lua_State*) = nullptr;
    void        (*push_instance)(lua_State*, const void*) = nullptr;
    void*       (*get_global_state_ptr)(lua_State*) = nullptr;
};

Api g_api;
std::mutex g_env_mtx;
std::unordered_set<void*> g_initialized_vms;
std::mutex g_udata_mt_mtx;
std::unordered_map<const void*, int> g_udata_mt_to_tag;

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
    g_api.pushlightuserdatatagged = resolve<decltype(g_api.pushlightuserdatatagged)>(base, rbx::offsets::luau::lua_pushludata);
    g_api.gettable          = resolve<decltype(g_api.gettable)>(base, rbx::offsets::luau::lua_gettable);
    g_api.getfield          = resolve<decltype(g_api.getfield)>(base, rbx::offsets::luau::lua_getfield);
    g_api.rawgetfield       = resolve<decltype(g_api.rawgetfield)>(base, rbx::offsets::luau::lua_rawgetfield);
    g_api.rawget            = resolve<decltype(g_api.rawget)>(base, rbx::offsets::luau::lua_rawget);
    g_api.rawgeti           = resolve<decltype(g_api.rawgeti)>(base, rbx::offsets::luau::lua_rawgeti);
    g_api.createtable       = resolve<decltype(g_api.createtable)>(base, rbx::offsets::luau::lua_createtable);
    g_api.getmetatable      = resolve<decltype(g_api.getmetatable)>(base, rbx::offsets::luau::lua_getmetatable);
    g_api.getfenv           = resolve<decltype(g_api.getfenv)>(base, rbx::offsets::luau::lua_getfenv);
    g_api.setreadonly       = resolve<decltype(g_api.setreadonly)>(base, rbx::offsets::luau::lua_setreadonly);
    g_api.getreadonly       = resolve<decltype(g_api.getreadonly)>(base, rbx::offsets::luau::lua_getreadonly);
    g_api.setsafeenv        = resolve<decltype(g_api.setsafeenv)>(base, rbx::offsets::luau::lua_setsafeenv);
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
    g_api.callyieldable     = resolve<decltype(g_api.callyieldable)>(base, rbx::offsets::luau::lua_callyieldable);
    g_api.error             = resolve<decltype(g_api.error)>(base, rbx::offsets::luau::lua_error);
    g_api.userdatatag       = resolve<decltype(g_api.userdatatag)>(base, rbx::offsets::luau::lua_userdatatag);
    g_api.visitgco          = resolve<decltype(g_api.visitgco)>(base, rbx::offsets::luau::luaM_visitgco);
    g_api.luaD_call         = resolve<decltype(g_api.luaD_call)>(base, rbx::offsets::luau::luaD_call);
    g_api.luaD_pcall        = resolve<decltype(g_api.luaD_pcall)>(base, rbx::offsets::luau::luaD_pcall);
    g_api.next              = resolve<decltype(g_api.next)>(base, rbx::offsets::luau::lua_next);
    g_api.newuserdatatagged = resolve<decltype(g_api.newuserdatatagged)>(base, rbx::offsets::luau::lua_newudatatag);
    g_api.luau_load         = resolve<decltype(g_api.luau_load)>(base, rbx::offsets::luau::load);
    g_api.newproto          = resolve<decltype(g_api.newproto)>(base, rbx::offsets::luau::luaF_newproto);
    g_api.newlclosure       = resolve<decltype(g_api.newlclosure)>(base, rbx::offsets::luau::luaF_newLclosure);
    g_api.newlstr           = resolve<decltype(g_api.newlstr)>(base, rbx::offsets::luau::luaS_newlstr);
    g_api.barrierf          = resolve<decltype(g_api.barrierf)>(base, rbx::offsets::luau::luaC_barrierf);
    g_api.read_proto        = resolve<decltype(g_api.read_proto)>(base, rbx::offsets::luau::read_proto);
    g_api.stdout_printf     = resolve<decltype(g_api.stdout_printf)>(base, rbx::offsets::luau::stdout_printf);
    g_api.push_lua_ref      = resolve<decltype(g_api.push_lua_ref)>(base, rbx::offsets::luau::push_lua_ref);
    g_api.push_instance     = resolve<decltype(g_api.push_instance)>(base, rbx::offsets::luau::push_instance);
    g_api.get_global_state_ptr = resolve<decltype(g_api.get_global_state_ptr)>(base, rbx::offsets::actor::get_global_state_ptr);
}

inline void push_lightuserdata(lua_State* L, void* p, int tag = 0) {
    if (g_api.pushlightuserdatatagged) {
        g_api.pushlightuserdatatagged(L, p, tag);
    }
}

inline void gc_barrier(lua_State* L, void* parent, void* child) {
    if (!parent || !child || !g_api.barrierf) return;
    const uint8_t p_mark = *reinterpret_cast<const uint8_t*>(reinterpret_cast<uintptr_t>(parent) + rbx_struct::gc_marked);
    const uint8_t c_mark = *reinterpret_cast<const uint8_t*>(reinterpret_cast<uintptr_t>(child) + rbx_struct::gc_marked);
    if ((p_mark & rbx_struct::bit_black) && (c_mark & rbx_struct::bit_white)) {
        g_api.barrierf(L, parent, child);
    }
}

inline void push_raw_tvalue(lua_State* L, const void* tv_ptr) {
    g_api.pushnil(L);
    uint8_t* top = *reinterpret_cast<uint8_t* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top);
    std::memcpy(top - rbx_struct::tvalue_size, tv_ptr, rbx_struct::tvalue_size);
}

inline void push_gc_closure(lua_State* L, void* cl) {
    g_api.pushnil(L);
    uint8_t* slot = *reinterpret_cast<uint8_t* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top)
                    - rbx_struct::tvalue_size;
    *reinterpret_cast<void**>(slot) = cl;
    *reinterpret_cast<int32_t*>(slot + rbx_struct::tvalue_tt_off) = LUA_TFUNCTION;
}

inline const uint8_t* stack_tvalue_at(lua_State* L, int idx) {
    const int top_idx = g_api.gettop(L);
    if (idx < 0) idx = top_idx + idx + 1;
    if (idx < 1 || idx > top_idx) return nullptr;
    const uint8_t* base_tv = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_base);
    return base_tv + static_cast<size_t>(idx - 1) * rbx_struct::tvalue_size;
}

inline void pop(lua_State* L, int n) {
    g_api.settop(L, -(n) - 1);
}

inline void push_std_string(lua_State* L, const std::string& s) {
    g_api.pushlstring(L, s.data(), s.size());
}

inline std::atomic<const void*> g_genv_ptr{nullptr};

inline bool thread_is_executor(lua_State* T) noexcept {
    if (!T) return false;
    const void* genv = g_genv_ptr.load(std::memory_order_acquire);
    if (genv) {
        const void* gt = *reinterpret_cast<void* const*>(
            reinterpret_cast<uintptr_t>(T) + rbx_struct::state_gt);
        if (gt == genv) return true;
        return false;
    }
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(T) + rbx::offsets::extraspace::lua_state_off);
    if (!es) return false;
    const int32_t id = *reinterpret_cast<const int32_t*>(es + rbx::offsets::extraspace::identity);
    return id >= static_cast<int32_t>(rbx::offsets::identity::executor_level);
}

inline bool tstr_view_at_stack(lua_State* L, int idx, const char*& out_str, uint32_t& out_len) noexcept {
    const uint8_t* tv = stack_tvalue_at(L, idx);
    if (!tv || *reinterpret_cast<const int32_t*>(tv + rbx_struct::tvalue_tt_off) != LUA_TSTRING) {
        return false;
    }
    const uint8_t* ts = *reinterpret_cast<const uint8_t* const*>(tv);
    if (!ts) return false;
    out_len = *reinterpret_cast<const uint32_t*>(ts + rbx_struct::tstr_len);
    out_str = reinterpret_cast<const char*>(ts + rbx_struct::tstr_data);
    return true;
}

inline bool tstr_view_namecall(lua_State* L, const char*& out_str, uint32_t& out_len) noexcept {
    const uint8_t* ts = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_namecall);
    if (!ts) return false;
    out_len = *reinterpret_cast<const uint32_t*>(ts + rbx_struct::tstr_len);
    out_str = reinterpret_cast<const char*>(ts + rbx_struct::tstr_data);
    return true;
}

inline bool is_valid_userspace_ptr(const void* p) noexcept {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(p);
    return addr >= 0x100000000ULL && addr < 0x10000000000ULL &&
           (addr & (sizeof(uintptr_t) - 1)) == 0;
}

template <typename T>
inline bool safe_read_pod(uintptr_t addr, T& out) noexcept {
    if (!is_valid_userspace_ptr(reinterpret_cast<const void*>(addr & ~uintptr_t(7)))) {
        return false;
    }
    vm_size_t out_sz = 0;
    const kern_return_t kr = vm_read_overwrite(
        mach_task_self(), static_cast<vm_address_t>(addr), sizeof(T),
        reinterpret_cast<vm_address_t>(&out), &out_sz);
    return kr == KERN_SUCCESS && out_sz == sizeof(T);
}

inline bool safe_read_bytes(uintptr_t addr, void* out, size_t len) noexcept {
    if (!len || !is_valid_userspace_ptr(reinterpret_cast<const void*>(addr & ~uintptr_t(7)))) {
        return false;
    }
    vm_size_t out_sz = 0;
    const kern_return_t kr = vm_read_overwrite(
        mach_task_self(), static_cast<vm_address_t>(addr), static_cast<vm_size_t>(len),
        reinterpret_cast<vm_address_t>(out), &out_sz);
    return kr == KERN_SUCCESS && out_sz == len;
}

bool thread_in_our_threads(lua_State* L, lua_State* T);

int c_yield_noop(lua_State*) {
    return 0;
}

int c_yield_cont(lua_State* L, int /*status*/) {
    if (thread_in_our_threads(L, L)) {
        apply_executor_thread_env(g_api.base, L);
    }
    return g_api.gettop(L);
}

inline void set_current_ci_func_yield_cont(lua_State* L) {
    const uintptr_t ci = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_ci);
    uint8_t* func_tv = ci ? *reinterpret_cast<uint8_t* const*>(ci + rbx_struct::ci_func) : nullptr;
    if (!func_tv) return;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegYieldCont);
    if (g_api.type(L, -1) == LUA_TFUNCTION) {
        const uint8_t* src_tv = stack_tvalue_at(L, -1);
        if (src_tv) {
            std::memcpy(func_tv, src_tv, rbx_struct::tvalue_size);
        }
    }
    pop(L, 1);
}

struct CallS {
    uint8_t* func = nullptr;
    int nresults = 0;
};

void f_call_trampoline(lua_State* L, void* ud) {
    auto* c = static_cast<CallS*>(ud);
    g_api.luaD_call(L, c->func, c->nresults);
}

int safe_pcall(lua_State* L, int nargs, int nresults, int errfunc) {
    if (!g_api.luaD_pcall || !g_api.luaD_call) return 1;
    uint8_t* top = *reinterpret_cast<uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top);
    uint8_t* stack = *reinterpret_cast<uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_stack);
    if (!top || !stack) return 1;
    uint8_t* func = top - static_cast<size_t>(nargs + 1) * rbx_struct::tvalue_size;
    ptrdiff_t ef = 0;
    if (errfunc != 0) {
        const uint8_t* ef_tv = stack_tvalue_at(L, errfunc);
        if (ef_tv) ef = ef_tv - stack;
    }
    CallS c{func, nresults};
    const int status = g_api.luaD_pcall(L, &f_call_trampoline, &c, func - stack, ef);
    if (nresults == LUA_MULTRET) {
        uint8_t* new_top = *reinterpret_cast<uint8_t* const*>(
            reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top);
        uint8_t* ci = *reinterpret_cast<uint8_t* const*>(
            reinterpret_cast<uintptr_t>(L) + rbx_struct::state_ci);
        if (ci && new_top) {
            uint8_t* ci_top = *reinterpret_cast<uint8_t* const*>(ci + rbx_struct::ci_top);
            if (new_top >= ci_top) {
                *reinterpret_cast<uint8_t**>(ci + rbx_struct::ci_top) = new_top;
            }
        }
    }
    return status;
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

void populate_renv_global_refs(lua_State* L, int renv_idx) {
    if (!g_api.push_lua_ref || !g_api.get_global_state_ptr) return;
    const uintptr_t gs = reinterpret_cast<uintptr_t>(g_api.get_global_state_ptr(L));
    if (!gs) return;
    const int abs_renv = (renv_idx < 0 && renv_idx > LUA_REGISTRYINDEX)
                             ? (g_api.gettop(L) + renv_idx + 1)
                             : renv_idx;
    const int was_ro = g_api.getreadonly ? g_api.getreadonly(L, abs_renv) : 0;
    if (g_api.setreadonly && was_ro) g_api.setreadonly(L, abs_renv, 0);

    auto sync_ref = [&](size_t ref_off, const char* key, bool force_replace_self) {
        g_api.push_lua_ref(reinterpret_cast<const void*>(gs + ref_off), L);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            if (g_api.rawsetfield) {
                g_api.rawsetfield(L, abs_renv, key);
            } else {
                g_api.setfield(L, abs_renv, key);
            }
            return;
        }
        pop(L, 1);

        // Fallback: check live non-executor closures in registry for the game's _G / shared table
        static std::atomic<bool> s_logged_ref_miss{false};
        if (std::strcmp(key, "_G") == 0 && !s_logged_ref_miss.exchange(true, std::memory_order_relaxed)) {
            if (g_api.stdout_printf) {
                g_api.stdout_printf(2, "%s", "[Alterror] push_lua_ref(gs + _G) returned non-table; scanning registry fallback");
            }
        }
        bool found_reg = false;
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
        const int exec_tbl_idx = g_api.gettop(L);
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
        const void* genv_ptr = g_api.topointer(L, -1);
        pop(L, 1);

        g_api.pushnil(L);
        for (int iter = 0; iter < 4096 && g_api.next(L, LUA_REGISTRYINDEX) != 0; ++iter) {
            const int tt = g_api.type(L, -1);
            if (tt == LUA_TFUNCTION && !g_api.iscfunction(L, -1)) {
                bool is_exec = false;
                if (g_api.type(L, exec_tbl_idx) == LUA_TTABLE) {
                    g_api.pushvalue(L, -1);
                    g_api.rawget(L, exec_tbl_idx);
                    is_exec = (g_api.type(L, -1) != LUA_TNIL);
                    pop(L, 1);
                }
                if (!is_exec) {
                    g_api.getfenv(L, -1);
                    if (g_api.type(L, -1) == LUA_TTABLE) {
                        g_api.rawgetfield(L, -1, key);
                        if (g_api.type(L, -1) == LUA_TTABLE &&
                            !g_api.rawequal(L, -1, abs_renv) &&
                            g_api.topointer(L, -1) != genv_ptr) {
                            if (g_api.rawsetfield) {
                                g_api.rawsetfield(L, abs_renv, key);
                            } else {
                                g_api.setfield(L, abs_renv, key);
                            }
                            found_reg = true;
                        } else {
                            pop(L, 1);
                        }
                    }
                    pop(L, 1);
                }
            }
            pop(L, 1);
            if (found_reg) {
                pop(L, 1); // key left by lua_next
                break;
            }
        }
        g_api.settop(L, exec_tbl_idx - 1);
        if (found_reg) return;

        g_api.rawgetfield(L, abs_renv, key);
        const bool need_fallback = (g_api.type(L, -1) != LUA_TTABLE) ||
                                   (force_replace_self && g_api.rawequal(L, -1, abs_renv));
        pop(L, 1);
        if (need_fallback) {
            g_api.createtable(L, 0, 0);
            if (g_api.rawsetfield) {
                g_api.rawsetfield(L, abs_renv, key);
            } else {
                g_api.setfield(L, abs_renv, key);
            }
        }
    };
    sync_ref(rbx::offsets::actor::gs_g_ref, "_G", true);
    sync_ref(rbx::offsets::actor::gs_shared_ref, "shared", false);

    if (g_api.setreadonly && was_ro) g_api.setreadonly(L, abs_renv, 1);
}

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
    const int renv_abs = g_api.gettop(L);
    populate_renv_global_refs(L, renv_abs);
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

bool thread_in_our_threads(lua_State* L, lua_State* T) {
    if (!L || !T) return false;
    if (thread_is_executor(T)) return true;
    const int saved_top = g_api.gettop(L);
    bool found = false;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegOurThreads);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        // Push target thread as GCObject on L's stack for weak-key table lookup
        g_api.pushnil(L);
        uint8_t* slot = *reinterpret_cast<uint8_t* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top)
                        - rbx_struct::tvalue_size;
        *reinterpret_cast<void**>(slot) = T;
        *reinterpret_cast<int32_t*>(slot + rbx_struct::tvalue_tt_off) = LUA_TTHREAD;
        g_api.rawget(L, -2);
        found = (g_api.type(L, -1) == LUA_TBOOLEAN && g_api.toboolean(L, -1) != 0);
    }
    g_api.settop(L, saved_top);
    return found;
}

int l_checkcaller(lua_State* L) {
    g_api.pushboolean(L, thread_in_our_threads(L, L) ? 1 : 0);
    return 1;
}

int l_getthreadidentity(lua_State* L) {
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx::offsets::extraspace::lua_state_off);
    const int32_t id = es ? *reinterpret_cast<const int32_t*>(es + rbx::offsets::extraspace::identity) : 0;
    g_api.pushinteger(L, id);
    return 1;
}

int l_setthreadidentity(lua_State* L) {
    const int32_t id = g_api.tointegerx(L, 1, nullptr);
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx::offsets::extraspace::lua_state_off);
    if (es) {
        *reinterpret_cast<int32_t*>(es + rbx::offsets::extraspace::identity) = id;
        const auto* cap_tbl = reinterpret_cast<const uint64_t*>(
            g_api.base + rbx::offsets::identity::cap_table);
        uint64_t caps = 0;
        if (id >= 8) {
            caps = rbx::offsets::identity::executor_caps;
        } else if (id >= 1 && id <= 7) {
            caps = (id == 2) ? 0ULL : (cap_tbl[id - 1] | 0x003fffffffffff00ULL);
        }
        *reinterpret_cast<uint64_t*>(es + rbx::offsets::extraspace::capabilities) = caps;
    }
    return 0;
}

int l_set_raw_identity(lua_State* L) {
    const int32_t id = g_api.tointegerx(L, 1, nullptr);
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx::offsets::extraspace::lua_state_off);
    if (es) {
        *reinterpret_cast<int32_t*>(es + rbx::offsets::extraspace::identity) = id;
        auto* caps = reinterpret_cast<uint64_t*>(es + rbx::offsets::extraspace::capabilities);
        if ((*caps & 0x800ULL) == 0) {
            *caps |= rbx::offsets::identity::executor_caps;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Compilation & Closures
// ---------------------------------------------------------------------------

int l_loadstring(lua_State* L) {
    set_last_api_breadcrumb("loadstring");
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

bool is_executor_closure_at(lua_State* L, int idx) {
    if (g_api.type(L, idx) != LUA_TFUNCTION) return false;
    const int abs_idx = (idx < 0 && idx > LUA_REGISTRYINDEX) ? (g_api.gettop(L) + idx + 1) : idx;
    bool found = false;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, abs_idx);
        g_api.rawget(L, -2);
        found = (g_api.type(L, -1) == LUA_TBOOLEAN && g_api.toboolean(L, -1) != 0);
        pop(L, 1);
    }
    pop(L, 1);

    if (!found && !g_api.iscfunction(L, abs_idx)) {
        const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, abs_idx));
        const void* genv_tbl = g_genv_ptr.load(std::memory_order_acquire);
        if (!genv_tbl) {
            g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
            genv_tbl = g_api.topointer(L, -1);
            pop(L, 1);
        }
        if (cl && genv_tbl) {
            const void* cl_env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
            if (cl_env == genv_tbl) {
                found = true;
            }
        }
    }
    return found;
}

int l_isexecutorclosure(lua_State* L) {
    g_api.pushboolean(L, is_executor_closure_at(L, 1) ? 1 : 0);
    return 1;
}

int c_newcclosure_cont(lua_State* L, int /*status*/) {
    return g_api.gettop(L);
}

int c_newcclosure_trampoline(lua_State* L) {
    const int nargs = g_api.gettop(L);
    constexpr int LUA_UPVALUE1 = -10003;
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
        if (rc < 0) return -1;
        return g_api.gettop(L);
    }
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
    g_api.pushcclosurek(L, c_newcclosure_trampoline, "newcclosure", 1, c_newcclosure_cont);
    mark_executor_closure(L, -1);
    return 1;
}

int l_isnewcclosure(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || !g_api.iscfunction(L, 1)) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1));
    const lua_CFunction fn = cl ? *reinterpret_cast<lua_CFunction const*>(cl + rbx_struct::cl_c_f) : nullptr;
    g_api.pushboolean(L, (fn == c_newcclosure_trampoline) ? 1 : 0);
    return 1;
}

int l_newlclosure(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        g_api.pushnil(L);
        return 1;
    }
    if (!g_api.iscfunction(L, 1)) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    std::string bc;
    if (!compile_luau("local f = ...\nreturn function(...) return f(...) end", bc) ||
        load_luau_bytecode(g_api.base, L, "@newlclosure", bc.data(), bc.size()) != 0) {
        g_api.pushnil(L);
        return 1;
    }
    apply_executor_env(g_api.base, L);
    g_api.pushvalue(L, 1);
    if (safe_pcall(L, 1, 1, 0) != 0 || g_api.type(L, -1) != LUA_TFUNCTION) {
        pop(L, 1);
        g_api.pushnil(L);
        return 1;
    }
    mark_executor_closure(L, -1);
    return 1;
}

void* clone_closure_to_stack(lua_State* L, int idx, const char* c_name) {
    const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, idx));
    if (!cl) {
        g_api.pushnil(L);
        return nullptr;
    }
    if (cl[rbx_struct::cl_isC] != 0) {
        auto* fn = *reinterpret_cast<lua_CFunction const*>(cl + rbx_struct::cl_c_f);
        auto cont = *reinterpret_cast<lua_Continuation const*>(cl + rbx_struct::cl_c_cont);
        const uint8_t nup = cl[rbx_struct::cl_nupvalues];
        for (int i = 1; i <= nup; ++i) {
            if (!g_api.getupvalue(L, idx, i)) {
                g_api.pushnil(L);
            }
        }
        g_api.pushcclosurek(L, fn, c_name, nup, cont);
        return const_cast<void*>(g_api.topointer(L, -1));
    }

    const uint8_t nup = cl[rbx_struct::cl_nupvalues];
    void* env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
    void* proto = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_l_p);
    auto* copy = reinterpret_cast<uint8_t*>(g_api.newlclosure(L, nup, env, proto));
    copy[rbx_struct::cl_stacksize] = cl[rbx_struct::cl_stacksize];
    for (uint8_t i = 0; i < nup; ++i) {
        uint8_t* dst = copy + rbx_struct::cl_l_uprefs + static_cast<size_t>(i) * rbx_struct::tvalue_size;
        const uint8_t* src = cl + rbx_struct::cl_l_uprefs + static_cast<size_t>(i) * rbx_struct::tvalue_size;
        std::memcpy(dst, src, rbx_struct::tvalue_size);
        const int32_t tt = *reinterpret_cast<const int32_t*>(src + rbx_struct::tvalue_tt_off);
        if (tt >= LUA_TSTRING) {
            gc_barrier(L, copy, *reinterpret_cast<void* const*>(src));
        }
    }
    push_gc_closure(L, copy);
    return copy;
}

int l_clonefunction(lua_State* L) {
    set_last_api_breadcrumb("clonefunction");
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        g_api.pushnil(L);
        return 1;
    }
    clone_closure_to_stack(L, 1, "cloned");
    // Preserve executor closure status if original was an executor closure
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegClosures);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, 1);
        g_api.rawget(L, -2);
        const bool was_exec = (g_api.type(L, -1) == LUA_TBOOLEAN && g_api.toboolean(L, -1) != 0);
        pop(L, 2);
        if (was_exec) {
            mark_executor_closure(L, -1);
        }
    } else {
        pop(L, 1);
    }
    return 1;
}

int hook_c_cont(lua_State* L, int /*status*/) {
    return g_api.gettop(L);
}

int hook_c_trampoline(lua_State* L) {
    const int nargs = g_api.gettop(L);
    const uintptr_t ci = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_ci);
    const uintptr_t func_tv = ci ? *reinterpret_cast<const uintptr_t*>(ci + rbx_struct::ci_func) : 0;
    void* cur_cl = func_tv ? *reinterpret_cast<void* const*>(func_tv) : nullptr;

    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
    if (g_api.type(L, -1) == LUA_TTABLE && cur_cl) {
        push_lightuserdata(L, cur_cl);
        g_api.rawget(L, -2);
        g_api.remove(L, -2);
        if (g_api.type(L, -1) == LUA_TFUNCTION) {
            g_api.insert(L, 1);
            if (g_api.callyieldable) {
                const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
                if (rc < 0) return -1;
                return g_api.gettop(L);
            }
            g_api.call(L, nargs, LUA_MULTRET);
            return g_api.gettop(L);
        }
    }
    g_api.settop(L, nargs);
    return 0;
}

int l_get_hook(lua_State* L) {
    void* target_key = const_cast<void*>(g_api.topointer(L, 1));
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
    if (g_api.type(L, -1) == LUA_TTABLE && target_key) {
        push_lightuserdata(L, target_key);
        g_api.rawget(L, -2);
        g_api.remove(L, -2);
        return 1;
    }
    pop(L, 1);
    g_api.pushnil(L);
    return 1;
}

std::string build_hook_thunk_source(uint8_t nups) {
    if (nups == 0) {
        return kHookThunkLua;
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

void maybe_disable_udatadirect_for_hooked_cfunc(lua_State* L, lua_CFunction fn);

int l_hookfunction(lua_State* L) {
    set_last_api_breadcrumb("hookfunction");
    if (g_api.gettop(L) < 2 || g_api.type(L, 1) != LUA_TFUNCTION || g_api.type(L, 2) != LUA_TFUNCTION) {
        if (g_api.error) {
            g_api.pushstring(L, "expected two functions for hookfunction");
            g_api.error(L);
        }
        g_api.pushnil(L);
        return 1;
    }
    auto* old_cl = const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1)));
    const auto* new_cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 2));
    if (!old_cl || !new_cl) {
        g_api.pushnil(L);
        return 1;
    }
    if (old_cl[rbx_struct::cl_isC] != 0) {
        auto old_fn = *reinterpret_cast<lua_CFunction const*>(old_cl + rbx_struct::cl_c_f);
        maybe_disable_udatadirect_for_hooked_cfunc(L, old_fn);
    }

    // If old_cl was previously redirected via hook registry, clone that previous target; otherwise clone old_cl directly.
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
    bool had_prev = false;
    if (g_api.type(L, -1) == LUA_TTABLE) {
        push_lightuserdata(L, old_cl);
        g_api.rawget(L, -2);
        if (g_api.type(L, -1) == LUA_TFUNCTION) {
            had_prev = true;
            g_api.remove(L, -2);
        } else {
            pop(L, 2);
        }
    } else {
        pop(L, 1);
    }
    if (!had_prev) {
        clone_closure_to_stack(L, 1, "orig");
        // Save pristine original for restorefunction/isfunctionhooked on first hook
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            push_lightuserdata(L, old_cl);
            g_api.rawget(L, -2);
            const bool already_saved = (g_api.type(L, -1) == LUA_TFUNCTION);
            pop(L, 1);
            if (!already_saved) {
                push_lightuserdata(L, old_cl);
                g_api.pushvalue(L, -3);
                g_api.rawset(L, -3);
            }
        }
        pop(L, 1);
    }

    const uint8_t old_is_c = old_cl[rbx_struct::cl_isC];
    const uint8_t new_is_c = new_cl[rbx_struct::cl_isC];
    const uint8_t old_nup = old_cl[rbx_struct::cl_nupvalues];
    const uint8_t new_nup = new_cl[rbx_struct::cl_nupvalues];

    auto clear_hook_entry = [&]() {
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            push_lightuserdata(L, old_cl);
            g_api.pushnil(L);
            g_api.rawset(L, -3);
        }
        pop(L, 1);
    };

    if (old_is_c && new_is_c && new_nup <= old_nup) {
        clear_hook_entry();
        *reinterpret_cast<uintptr_t*>(old_cl + rbx_struct::cl_c_cont) =
            *reinterpret_cast<const uintptr_t*>(new_cl + rbx_struct::cl_c_cont);
        *reinterpret_cast<uintptr_t*>(old_cl + rbx_struct::cl_c_f) =
            *reinterpret_cast<const uintptr_t*>(new_cl + rbx_struct::cl_c_f);
        for (int i = 1; i <= new_nup; ++i) {
            if (!g_api.getupvalue(L, 2, i)) g_api.pushnil(L);
            g_api.setupvalue(L, 1, i);
        }
        for (int i = new_nup + 1; i <= old_nup; ++i) {
            g_api.pushnil(L);
            g_api.setupvalue(L, 1, i);
        }
    } else if (!old_is_c && !new_is_c && new_nup == old_nup) {
        clear_hook_entry();
        void* new_env = *reinterpret_cast<void* const*>(new_cl + rbx_struct::cl_env);
        void* new_proto = *reinterpret_cast<void* const*>(new_cl + rbx_struct::cl_l_p);
        old_cl[rbx_struct::cl_stacksize] = new_cl[rbx_struct::cl_stacksize];
        *reinterpret_cast<void**>(old_cl + rbx_struct::cl_env) = new_env;
        *reinterpret_cast<void**>(old_cl + rbx_struct::cl_l_p) = new_proto;
        gc_barrier(L, old_cl, new_env);
        gc_barrier(L, old_cl, new_proto);
        for (uint8_t i = 0; i < new_nup; ++i) {
            uint8_t* dst = old_cl + rbx_struct::cl_l_uprefs + static_cast<size_t>(i) * rbx_struct::tvalue_size;
            const uint8_t* src = new_cl + rbx_struct::cl_l_uprefs + static_cast<size_t>(i) * rbx_struct::tvalue_size;
            std::memcpy(dst, src, rbx_struct::tvalue_size);
            const int32_t tt = *reinterpret_cast<const int32_t*>(src + rbx_struct::tvalue_tt_off);
            if (tt >= LUA_TSTRING) {
                gc_barrier(L, old_cl, *reinterpret_cast<void* const*>(src));
            }
        }
    } else {
        // Fallback trampoline via registry hook table when upvalues differ or C/Lua kinds differ
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegHooks);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            push_lightuserdata(L, old_cl);
            g_api.pushvalue(L, 2);
            g_api.rawset(L, -3);
        }
        pop(L, 1);

        if (old_is_c) {
            *reinterpret_cast<lua_Continuation*>(old_cl + rbx_struct::cl_c_cont) = hook_c_cont;
            *reinterpret_cast<lua_CFunction*>(old_cl + rbx_struct::cl_c_f) = hook_c_trampoline;
            for (int i = 1; i <= old_nup; ++i) {
                g_api.pushnil(L);
                g_api.setupvalue(L, 1, i);
            }
        } else {
            const std::string thunk_src = build_hook_thunk_source(old_nup);
            std::string bc;
            if (compile_luau(thunk_src, bc) &&
                load_luau_bytecode(g_api.base, L, "@alterror_hook_thunk", bc.data(), bc.size()) == 0) {
                apply_executor_env(g_api.base, L);
                if (safe_pcall(L, 0, 1, 0) == 0 && g_api.type(L, -1) == LUA_TFUNCTION) {
                    const auto* thunk = reinterpret_cast<const uint8_t*>(g_api.topointer(L, -1));
                    if (thunk && thunk[rbx_struct::cl_isC] == 0 && thunk[rbx_struct::cl_nupvalues] == old_nup) {
                        void* genv_tbl = *reinterpret_cast<void* const*>(thunk + rbx_struct::cl_env);
                        void* thunk_proto = *reinterpret_cast<void* const*>(thunk + rbx_struct::cl_l_p);
                        old_cl[rbx_struct::cl_stacksize] = thunk[rbx_struct::cl_stacksize];
                        *reinterpret_cast<void**>(old_cl + rbx_struct::cl_env) = genv_tbl;
                        *reinterpret_cast<void**>(old_cl + rbx_struct::cl_l_p) = thunk_proto;
                        gc_barrier(L, old_cl, genv_tbl);
                        gc_barrier(L, old_cl, thunk_proto);
                        for (uint8_t i = 0; i < old_nup; ++i) {
                            uint8_t* dst = old_cl + rbx_struct::cl_l_uprefs + static_cast<size_t>(i) * rbx_struct::tvalue_size;
                            *reinterpret_cast<int32_t*>(dst + rbx_struct::tvalue_tt_off) = LUA_TNIL;
                        }
                    }
                }
                pop(L, 1);
            }
        }
    }
    return 1;
}

int l_restorefunction(lua_State* L) {
    set_last_api_breadcrumb("restorefunction");
    if (g_api.type(L, 1) != LUA_TFUNCTION) return 0;
    void* target_ptr = const_cast<void*>(g_api.topointer(L, 1));
    if (!target_ptr) return 0;

    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
    if (g_api.type(L, -1) != LUA_TTABLE) {
        pop(L, 1);
        return 0;
    }
    push_lightuserdata(L, target_ptr);
    g_api.rawget(L, -2);
    if (g_api.type(L, -1) != LUA_TFUNCTION) {
        pop(L, 2);
        return 0;
    }
    g_api.remove(L, -2); // remove kRegOrigHooks, leaving orig_fn at top

    g_api.insert(L, 2);
    g_api.settop(L, 2);
    l_hookfunction(L);
    pop(L, 1);

    // Clear saved entry after l_hookfunction so restorefunction isn't re-recorded as hooked
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        push_lightuserdata(L, target_ptr);
        g_api.pushnil(L);
        g_api.rawset(L, -3);
    }
    pop(L, 1);
    return 0;
}

int l_isfunctionhooked(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const void* target_ptr = g_api.topointer(L, 1);
    bool hooked = false;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigHooks);
    if (g_api.type(L, -1) == LUA_TTABLE && target_ptr) {
        push_lightuserdata(L, const_cast<void*>(target_ptr));
        g_api.rawget(L, -2);
        hooked = (g_api.type(L, -1) == LUA_TFUNCTION);
        pop(L, 1);
    }
    pop(L, 1);
    g_api.pushboolean(L, hooked ? 1 : 0);
    return 1;
}

// ---------------------------------------------------------------------------
// Metatables & Namecall
// ---------------------------------------------------------------------------

void disable_udatadirect_for_tag(lua_State* L, int tag) {
    if (!L || tag < 0 || tag >= rbx_struct::utag_limit) return;
    const uintptr_t g = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);
    if (!g) return;
    const uintptr_t entry = g + rbx_struct::global_udatadirect +
                            static_cast<size_t>(tag) * rbx_struct::udatadirect_size;
    *reinterpret_cast<void**>(entry + rbx_struct::udatadirect_index) = nullptr;
    *reinterpret_cast<void**>(entry + rbx_struct::udatadirect_newindex) = nullptr;
    *reinterpret_cast<void**>(entry + rbx_struct::udatadirect_namecall) = nullptr;
}

void record_udata_mt(lua_State* L, int ud_idx, int mt_idx) {
    if (!g_api.userdatatag || g_api.type(L, ud_idx) != LUA_TUSERDATA ||
        g_api.type(L, mt_idx) != LUA_TTABLE) {
        return;
    }
    const int tag = g_api.userdatatag(L, ud_idx);
    const void* mt = g_api.topointer(L, mt_idx);
    if (tag >= 0 && tag < rbx_struct::utag_limit && mt) {
        std::lock_guard<std::mutex> lock(g_udata_mt_mtx);
        g_udata_mt_to_tag[mt] = tag;
    }
}

void disable_udatadirect_for_mt(lua_State* L, int mt_idx) {
    if (!L || g_api.type(L, mt_idx) != LUA_TTABLE) return;
    const void* mt = g_api.topointer(L, mt_idx);
    if (!mt) return;
    int tag = -1;
    {
        std::lock_guard<std::mutex> lock(g_udata_mt_mtx);
        auto it = g_udata_mt_to_tag.find(mt);
        if (it != g_udata_mt_to_tag.end()) {
            tag = it->second;
        }
    }
    if (tag >= 0) {
        disable_udatadirect_for_tag(L, tag);
    }
}

int l_getrawmetatable(lua_State* L) {
    if (!g_api.getmetatable(L, 1)) {
        g_api.pushnil(L);
    } else if (g_api.type(L, 1) == LUA_TUSERDATA) {
        record_udata_mt(L, 1, -1);
    }
    return 1;
}

int l_setrawmetatable(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TUSERDATA && g_api.userdatatag) {
        disable_udatadirect_for_tag(L, g_api.userdatatag(L, 1));
    }
    g_api.settop(L, 2);
    g_api.setmetatable(L, 1);
    if (g_api.type(L, 1) == LUA_TUSERDATA && g_api.type(L, 2) == LUA_TTABLE) {
        record_udata_mt(L, 1, 2);
    }
    g_api.pushvalue(L, 1);
    return 1;
}

int l_setreadonly(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TTABLE) {
        const int ro = g_api.toboolean(L, 2);
        if (!ro) {
            disable_udatadirect_for_mt(L, 1);
        }
        g_api.setreadonly(L, 1, ro);
    }
    return 0;
}

int l_isreadonly(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TTABLE && g_api.getreadonly) {
        g_api.pushboolean(L, g_api.getreadonly(L, 1) ? 1 : 0);
        return 1;
    }
    g_api.pushboolean(L, 0);
    return 1;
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

int l_setnamecallmethod(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TSTRING) {
        const uint8_t* tv = stack_tvalue_at(L, 1);
        if (tv) {
            void* ts = *reinterpret_cast<void* const*>(tv);
            *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_namecall) = ts;
            gc_barrier(L, L, ts);
        }
    }
    return 0;
}

int l_makereadonly(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TTABLE) {
        g_api.setreadonly(L, 1, 1);
    }
    return 0;
}

int l_makewritable(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TTABLE) {
        disable_udatadirect_for_mt(L, 1);
        g_api.setreadonly(L, 1, 0);
    }
    return 0;
}

int l_disable_udatadirect(lua_State* L) {
    if (g_api.type(L, 1) == LUA_TUSERDATA && g_api.userdatatag) {
        disable_udatadirect_for_tag(L, g_api.userdatatag(L, 1));
    }
    return 0;
}

// Fast C hooks + udatadirect wrappers for Instance & RBXScriptSignal so game scripts
// continue running on Luau 0.750's native udatadirect fast-path instead of deoptimizing.
enum class InstHookKind : uint8_t {
    None = 0,
    HttpGet,
    HttpPost,
    GetObjects,
    BindToRenderStep,
    UnbindFromRenderStep,
};

inline InstHookKind classify_inst_key(const char* s, uint32_t len) noexcept {
    switch (len) {
        case 7:
            return (std::memcmp(s, "HttpGet", 7) == 0) ? InstHookKind::HttpGet : InstHookKind::None;
        case 8:
            return (std::memcmp(s, "HttpPost", 8) == 0) ? InstHookKind::HttpPost : InstHookKind::None;
        case 10:
            return (std::memcmp(s, "GetObjects", 10) == 0) ? InstHookKind::GetObjects : InstHookKind::None;
        case 12:
            return (std::memcmp(s, "HttpGetAsync", 12) == 0) ? InstHookKind::HttpGet : InstHookKind::None;
        case 13:
            return (std::memcmp(s, "HttpPostAsync", 13) == 0) ? InstHookKind::HttpPost : InstHookKind::None;
        case 16:
            return (std::memcmp(s, "BindToRenderStep", 16) == 0) ? InstHookKind::BindToRenderStep : InstHookKind::None;
        case 20:
            return (std::memcmp(s, "UnbindFromRenderStep", 20) == 0) ? InstHookKind::UnbindFromRenderStep : InstHookKind::None;
        default:
            return InstHookKind::None;
    }
}

inline bool is_callback_prop(const char* s, uint32_t len) noexcept {
    if (len == 8) return std::memcmp(s, "OnInvoke", 8) == 0;
    if (len == 14) {
        return std::memcmp(s, "OnClientInvoke", 14) == 0 ||
               std::memcmp(s, "OnServerInvoke", 14) == 0;
    }
    return false;
}

inline int classify_sig_key(const char* s, uint32_t len) noexcept {
    if (len == 7 && (std::memcmp(s, "Connect", 7) == 0 || std::memcmp(s, "connect", 7) == 0)) {
        return 1;
    }
    if (len == 4 && std::memcmp(s, "Once", 4) == 0) {
        return 2;
    }
    return 0;
}

bool is_stack1_game_instance(lua_State* L) {
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
    if (g_api.type(L, -1) != LUA_TTABLE) {
        pop(L, 1);
        return false;
    }
    g_api.rawgetfield(L, -1, "game");
    bool match = false;
    if (g_api.type(L, -1) == LUA_TUSERDATA) {
        if (g_api.rawequal(L, 1, -1)) {
            match = true;
        } else {
            void* u1 = g_api.touserdata(L, 1);
            void* u2 = g_api.touserdata(L, -1);
            if (u1 && u2 && *reinterpret_cast<void* const*>(u1) == *reinterpret_cast<void* const*>(u2)) {
                match = true;
            }
        }
    }
    pop(L, 2);
    return match;
}

void record_render_step_call(lua_State* L, bool is_bind) {
    if (g_api.gettop(L) < 2 || g_api.type(L, 2) != LUA_TSTRING) return;
    if (is_bind && (g_api.gettop(L) < 4 || g_api.type(L, 4) != LUA_TFUNCTION)) return;
    const int saved_top = g_api.gettop(L);
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenderSteps);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, 2);
        if (is_bind) {
            g_api.createtable(L, 0, 3);
            g_api.pushvalue(L, 2);
            g_api.setfield(L, -2, "Name");
            g_api.pushvalue(L, 3);
            g_api.setfield(L, -2, "Priority");
            g_api.pushvalue(L, 4);
            g_api.setfield(L, -2, "Function");
        } else {
            g_api.pushnil(L);
        }
        g_api.rawset(L, -3);
    }
    g_api.settop(L, saved_top);
}

void record_callback_prop(lua_State* L, int self_idx, int key_idx, int val_idx) {
    const int saved_top = g_api.gettop(L);
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegCallbacks);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, self_idx);
        g_api.rawget(L, -2);
        if (g_api.type(L, -1) != LUA_TTABLE) {
            pop(L, 1);
            g_api.createtable(L, 0, 2);
            g_api.pushvalue(L, self_idx);
            g_api.pushvalue(L, -2);
            g_api.rawset(L, -4);
        }
        g_api.pushvalue(L, key_idx);
        g_api.pushvalue(L, val_idx);
        g_api.rawset(L, -3);
    }
    g_api.settop(L, saved_top);
}

int c_renderstep_method_wrapper(lua_State* L) {
    constexpr int LUA_UPVALUE1 = -10003;
    constexpr int LUA_UPVALUE2 = -10004;
    if (thread_is_executor(L)) {
        const bool is_bind = (g_api.toboolean(L, LUA_UPVALUE2) != 0);
        record_render_step_call(L, is_bind);
    }
    const int nargs = g_api.gettop(L);
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
        if (rc < 0) return -1;
        return g_api.gettop(L);
    }
    g_api.call(L, nargs, LUA_MULTRET);
    return g_api.gettop(L);
}

void wrap_renderstep_method_on_top(lua_State* L, bool is_bind) {
    g_api.pushboolean(L, is_bind ? 1 : 0);
    g_api.pushcclosurek(L, c_renderstep_method_wrapper,
                        is_bind ? "BindToRenderStep" : "UnbindFromRenderStep",
                        2, c_yield_cont);
}

int invoke_reg_fn_self_call(lua_State* L, const char* reg_key, bool swap_ci_func) {
    const int nargs = g_api.gettop(L);
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, reg_key);
    if (g_api.type(L, -1) != LUA_TFUNCTION) {
        pop(L, 1);
        return -2;
    }
    g_api.insert(L, 1);
    if (swap_ci_func) {
        set_current_ci_func_yield_cont(L);
    }
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
        if (rc < 0) return -1;
        return g_api.gettop(L);
    }
    g_api.call(L, nargs, LUA_MULTRET);
    return g_api.gettop(L);
}

using UdataDirectAccessFn = void (*)(lua_State*, void*, int, uint16_t*, int);
using UdataDirectNamecallFn = int (*)(lua_State*, void*, int, uint16_t*, int);

struct UdataHookSlots {
    std::atomic<UdataDirectAccessFn>   orig_index{nullptr};
    std::atomic<UdataDirectAccessFn>   orig_newindex{nullptr};
    std::atomic<UdataDirectNamecallFn> orig_namecall{nullptr};
};

UdataHookSlots g_udata_hooks[rbx_struct::utag_limit];
std::atomic<int> g_inst_utag{-1};
std::atomic<int> g_sig_utag{-1};

void udata_inst_index(lua_State* L, void* data, int atom, uint16_t* cachedslot, int utag) {
    set_last_api_breadcrumb("udata_inst_index");
    const auto orig = (utag >= 0 && utag < rbx_struct::utag_limit)
                          ? g_udata_hooks[utag].orig_index.load(std::memory_order_acquire)
                          : nullptr;
    if (thread_is_executor(L)) {
        const char* key = nullptr;
        uint32_t klen = 0;
        if (tstr_view_at_stack(L, 2, key, klen)) {
            const InstHookKind kind = classify_inst_key(key, klen);
            if (kind == InstHookKind::HttpGet || kind == InstHookKind::HttpPost ||
                kind == InstHookKind::GetObjects) {
                if (is_stack1_game_instance(L)) {
                    const char* rk = (kind == InstHookKind::HttpGet)
                                         ? kRegHttpGetFn
                                         : ((kind == InstHookKind::HttpPost) ? kRegHttpPostFn : kRegGetObjectsFn);
                    g_api.rawgetfield(L, LUA_REGISTRYINDEX, rk);
                    if (g_api.type(L, -1) == LUA_TFUNCTION) {
                        return;
                    }
                    pop(L, 1);
                }
            } else if (kind == InstHookKind::BindToRenderStep ||
                       kind == InstHookKind::UnbindFromRenderStep) {
                if (orig) {
                    uint16_t local_slot = *cachedslot;
                    orig(L, data, atom, &local_slot, utag);
                    if (g_api.type(L, -1) == LUA_TFUNCTION) {
                        wrap_renderstep_method_on_top(L, kind == InstHookKind::BindToRenderStep);
                    }
                    return;
                }
            }
        }
    }
    if (orig) {
        orig(L, data, atom, cachedslot, utag);
    } else {
        g_api.pushnil(L);
    }
}

void udata_inst_newindex(lua_State* L, void* data, int atom, uint16_t* cachedslot, int utag) {
    const auto orig = (utag >= 0 && utag < rbx_struct::utag_limit)
                          ? g_udata_hooks[utag].orig_newindex.load(std::memory_order_acquire)
                          : nullptr;
    if (thread_is_executor(L)) {
        const char* key = nullptr;
        uint32_t klen = 0;
        if (tstr_view_at_stack(L, 2, key, klen) && is_callback_prop(key, klen)) {
            record_callback_prop(L, 1, 2, 3);
        }
    }
    if (orig) {
        orig(L, data, atom, cachedslot, utag);
    }
}

int udata_inst_namecall(lua_State* L, void* data, int atom, uint16_t* cachedslot, int utag) {
    set_last_api_breadcrumb("udata_inst_namecall");
    const auto orig = (utag >= 0 && utag < rbx_struct::utag_limit)
                          ? g_udata_hooks[utag].orig_namecall.load(std::memory_order_acquire)
                          : nullptr;
    if (thread_is_executor(L)) {
        const char* m = nullptr;
        uint32_t mlen = 0;
        if (tstr_view_namecall(L, m, mlen)) {
            const InstHookKind kind = classify_inst_key(m, mlen);
            if (kind == InstHookKind::HttpGet || kind == InstHookKind::HttpPost ||
                kind == InstHookKind::GetObjects) {
                if (is_stack1_game_instance(L)) {
                    const char* rk = (kind == InstHookKind::HttpGet)
                                         ? kRegHttpGetFn
                                         : ((kind == InstHookKind::HttpPost) ? kRegHttpPostFn : kRegGetObjectsFn);
                    const int rc = invoke_reg_fn_self_call(L, rk, /*swap_ci_func=*/true);
                    if (rc != -2) return rc;
                }
            } else if (kind == InstHookKind::BindToRenderStep) {
                record_render_step_call(L, /*is_bind=*/true);
            } else if (kind == InstHookKind::UnbindFromRenderStep) {
                record_render_step_call(L, /*is_bind=*/false);
            }
        }
    }
    return orig ? orig(L, data, atom, cachedslot, utag) : 0;
}

void udata_sig_index(lua_State* L, void* data, int atom, uint16_t* cachedslot, int utag) {
    set_last_api_breadcrumb("udata_sig_index");
    const auto orig = (utag >= 0 && utag < rbx_struct::utag_limit)
                          ? g_udata_hooks[utag].orig_index.load(std::memory_order_acquire)
                          : nullptr;
    if (thread_is_executor(L)) {
        const char* key = nullptr;
        uint32_t klen = 0;
        if (tstr_view_at_stack(L, 2, key, klen)) {
            const int sig_k = classify_sig_key(key, klen);
            if (sig_k != 0 && orig) {
                uint16_t local_slot = *cachedslot;
                orig(L, data, atom, &local_slot, utag);
                if (g_api.type(L, -1) == LUA_TFUNCTION) {
                    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegWrapSigIndexFn);
                    if (g_api.type(L, -1) == LUA_TFUNCTION) {
                        g_api.insert(L, -2);
                        g_api.pushboolean(L, sig_k == 2 ? 1 : 0);
                        g_api.call(L, 2, 1);
                        return;
                    }
                    pop(L, 1);
                }
                return;
            }
        }
    }
    if (orig) {
        orig(L, data, atom, cachedslot, utag);
    } else {
        g_api.pushnil(L);
    }
}

int udata_sig_namecall(lua_State* L, void* data, int atom, uint16_t* cachedslot, int utag) {
    set_last_api_breadcrumb("udata_sig_namecall");
    const auto orig = (utag >= 0 && utag < rbx_struct::utag_limit)
                          ? g_udata_hooks[utag].orig_namecall.load(std::memory_order_acquire)
                          : nullptr;
    if (thread_is_executor(L)) {
        const char* m = nullptr;
        uint32_t mlen = 0;
        if (tstr_view_namecall(L, m, mlen)) {
            const int sig_k = classify_sig_key(m, mlen);
            if (sig_k != 0 && g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TFUNCTION) {
                g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegWrapSigConnectFn);
                if (g_api.type(L, -1) == LUA_TFUNCTION) {
                    g_api.pushvalue(L, 1);
                    g_api.pushboolean(L, sig_k == 2 ? 1 : 0);
                    g_api.pushvalue(L, 2);
                    g_api.call(L, 3, 1);
                    return 1;
                }
                pop(L, 1);
            }
        }
    }
    return orig ? orig(L, data, atom, cachedslot, utag) : 0;
}

void install_udatadirect_wrappers(lua_State* L, int tag,
                                  UdataDirectAccessFn idx_hook,
                                  UdataDirectAccessFn newidx_hook,
                                  UdataDirectNamecallFn nc_hook) {
    if (!L || tag < 0 || tag >= rbx_struct::utag_limit) return;
    const uintptr_t g = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);
    if (!g) return;
    const uintptr_t entry = g + rbx_struct::global_udatadirect +
                            static_cast<size_t>(tag) * rbx_struct::udatadirect_size;

    if (idx_hook) {
        auto* slot = reinterpret_cast<UdataDirectAccessFn*>(entry + rbx_struct::udatadirect_index);
        UdataDirectAccessFn cur = *slot;
        if (cur && cur != idx_hook) {
            g_udata_hooks[tag].orig_index.store(cur, std::memory_order_release);
            *slot = idx_hook;
        }
    }
    if (newidx_hook) {
        auto* slot = reinterpret_cast<UdataDirectAccessFn*>(entry + rbx_struct::udatadirect_newindex);
        UdataDirectAccessFn cur = *slot;
        if (cur && cur != newidx_hook) {
            g_udata_hooks[tag].orig_newindex.store(cur, std::memory_order_release);
            *slot = newidx_hook;
        }
    }
    if (nc_hook) {
        auto* slot = reinterpret_cast<UdataDirectNamecallFn*>(entry + rbx_struct::udatadirect_namecall);
        UdataDirectNamecallFn cur = *slot;
        if (cur && cur != nc_hook) {
            g_udata_hooks[tag].orig_namecall.store(cur, std::memory_order_release);
            *slot = nc_hook;
        }
    }
}

inline bool try_call_orig_upvalue_direct(lua_State* L, int& out_rc) {
    if (!g_api.iscfunction(L, -10003)) return false;
    const auto* orig_cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, -10003));
    if (!orig_cl || orig_cl[rbx_struct::cl_nupvalues] != 0) return false;
    auto orig_fn = *reinterpret_cast<lua_CFunction const*>(orig_cl + rbx_struct::cl_c_f);
    if (!orig_fn) return false;
    out_rc = orig_fn(L);
    return true;
}

int c_inst_namecall_hook(lua_State* L) {
    set_last_api_breadcrumb("c_inst_namecall_hook");
    constexpr int LUA_UPVALUE1 = -10003;
    if (thread_is_executor(L)) {
        const char* m = nullptr;
        uint32_t mlen = 0;
        if (tstr_view_namecall(L, m, mlen)) {
            const InstHookKind kind = classify_inst_key(m, mlen);
            if (kind == InstHookKind::HttpGet || kind == InstHookKind::HttpPost ||
                kind == InstHookKind::GetObjects) {
                if (is_stack1_game_instance(L)) {
                    const char* rk = (kind == InstHookKind::HttpGet)
                                         ? kRegHttpGetFn
                                         : ((kind == InstHookKind::HttpPost) ? kRegHttpPostFn : kRegGetObjectsFn);
                    const int rc = invoke_reg_fn_self_call(L, rk, /*swap_ci_func=*/false);
                    if (rc != -2) return rc;
                }
            } else if (kind == InstHookKind::BindToRenderStep) {
                record_render_step_call(L, /*is_bind=*/true);
            } else if (kind == InstHookKind::UnbindFromRenderStep) {
                record_render_step_call(L, /*is_bind=*/false);
            }
        }
    }
    int direct_rc = 0;
    if (try_call_orig_upvalue_direct(L, direct_rc)) {
        return direct_rc;
    }
    const int nargs = g_api.gettop(L);
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
        if (rc < 0) return -1;
        return g_api.gettop(L);
    }
    g_api.call(L, nargs, LUA_MULTRET);
    return g_api.gettop(L);
}

int c_inst_index_hook(lua_State* L) {
    set_last_api_breadcrumb("c_inst_index_hook");
    constexpr int LUA_UPVALUE1 = -10003;
    InstHookKind wrap_kind = InstHookKind::None;
    if (thread_is_executor(L)) {
        const char* key = nullptr;
        uint32_t klen = 0;
        if (tstr_view_at_stack(L, 2, key, klen)) {
            const InstHookKind kind = classify_inst_key(key, klen);
            if (kind == InstHookKind::HttpGet || kind == InstHookKind::HttpPost ||
                kind == InstHookKind::GetObjects) {
                if (is_stack1_game_instance(L)) {
                    const char* rk = (kind == InstHookKind::HttpGet)
                                         ? kRegHttpGetFn
                                         : ((kind == InstHookKind::HttpPost) ? kRegHttpPostFn : kRegGetObjectsFn);
                    g_api.rawgetfield(L, LUA_REGISTRYINDEX, rk);
                    if (g_api.type(L, -1) == LUA_TFUNCTION) {
                        return 1;
                    }
                    pop(L, 1);
                }
            } else if (kind == InstHookKind::BindToRenderStep ||
                       kind == InstHookKind::UnbindFromRenderStep) {
                wrap_kind = kind;
            }
        }
    }
    if (g_api.type(L, LUA_UPVALUE1) == LUA_TTABLE) {
        g_api.pushvalue(L, 2);
        g_api.gettable(L, LUA_UPVALUE1);
    } else {
        int direct_rc = 0;
        if (try_call_orig_upvalue_direct(L, direct_rc)) {
            if (wrap_kind != InstHookKind::None && direct_rc >= 1 && g_api.type(L, -1) == LUA_TFUNCTION) {
                wrap_renderstep_method_on_top(L, wrap_kind == InstHookKind::BindToRenderStep);
            }
            return direct_rc;
        }
        const int nargs = g_api.gettop(L);
        g_api.pushvalue(L, LUA_UPVALUE1);
        g_api.insert(L, 1);
        if (g_api.callyieldable) {
            const int rc = g_api.callyieldable(L, nargs, 1);
            if (rc < 0) return -1;
        } else {
            g_api.call(L, nargs, 1);
        }
    }
    if (wrap_kind != InstHookKind::None && g_api.type(L, -1) == LUA_TFUNCTION) {
        wrap_renderstep_method_on_top(L, wrap_kind == InstHookKind::BindToRenderStep);
    }
    return 1;
}

int c_inst_newindex_hook(lua_State* L) {
    constexpr int LUA_UPVALUE1 = -10003;
    if (thread_is_executor(L)) {
        const char* key = nullptr;
        uint32_t klen = 0;
        if (tstr_view_at_stack(L, 2, key, klen) && is_callback_prop(key, klen)) {
            record_callback_prop(L, 1, 2, 3);
        }
    }
    if (g_api.type(L, LUA_UPVALUE1) == LUA_TTABLE) {
        g_api.pushvalue(L, 2);
        g_api.pushvalue(L, 3);
        g_api.settable(L, LUA_UPVALUE1);
        return 0;
    }
    int direct_rc = 0;
    if (try_call_orig_upvalue_direct(L, direct_rc)) {
        return direct_rc;
    }
    const int nargs = g_api.gettop(L);
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, 0);
        if (rc < 0) return -1;
        return 0;
    }
    g_api.call(L, nargs, 0);
    return 0;
}

int c_sig_index_hook(lua_State* L) {
    set_last_api_breadcrumb("c_sig_index_hook");
    constexpr int LUA_UPVALUE1 = -10003;
    int sig_k = 0;
    if (thread_is_executor(L)) {
        const char* key = nullptr;
        uint32_t klen = 0;
        if (tstr_view_at_stack(L, 2, key, klen)) {
            sig_k = classify_sig_key(key, klen);
        }
    }
    if (g_api.type(L, LUA_UPVALUE1) == LUA_TTABLE) {
        g_api.pushvalue(L, 2);
        g_api.gettable(L, LUA_UPVALUE1);
    } else {
        int direct_rc = 0;
        if (try_call_orig_upvalue_direct(L, direct_rc)) {
            if (sig_k != 0 && direct_rc >= 1 && g_api.type(L, -1) == LUA_TFUNCTION) {
                g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegWrapSigIndexFn);
                if (g_api.type(L, -1) == LUA_TFUNCTION) {
                    g_api.insert(L, -2);
                    g_api.pushboolean(L, sig_k == 2 ? 1 : 0);
                    g_api.call(L, 2, 1);
                } else {
                    pop(L, 1);
                }
            }
            return direct_rc;
        }
        const int nargs = g_api.gettop(L);
        g_api.pushvalue(L, LUA_UPVALUE1);
        g_api.insert(L, 1);
        if (g_api.callyieldable) {
            const int rc = g_api.callyieldable(L, nargs, 1);
            if (rc < 0) return -1;
        } else {
            g_api.call(L, nargs, 1);
        }
    }
    if (sig_k != 0 && g_api.type(L, -1) == LUA_TFUNCTION) {
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegWrapSigIndexFn);
        if (g_api.type(L, -1) == LUA_TFUNCTION) {
            g_api.insert(L, -2);
            g_api.pushboolean(L, sig_k == 2 ? 1 : 0);
            g_api.call(L, 2, 1);
        } else {
            pop(L, 1);
        }
    }
    return 1;
}

int c_sig_namecall_hook(lua_State* L) {
    constexpr int LUA_UPVALUE1 = -10003;
    if (thread_is_executor(L)) {
        const char* m = nullptr;
        uint32_t mlen = 0;
        if (tstr_view_namecall(L, m, mlen)) {
            const int sig_k = classify_sig_key(m, mlen);
            if (sig_k != 0 && g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TFUNCTION) {
                g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegWrapSigConnectFn);
                if (g_api.type(L, -1) == LUA_TFUNCTION) {
                    g_api.pushvalue(L, 1);
                    g_api.pushboolean(L, sig_k == 2 ? 1 : 0);
                    g_api.pushvalue(L, 2);
                    g_api.call(L, 3, 1);
                    return 1;
                }
                pop(L, 1);
            }
        }
    }
    int direct_rc = 0;
    if (try_call_orig_upvalue_direct(L, direct_rc)) {
        return direct_rc;
    }
    const int nargs = g_api.gettop(L);
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
        if (rc < 0) return -1;
        return g_api.gettop(L);
    }
    g_api.call(L, nargs, LUA_MULTRET);
    return g_api.gettop(L);
}

void maybe_disable_udatadirect_for_hooked_cfunc(lua_State* L, lua_CFunction fn) {
    if (!fn) return;
    if (fn == c_inst_index_hook || fn == c_inst_newindex_hook || fn == c_inst_namecall_hook) {
        const int tag = g_inst_utag.load(std::memory_order_acquire);
        if (tag >= 0) disable_udatadirect_for_tag(L, tag);
    } else if (fn == c_sig_index_hook || fn == c_sig_namecall_hook) {
        const int tag = g_sig_utag.load(std::memory_order_acquire);
        if (tag >= 0) disable_udatadirect_for_tag(L, tag);
    }
}

void sync_udatadirect_tms(lua_State* L, int mt_idx, int tag) {
    if (!L || tag < 0 || tag >= rbx_struct::utag_limit) return;
    const uintptr_t g = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);
    if (!g) return;
    const uintptr_t entry = g + rbx_struct::global_udatadirect +
                            static_cast<size_t>(tag) * rbx_struct::udatadirect_size;
    const int abs_mt = (mt_idx < 0 && mt_idx > LUA_REGISTRYINDEX)
                           ? (g_api.gettop(L) + mt_idx + 1)
                           : mt_idx;
    struct TmSlot { const char* name; size_t off; };
    const TmSlot slots[] = {
        {"__index", rbx_struct::udatadirect_indextm},
        {"__newindex", rbx_struct::udatadirect_newindextm},
        {"__namecall", rbx_struct::udatadirect_namecalltm},
    };
    for (const auto& s : slots) {
        g_api.rawgetfield(L, abs_mt, s.name);
        if (g_api.type(L, -1) != LUA_TNIL) {
            if (const uint8_t* tv = stack_tvalue_at(L, -1)) {
                std::memcpy(reinterpret_cast<void*>(entry + s.off), tv, rbx_struct::tvalue_size);
            }
        }
        pop(L, 1);
    }
}

void install_metatable_c_hook(lua_State* L, int mt_idx, const char* field,
                               lua_CFunction hook_fn, const char* debug_name) {
    const int abs_mt = (mt_idx < 0 && mt_idx > LUA_REGISTRYINDEX)
                           ? (g_api.gettop(L) + mt_idx + 1)
                           : mt_idx;
    g_api.rawgetfield(L, abs_mt, field);
    if (g_api.type(L, -1) == LUA_TNIL) {
        pop(L, 1);
        return;
    }
    if (g_api.iscfunction(L, -1) && g_api.tocfunction(L, -1) == hook_fn) {
        pop(L, 1);
        return;
    }
    g_api.pushcclosurek(L, hook_fn, debug_name, 1, c_yield_cont);
    mark_executor_closure(L, -1);
    g_api.rawsetfield(L, abs_mt, field);
}

int l_install_instance_c_hooks(lua_State* L) {
    if (g_api.gettop(L) < 1 || g_api.type(L, 1) != LUA_TUSERDATA) return 0;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TFUNCTION) {
        g_api.pushvalue(L, 2);
        g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegHttpGetFn);
    }
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == LUA_TFUNCTION) {
        g_api.pushvalue(L, 3);
        g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegHttpPostFn);
    }
    if (g_api.gettop(L) >= 4 && g_api.type(L, 4) == LUA_TFUNCTION) {
        g_api.pushvalue(L, 4);
        g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegGetObjectsFn);
    }

    int utag = -1;
    if (g_api.userdatatag) {
        utag = g_api.userdatatag(L, 1);
        g_inst_utag.store(utag, std::memory_order_release);
        install_udatadirect_wrappers(L, utag,
                                     udata_inst_index, udata_inst_newindex, udata_inst_namecall);
    }

    if (g_api.getmetatable(L, 1)) {
        if (g_api.type(L, -1) == LUA_TTABLE) {
            record_udata_mt(L, 1, -1);
            const int was_ro = g_api.getreadonly ? g_api.getreadonly(L, -1) : 0;
            g_api.setreadonly(L, -1, 0);
            install_metatable_c_hook(L, -1, "__namecall", c_inst_namecall_hook, "__namecall");
            install_metatable_c_hook(L, -1, "__index", c_inst_index_hook, "__index");
            install_metatable_c_hook(L, -1, "__newindex", c_inst_newindex_hook, "__newindex");
            if (utag >= 0) sync_udatadirect_tms(L, -1, utag);
            if (was_ro) g_api.setreadonly(L, -1, 1);
        }
        pop(L, 1);
    }
    return 0;
}

int l_install_signal_c_hooks(lua_State* L) {
    if (g_api.gettop(L) < 3 || g_api.type(L, 1) != LUA_TUSERDATA) return 0;
    if (g_api.type(L, 2) == LUA_TFUNCTION) {
        g_api.pushvalue(L, 2);
        g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegWrapSigConnectFn);
    }
    if (g_api.type(L, 3) == LUA_TFUNCTION) {
        g_api.pushvalue(L, 3);
        g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegWrapSigIndexFn);
    }

    int utag = -1;
    if (g_api.userdatatag) {
        utag = g_api.userdatatag(L, 1);
        g_sig_utag.store(utag, std::memory_order_release);
        install_udatadirect_wrappers(L, utag,
                                     udata_sig_index, nullptr, udata_sig_namecall);
    }

    if (g_api.getmetatable(L, 1)) {
        if (g_api.type(L, -1) == LUA_TTABLE) {
            record_udata_mt(L, 1, -1);
            const int was_ro = g_api.getreadonly ? g_api.getreadonly(L, -1) : 0;
            g_api.setreadonly(L, -1, 0);
            install_metatable_c_hook(L, -1, "__index", c_sig_index_hook, "__index");
            install_metatable_c_hook(L, -1, "__namecall", c_sig_namecall_hook, "__namecall");
            if (utag >= 0) sync_udatadirect_tms(L, -1, utag);
            if (was_ro) g_api.setreadonly(L, -1, 1);
        }
        pop(L, 1);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Debug Library (upvalues, constants, protos, stack)
// ---------------------------------------------------------------------------

const uint8_t* unwrap_inactive_proto_closure(lua_State* L, int idx) {
    const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, idx));
    if (!cl) return nullptr;
    const int abs_idx = (idx < 0 && idx > LUA_REGISTRYINDEX) ? (g_api.gettop(L) + idx + 1) : idx;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegInactiveProtos);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, abs_idx);
        g_api.rawget(L, -2);
        if (g_api.type(L, -1) == LUA_TFUNCTION) {
            const auto* real_cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, -1));
            pop(L, 2);
            if (real_cl) return real_cl;
        } else {
            pop(L, 1);
        }
    }
    pop(L, 1);
    return cl;
}

bool push_unwrapped_inactive_closure(lua_State* L, int idx) {
    const int abs_idx = (idx < 0 && idx > LUA_REGISTRYINDEX) ? (g_api.gettop(L) + idx + 1) : idx;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegInactiveProtos);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, abs_idx);
        g_api.rawget(L, -2);
        if (g_api.type(L, -1) == LUA_TFUNCTION) {
            g_api.remove(L, -2);
            return true;
        }
        pop(L, 1);
    }
    pop(L, 1);
    g_api.pushvalue(L, abs_idx);
    return false;
}

void* get_or_create_inert_proto(lua_State* L) {
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegInertProto);
    if (g_api.type(L, -1) == LUA_TFUNCTION && !g_api.iscfunction(L, -1)) {
        const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, -1));
        void* proto = cl ? *reinterpret_cast<void* const*>(cl + rbx_struct::cl_l_p) : nullptr;
        pop(L, 1);
        if (proto) return proto;
    } else {
        pop(L, 1);
    }

    std::string bc;
    if (!compile_luau("error('cannot call an inactive proto')", bc)) return nullptr;
    if (alterror::load_luau_bytecode(g_api.base, L, "@inactive_proto", bc.data(), bc.size()) != 0) {
        pop(L, 1);
        return nullptr;
    }
    if (g_api.type(L, -1) != LUA_TFUNCTION || g_api.iscfunction(L, -1)) {
        pop(L, 1);
        return nullptr;
    }
    const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, -1));
    void* proto = cl ? *reinterpret_cast<void* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    if (proto) {
        alterror::set_proto_caps_recursive(proto);
    }
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.setfenv(L, -2);
    } else {
        pop(L, 1);
    }
    g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegInertProto);
    return proto;
}

void push_inactive_proto_closure(lua_State* L, void* env, void* sub_proto) {
    const uint8_t nups = *reinterpret_cast<const uint8_t*>(
        reinterpret_cast<uintptr_t>(sub_proto) + rbx_struct::proto_nups);
    void* real_cl = g_api.newlclosure(L, nups, env, sub_proto);
    void* inert_proto = get_or_create_inert_proto(L);
    if (!inert_proto) {
        push_gc_closure(L, real_cl);
        return;
    }
    void* inert_cl = g_api.newlclosure(L, 0, env, inert_proto);
    push_gc_closure(L, inert_cl);
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegInactiveProtos);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.pushvalue(L, -2);
        push_gc_closure(L, real_cl);
        g_api.rawset(L, -3);
    }
    pop(L, 1);
}

int l_debug_info_hook(lua_State* L) {
    constexpr int LUA_UPVALUE1 = -10003;
    const auto* orig_cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, LUA_UPVALUE1));
    lua_CFunction orig_fn = (orig_cl && orig_cl[rbx_struct::cl_isC] != 0)
                                ? *reinterpret_cast<lua_CFunction const*>(orig_cl + rbx_struct::cl_c_f)
                                : nullptr;
    if (!orig_fn) return 0;

    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == LUA_TFUNCTION && !g_api.iscfunction(L, 1)) {
        const bool was_inactive = push_unwrapped_inactive_closure(L, 1);
        if (was_inactive) {
            const std::string what =
                (g_api.gettop(L) >= 3 && g_api.type(L, 2) == LUA_TSTRING)
                    ? to_std_string(L, 2)
                    : ((g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TSTRING)
                           ? to_std_string(L, 2)
                           : std::string{});
            g_api.pushvalue(L, 1);          // save original inert_cl
            g_api.pushvalue(L, -2);         // push real_cl
            g_api.replace(L, 1);            // replace arg 1 with real_cl
            g_api.remove(L, -2);            // remove temporary real_cl copy
            g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegOrigDebugInfo);
            const int nret = orig_fn(L);
            g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegOrigDebugInfo);
            if (g_api.type(L, -1) == LUA_TFUNCTION && nret > 0 && !what.empty()) {
                const size_t fpos = what.find('f');
                if (fpos != std::string::npos) {
                    // Find 1-based result index for 'f' (order matches chars before 'f', deduplicated)
                    int ret_slot = 0;
                    bool seen[256] = {};
                    for (size_t i = 0; i <= fpos; ++i) {
                        const unsigned char ch = static_cast<unsigned char>(what[i]);
                        if (!seen[ch]) {
                            seen[ch] = true;
                            ++ret_slot;
                        }
                    }
                    if (ret_slot >= 1 && ret_slot <= nret) {
                        const int stack_pos = g_api.gettop(L) - nret - 1 + ret_slot;
                        g_api.pushvalue(L, -1);
                        g_api.replace(L, stack_pos);
                    }
                }
            }
            pop(L, 1);
            g_api.pushnil(L);
            g_api.rawsetfield(L, LUA_REGISTRYINDEX, kRegOrigDebugInfo);
            return nret;
        }
        pop(L, 1);
    }

    return orig_fn(L);
}

int l_make_debug_info_hook(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || !g_api.iscfunction(L, 1)) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    g_api.pushvalue(L, 1);
    g_api.pushcclosurek(L, l_debug_info_hook, "info", 1, nullptr);
    mark_executor_closure(L, -1);
    return 1;
}

int l_task_wait_hook(lua_State* L) {
    constexpr int LUA_UPVALUE1 = -10003;
    const int nargs = g_api.gettop(L);
    g_api.pushvalue(L, LUA_UPVALUE1);
    g_api.insert(L, 1);
    if (g_api.callyieldable) {
        const int rc = g_api.callyieldable(L, nargs, LUA_MULTRET);
        if (rc < 0) return -1;
    } else {
        g_api.call(L, nargs, LUA_MULTRET);
    }
    if (thread_in_our_threads(L, L)) {
        apply_executor_thread_env(g_api.base, L);
    }
    return g_api.gettop(L);
}

int l_make_task_wait_hook(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || !g_api.iscfunction(L, 1)) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    g_api.pushvalue(L, 1);
    g_api.pushcclosurek(L, l_task_wait_hook, "wait", 1, c_yield_cont);
    mark_executor_closure(L, -1);
    return 1;
}

int l_debug_getupvalue(lua_State* L) {
    const int idx = g_api.tointegerx(L, 2, nullptr);
    push_unwrapped_inactive_closure(L, 1);
    const char* name = g_api.getupvalue(L, -1, idx);
    if (!name) {
        pop(L, 1);
        g_api.pushnil(L);
    } else {
        g_api.remove(L, -2);
    }
    return 1;
}

int l_debug_setupvalue(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION) {
        if (g_api.error) {
            g_api.pushstring(L, "invalid argument #1 to 'setupvalue' (function expected)");
            g_api.error(L);
        }
        return 0;
    }
    int isnum = 0;
    const int idx = g_api.tointegerx(L, 2, &isnum);
    if (!isnum || idx < 1 || g_api.gettop(L) < 3) {
        if (g_api.error) {
            g_api.pushstring(L, "upvalue index out of range");
            g_api.error(L);
        }
        return 0;
    }
    push_unwrapped_inactive_closure(L, 1);
    g_api.pushvalue(L, 3);
    const char* name = g_api.setupvalue(L, -2, idx);
    if (!name) {
        pop(L, 2);
        if (g_api.error) {
            g_api.pushstring(L, "upvalue index out of range");
            g_api.error(L);
        }
        return 0;
    }
    pop(L, 1);
    g_api.pushstring(L, name);
    return 1;
}

int l_debug_getupvalues(lua_State* L) {
    g_api.createtable(L, 0, 0);
    push_unwrapped_inactive_closure(L, 1);
    const int fn_idx = g_api.gettop(L);
    for (int i = 1; ; ++i) {
        const char* name = g_api.getupvalue(L, fn_idx, i);
        if (!name) break;
        g_api.rawseti(L, -3, i);
    }
    pop(L, 1);
    return 1;
}

bool is_primitive_constant_tt(int32_t tt) {
    return tt == LUA_TBOOLEAN || tt == LUA_TNUMBER || tt == LUA_TVECTOR || tt == LUA_TSTRING;
}

int l_debug_getconstant(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "Lua function expected");
            g_api.error(L);
        }
        return 0;
    }
    const auto* cl = unwrap_inactive_proto_closure(L, 1);
    const auto* proto = cl ? *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    int isnum = 0;
    const int idx = g_api.tointegerx(L, 2, &isnum);
    const int32_t sizek = proto ? *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizek) : 0;
    if (!proto || !isnum || idx < 1 || idx > sizek) {
        if (g_api.error) {
            g_api.pushstring(L, "constant index out of range");
            g_api.error(L);
        }
        return 0;
    }
    const uint8_t* k = *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_k);
    const uint8_t* tv = k + static_cast<size_t>(idx - 1) * rbx_struct::tvalue_size;
    const int32_t tt = *reinterpret_cast<const int32_t*>(tv + rbx_struct::tvalue_tt_off);
    if (is_primitive_constant_tt(tt)) {
        push_raw_tvalue(L, tv);
    } else {
        g_api.pushnil(L);
    }
    return 1;
}

int l_debug_getconstants(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "Lua function expected");
            g_api.error(L);
        }
        return 0;
    }
    g_api.createtable(L, 0, 0);
    const auto* cl = unwrap_inactive_proto_closure(L, 1);
    const auto* proto = cl ? *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    if (!proto) return 1;
    const int32_t sizek = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizek);
    const uint8_t* k = *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_k);
    if (!k || sizek <= 0) return 1;
    for (int32_t i = 0; i < sizek; ++i) {
        const uint8_t* tv = k + static_cast<size_t>(i) * rbx_struct::tvalue_size;
        const int32_t tt = *reinterpret_cast<const int32_t*>(tv + rbx_struct::tvalue_tt_off);
        if (is_primitive_constant_tt(tt)) {
            push_raw_tvalue(L, tv);
            g_api.rawseti(L, -2, i + 1);
        }
    }
    return 1;
}

int l_debug_setconstant(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "Lua function expected");
            g_api.error(L);
        }
        return 0;
    }
    const auto* cl = unwrap_inactive_proto_closure(L, 1);
    auto* proto = cl ? *reinterpret_cast<uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    int isnum = 0;
    const int idx = g_api.tointegerx(L, 2, &isnum);
    const int32_t sizek = proto ? *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizek) : 0;
    const uint8_t* src_tv = stack_tvalue_at(L, 3);
    if (!proto || !src_tv || !isnum || idx < 1 || idx > sizek) {
        if (g_api.error) {
            g_api.pushstring(L, "constant index out of range");
            g_api.error(L);
        }
        return 0;
    }

    uint8_t* k = *reinterpret_cast<uint8_t* const*>(proto + rbx_struct::proto_k);
    if (!k) return 0;
    uint8_t* dst = k + static_cast<size_t>(idx - 1) * rbx_struct::tvalue_size;
    std::memcpy(dst, src_tv, rbx_struct::tvalue_size);
    const int32_t tt = *reinterpret_cast<const int32_t*>(src_tv + rbx_struct::tvalue_tt_off);
    if (tt >= LUA_TSTRING) {
        gc_barrier(L, proto, *reinterpret_cast<void* const*>(src_tv));
    }
    return 0;
}

struct GcPauseGuard {
    size_t* thresh_ptr = nullptr;
    size_t saved = 0;
    explicit GcPauseGuard(lua_State* L) {
        const uintptr_t g = *reinterpret_cast<const uintptr_t*>(
            reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);
        if (g) {
            thresh_ptr = reinterpret_cast<size_t*>(g + rbx_struct::global_gcthresh);
            saved = *thresh_ptr;
            *thresh_ptr = SIZE_MAX;
        }
    }
    ~GcPauseGuard() {
        if (thresh_ptr) *thresh_ptr = saved;
    }
};

struct GcVisitContext {
    uint32_t tt_mask = 0;
    uint8_t gcstate = 0;
    uint8_t otherwhite = 0;
    std::vector<std::pair<void*, uint8_t>> items;
};

bool gc_visitor(void* ctx_ptr, void* /*page*/, void* gco) {
    auto* ctx = static_cast<GcVisitContext*>(ctx_ptr);
    const auto* hdr = reinterpret_cast<const uint8_t*>(gco);
    const uint8_t tt = hdr[1];
    if (tt != 0 && tt < 16 && (ctx->tt_mask & (1u << tt)) != 0) {
        // Skip dead (unswept) objects during sweep phases to avoid dangling metatables/envs
        if (ctx->gcstate >= 4) {
            const uint8_t marked = hdr[rbx_struct::gc_marked];
            if ((marked & ctx->otherwhite) != 0 && (marked & rbx_struct::bit_fixed) == 0) {
                return false;
            }
        }
        ctx->items.emplace_back(gco, tt);
    }
    return false;
}

void collect_gc_objects(lua_State* L, uint32_t tt_mask, std::vector<std::pair<void*, uint8_t>>& out) {
    if (!g_api.visitgco) return;
    GcVisitContext ctx;
    ctx.tt_mask = tt_mask;
    ctx.items.reserve(4096);
    const uintptr_t g = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);
    if (g) {
        ctx.gcstate = *reinterpret_cast<const uint8_t*>(g + rbx_struct::global_gcstate);
        const uint8_t curwhite = *reinterpret_cast<const uint8_t*>(g + rbx_struct::global_curwhite);
        ctx.otherwhite = static_cast<uint8_t>(curwhite ^ rbx_struct::bit_white);
    }
    g_api.visitgco(L, &ctx, gc_visitor);
    out = std::move(ctx.items);
}

inline void push_gc_object(lua_State* L, void* obj, int tt) {
    g_api.pushnil(L);
    uint8_t* slot = *reinterpret_cast<uint8_t* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top)
                    - rbx_struct::tvalue_size;
    *reinterpret_cast<void**>(slot) = obj;
    *reinterpret_cast<int32_t*>(slot + rbx_struct::tvalue_tt_off) = tt;
}

int l_debug_getproto(lua_State* L) {
    const bool active = (g_api.gettop(L) >= 3 && g_api.toboolean(L, 3) != 0);
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "Lua function expected");
            g_api.error(L);
        }
        return 0;
    }
    const auto* cl = unwrap_inactive_proto_closure(L, 1);
    const auto* proto = cl ? *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    int isnum = 0;
    const int idx = g_api.tointegerx(L, 2, &isnum);
    const int32_t sizep = proto ? *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizep) : 0;
    void* const* p_arr = proto ? *reinterpret_cast<void* const* const*>(proto + rbx_struct::proto_p) : nullptr;
    if (!proto || !p_arr || !isnum || idx < 1 || idx > sizep) {
        if (g_api.error) {
            g_api.pushstring(L, "proto index out of range");
            g_api.error(L);
        }
        return 0;
    }
    void* sub = p_arr[idx - 1];
    if (active) {
        GcPauseGuard gc_guard(L);
        g_api.createtable(L, 0, 0);
        std::vector<std::pair<void*, uint8_t>> objs;
        collect_gc_objects(L, (1u << LUA_TFUNCTION), objs);
        int out_idx = 1;
        for (const auto& [obj, tt] : objs) {
            const auto* fn_cl = reinterpret_cast<const uint8_t*>(obj);
            if (fn_cl[rbx_struct::cl_isC] == 0) {
                void* fn_proto = *reinterpret_cast<void* const*>(fn_cl + rbx_struct::cl_l_p);
                if (fn_proto == sub) {
                    push_gc_closure(L, obj);
                    g_api.rawseti(L, -2, out_idx++);
                }
            }
        }
        return 1;
    }
    void* env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
    push_inactive_proto_closure(L, env, sub);
    return 1;
}

int l_debug_getprotos(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "Lua function expected");
            g_api.error(L);
        }
        return 0;
    }
    g_api.createtable(L, 0, 0);
    const auto* cl = unwrap_inactive_proto_closure(L, 1);
    const auto* proto = cl ? *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    if (!proto) return 1;
    const int32_t sizep = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizep);
    void* const* p_arr = *reinterpret_cast<void* const* const*>(proto + rbx_struct::proto_p);
    if (!p_arr || sizep <= 0) return 1;
    void* env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
    for (int32_t i = 0; i < sizep; ++i) {
        push_inactive_proto_closure(L, env, p_arr[i]);
        g_api.rawseti(L, -2, i + 1);
    }
    return 1;
}

uintptr_t find_ci_at_level(lua_State* L, int level) {
    if (level < 0 || level > 10000) return 0;
    const uintptr_t ci = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_ci);
    const uintptr_t base_ci = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_base_ci);
    const uintptr_t target = ci - static_cast<uintptr_t>(level) * rbx_struct::ci_size;
    if (!ci || !base_ci || target <= base_ci || target > ci) return 0;
    return target;
}

int l_debug_getstack(lua_State* L) {
    lua_State* target_L = L;
    int arg_base = 1;
    if (g_api.type(L, 1) == LUA_TTHREAD) {
        const uint8_t* tv = stack_tvalue_at(L, 1);
        target_L = tv ? *reinterpret_cast<lua_State* const*>(tv) : nullptr;
        arg_base = 2;
        if (!target_L) {
            g_api.pushnil(L);
            return 1;
        }
    }
    const int level = g_api.tointegerx(L, arg_base, nullptr);
    const uintptr_t target_ci = find_ci_at_level(target_L, level);
    if (!target_ci) {
        g_api.pushnil(L);
        return 1;
    }
    const uintptr_t ci = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(target_L) + rbx_struct::state_ci);
    const uint8_t* frame_base = *reinterpret_cast<const uint8_t* const*>(target_ci + rbx_struct::ci_base);
    const uint8_t* frame_top = (target_ci == ci)
        ? *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<uintptr_t>(target_L) + rbx_struct::state_top)
        : *reinterpret_cast<const uint8_t* const*>(target_ci + rbx_struct::ci_top);
    if (!frame_base || !frame_top || frame_top < frame_base) {
        g_api.pushnil(L);
        return 1;
    }
    size_t count = static_cast<size_t>((frame_top - frame_base) / rbx_struct::tvalue_size);
    if (count > 255) count = 255;

    if (g_api.gettop(L) >= arg_base + 1 && g_api.isnumber(L, arg_base + 1)) {
        const int idx = g_api.tointegerx(L, arg_base + 1, nullptr);
        if (idx < 1 || static_cast<size_t>(idx) > count) {
            g_api.pushnil(L);
            return 1;
        }
        push_raw_tvalue(L, frame_base + static_cast<size_t>(idx - 1) * rbx_struct::tvalue_size);
        return 1;
    }

    g_api.createtable(L, static_cast<int>(count), 0);
    for (size_t i = 0; i < count; ++i) {
        push_raw_tvalue(L, frame_base + i * rbx_struct::tvalue_size);
        g_api.rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

int l_debug_setstack(lua_State* L) {
    lua_State* target_L = L;
    int arg_base = 1;
    if (g_api.type(L, 1) == LUA_TTHREAD) {
        const uint8_t* tv = stack_tvalue_at(L, 1);
        target_L = tv ? *reinterpret_cast<lua_State* const*>(tv) : nullptr;
        arg_base = 2;
        if (!target_L) return 0;
    }
    const int level = g_api.tointegerx(L, arg_base, nullptr);
    const int idx = g_api.tointegerx(L, arg_base + 1, nullptr);
    const uint8_t* src_tv = stack_tvalue_at(L, arg_base + 2);
    const uintptr_t target_ci = find_ci_at_level(target_L, level);
    if (!target_ci || !src_tv || idx < 1) return 0;

    const uintptr_t ci = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(target_L) + rbx_struct::state_ci);
    uint8_t* frame_base = *reinterpret_cast<uint8_t* const*>(target_ci + rbx_struct::ci_base);
    const uint8_t* frame_top = (target_ci == ci)
        ? *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<uintptr_t>(target_L) + rbx_struct::state_top)
        : *reinterpret_cast<const uint8_t* const*>(target_ci + rbx_struct::ci_top);
    if (!frame_base || !frame_top || frame_top < frame_base) return 0;
    size_t count = static_cast<size_t>((frame_top - frame_base) / rbx_struct::tvalue_size);
    if (count > 255) count = 255;
    if (static_cast<size_t>(idx) > count) return 0;

    std::memcpy(frame_base + static_cast<size_t>(idx - 1) * rbx_struct::tvalue_size,
                src_tv, rbx_struct::tvalue_size);
    const int32_t tt = *reinterpret_cast<const int32_t*>(src_tv + rbx_struct::tvalue_tt_off);
    if (tt >= LUA_TSTRING) {
        gc_barrier(L, target_L, *reinterpret_cast<void* const*>(src_tv));
    }
    return 0;
}

int l_debug_setsafeenv(lua_State* L) {
    if (!g_api.setsafeenv) return 0;
    const int val = g_api.toboolean(L, 2) ? 1 : 0;
    if (g_api.type(L, 1) == LUA_TTABLE) {
        g_api.setsafeenv(L, 1, val);
    } else if (g_api.type(L, 1) == LUA_TFUNCTION) {
        g_api.getfenv(L, 1);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            g_api.setsafeenv(L, -1, val);
        }
        pop(L, 1);
    }
    return 0;
}

int l_debug_getsafeenv(lua_State* L) {
    bool safe = false;
    const uint8_t* tbl = nullptr;
    if (g_api.type(L, 1) == LUA_TTABLE) {
        tbl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1));
    } else if (g_api.type(L, 1) == LUA_TFUNCTION) {
        g_api.getfenv(L, 1);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            tbl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, -1));
        }
        pop(L, 1);
    }
    if (tbl) {
        safe = (tbl[rbx_struct::table_safeenv] != 0);
    }
    g_api.pushboolean(L, safe ? 1 : 0);
    return 1;
}

int l_getclosureenv(lua_State* L) {
    void* env = nullptr;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == LUA_TFUNCTION) {
        const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1));
        if (cl && cl[rbx_struct::cl_isC] == 0) {
            env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
        }
    } else if (g_api.gettop(L) == 0 || g_api.type(L, 1) == LUA_TNIL) {
        env = *reinterpret_cast<void* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_gt);
    }
    if (env) {
        push_gc_object(L, env, LUA_TTABLE);
    } else {
        g_api.pushnil(L);
    }
    return 1;
}

int l_getgc(lua_State* L) {
    set_last_api_breadcrumb("getgc");
    const bool include_tables = (g_api.gettop(L) >= 1 && g_api.toboolean(L, 1) != 0);
    uint32_t mask = (1u << LUA_TFUNCTION);
    if (include_tables) {
        mask |= (1u << LUA_TTABLE) | (1u << LUA_TUSERDATA) | (1u << LUA_TBUFFER);
    }
    GcPauseGuard gc_guard(L);
    std::vector<std::pair<void*, uint8_t>> objs;
    collect_gc_objects(L, mask, objs);
    g_api.createtable(L, static_cast<int>(objs.size()), 0);
    int idx = 1;
    for (const auto& [obj, tt] : objs) {
        push_gc_object(L, obj, tt);
        g_api.rawseti(L, -2, idx++);
    }
    return 1;
}

std::string to_hex(const uint8_t* data, size_t len);
void sha384_update_proto(CC_SHA512_CTX* ctx, const uint8_t* proto);

bool rawequal_nan_aware(lua_State* L, int idx1, int idx2) {
    if (g_api.rawequal(L, idx1, idx2)) return true;
    if (g_api.type(L, idx1) == LUA_TNUMBER && g_api.type(L, idx2) == LUA_TNUMBER) {
        const double a = g_api.tonumberx(L, idx1, nullptr);
        const double b = g_api.tonumberx(L, idx2, nullptr);
        return std::isnan(a) && std::isnan(b);
    }
    return false;
}

int l_filtergc(lua_State* L) {
    set_last_api_breadcrumb("filtergc");
    const std::string kind = to_std_string(L, 1);
    const bool has_opts = (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TTABLE);
    const bool return_one = (g_api.gettop(L) >= 3 && g_api.toboolean(L, 3) != 0);

    GcPauseGuard gc_guard(L);
    std::vector<std::pair<void*, uint8_t>> objs;
    if (kind == "table") {
        collect_gc_objects(L, (1u << LUA_TTABLE), objs);
    } else if (kind == "function") {
        collect_gc_objects(L, (1u << LUA_TFUNCTION), objs);
    } else {
        g_api.createtable(L, 0, 0);
        return 1;
    }

    if (!return_one) {
        g_api.createtable(L, 0, 0);
    }
    int out_idx = 1;

    for (const auto& [obj, tt] : objs) {
        push_gc_object(L, obj, tt);
        bool match = true;
        if (has_opts && kind == "table") {
            // Check Metatable
            g_api.getfield(L, 2, "Metatable");
            if (g_api.type(L, -1) != LUA_TNIL) {
                if (g_api.getmetatable(L, -2)) {
                    if (!g_api.rawequal(L, -1, -2)) match = false;
                    pop(L, 1);
                } else {
                    match = false;
                }
            }
            pop(L, 1);

            // Check Keys (array of keys that must exist with non-nil value)
            if (match) {
                g_api.getfield(L, 2, "Keys");
                if (g_api.type(L, -1) == LUA_TTABLE) {
                    g_api.pushnil(L);
                    while (g_api.next(L, -2) != 0) {
                        g_api.pushvalue(L, -1);
                        g_api.rawget(L, -5);
                        if (g_api.type(L, -1) == LUA_TNIL) {
                            match = false;
                            pop(L, 3);
                            break;
                        }
                        pop(L, 2);
                    }
                }
                pop(L, 1);
            }

            // Check Values (array of values that must exist in table)
            if (match) {
                g_api.getfield(L, 2, "Values");
                if (g_api.type(L, -1) == LUA_TTABLE) {
                    g_api.pushnil(L);
                    while (g_api.next(L, -2) != 0) {
                        bool found_val = false;
                        g_api.pushnil(L);
                        while (g_api.next(L, -5) != 0) {
                            if (rawequal_nan_aware(L, -1, -3)) {
                                found_val = true;
                                pop(L, 2);
                                break;
                            }
                            pop(L, 1);
                        }
                        pop(L, 1);
                        if (!found_val) {
                            match = false;
                            pop(L, 1);
                            break;
                        }
                    }
                }
                pop(L, 1);
            }

            // Check KeyValuePairs
            if (match) {
                g_api.getfield(L, 2, "KeyValuePairs");
                if (g_api.type(L, -1) == LUA_TTABLE) {
                    g_api.pushnil(L);
                    while (g_api.next(L, -2) != 0) {
                        g_api.pushvalue(L, -2);
                        g_api.rawget(L, -5);
                        if (!rawequal_nan_aware(L, -1, -2)) {
                            match = false;
                            pop(L, 3);
                            break;
                        }
                        pop(L, 2);
                    }
                }
                pop(L, 1);
            }
        } else if (kind == "function") {
            const auto* fn_cl = reinterpret_cast<const uint8_t*>(obj);
            const bool is_c = (fn_cl[rbx_struct::cl_isC] != 0);

            bool ignore_exec = true;
            if (has_opts) {
                g_api.getfield(L, 2, "IgnoreExecutor");
                if (g_api.type(L, -1) == LUA_TBOOLEAN) {
                    ignore_exec = (g_api.toboolean(L, -1) != 0);
                }
                pop(L, 1);
            }
            if (ignore_exec && is_executor_closure_at(L, -1)) {
                match = false;
            }

            if (has_opts && match) {
                g_api.getfield(L, 2, "Name");
                if (g_api.type(L, -1) == LUA_TSTRING) {
                    const std::string want_name = to_std_string(L, -1);
                    const uint8_t* dbg_ts = nullptr;
                    if (!is_c) {
                        const auto* proto = *reinterpret_cast<const uint8_t* const*>(fn_cl + rbx_struct::cl_l_p);
                        dbg_ts = proto ? *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_debugname) : nullptr;
                    } else {
                        dbg_ts = *reinterpret_cast<const uint8_t* const*>(fn_cl + rbx_struct::cl_c_debugname);
                    }
                    std::string fn_name;
                    if (is_valid_userspace_ptr(dbg_ts)) {
                        const uint32_t dlen = *reinterpret_cast<const uint32_t*>(dbg_ts + rbx_struct::tstr_len);
                        if (dlen < 4096) {
                            fn_name.assign(reinterpret_cast<const char*>(dbg_ts + rbx_struct::tstr_data), dlen);
                        }
                    }
                    if (fn_name != want_name) match = false;
                }
                pop(L, 1);
            }

            if (has_opts && match) {
                g_api.getfield(L, 2, "Environment");
                if (g_api.type(L, -1) == LUA_TTABLE) {
                    const void* want_env = g_api.topointer(L, -1);
                    const void* fn_env = *reinterpret_cast<void* const*>(fn_cl + rbx_struct::cl_env);
                    if (fn_env != want_env) match = false;
                }
                pop(L, 1);
            }

            if (has_opts && match) {
                g_api.getfield(L, 2, "Hash");
                if (g_api.type(L, -1) == LUA_TSTRING) {
                    if (is_c) {
                        match = false;
                    } else {
                        const std::string want_hash = to_std_string(L, -1);
                        const auto* proto = *reinterpret_cast<const uint8_t* const*>(fn_cl + rbx_struct::cl_l_p);
                        if (!proto) {
                            match = false;
                        } else {
                            CC_SHA512_CTX ctx;
                            CC_SHA384_Init(&ctx);
                            sha384_update_proto(&ctx, proto);
                            uint8_t digest[CC_SHA384_DIGEST_LENGTH]{};
                            CC_SHA384_Final(digest, &ctx);
                            if (to_hex(digest, CC_SHA384_DIGEST_LENGTH) != want_hash) {
                                match = false;
                            }
                        }
                    }
                }
                pop(L, 1);
            }

            if (has_opts && match) {
                g_api.getfield(L, 2, "Constants");
                if (g_api.type(L, -1) == LUA_TTABLE) {
                    if (is_c) {
                        match = false;
                    } else {
                        const auto* proto = *reinterpret_cast<const uint8_t* const*>(fn_cl + rbx_struct::cl_l_p);
                        const int32_t sizek = proto ? *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizek) : 0;
                        const uint8_t* k = proto ? *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_k) : nullptr;
                        g_api.pushnil(L);
                        while (g_api.next(L, -2) != 0) {
                            bool found_k = false;
                            if (k && sizek > 0) {
                                for (int32_t i = 0; i < sizek; ++i) {
                                    push_raw_tvalue(L, k + static_cast<size_t>(i) * rbx_struct::tvalue_size);
                                    if (rawequal_nan_aware(L, -1, -2)) {
                                        found_k = true;
                                        pop(L, 1);
                                        break;
                                    }
                                    pop(L, 1);
                                }
                            }
                            pop(L, 1);
                            if (!found_k) {
                                match = false;
                                pop(L, 1);
                                break;
                            }
                        }
                    }
                }
                pop(L, 1);
            }
            if (has_opts && match) {
                g_api.getfield(L, 2, "Upvalues");
                if (g_api.type(L, -1) == LUA_TTABLE) {
                    g_api.pushnil(L);
                    while (g_api.next(L, -2) != 0) {
                        bool found_u = false;
                        for (int u = 1; ; ++u) {
                            if (!g_api.getupvalue(L, -4, u)) break;
                            if (rawequal_nan_aware(L, -1, -2)) {
                                found_u = true;
                                pop(L, 1);
                                break;
                            }
                            pop(L, 1);
                        }
                        pop(L, 1);
                        if (!found_u) {
                            match = false;
                            pop(L, 1);
                            break;
                        }
                    }
                }
                pop(L, 1);
            }
        }

        if (match) {
            if (return_one) {
                return 1;
            }
            g_api.rawseti(L, -2, out_idx++);
        } else {
            pop(L, 1);
        }
    }

    if (return_one) {
        g_api.pushnil(L);
    }
    return 1;
}

int l_getinstances(lua_State* L) {
    set_last_api_breadcrumb("getinstances");
    // Use game's metatable as the canonical Instance metatable
    const void* inst_mt = nullptr;
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.getfield(L, -1, "game");
        if (g_api.type(L, -1) == LUA_TUSERDATA && g_api.getmetatable(L, -1)) {
            inst_mt = g_api.topointer(L, -1);
            pop(L, 1);
        }
        pop(L, 1);
    }
    pop(L, 1);

    g_api.createtable(L, 0, 0);
    if (!inst_mt) return 1;

    GcPauseGuard gc_guard(L);
    std::vector<std::pair<void*, uint8_t>> objs;
    collect_gc_objects(L, (1u << LUA_TUSERDATA), objs);
    std::unordered_set<void*> seen;
    seen.reserve(1024);
    int idx = 1;
    for (const auto& [obj, tt] : objs) {
        push_gc_object(L, obj, tt);
        bool is_inst = false;
        void* raw_inst = nullptr;
        if (g_api.getmetatable(L, -1)) {
            if (g_api.topointer(L, -1) == inst_mt) {
                void* ud = g_api.touserdata(L, -2);
                if (ud) {
                    raw_inst = *reinterpret_cast<void* const*>(ud);
                    if (raw_inst && seen.insert(raw_inst).second) {
                        is_inst = true;
                    }
                }
            }
            pop(L, 1);
        }
        if (is_inst) {
            g_api.rawseti(L, -2, idx++);
        } else {
            pop(L, 1);
        }
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------

bool is_userdata_type(lua_State* L, int idx, const char* expected);

int l_cloneref(lua_State* L) {
    set_last_api_breadcrumb("cloneref");
    if (g_api.type(L, 1) != LUA_TUSERDATA) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    void* udata = g_api.touserdata(L, 1);
    if (!udata) {
        g_api.pushvalue(L, 1);
        return 1;
    }
    const bool is_inst = is_userdata_type(L, 1, "Instance");
    const uint8_t* udata_hdr = reinterpret_cast<const uint8_t*>(udata) - 0x10;
    const uint8_t tag = udata_hdr[3];
    const uint32_t len = *reinterpret_cast<const uint32_t*>(udata_hdr + 4);
    const size_t copy_len = (len >= 8 && len <= 256) ? len : 16;

    void* clone = g_api.newuserdatatagged(L, copy_len, tag);
    std::memcpy(clone, udata, copy_len);
    if (is_inst && copy_len == 16) {
        void* ctrl = *reinterpret_cast<void* const*>(reinterpret_cast<const uint8_t*>(udata) + 8);
        if (is_valid_userspace_ptr(ctrl)) {
            __atomic_fetch_add(reinterpret_cast<long*>(reinterpret_cast<uintptr_t>(ctrl) + 8), 1, __ATOMIC_RELAXED);
        }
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

bool push_instance_cache_table(lua_State* L) {
    if (!g_api.base) return false;
    push_lightuserdata(L, reinterpret_cast<void*>(
        g_api.base + rbx::offsets::instance_cache::registry_key));
    g_api.rawget(L, LUA_REGISTRYINDEX);
    if (g_api.type(L, -1) == LUA_TTABLE) return true;
    pop(L, 1);
    return false;
}

void* instance_raw_ptr_at(lua_State* L, int idx) {
    if (!is_userdata_type(L, idx, "Instance")) return nullptr;
    void* ud = g_api.touserdata(L, idx);
    if (!is_valid_userspace_ptr(ud)) return nullptr;
    void* inst = *reinterpret_cast<void* const*>(ud);
    return is_valid_userspace_ptr(inst) ? inst : nullptr;
}

int l_cache_invalidate(lua_State* L) {
    set_last_api_breadcrumb("cache.invalidate");
    void* inst = instance_raw_ptr_at(L, 1);
    if (!inst) return 0;
    if (push_instance_cache_table(L)) {
        push_lightuserdata(L, inst);
        g_api.pushnil(L);
        g_api.rawset(L, -3);
        pop(L, 1);
    }
    return 0;
}

int l_cache_iscached(lua_State* L) {
    set_last_api_breadcrumb("cache.iscached");
    void* inst = instance_raw_ptr_at(L, 1);
    bool cached = false;
    if (inst && push_instance_cache_table(L)) {
        push_lightuserdata(L, inst);
        g_api.rawget(L, -2);
        cached = (g_api.type(L, -1) != LUA_TNIL && g_api.rawequal(L, 1, -1) != 0);
        pop(L, 2);
    }
    g_api.pushboolean(L, cached ? 1 : 0);
    return 1;
}

int l_cache_replace(lua_State* L) {
    set_last_api_breadcrumb("cache.replace");
    void* inst = instance_raw_ptr_at(L, 1);
    if (!inst || g_api.gettop(L) < 2) return 0;
    if (push_instance_cache_table(L)) {
        push_lightuserdata(L, inst);
        g_api.pushvalue(L, 2);
        g_api.rawset(L, -3);
        pop(L, 1);
    }
    return 0;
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

const std::string& get_hwid_string() {
    static std::string cached;
    static std::once_flag once;
    std::call_once(once, []() {
        @autoreleasepool {
            NSUserDefaults* ud = [NSUserDefaults standardUserDefaults];
            NSString* saved = [ud stringForKey:@"AlterrorDeviceHWID"];
            if (!saved || saved.length < 8) {
                NSUUID* vid = [UIDevice currentDevice].identifierForVendor;
                saved = vid ? vid.UUIDString : [NSUUID UUID].UUIDString;
                [ud setObject:saved forKey:@"AlterrorDeviceHWID"];
                [ud synchronize];
            }
            cached = saved ? [saved UTF8String] : "Alterror-iOS-1.0";
        }
    });
    return cached;
}

NSURL* normalize_http_url(NSString* ns_url) {
    if (!ns_url) return nil;
    NSURLComponents* comps = [NSURLComponents componentsWithString:ns_url];
    if (comps && comps.host &&
        [[comps.host lowercaseString] isEqualToString:@"setup.roblox.com"]) {
        // iOS HSTS upgrades http://setup.roblox.com to HTTPS, where S3 serves *.s3.amazonaws.com;
        // setup.rbxcdn.com is Roblox's official CDN mirror for the same bucket with a valid TLS cert.
        comps.scheme = @"https";
        comps.host = @"setup.rbxcdn.com";
        if (comps.URL) return comps.URL;
    }
    return [NSURL URLWithString:ns_url];
}

NSMutableURLRequest* build_http_request(const std::string& url_str,
                                          const std::string& method,
                                          const std::vector<std::pair<std::string, std::string>>& req_headers,
                                          const std::string& req_body,
                                          std::string& err_out) {
    NSString* ns_url = [NSString stringWithUTF8String:url_str.c_str()];
    NSURL* url = normalize_http_url(ns_url);
    if (!url) {
        err_out = "Invalid URL";
        return nil;
    }

    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:60.0];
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
    const std::string& hwid = get_hwid_string();
    NSString* ns_hwid = [NSString stringWithUTF8String:hwid.c_str()];
    if (ns_hwid) {
        [req setValue:ns_hwid forHTTPHeaderField:@"Alterror-Fingerprint"];
    }

    if (!req_body.empty()) {
        req.HTTPBody = [NSData dataWithBytes:req_body.data() length:req_body.size()];
    }
    return req;
}

void parse_http_response(NSData* resp_data, NSURLResponse* resp_obj, NSError* resp_err, HttpResult& res) {
    if (resp_err) {
        res.error = resp_err.localizedDescription ? [resp_err.localizedDescription UTF8String] : "HTTP error";
        return;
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

void push_http_result_table(lua_State* L, const HttpResult& res) {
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
}

void log_http_failure(const char* kind, const std::string& url, const HttpResult& res) {
    if (!res.ok || !res.error.empty()) {
        char buf[512];
        const int n = std::snprintf(buf, sizeof(buf), "[Alterror] %s failed (%s): status=%d err=%s",
                                    kind, url.c_str(), res.status_code,
                                    res.error.empty() ? res.status_msg.c_str() : res.error.c_str());
        if (n > 0) {
            record_live_log(buf, static_cast<size_t>(std::min<int>(n, sizeof(buf) - 1)));
        }
        if (g_api.stdout_printf) {
            g_api.stdout_printf(3, "[Alterror] %s failed (%s): status=%d err=%s",
                                kind, url.c_str(), res.status_code,
                                res.error.empty() ? res.status_msg.c_str() : res.error.c_str());
        }
    }
}

HttpResult perform_http(const std::string& url_str,
                        const std::string& method,
                        const std::vector<std::pair<std::string, std::string>>& req_headers,
                        const std::string& req_body) {
    HttpResult res;
    @autoreleasepool {
        NSMutableURLRequest* req = build_http_request(url_str, method, req_headers, req_body, res.error);
        if (!req) return res;

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block HttpResult async_res;

        NSURLSessionDataTask* task = [[NSURLSession sharedSession]
            dataTaskWithRequest:req
              completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
                  @autoreleasepool {
                      parse_http_response(data, response, error, async_res);
                  }
                  dispatch_semaphore_signal(sem);
              }];
        [task resume];
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 60LL * NSEC_PER_SEC)) != 0) {
            [task cancel];
            res.error = "HTTP request timed out";
            return res;
        }
        res = std::move(async_res);
    }
    return res;
}

struct AsyncHttpState {
    dispatch_semaphore_t sem = nullptr;
    NSURLSessionDataTask* task = nil;
    std::atomic<bool> done{false};
    std::string url;
    std::string method;
    HttpResult res;
    std::chrono::steady_clock::time_point created_at;
};

std::mutex g_async_http_mtx;
std::unordered_map<uint64_t, std::shared_ptr<AsyncHttpState>> g_async_http_tasks;
uint64_t g_next_http_id = 1;

uint64_t start_http_async(const std::string& url_str,
                          const std::string& method,
                          const std::vector<std::pair<std::string, std::string>>& req_headers,
                          const std::string& req_body) {
    auto st = std::make_shared<AsyncHttpState>();
    st->url = url_str;
    st->method = method;
    st->created_at = std::chrono::steady_clock::now();
    st->sem = dispatch_semaphore_create(0);

    @autoreleasepool {
        NSMutableURLRequest* req = build_http_request(url_str, method, req_headers, req_body, st->res.error);
        if (!req) {
            st->done.store(true, std::memory_order_release);
            dispatch_semaphore_signal(st->sem);
        } else {
            st->task = [[NSURLSession sharedSession]
                dataTaskWithRequest:req
                  completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
                      @autoreleasepool {
                          parse_http_response(data, response, error, st->res);
                      }
                      st->done.store(true, std::memory_order_release);
                      dispatch_semaphore_signal(st->sem);
                  }];
            [st->task resume];
        }
    }

    std::lock_guard<std::mutex> lk(g_async_http_mtx);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = g_async_http_tasks.begin(); it != g_async_http_tasks.end();) {
        if (now - it->second->created_at > std::chrono::seconds(90)) {
            it = g_async_http_tasks.erase(it);
        } else {
            ++it;
        }
    }
    const uint64_t id = g_next_http_id++;
    g_async_http_tasks.emplace(id, std::move(st));
    return id;
}

void parse_headers_arg(lua_State* L, int idx, std::vector<std::pair<std::string, std::string>>& headers) {
    if (g_api.type(L, idx) != LUA_TTABLE) return;
    g_api.pushnil(L);
    while (g_api.next(L, idx) != 0) {
        if (g_api.type(L, -2) == LUA_TSTRING && g_api.type(L, -1) == LUA_TSTRING) {
            headers.emplace_back(to_std_string(L, -2), to_std_string(L, -1));
        }
        pop(L, 1);
    }
}

// __alterror_http_start(url, method, headers, body) -> id
int l_http_start(lua_State* L) {
    const std::string url = (g_api.type(L, 1) == LUA_TSTRING) ? to_std_string(L, 1) : "";
    const std::string method = (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TSTRING)
                                   ? to_std_string(L, 2)
                                   : "GET";
    std::vector<std::pair<std::string, std::string>> headers;
    if (g_api.gettop(L) >= 3) {
        parse_headers_arg(L, 3, headers);
    }
    const std::string body = (g_api.gettop(L) >= 4 && g_api.type(L, 4) == LUA_TSTRING)
                                 ? to_std_string(L, 4)
                                 : "";
    const uint64_t id = start_http_async(url, method, headers, body);
    g_api.pushnumber(L, static_cast<double>(id));
    return 1;
}

// __alterror_http_poll(id, want_table) -> (done, body_or_table)
int l_http_poll(lua_State* L) {
    const uint64_t id = static_cast<uint64_t>(g_api.tonumberx(L, 1, nullptr));
    const bool want_table = (g_api.gettop(L) >= 2 && g_api.toboolean(L, 2) != 0);
    std::shared_ptr<AsyncHttpState> st;
    {
        std::lock_guard<std::mutex> lk(g_async_http_mtx);
        auto it = g_async_http_tasks.find(id);
        if (it == g_async_http_tasks.end()) {
            g_api.pushboolean(L, 1);
            if (want_table) {
                HttpResult empty;
                empty.error = "Invalid HTTP request handle";
                push_http_result_table(L, empty);
            } else {
                g_api.pushstring(L, "");
            }
            return 2;
        }
        if (!it->second->done.load(std::memory_order_acquire)) {
            g_api.pushboolean(L, 0);
            return 1;
        }
        st = std::move(it->second);
        g_async_http_tasks.erase(it);
    }

    if (!want_table) {
        log_http_failure(st->method == "POST" ? "HttpPost" : "HttpGet", st->url, st->res);
        g_api.pushboolean(L, 1);
        push_std_string(L, st->res.body);
    } else {
        g_api.pushboolean(L, 1);
        push_http_result_table(L, st->res);
    }
    return 2;
}

// __alterror_http_wait(id, want_table) -> body_or_table
int l_http_wait(lua_State* L) {
    const uint64_t id = static_cast<uint64_t>(g_api.tonumberx(L, 1, nullptr));
    const bool want_table = (g_api.gettop(L) >= 2 && g_api.toboolean(L, 2) != 0);
    std::shared_ptr<AsyncHttpState> st;
    {
        std::lock_guard<std::mutex> lk(g_async_http_mtx);
        auto it = g_async_http_tasks.find(id);
        if (it != g_async_http_tasks.end()) {
            st = it->second;
            g_async_http_tasks.erase(it);
        }
    }
    if (!st) {
        if (want_table) {
            HttpResult empty;
            empty.error = "Invalid HTTP request handle";
            push_http_result_table(L, empty);
        } else {
            g_api.pushstring(L, "");
        }
        return 1;
    }
    if (!st->done.load(std::memory_order_acquire)) {
        if (dispatch_semaphore_wait(st->sem, dispatch_time(DISPATCH_TIME_NOW, 60LL * NSEC_PER_SEC)) != 0) {
            if (st->task) [st->task cancel];
            st->res.error = "HTTP request timed out";
        }
    }
    if (!want_table) {
        log_http_failure(st->method == "POST" ? "HttpPost" : "HttpGet", st->url, st->res);
        push_std_string(L, st->res.body);
    } else {
        push_http_result_table(L, st->res);
    }
    return 1;
}

int l_httpget(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TSTRING) {
        g_api.pushstring(L, "");
        return 1;
    }
    const std::string url = to_std_string(L, 1);
    const HttpResult res = perform_http(url, "GET", {}, {});
    log_http_failure("HttpGet", url, res);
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
    log_http_failure("HttpPost", url, res);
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
    parse_headers_arg(L, g_api.gettop(L), headers);
    pop(L, 1);

    const HttpResult res = perform_http(url, method, headers, body);
    push_http_result_table(L, res);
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
    bool found = false;
    {
        std::string err_msg;
        @autoreleasepool {
            const std::string rel = to_std_string(L, 1);
            NSString* p = resolve_workspace_path(rel);
            NSData* d = p ? [NSData dataWithContentsOfFile:p] : nil;
            if (d) {
                g_api.pushlstring(L, static_cast<const char*>(d.bytes), d.length);
                found = true;
            } else {
                err_msg = "file does not exist: " + rel;
            }
        }
        if (!found && g_api.error) {
            g_api.pushlstring(L, err_msg.data(), err_msg.size());
        }
    }
    if (found) return 1;
    if (g_api.error) {
        g_api.error(L);
    }
    g_api.pushnil(L);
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
    const std::string raw_path = to_std_string(L, 1);
    if (is_dangerous_write_extension(raw_path)) {
        if (g_api.error) {
            g_api.pushstring(L, "disallowed file extension");
            g_api.error(L);
        }
        return 0;
    }
    @autoreleasepool {
        NSString* p = resolve_workspace_path(raw_path);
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
    const std::string raw_path = to_std_string(L, 1);
    if (is_dangerous_write_extension(raw_path)) {
        if (g_api.error) {
            g_api.pushstring(L, "disallowed file extension");
            g_api.error(L);
        }
        return 0;
    }
    @autoreleasepool {
        NSString* p = resolve_workspace_path(raw_path);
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
        while (!rel.empty() && (rel.back() == '/' || rel.back() == '\\')) {
            rel.pop_back();
        }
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

int l_getcustomasset(lua_State* L) {
    @autoreleasepool {
        std::string rel = to_std_string(L, 1);
        while (!rel.empty() && (rel.front() == '/' || rel.front() == '\\')) {
            rel.erase(rel.begin());
        }
        NSString* p = resolve_workspace_path(rel);
        if (!p || ![[NSFileManager defaultManager] fileExistsAtPath:p]) {
            g_api.pushstring(L, "");
            return 1;
        }
        std::string asset = "rbxasset://" + rel;
        push_std_string(L, asset);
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
    g_api.settop(L, 1);
    if (l_loadfile(L) == 2) {
        return 2;
    }
    g_api.remove(L, 1);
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

inline uint64_t rotl64(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64u - n));
}

void keccak_f1600(uint64_t st[25]) noexcept {
    static constexpr uint64_t kRc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static constexpr unsigned kRot[25] = {
         0,  1, 62, 28, 27,
        36, 44,  6, 55, 20,
         3, 10, 43, 25, 39,
        41, 45, 15, 21,  8,
        18,  2, 61, 56, 14,
    };
    static constexpr unsigned kPi[25] = {
        0, 10, 20,  5, 15,
        16,  1, 11, 21,  6,
        7, 17,  2, 12, 22,
        23,  8, 18,  3, 13,
        14, 24,  9, 19,  4,
    };
    for (int r = 0; r < 24; ++r) {
        uint64_t bc[5]{};
        for (int i = 0; i < 5; ++i) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            const uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[i + j] ^= t;
        }
        uint64_t b[25]{};
        for (int i = 0; i < 25; ++i) b[kPi[i]] = rotl64(st[i], kRot[i]);
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) {
                st[j + i] = b[j + i] ^ ((~b[j + (i + 1) % 5]) & b[j + (i + 2) % 5]);
            }
        }
        st[0] ^= kRc[r];
    }
}

void compute_sha3(const uint8_t* data, size_t len, size_t out_bits, uint8_t* out) noexcept {
    const size_t out_bytes = out_bits / 8;
    const size_t rate = (1600 - 2 * out_bits) / 8;
    uint64_t st[25]{};
    uint8_t block[200]{};
    std::memset(st, 0, sizeof(st));
    size_t pos = 0;
    while (pos + rate <= len) {
        for (size_t i = 0; i < rate; ++i) {
            reinterpret_cast<uint8_t*>(st)[i] ^= data[pos + i];
        }
        keccak_f1600(st);
        pos += rate;
    }
    std::memset(block, 0, rate);
    const size_t rem = len - pos;
    if (rem > 0) std::memcpy(block, data + pos, rem);
    block[rem] ^= 0x06;
    block[rate - 1] ^= 0x80;
    for (size_t i = 0; i < rate; ++i) {
        reinterpret_cast<uint8_t*>(st)[i] ^= block[i];
    }
    keccak_f1600(st);
    std::memcpy(out, st, out_bytes);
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
    } else if (algo == "sha3-224" || algo == "sha3_224") {
        compute_sha3(reinterpret_cast<const uint8_t*>(data.data()), data.size(), 224, digest);
        out_len = 28;
    } else if (algo == "sha3-256" || algo == "sha3_256") {
        compute_sha3(reinterpret_cast<const uint8_t*>(data.data()), data.size(), 256, digest);
        out_len = 32;
    } else if (algo == "sha3-384" || algo == "sha3_384") {
        compute_sha3(reinterpret_cast<const uint8_t*>(data.data()), data.size(), 384, digest);
        out_len = 48;
    } else if (algo == "sha3-512" || algo == "sha3_512") {
        compute_sha3(reinterpret_cast<const uint8_t*>(data.data()), data.size(), 512, digest);
        out_len = 64;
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

int l_crypt_random(lua_State* L) {
    int len = g_api.tointegerx(L, 1, nullptr);
    if (len < 0) len = 0;
    if (len > 65536) len = 65536;
    std::string buf(static_cast<size_t>(len), '\0');
    if (len > 0) {
        arc4random_buf(buf.data(), buf.size());
    }
    push_std_string(L, buf);
    return 1;
}

int l_crypt_hmac(lua_State* L) {
    @autoreleasepool {
        const std::string key = to_std_string(L, 1);
        const std::string data = to_std_string(L, 2);
        std::string algo = (g_api.gettop(L) >= 3 && g_api.type(L, 3) == LUA_TSTRING)
                               ? to_std_string(L, 3)
                               : "sha256";
        std::transform(algo.begin(), algo.end(), algo.begin(), ::tolower);

        CCHmacAlgorithm cc_algo = kCCHmacAlgSHA256;
        size_t digest_len = CC_SHA256_DIGEST_LENGTH;
        if (algo == "md5") {
            cc_algo = kCCHmacAlgMD5;
            digest_len = CC_MD5_DIGEST_LENGTH;
        } else if (algo == "sha1") {
            cc_algo = kCCHmacAlgSHA1;
            digest_len = CC_SHA1_DIGEST_LENGTH;
        } else if (algo == "sha384") {
            cc_algo = kCCHmacAlgSHA384;
            digest_len = CC_SHA384_DIGEST_LENGTH;
        } else if (algo == "sha512") {
            cc_algo = kCCHmacAlgSHA512;
            digest_len = CC_SHA512_DIGEST_LENGTH;
        }

        uint8_t digest[CC_SHA512_DIGEST_LENGTH]{};
        CCHmac(cc_algo, key.data(), key.size(), data.data(), data.size(), digest);
        NSData* d = [NSData dataWithBytes:digest length:digest_len];
        NSString* b64 = [d base64EncodedStringWithOptions:0];
        g_api.pushstring(L, b64 ? [b64 UTF8String] : "");
        return 1;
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
    const size_t n = in.size();
    if (n == 0) {
        g_api.pushstring(L, "");
        return 1;
    }

    const uint8_t* src = reinterpret_cast<const uint8_t*>(in.data());
    std::string out;
    out.reserve(n + n / 255 + 16);

    auto write_len = [&](size_t len) {
        while (len >= 255) {
            out.push_back(static_cast<char>(255));
            len -= 255;
        }
        out.push_back(static_cast<char>(len));
    };

    static constexpr size_t kHashLog = 12;
    static constexpr size_t kHashSize = 1u << kHashLog;
    std::vector<int32_t> table(kHashSize, -1);

    auto hash4 = [](const uint8_t* p) -> uint32_t {
        uint32_t v = 0;
        std::memcpy(&v, p, 4);
        return (v * 2654435761u) >> (32 - kHashLog);
    };

    size_t anchor = 0;
    size_t pos = 0;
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
            const uint8_t token = static_cast<uint8_t>(
                ((lit_len >= 15 ? 15 : lit_len) << 4) | (ml_code >= 15 ? 15 : ml_code));
            out.push_back(static_cast<char>(token));
            if (lit_len >= 15) write_len(lit_len - 15);
            if (lit_len > 0) out.append(reinterpret_cast<const char*>(src + anchor), lit_len);

            const uint16_t offset = static_cast<uint16_t>(pos - static_cast<size_t>(ref));
            out.push_back(static_cast<char>(offset & 0xff));
            out.push_back(static_cast<char>((offset >> 8) & 0xff));

            if (ml_code >= 15) write_len(ml_code - 15);

            pos += match_len;
            anchor = pos;
            if (pos > 2 && pos < match_limit) {
                table[hash4(src + pos - 2)] = static_cast<int32_t>(pos - 2);
            }
        } else {
            ++pos;
        }
    }

    const size_t last_lit = n - anchor;
    const uint8_t token = static_cast<uint8_t>((last_lit >= 15 ? 15 : last_lit) << 4);
    out.push_back(static_cast<char>(token));
    if (last_lit >= 15) write_len(last_lit - 15);
    if (last_lit > 0) out.append(reinterpret_cast<const char*>(src + anchor), last_lit);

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

int l_messagebox(lua_State* L) {
    const std::string text = to_std_string(L, 1);
    const std::string caption = (g_api.gettop(L) >= 2 && g_api.type(L, 2) != LUA_TNIL)
                                    ? to_std_string(L, 2)
                                    : "Alterror";
    const uint32_t flags = (g_api.gettop(L) >= 3 && g_api.isnumber(L, 3))
                               ? static_cast<uint32_t>(g_api.tonumberx(L, 3, nullptr))
                               : 0u;
    const uint32_t mb_type = flags & 0xFu;
    const int default_code = (mb_type == 2) ? 3 : ((mb_type == 3 || mb_type == 4) ? 6 : (mb_type == 5 ? 4 : 1));

    if ([NSThread isMainThread]) {
        g_api.pushinteger(L, default_code);
        return 1;
    }

    struct MsgBoxSync {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;
        int code = 1;
    };
    auto sync = std::make_shared<MsgBoxSync>();
    sync->code = default_code;

    @autoreleasepool {
        NSString* ns_title = [NSString stringWithUTF8String:caption.c_str()] ?: @"Alterror";
        NSString* ns_msg = [NSString stringWithUTF8String:text.c_str()] ?: @"";
        dispatch_async(dispatch_get_main_queue(), ^{
            auto finish = [sync](int code) {
                {
                    std::lock_guard<std::mutex> lk(sync->mtx);
                    sync->code = code;
                    sync->done = true;
                }
                sync->cv.notify_one();
            };

            UIViewController* root = nil;
            for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
                if (![scene isKindOfClass:[UIWindowScene class]]) continue;
                UIWindowScene* ws = (UIWindowScene*)scene;
                for (UIWindow* w in ws.windows) {
                    if (w.isKeyWindow && w.rootViewController) {
                        root = w.rootViewController;
                        break;
                    }
                }
                if (!root && ws.windows.count > 0) {
                    root = ws.windows.firstObject.rootViewController;
                }
                if (root) break;
            }
            while (root.presentedViewController && !root.presentedViewController.isBeingDismissed) {
                root = root.presentedViewController;
            }
            if (!root) {
                finish(default_code);
                return;
            }

            UIAlertController* alert =
                [UIAlertController alertControllerWithTitle:ns_title
                                                  message:ns_msg
                                           preferredStyle:UIAlertControllerStyleAlert];
            auto add_btn = ^(NSString* title, UIAlertActionStyle style, int code) {
                [alert addAction:[UIAlertAction actionWithTitle:title
                                                          style:style
                                                        handler:^(UIAlertAction*) {
                                                            finish(code);
                                                        }]];
            };
            switch (mb_type) {
                case 1:
                    add_btn(@"OK", UIAlertActionStyleDefault, 1);
                    add_btn(@"Cancel", UIAlertActionStyleCancel, 2);
                    break;
                case 2:
                    add_btn(@"Abort", UIAlertActionStyleDestructive, 3);
                    add_btn(@"Retry", UIAlertActionStyleDefault, 4);
                    add_btn(@"Ignore", UIAlertActionStyleCancel, 5);
                    break;
                case 3:
                    add_btn(@"Yes", UIAlertActionStyleDefault, 6);
                    add_btn(@"No", UIAlertActionStyleDefault, 7);
                    add_btn(@"Cancel", UIAlertActionStyleCancel, 2);
                    break;
                case 4:
                    add_btn(@"Yes", UIAlertActionStyleDefault, 6);
                    add_btn(@"No", UIAlertActionStyleCancel, 7);
                    break;
                case 5:
                    add_btn(@"Retry", UIAlertActionStyleDefault, 4);
                    add_btn(@"Cancel", UIAlertActionStyleCancel, 2);
                    break;
                case 6:
                    add_btn(@"Cancel", UIAlertActionStyleCancel, 2);
                    add_btn(@"Try Again", UIAlertActionStyleDefault, 10);
                    add_btn(@"Continue", UIAlertActionStyleDefault, 11);
                    break;
                default:
                    add_btn(@"OK", UIAlertActionStyleDefault, 1);
                    break;
            }
            [root presentViewController:alert animated:YES completion:nil];
        });
    }

    int out_code = default_code;
    {
        std::unique_lock<std::mutex> lk(sync->mtx);
        sync->cv.wait_for(lk, std::chrono::seconds(300), [&] { return sync->done; });
        out_code = sync->code;
    }
    g_api.pushinteger(L, out_code);
    return 1;
}

int l_rconsoleprint(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    record_live_log(s.data(), s.size());
    if (g_api.stdout_printf) g_api.stdout_printf(1, "%s", s.c_str());
    return 0;
}

int l_rconsolewarn(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    record_live_log(s.data(), s.size());
    if (g_api.stdout_printf) g_api.stdout_printf(2, "%s", s.c_str());
    return 0;
}

int l_rconsoleerr(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    record_live_log(s.data(), s.size());
    if (g_api.stdout_printf) g_api.stdout_printf(3, "%s", s.c_str());
    return 0;
}

int l_log_line(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    if (!s.empty()) {
        record_live_log(s.data(), s.size());
    }
    return 0;
}

int l_isrbxactive(lua_State* L) {
    __block BOOL active = YES;
    @autoreleasepool {
        if ([NSThread isMainThread]) {
            active = ([UIApplication sharedApplication].applicationState == UIApplicationStateActive);
        }
    }
    g_api.pushboolean(L, active ? 1 : 0);
    return 1;
}

// ---------------------------------------------------------------------------
// Extended Core & Extra Executor Functions
// ---------------------------------------------------------------------------

void sha384_update_proto(CC_SHA512_CTX* ctx, const uint8_t* proto) {
    if (!proto) return;
    const uint8_t hdr[4] = {
        proto[rbx_struct::proto_nups],
        proto[rbx_struct::proto_numparams],
        proto[rbx_struct::proto_is_vararg],
        proto[rbx_struct::proto_maxstacksize],
    };
    CC_SHA384_Update(ctx, hdr, sizeof(hdr));

    const int32_t sizecode = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizecode);
    const uint32_t* code = *reinterpret_cast<const uint32_t* const*>(proto + rbx_struct::proto_code);
    CC_SHA384_Update(ctx, &sizecode, sizeof(sizecode));
    if (code && sizecode > 0 && sizecode < 1000000) {
        CC_SHA384_Update(ctx, code, static_cast<CC_LONG>(sizecode) * sizeof(uint32_t));
    }

    const int32_t sizek = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizek);
    const uint8_t* k = *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_k);
    CC_SHA384_Update(ctx, &sizek, sizeof(sizek));
    if (k && sizek > 0 && sizek < 1000000) {
        for (int32_t i = 0; i < sizek; ++i) {
            const uint8_t* tv = k + static_cast<size_t>(i) * rbx_struct::tvalue_size;
            const int32_t tt = *reinterpret_cast<const int32_t*>(tv + rbx_struct::tvalue_tt_off);
            CC_SHA384_Update(ctx, &tt, sizeof(tt));
            if (tt == LUA_TBOOLEAN) {
                const uint8_t b = (*reinterpret_cast<const int32_t*>(tv) != 0) ? 1 : 0;
                CC_SHA384_Update(ctx, &b, 1);
            } else if (tt == LUA_TNUMBER) {
                CC_SHA384_Update(ctx, tv, sizeof(double));
            } else if (tt == LUA_TVECTOR) {
                CC_SHA384_Update(ctx, tv, sizeof(float) * 3);
            } else if (tt == LUA_TSTRING) {
                const uint8_t* ts = *reinterpret_cast<const uint8_t* const*>(tv);
                if (ts) {
                    const uint32_t len = *reinterpret_cast<const uint32_t*>(ts + rbx_struct::tstr_len);
                    CC_SHA384_Update(ctx, &len, sizeof(len));
                    if (len > 0 && len < 10000000) {
                        CC_SHA384_Update(ctx, ts + rbx_struct::tstr_data, static_cast<CC_LONG>(len));
                    }
                }
            }
        }
    }

    const int32_t sizep = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizep);
    const uint8_t* const* children = *reinterpret_cast<const uint8_t* const* const*>(proto + rbx_struct::proto_p);
    CC_SHA384_Update(ctx, &sizep, sizeof(sizep));
    if (children && sizep > 0 && sizep < 65536) {
        for (int32_t i = 0; i < sizep; ++i) {
            sha384_update_proto(ctx, children[i]);
        }
    }
}

int l_getfunctionhash(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "expected Lua closure for getfunctionhash");
            g_api.error(L);
        }
        g_api.pushnil(L);
        return 1;
    }
    const auto* cl = unwrap_inactive_proto_closure(L, 1);
    const auto* proto = cl ? *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    if (!proto) {
        g_api.pushnil(L);
        return 1;
    }
    CC_SHA512_CTX ctx;
    CC_SHA384_Init(&ctx);
    sha384_update_proto(&ctx, proto);
    uint8_t digest[CC_SHA384_DIGEST_LENGTH]{};
    CC_SHA384_Final(digest, &ctx);
    push_std_string(L, to_hex(digest, CC_SHA384_DIGEST_LENGTH));
    return 1;
}

int l_debug_setname(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1) || !g_api.newlstr) {
        return 0;
    }
    const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1));
    auto* proto = cl ? *reinterpret_cast<uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    if (!proto) return 0;
    if (g_api.type(L, 2) == LUA_TNIL) {
        *reinterpret_cast<void**>(proto + rbx_struct::proto_debugname) = nullptr;
        return 0;
    }
    if (g_api.type(L, 2) != LUA_TSTRING) return 0;
    const std::string name = to_std_string(L, 2);
    void* ts = g_api.newlstr(L, name.data(), name.size());
    *reinterpret_cast<void**>(proto + rbx_struct::proto_debugname) = ts;
    gc_barrier(L, proto, ts);
    return 0;
}

int l_debug_setinfo(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TFUNCTION || g_api.iscfunction(L, 1) || g_api.type(L, 2) != LUA_TTABLE) {
        return 0;
    }
    const auto* cl = reinterpret_cast<const uint8_t*>(g_api.topointer(L, 1));
    auto* proto = cl ? *reinterpret_cast<uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
    if (!proto) return 0;

    g_api.getfield(L, 2, "name");
    if (g_api.type(L, -1) == LUA_TSTRING && g_api.newlstr) {
        const std::string s = to_std_string(L, -1);
        void* ts = g_api.newlstr(L, s.data(), s.size());
        *reinterpret_cast<void**>(proto + rbx_struct::proto_debugname) = ts;
        gc_barrier(L, proto, ts);
    }
    pop(L, 1);

    g_api.getfield(L, 2, "currentline");
    if (g_api.type(L, -1) == LUA_TNUMBER) {
        *reinterpret_cast<int32_t*>(proto + rbx_struct::proto_linedefined) =
            g_api.tointegerx(L, -1, nullptr);
    }
    pop(L, 1);

    g_api.getfield(L, 2, "source");
    if (g_api.type(L, -1) == LUA_TSTRING && g_api.newlstr) {
        const std::string s = to_std_string(L, -1);
        void* ts = g_api.newlstr(L, s.data(), s.size());
        *reinterpret_cast<void**>(proto + rbx_struct::proto_source) = ts;
        gc_barrier(L, proto, ts);
    } else {
        pop(L, 1);
        g_api.getfield(L, 2, "short_src");
        if (g_api.type(L, -1) == LUA_TSTRING && g_api.newlstr) {
            const std::string s = to_std_string(L, -1);
            void* ts = g_api.newlstr(L, s.data(), s.size());
            *reinterpret_cast<void**>(proto + rbx_struct::proto_source) = ts;
            gc_barrier(L, proto, ts);
        }
    }
    pop(L, 1);
    return 0;
}

int l_isourthread(lua_State* L) {
    lua_State* target = L;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == LUA_TTHREAD) {
        const uint8_t* tv = stack_tvalue_at(L, 1);
        target = tv ? *reinterpret_cast<lua_State* const*>(tv) : nullptr;
    } else if (g_api.gettop(L) >= 1) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    g_api.pushboolean(L, thread_in_our_threads(L, target) ? 1 : 0);
    return 1;
}

const char* get_descriptor_rtti_name(const void* obj) noexcept;

bool extract_thread_script(lua_State* L, lua_State* target) {
    if (!target) return false;

    // 1. Authoritative check: Roblox ExtraSpace weak_ptr<BaseScript> (+0x68/+0x70)
    const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(target) + rbx::offsets::extraspace::lua_state_off);
    if (es && is_valid_userspace_ptr(reinterpret_cast<const void*>(es)) && g_api.push_instance) {
        void* s_ptr = *reinterpret_cast<void* const*>(es + rbx::offsets::extraspace::script_ptr);
        void* s_ctrl = *reinterpret_cast<void* const*>(es + rbx::offsets::extraspace::script_ctrl);
        if (s_ptr && s_ctrl && is_valid_userspace_ptr(s_ptr) && is_valid_userspace_ptr(s_ctrl)) {
            const int64_t owners = *reinterpret_cast<const int64_t*>(
                reinterpret_cast<uintptr_t>(s_ctrl) + 0x08);
            if (owners >= 0) {
                const void* cd = *reinterpret_cast<const void* const*>(
                    reinterpret_cast<uintptr_t>(s_ptr) + rbx::offsets::instance::class_desc);
                if (cd && get_descriptor_rtti_name(cd)) {
                    struct SharedPair {
                        void* ptr;
                        void* ctrl;
                    } sp{s_ptr, s_ctrl};
                    g_api.push_instance(L, &sp);
                    if (is_userdata_type(L, -1, "Instance")) {
                        return true;
                    }
                    pop(L, 1);
                }
            }
        }
    }

    // 2. Active Lua frames on target thread for env.script (use target VM to avoid cross-VM intern issues)
    auto try_extract_script_from_table = [&](void* tbl) -> bool {
        if (!tbl || !g_api.push_instance) return false;
        const int t_saved = g_api.gettop(target);
        push_gc_object(target, tbl, LUA_TTABLE);
        g_api.rawgetfield(target, -1, "script");
        bool ok = false;
        if (is_userdata_type(target, -1, "Instance")) {
            void* ud = g_api.touserdata(target, -1);
            if (ud && is_valid_userspace_ptr(ud)) {
                struct SharedPair {
                    void* ptr;
                    void* ctrl;
                };
                const auto* sp = reinterpret_cast<const SharedPair*>(ud);
                if (sp->ptr && is_valid_userspace_ptr(sp->ptr)) {
                    g_api.push_instance(L, sp);
                    if (is_userdata_type(L, -1, "Instance")) {
                        ok = true;
                    } else {
                        pop(L, 1);
                    }
                }
            }
        }
        g_api.settop(target, t_saved);
        return ok;
    };

    const uint8_t* base_ci = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<uintptr_t>(target) + rbx_struct::state_base_ci);
    const uint8_t* ci = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<uintptr_t>(target) + rbx_struct::state_ci);
    if (base_ci && ci && ci >= base_ci) {
        for (const uint8_t* p = ci; p > base_ci; p -= rbx_struct::ci_size) {
            const uint8_t* func_tv = *reinterpret_cast<const uint8_t* const*>(p + rbx_struct::ci_func);
            if (!func_tv) continue;
            if (*reinterpret_cast<const int32_t*>(func_tv + rbx_struct::tvalue_tt_off) != LUA_TFUNCTION) continue;
            const auto* cl = *reinterpret_cast<const uint8_t* const*>(func_tv);
            if (!cl || cl[rbx_struct::cl_isC] != 0) continue;
            void* env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
            if (try_extract_script_from_table(env)) return true;
        }
    }

    // 3. Fallback: check target thread's global table (gt)
    void* gt = *reinterpret_cast<void* const*>(reinterpret_cast<uintptr_t>(target) + rbx_struct::state_gt);
    if (try_extract_script_from_table(gt)) return true;

    return false;
}

int l_getscriptfromthread(lua_State* L) {
    lua_State* target = L;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == LUA_TTHREAD) {
        const uint8_t* tv = stack_tvalue_at(L, 1);
        target = tv ? *reinterpret_cast<lua_State* const*>(tv) : nullptr;
    } else if (g_api.gettop(L) >= 1) {
        g_api.pushnil(L);
        return 1;
    }
    if (!target || thread_in_our_threads(L, target)) {
        g_api.pushnil(L);
        return 1;
    }
    if (extract_thread_script(L, target)) {
        return 1;
    }
    g_api.pushnil(L);
    return 1;
}

int l_getsenv_raw(lua_State* L) {
    void* target_inst = instance_raw_ptr_at(L, 1);
    if (!target_inst) {
        g_api.pushnil(L);
        return 1;
    }

    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
    const void* renv = g_api.topointer(L, -1);
    pop(L, 1);
    const void* genv = g_genv_ptr.load(std::memory_order_acquire);

    GcPauseGuard gc_guard(L);
    std::vector<std::pair<void*, uint8_t>> threads;
    collect_gc_objects(L, (1u << LUA_TTHREAD), threads);

    for (const auto& [obj, tt] : threads) {
        (void)tt;
        auto* T = reinterpret_cast<lua_State*>(obj);
        if (!T || T == L || thread_in_our_threads(L, T)) continue;

        const uintptr_t es = *reinterpret_cast<const uintptr_t*>(
            reinterpret_cast<uintptr_t>(T) + rbx::offsets::extraspace::lua_state_off);
        if (!es || !is_valid_userspace_ptr(reinterpret_cast<const void*>(es))) continue;
        void* s_ptr = *reinterpret_cast<void* const*>(es + rbx::offsets::extraspace::script_ptr);
        if (s_ptr != target_inst) continue;

        void* s_ctrl = *reinterpret_cast<void* const*>(es + rbx::offsets::extraspace::script_ctrl);
        if (s_ctrl && is_valid_userspace_ptr(s_ctrl)) {
            const int64_t owners = *reinterpret_cast<const int64_t*>(
                reinterpret_cast<uintptr_t>(s_ctrl) + 0x08);
            if (owners < 0) continue;
        }

        // Prefer active Lua frame env, falling back to thread's gt (even if script was set to nil)
        const uint8_t* base_ci = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<uintptr_t>(T) + rbx_struct::state_base_ci);
        const uint8_t* ci = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<uintptr_t>(T) + rbx_struct::state_ci);
        if (base_ci && ci && ci >= base_ci) {
            for (const uint8_t* p = ci; p > base_ci; p -= rbx_struct::ci_size) {
                const uint8_t* func_tv = *reinterpret_cast<const uint8_t* const*>(p + rbx_struct::ci_func);
                if (!func_tv) continue;
                if (*reinterpret_cast<const int32_t*>(func_tv + rbx_struct::tvalue_tt_off) != LUA_TFUNCTION) continue;
                const auto* cl = *reinterpret_cast<const uint8_t* const*>(func_tv);
                if (!cl || cl[rbx_struct::cl_isC] != 0) continue;
                void* env = *reinterpret_cast<void* const*>(cl + rbx_struct::cl_env);
                if (env && env != renv && env != genv) {
                    push_gc_object(L, env, LUA_TTABLE);
                    return 1;
                }
            }
        }

        void* gt = *reinterpret_cast<void* const*>(reinterpret_cast<uintptr_t>(T) + rbx_struct::state_gt);
        if (gt && gt != renv && gt != genv) {
            push_gc_object(L, gt, LUA_TTABLE);
            return 1;
        }
    }

    g_api.pushnil(L);
    return 1;
}

int l_getrunningscripts_raw(lua_State* L) {
    g_api.createtable(L, 0, 0);
    std::unordered_set<void*> seen;
    int out_idx = 1;

    auto scan_vm = [&](lua_State* vm_L) {
        if (!vm_L || !is_valid_userspace_ptr(vm_L)) return;
        GcPauseGuard gc_guard(vm_L);
        std::vector<std::pair<void*, uint8_t>> threads;
        collect_gc_objects(vm_L, (1u << LUA_TTHREAD), threads);

        for (const auto& [obj, tt] : threads) {
            (void)tt;
            auto* T = reinterpret_cast<lua_State*>(obj);
            if (!T || T == L || thread_in_our_threads(L, T)) continue;

            const uint8_t* base_ci = *reinterpret_cast<const uint8_t* const*>(
                reinterpret_cast<uintptr_t>(T) + rbx_struct::state_base_ci);
            const uint8_t* ci = *reinterpret_cast<const uint8_t* const*>(
                reinterpret_cast<uintptr_t>(T) + rbx_struct::state_ci);
            if (!base_ci || !ci || ci <= base_ci) continue;

            if (extract_thread_script(L, T)) {
                void* inst = instance_raw_ptr_at(L, -1);
                if (inst && seen.insert(inst).second) {
                    g_api.rawseti(L, -2, out_idx++);
                } else {
                    pop(L, 1);
                }
            }
        }
    };

    scan_vm(L);

    // Also scan Actor VMs in VmCollectionFacet + 0x50
    if (g_api.base) {
        using GetScFn = void* (*)(lua_State*);
        void* sc = resolve<GetScFn>(g_api.base, rbx::offsets::script_context::get_from_state)(L);
        if (sc && is_valid_userspace_ptr(sc)) {
            using FacetFn = void* (*)(void*);
            void* facet = resolve<FacetFn>(g_api.base, rbx::offsets::actor::vm_facet)(sc);
            if (facet && is_valid_userspace_ptr(facet)) {
                const uintptr_t vec_addr = reinterpret_cast<uintptr_t>(facet) +
                                           rbx::offsets::actor::vm_actor_vec;
                const uintptr_t vec_begin = *reinterpret_cast<const uintptr_t*>(vec_addr);
                const uintptr_t vec_end = *reinterpret_cast<const uintptr_t*>(vec_addr + sizeof(uintptr_t));
                if (vec_begin && vec_end >= vec_begin && (vec_begin & 7) == 0 && (vec_end & 7) == 0 &&
                    is_valid_userspace_ptr(reinterpret_cast<const void*>(vec_begin))) {
                    const size_t n = (vec_end - vec_begin) / sizeof(uintptr_t);
                    if (n <= 4096) {
                        const auto* gs_arr = reinterpret_cast<const uintptr_t*>(vec_begin);
                        const uintptr_t main_g = *reinterpret_cast<const uintptr_t*>(
                            reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);
                        for (size_t i = 0; i < n; ++i) {
                            const uintptr_t gs = gs_arr[i];
                            if (!is_valid_userspace_ptr(reinterpret_cast<const void*>(gs))) continue;
                            const uintptr_t actor_L_addr = rbx::offsets::deobfuscate_lua_state(gs);
                            if (!is_valid_userspace_ptr(reinterpret_cast<const void*>(actor_L_addr))) continue;
                            auto* actor_L = reinterpret_cast<lua_State*>(actor_L_addr);
                            const uintptr_t actor_g = *reinterpret_cast<const uintptr_t*>(
                                actor_L_addr + rbx_struct::state_global);
                            if (actor_g == main_g) continue;
                            scan_vm(actor_L);
                        }
                    }
                }
            }
        }
    }
    return 1;
}

std::string safe_descriptor_name(const void* desc);

int l_is_module_loaded_raw(lua_State* L) {
    if (!is_userdata_type(L, 1, "Instance")) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* inst = instance_raw_ptr_at(L, 1);
    if (!inst || !is_valid_userspace_ptr(inst)) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const uintptr_t base = reinterpret_cast<uintptr_t>(inst);
    uintptr_t cd = 0;
    if (!safe_read_pod(base + rbx::offsets::instance::class_desc, cd) ||
        safe_descriptor_name(reinterpret_cast<const void*>(cd)) != "ModuleScript") {
        g_api.pushboolean(L, 0);
        return 1;
    }
    bool loaded = false;

    uintptr_t inline_vm = 0;
    uintptr_t inline_state = 0;
    if (safe_read_pod(base + rbx::offsets::modulescript::inline_vm, inline_vm) &&
        safe_read_pod(base + rbx::offsets::modulescript::inline_state, inline_state) &&
        inline_vm >= 8 &&
        is_valid_userspace_ptr(reinterpret_cast<const void*>(inline_state))) {
        uint8_t loaded_flag = 0;
        if (safe_read_pod(inline_state + rbx::offsets::modulescript::lms_loaded_off, loaded_flag) &&
            loaded_flag == 1) {
            loaded = true;
        }
    }

    uintptr_t multi_raw = 0;
    if (!loaded && safe_read_pod(base + rbx::offsets::modulescript::multi_map, multi_raw)) {
        const uintptr_t map_ptr = multi_raw & ~uintptr_t(7);
        uintptr_t node = 0;
        if (is_valid_userspace_ptr(reinterpret_cast<const void*>(map_ptr)) &&
            safe_read_pod(map_ptr + 0x10, node)) {
            for (int step = 0; step < 256 && is_valid_userspace_ptr(reinterpret_cast<const void*>(node)); ++step) {
                uintptr_t st = 0;
                uint8_t loaded_flag = 0;
                if (safe_read_pod(node + 0x18, st) &&
                    is_valid_userspace_ptr(reinterpret_cast<const void*>(st)) &&
                    safe_read_pod(st + rbx::offsets::modulescript::lms_loaded_off, loaded_flag) &&
                    loaded_flag == 1) {
                    loaded = true;
                    break;
                }
                uintptr_t next_node = 0;
                if (!safe_read_pod(node + 0x00, next_node)) break;
                node = next_node;
            }
        }
    }

    g_api.pushboolean(L, loaded ? 1 : 0);
    return 1;
}

int l_fireproximityprompt_raw(lua_State* L) {
    if (!is_userdata_type(L, 1, "Instance") || !g_api.base) return 0;
    void* inst = instance_raw_ptr_at(L, 1);
    if (!inst || !is_valid_userspace_ptr(inst)) return 0;
    using PromptFn = void (*)(void*);
    resolve<PromptFn>(g_api.base, rbx::offsets::proximity_prompt::hold_begin)(inst);
    resolve<PromptFn>(g_api.base, rbx::offsets::proximity_prompt::trigger)(inst);
    resolve<PromptFn>(g_api.base, rbx::offsets::proximity_prompt::hold_end)(inst);
    return 0;
}

int l_apply_thread_env(lua_State* L) {
    apply_executor_thread_env(g_api.base, L);
    return 0;
}

int l_gethwid(lua_State* L) {
    push_std_string(L, get_hwid_string());
    return 1;
}

int l_compile_luau_helper(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TSTRING) {
        g_api.pushnil(L);
        return 1;
    }
    const std::string src = to_std_string(L, 1);
    std::string bc;
    if (!compile_luau(src, bc)) {
        g_api.pushnil(L);
        return 1;
    }
    push_std_string(L, bc);
    return 1;
}

int l_load_bytecode_helper(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TSTRING) {
        g_api.pushnil(L);
        return 1;
    }
    const std::string bc = to_std_string(L, 1);
    const std::string chunk = (g_api.gettop(L) >= 2 && g_api.type(L, 2) == LUA_TSTRING)
                                  ? to_std_string(L, 2)
                                  : "@scriptclosure";
    if (load_luau_bytecode(g_api.base, L, chunk.c_str(), bc.data(), bc.size()) != 0) {
        pop(L, 1);
        g_api.pushnil(L);
        return 1;
    }
    if (!g_api.iscfunction(L, -1)) {
        const void* cl = g_api.topointer(L, -1);
        if (cl) {
            void* root = *reinterpret_cast<void* const*>(
                reinterpret_cast<uintptr_t>(cl) + rbx_struct::cl_l_p);
            alterror::set_proto_caps_recursive(root);
        }
    }
    if (g_api.gettop(L) >= 4 && is_userdata_type(L, 3, "Instance")) {
        g_api.createtable(L, 0, 1);
        g_api.pushvalue(L, 3);
        g_api.setfield(L, -2, "script");
        g_api.createtable(L, 0, 1);
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
        g_api.setfield(L, -2, "__index");
        g_api.setmetatable(L, -2);
        g_api.setfenv(L, -2);
    } else {
        g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegRenv);
        if (g_api.type(L, -1) == LUA_TTABLE) {
            g_api.setfenv(L, -2);
        } else {
            pop(L, 1);
        }
    }
    return 1;
}

// ---------------------------------------------------------------------------
// Regex library (std::regex ECMAScript)
// ---------------------------------------------------------------------------

int l_regex_match(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TTABLE || g_api.type(L, 2) != LUA_TSTRING) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.getfield(L, 1, "__pattern");
    const std::string pat = to_std_string(L, -1);
    pop(L, 1);
    const std::string input = to_std_string(L, 2);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        std::smatch m;
        if (std::regex_search(input, m, re)) {
            push_std_string(L, m.str(0));
            return 1;
        }
    } catch (...) {
    }
    g_api.pushnil(L);
    return 1;
}

int l_regex_replace(lua_State* L) {
    if (g_api.type(L, 1) != LUA_TTABLE || g_api.type(L, 2) != LUA_TSTRING || g_api.type(L, 3) != LUA_TSTRING) {
        g_api.pushvalue(L, 2);
        return 1;
    }
    g_api.getfield(L, 1, "__pattern");
    const std::string pat = to_std_string(L, -1);
    pop(L, 1);
    const std::string input = to_std_string(L, 2);
    const std::string repl = to_std_string(L, 3);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        const std::string out = std::regex_replace(input, re, repl);
        push_std_string(L, out);
        return 1;
    } catch (...) {
        push_std_string(L, input);
        return 1;
    }
}

int l_regex_match_many(lua_State* L) {
    g_api.createtable(L, 0, 0);
    if (g_api.type(L, 1) != LUA_TTABLE || g_api.type(L, 2) != LUA_TSTRING) {
        return 1;
    }
    g_api.getfield(L, 1, "__pattern");
    const std::string pat = to_std_string(L, -1);
    pop(L, 1);
    const std::string input = to_std_string(L, 2);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        int idx = 1;
        for (std::sregex_iterator it(input.begin(), input.end(), re), end; it != end; ++it) {
            push_std_string(L, it->str(0));
            g_api.rawseti(L, -2, idx++);
        }
    } catch (...) {
    }
    return 1;
}

int l_regex_new(lua_State* L) {
    const std::string pat = to_std_string(L, 1);
    try {
        std::regex re(pat, std::regex_constants::ECMAScript);
        (void)re;
    } catch (const std::regex_error& e) {
        if (g_api.error) {
            g_api.pushstring(L, e.what());
            g_api.error(L);
        }
        g_api.pushnil(L);
        return 1;
    }
    g_api.createtable(L, 0, 4);
    push_std_string(L, pat);
    g_api.setfield(L, -2, "__pattern");
    register_fn(L, -1, "Match", l_regex_match);
    register_fn(L, -1, "Replace", l_regex_replace);
    register_fn(L, -1, "MatchMany", l_regex_match_many);
    return 1;
}

int l_regex_escape(lua_State* L) {
    const std::string s = to_std_string(L, 1);
    std::string out;
    out.reserve(s.size() * 2);
    static constexpr const char kMeta[] = "\\^$.|?*+()[]{}";
    for (char ch : s) {
        if (std::strchr(kMeta, ch) != nullptr) {
            out.push_back('\\');
        }
        out.push_back(ch);
    }
    push_std_string(L, out);
    return 1;
}

// ---------------------------------------------------------------------------
// WebSocket (NSURLSessionWebSocketTask)
// ---------------------------------------------------------------------------

std::mutex g_ws_mtx;
std::unordered_map<uint64_t, AlterrorWSClient*> g_ws_clients;
uint64_t g_next_ws_id = 1;

AlterrorWSClient* get_ws_client(uint64_t id) {
    std::lock_guard<std::mutex> lk(g_ws_mtx);
    auto it = g_ws_clients.find(id);
    return (it != g_ws_clients.end()) ? it->second : nil;
}

int l_ws_connect(lua_State* L) {
    const std::string url_str = to_std_string(L, 1);
    uint64_t out_id = 0;
    std::string err_str;
    @autoreleasepool {
        NSString* ns_url = [NSString stringWithUTF8String:url_str.c_str()];
        NSURL* url = ns_url ? [NSURL URLWithString:ns_url] : nil;
        if (!url) {
            err_str = "Invalid WebSocket URL";
        } else {
            AlterrorWSClient* client = [[AlterrorWSClient alloc] init];
            if ([client connectWithURL:url timeoutSeconds:10.0]) {
                std::lock_guard<std::mutex> lk(g_ws_mtx);
                out_id = g_next_ws_id++;
                g_ws_clients[out_id] = client;
            } else {
                err_str = client.errText ? [client.errText UTF8String] : "WebSocket connection failed";
                [client closeConnection];
            }
        }
    }
    if (out_id == 0) {
        if (g_api.error) {
            push_std_string(L, err_str);
            g_api.error(L);
        }
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushnumber(L, static_cast<double>(out_id));
    return 1;
}

int l_ws_send(lua_State* L) {
    const uint64_t id = static_cast<uint64_t>(g_api.tonumberx(L, 1, nullptr));
    const std::string msg = to_std_string(L, 2);
    @autoreleasepool {
        AlterrorWSClient* client = get_ws_client(id);
        if (client) {
            NSString* s = [[NSString alloc] initWithBytes:msg.data() length:msg.size() encoding:NSUTF8StringEncoding];
            if (!s) s = [NSString stringWithUTF8String:msg.c_str()];
            [client sendText:(s ?: @"")];
        }
    }
    return 0;
}

int l_ws_close(lua_State* L) {
    const uint64_t id = static_cast<uint64_t>(g_api.tonumberx(L, 1, nullptr));
    @autoreleasepool {
        AlterrorWSClient* client = get_ws_client(id);
        if (client) {
            [client closeConnection];
        }
    }
    return 0;
}

int l_ws_poll(lua_State* L) {
    const uint64_t id = static_cast<uint64_t>(g_api.tonumberx(L, 1, nullptr));
    std::vector<std::string> msgs;
    BOOL closed = YES;
    @autoreleasepool {
        AlterrorWSClient* client = get_ws_client(id);
        if (client) {
            [client drainMessages:msgs isClosed:&closed];
            if (closed && msgs.empty()) {
                std::lock_guard<std::mutex> lk(g_ws_mtx);
                g_ws_clients.erase(id);
            }
        }
    }
    g_api.createtable(L, static_cast<int>(msgs.size()), 0);
    for (size_t i = 0; i < msgs.size(); ++i) {
        push_std_string(L, msgs[i]);
        g_api.rawseti(L, -2, static_cast<int>(i + 1));
    }
    g_api.pushboolean(L, closed ? 1 : 0);
    return 2;
}

// ---------------------------------------------------------------------------
// Reflection (PropertyDescriptor / ClassDescriptor)
// ---------------------------------------------------------------------------

struct MemberEntry {
    void* desc;
    uint32_t kind;
    uint32_t pad;
};

void* get_instance_class_desc(lua_State* L, int idx) {
    if (g_api.type(L, idx) != LUA_TUSERDATA) return nullptr;
    void* ud = g_api.touserdata(L, idx);
    if (!ud) return nullptr;
    void* inst = *reinterpret_cast<void* const*>(ud);
    if (!inst) return nullptr;
    return *reinterpret_cast<void* const*>(
        reinterpret_cast<uintptr_t>(inst) + rbx::offsets::instance::class_desc);
}

MemberEntry* find_instance_member(void* cd, const std::string& prop_name) {
    if (!cd || prop_name.empty()) return nullptr;
    using NameLookupFn = const void* (*)(const char*, size_t);
    using FindMemberFn = MemberEntry* (*)(void*, const void* const*);
    const void* rbx_name = resolve<NameLookupFn>(
        g_api.base, rbx::offsets::reflection::rbx_name_lookup)(prop_name.c_str(), prop_name.size());
    if (!rbx_name) return nullptr;
    return resolve<FindMemberFn>(g_api.base, rbx::offsets::reflection::find_member)(
        reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(cd) + rbx::offsets::reflection::cd_member_map),
        &rbx_name);
}

struct SafeFieldCtx {
    int inst_idx;
    const char* name;
};

void f_getfield_trampoline(lua_State* L, void* ud) {
    auto* ctx = static_cast<SafeFieldCtx*>(ud);
    g_api.getfield(L, ctx->inst_idx, ctx->name);
}

void f_setfield_trampoline(lua_State* L, void* ud) {
    auto* ctx = static_cast<SafeFieldCtx*>(ud);
    g_api.setfield(L, ctx->inst_idx, ctx->name);
}

bool safe_get_prop(lua_State* L, int inst_idx, const char* name) {
    if (!g_api.luaD_pcall) return false;
    uint8_t* stack = *reinterpret_cast<uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_stack);
    uint8_t* old_top = *reinterpret_cast<uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top);
    if (!stack || !old_top) return false;
    SafeFieldCtx ctx{inst_idx, name};
    const int rc = g_api.luaD_pcall(L, &f_getfield_trampoline, &ctx, old_top - stack, 0);
    if (rc != 0) {
        pop(L, 1);
        return false;
    }
    return true;
}

bool safe_set_prop(lua_State* L, int inst_idx, int val_idx, const char* name) {
    if (!g_api.luaD_pcall) return false;
    uint8_t* stack = *reinterpret_cast<uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_stack);
    uint8_t* old_top = *reinterpret_cast<uint8_t* const*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top);
    if (!stack || !old_top) return false;
    g_api.pushvalue(L, val_idx);
    SafeFieldCtx ctx{inst_idx, name};
    const int rc = g_api.luaD_pcall(L, &f_setfield_trampoline, &ctx, old_top - stack, 0);
    if (rc != 0) {
        pop(L, 1);
        return false;
    }
    return true;
}

int l_isscriptable(lua_State* L) {
    void* cd = get_instance_class_desc(L, 1);
    const std::string prop = to_std_string(L, 2);
    MemberEntry* entry = find_instance_member(cd, prop);
    if (!entry || entry->kind != 0 || !entry->desc) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const uint16_t flags = *reinterpret_cast<const uint16_t*>(
        reinterpret_cast<uintptr_t>(entry->desc) + rbx::offsets::reflection::prop_flags);
    g_api.pushboolean(L, (flags & 0x10u) ? 1 : 0);
    return 1;
}

int l_setscriptable(lua_State* L) {
    void* cd = get_instance_class_desc(L, 1);
    const std::string prop = to_std_string(L, 2);
    const bool enable = (g_api.toboolean(L, 3) != 0);
    MemberEntry* entry = find_instance_member(cd, prop);
    if (!entry || entry->kind != 0 || !entry->desc) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    auto* flags_ptr = reinterpret_cast<uint16_t*>(
        reinterpret_cast<uintptr_t>(entry->desc) + rbx::offsets::reflection::prop_flags);
    const uint16_t old_flags = *flags_ptr;
    const bool was_scriptable = (old_flags & 0x10u) != 0;
    if (enable) {
        *flags_ptr = static_cast<uint16_t>(old_flags | 0x10u);
    } else {
        *flags_ptr = static_cast<uint16_t>(old_flags & ~0x10u);
    }
    g_api.pushboolean(L, was_scriptable ? 1 : 0);
    return 1;
}

int l_gethiddenproperty(lua_State* L) {
    void* cd = get_instance_class_desc(L, 1);
    const std::string prop = to_std_string(L, 2);
    MemberEntry* entry = find_instance_member(cd, prop);
    if (!entry || entry->kind != 0 || !entry->desc) {
        if (g_api.error) {
            push_std_string(L, prop + " is not a valid property");
            g_api.error(L);
        }
        g_api.pushnil(L);
        return 1;
    }
    auto* flags_ptr = reinterpret_cast<uint16_t*>(
        reinterpret_cast<uintptr_t>(entry->desc) + rbx::offsets::reflection::prop_flags);
    const uint16_t old_flags = *flags_ptr;
    const bool was_hidden = (old_flags & 0x10u) == 0;

#if defined(__aarch64__)
    if (prop == "Tags" && g_api.base) {
        void* inst = instance_raw_ptr_at(L, 1);
        if (inst && is_valid_userspace_ptr(inst)) {
            struct RbxBinStr { void* entry = nullptr; };
            RbxBinStr bs{};
            void* inst_adj = reinterpret_cast<void*>(
                reinterpret_cast<uintptr_t>(inst) + rbx::offsets::tags::inst_adj);
            const uintptr_t get_addr = g_api.base + rbx::offsets::tags::get_fn;
            {
                register void* x0_r asm("x0") = inst_adj;
                register RbxBinStr* x8_r asm("x8") = &bs;
                register uintptr_t fn_r asm("x16") = get_addr;
                asm volatile("blr %2"
                             : "+r"(x0_r)
                             : "r"(x8_r), "r"(fn_r)
                             : "x1", "x2", "x3", "x4", "x5", "x6", "x7",
                               "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                               "x17", "x30", "memory", "cc");
            }
            std::string tags_out;
            if (bs.entry && is_valid_userspace_ptr(bs.entry)) {
                using ViewFn = const uint8_t* (*)(const void*);
                const uint8_t* rbx_s = resolve<ViewFn>(g_api.base, rbx::offsets::tags::binary_str_view)(&bs);
                if (rbx_s && is_valid_userspace_ptr(rbx_s)) {
                    const int8_t flag = static_cast<int8_t>(rbx_s[0x17]);
                    if (flag < 0) {
                        const char* ptr = *reinterpret_cast<const char* const*>(rbx_s);
                        const size_t len = *reinterpret_cast<const size_t*>(rbx_s + 0x08);
                        if (ptr && len > 0 && len < 16u * 1024u * 1024u) {
                            tags_out.assign(ptr, len);
                        }
                    } else if (flag > 0) {
                        tags_out.assign(reinterpret_cast<const char*>(rbx_s), static_cast<size_t>(flag));
                    }
                }
                using DtorFn = void (*)(void*);
                resolve<DtorFn>(g_api.base, rbx::offsets::tags::binary_str_dtor)(&bs);
            }
            push_std_string(L, tags_out);
            g_api.pushboolean(L, was_hidden ? 1 : 0);
            return 2;
        }
    }
#endif

    if (was_hidden) *flags_ptr = static_cast<uint16_t>(old_flags | 0x10u);
    const bool ok = safe_get_prop(L, 1, prop.c_str());
    *flags_ptr = old_flags;
    if (!ok) {
        if (g_api.error) {
            push_std_string(L, "failed to read hidden property " + prop);
            g_api.error(L);
        }
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushboolean(L, was_hidden ? 1 : 0);
    return 2;
}

int l_sethiddenproperty(lua_State* L) {
    void* cd = get_instance_class_desc(L, 1);
    const std::string prop = to_std_string(L, 2);
    MemberEntry* entry = find_instance_member(cd, prop);
    if (!entry || entry->kind != 0 || !entry->desc) {
        if (g_api.error) {
            push_std_string(L, prop + " is not a valid property");
            g_api.error(L);
        }
        g_api.pushboolean(L, 0);
        return 1;
    }
    auto* flags_ptr = reinterpret_cast<uint16_t*>(
        reinterpret_cast<uintptr_t>(entry->desc) + rbx::offsets::reflection::prop_flags);
    const uint16_t old_flags = *flags_ptr;
    const bool was_hidden = (old_flags & 0x10u) == 0;

#if defined(__aarch64__)
    if (prop == "Tags" && g_api.base) {
        void* inst = instance_raw_ptr_at(L, 1);
        if (inst && is_valid_userspace_ptr(inst) && g_api.type(L, 3) == LUA_TSTRING) {
            const std::string val = to_std_string(L, 3);
            alignas(8) uint8_t rbx_str[24] = {};
            std::vector<char> heap_buf;
            if (val.size() <= 22) {
                if (!val.empty()) std::memcpy(rbx_str, val.data(), val.size());
                rbx_str[23] = static_cast<uint8_t>(val.size());
            } else {
                heap_buf.resize(val.size() + 1, '\0');
                std::memcpy(heap_buf.data(), val.data(), val.size());
                const char* hp = heap_buf.data();
                const size_t sz = val.size();
                const size_t cap = heap_buf.size() | (size_t(1) << 63);
                std::memcpy(rbx_str + 0x00, &hp, sizeof(hp));
                std::memcpy(rbx_str + 0x08, &sz, sizeof(sz));
                std::memcpy(rbx_str + 0x10, &cap, sizeof(cap));
            }
            struct RbxBinStr { void* entry = nullptr; } bs{};
            using CtorFn = void (*)(void*, const void*);
            using SetFn = void (*)(void*, const void*);
            using DtorFn = void (*)(void*);
            resolve<CtorFn>(g_api.base, rbx::offsets::tags::binary_str_ctor)(&bs, rbx_str);
            void* inst_adj = reinterpret_cast<void*>(
                reinterpret_cast<uintptr_t>(inst) + rbx::offsets::tags::inst_adj);
            resolve<SetFn>(g_api.base, rbx::offsets::tags::set_fn)(inst_adj, &bs);
            if (bs.entry && is_valid_userspace_ptr(bs.entry)) {
                resolve<DtorFn>(g_api.base, rbx::offsets::tags::binary_str_dtor)(&bs);
            }
            g_api.pushboolean(L, was_hidden ? 1 : 0);
            return 1;
        }
    }
#endif

    if (was_hidden) *flags_ptr = static_cast<uint16_t>(old_flags | 0x10u);
    const bool ok = safe_set_prop(L, 1, 3, prop.c_str());
    *flags_ptr = old_flags;
    if (!ok && g_api.error) {
        push_std_string(L, "failed to write hidden property " + prop);
        g_api.error(L);
    }
    g_api.pushboolean(L, was_hidden ? 1 : 0);
    return 1;
}

int collect_properties_impl(lua_State* L, bool hidden_only) {
    g_api.createtable(L, 0, 16);
    void* cd = get_instance_class_desc(L, 1);
    if (!cd) return 1;

    const uintptr_t map_addr = reinterpret_cast<uintptr_t>(cd) + rbx::offsets::reflection::cd_member_map;
    const uint32_t count = *reinterpret_cast<const uint32_t*>(map_addr + 0x00);
    const MemberEntry* entries = *reinterpret_cast<const MemberEntry* const*>(map_addr + 0x20);
    if (!entries || count == 0 || count > 8192) return 1;

    for (uint32_t i = 0; i < count; ++i) {
        const MemberEntry& entry = entries[i];
        if (entry.kind != 0 || !entry.desc) continue;

        auto* flags_ptr = reinterpret_cast<uint16_t*>(
            reinterpret_cast<uintptr_t>(entry.desc) + rbx::offsets::reflection::prop_flags);
        const uint16_t old_flags = *flags_ptr;
        const bool is_hidden = (old_flags & 0x10u) == 0;
        if (hidden_only != is_hidden) continue;

        const auto* name_str = *reinterpret_cast<const std::string* const*>(
            reinterpret_cast<uintptr_t>(entry.desc) + rbx::offsets::reflection::desc_name);
        if (!name_str || name_str->empty() || name_str->size() > 128) continue;

        if (is_hidden) *flags_ptr = static_cast<uint16_t>(old_flags | 0x10u);
        const bool ok = safe_get_prop(L, 1, name_str->c_str());
        *flags_ptr = old_flags;
        if (ok) {
            g_api.setfield(L, -2, name_str->c_str());
        }
    }
    return 1;
}

int l_getproperties(lua_State* L) {
    return collect_properties_impl(L, false);
}

int l_gethiddenproperties(lua_State* L) {
    return collect_properties_impl(L, true);
}

// ---------------------------------------------------------------------------
// Signal Reflection (cansignalreplicate / getsignalarguments* / whitelist)
// ---------------------------------------------------------------------------

bool is_in_image_range(uintptr_t ptr, uintptr_t start_off, uintptr_t end_off) noexcept {
    if (!g_api.base || !ptr) return false;
    return ptr >= (g_api.base + start_off) && ptr < (g_api.base + end_off);
}

const char* get_descriptor_rtti_name(const void* obj) noexcept {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(obj);
    if (!is_valid_userspace_ptr(obj)) return nullptr;
    uintptr_t vt = 0;
    if (!safe_read_pod(addr, vt)) return nullptr;
    if (!is_in_image_range(vt, rbx::offsets::reflection::data_const_start,
                           rbx::offsets::reflection::data_const_end) ||
        (vt & (sizeof(uintptr_t) - 1)) != 0) {
        return nullptr;
    }
    uintptr_t ti = 0;
    if (!safe_read_pod(vt - sizeof(uintptr_t), ti)) return nullptr;
    if (!is_in_image_range(ti, rbx::offsets::reflection::data_const_start,
                           rbx::offsets::reflection::data_const_end) ||
        (ti & (sizeof(uintptr_t) - 1)) != 0) {
        return nullptr;
    }
    uintptr_t name_ptr = 0;
    if (!safe_read_pod(ti + sizeof(uintptr_t), name_ptr)) return nullptr;
    if (!is_in_image_range(name_ptr, 0, rbx::offsets::reflection::text_end)) return nullptr;
    return reinterpret_cast<const char*>(name_ptr);
}

bool is_remote_event_desc(const void* desc) noexcept {
    const char* rtti = get_descriptor_rtti_name(desc);
    constexpr size_t kRemoteLen = sizeof("N3RBX10Reflection15RemoteEventDesc") - 1;
    return rtti && std::strncmp(rtti, "N3RBX10Reflection15RemoteEventDesc", kRemoteLen) == 0;
}

bool is_event_desc(const void* desc) noexcept {
    const char* rtti = get_descriptor_rtti_name(desc);
    if (!rtti) return false;
    constexpr size_t kRemoteLen = sizeof("N3RBX10Reflection15RemoteEventDesc") - 1;
    constexpr size_t kEventLen = sizeof("N3RBX10Reflection9EventDesc") - 1;
    return std::strncmp(rtti, "N3RBX10Reflection15RemoteEventDesc", kRemoteLen) == 0 ||
           std::strncmp(rtti, "N3RBX10Reflection9EventDesc", kEventLen) == 0 ||
           std::strcmp(rtti, "N3RBX10Reflection15EventDescriptorE") == 0;
}

bool can_remote_event_replicate(const void* desc) noexcept {
    if (!is_remote_event_desc(desc)) return false;
    const auto* vt = *reinterpret_cast<void* const* const*>(desc);
    if (!vt || !vt[4]) return true;
    using CanRepFn = uint8_t (*)(const void*);
    return reinterpret_cast<CanRepFn>(vt[4])(desc) != 0;
}

std::string safe_descriptor_name(const void* desc) {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(desc);
    if (!is_valid_userspace_ptr(desc)) return {};
    uintptr_t name_str_addr = 0;
    if (!safe_read_pod(addr + rbx::offsets::reflection::desc_name, name_str_addr) ||
        !is_valid_userspace_ptr(reinterpret_cast<const void*>(name_str_addr))) {
        return {};
    }
    uint8_t sso[24]{};
    if (!safe_read_bytes(name_str_addr, sso, sizeof(sso))) return {};
    const int8_t tag = static_cast<int8_t>(sso[23]);
    if (tag >= 0) {
        const size_t len = static_cast<size_t>(tag);
        if (len == 0 || len > 22) return {};
        return std::string(reinterpret_cast<const char*>(sso), len);
    }
    uintptr_t data_ptr = 0;
    size_t len = 0;
    std::memcpy(&data_ptr, sso, sizeof(data_ptr));
    std::memcpy(&len, sso + sizeof(data_ptr), sizeof(len));
    if (len == 0 || len > 256 ||
        !is_valid_userspace_ptr(reinterpret_cast<const void*>(data_ptr & ~uintptr_t(7)))) {
        return {};
    }
    std::string out(len, '\0');
    if (!safe_read_bytes(data_ptr, &out[0], len)) return {};
    return out;
}

bool is_userdata_type(lua_State* L, int idx, const char* expected) {
    if (g_api.type(L, idx) != LUA_TUSERDATA) return false;
    if (!g_api.getmetatable(L, idx)) return false;
    g_api.rawgetfield(L, -1, "__type");
    const std::string type_name = to_std_string(L, -1);
    pop(L, 2);
    return type_name == expected;
}

bool is_rbx_script_signal(lua_State* L, int idx) {
    return is_userdata_type(L, idx, "RBXScriptSignal");
}

int l_signal_bucket_key(lua_State* L) {
    set_last_api_breadcrumb("signal_bucket_key");
    if (!is_rbx_script_signal(L, 1)) {
        g_api.pushnumber(L, 0.0);
        return 1;
    }
    void* ud = g_api.touserdata(L, 1);
    if (!is_valid_userspace_ptr(ud)) {
        g_api.pushnumber(L, 0.0);
        return 1;
    }
    uint32_t ulen = 0;
    if (!safe_read_pod(reinterpret_cast<uintptr_t>(ud) - 0x0c, ulen) || ulen < sizeof(void*)) {
        g_api.pushnumber(L, 0.0);
        return 1;
    }
    uintptr_t ev = 0;
    if (!safe_read_pod(reinterpret_cast<uintptr_t>(ud), ev) ||
        !is_valid_userspace_ptr(reinterpret_cast<const void*>(ev))) {
        g_api.pushnumber(L, 0.0);
        return 1;
    }
    uintptr_t p0 = 0;
    uintptr_t p1 = 0;
    if (!safe_read_pod(ev, p0)) p0 = 0;
    if (!safe_read_pod(ev + 0x18, p1)) p1 = 0;
    const uint64_t h = (static_cast<uint64_t>(p0) * 0x9e3779b97f4a7c15ULL) ^
                       static_cast<uint64_t>(p1);
    g_api.pushnumber(L, static_cast<double>(h & ((1ULL << 53) - 1)));
    return 1;
}

const void* get_signal_event_descriptor(lua_State* L, int idx) {
    if (!is_rbx_script_signal(L, idx)) return nullptr;
    void* ud = g_api.touserdata(L, idx);
    if (!is_valid_userspace_ptr(ud)) return nullptr;
    uintptr_t ev = 0;
    if (!safe_read_pod(reinterpret_cast<uintptr_t>(ud), ev) ||
        !is_valid_userspace_ptr(reinterpret_cast<const void*>(ev))) {
        return nullptr;
    }
    // LuaSignalData stores EventDescriptor* at +0x00 (and Instance* at +0x18).
    uintptr_t desc = 0;
    if (safe_read_pod(ev, desc) && is_event_desc(reinterpret_cast<const void*>(desc))) {
        return reinterpret_cast<const void*>(desc);
    }
    uintptr_t fallback = 0;
    if (safe_read_pod(ev + 0x18, fallback) && is_event_desc(reinterpret_cast<const void*>(fallback))) {
        return reinterpret_cast<const void*>(fallback);
    }
    return nullptr;
}

struct SignalArgInfo {
    std::string name;
    std::string type;
};

std::vector<SignalArgInfo> collect_signal_args(const void* desc) {
    std::vector<SignalArgInfo> out;
    if (!desc) return out;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(desc);
    const uintptr_t begin = *reinterpret_cast<const uintptr_t*>(
        addr + rbx::offsets::reflection::event_sig_begin);
    const uintptr_t end = *reinterpret_cast<const uintptr_t*>(
        addr + rbx::offsets::reflection::event_sig_end);
    if (!begin || end <= begin || (begin & (sizeof(uintptr_t) - 1)) != 0) return out;
    const size_t diff = static_cast<size_t>(end - begin);
    if (diff % rbx::offsets::reflection::event_arg_stride != 0) return out;
    const size_t count = diff / rbx::offsets::reflection::event_arg_stride;
    if (count > 64) return out;

    for (size_t i = 0; i < count; ++i) {
        const uintptr_t arg = begin + i * rbx::offsets::reflection::event_arg_stride;
        const auto* arg_name = *reinterpret_cast<const std::string* const*>(
            arg + rbx::offsets::reflection::arg_name);
        const void* base_type = *reinterpret_cast<const void* const*>(
            arg + rbx::offsets::reflection::arg_base_type);
        const void* obj_type = *reinterpret_cast<const void* const*>(
            arg + rbx::offsets::reflection::arg_obj_type);

        std::string tname;
        if (obj_type && (reinterpret_cast<uintptr_t>(obj_type) & (sizeof(uintptr_t) - 1)) == 0 &&
            get_descriptor_rtti_name(obj_type)) {
            tname = safe_descriptor_name(obj_type);
        }
        if (tname.empty() && base_type &&
            (reinterpret_cast<uintptr_t>(base_type) & (sizeof(uintptr_t) - 1)) == 0 &&
            get_descriptor_rtti_name(base_type)) {
            tname = safe_descriptor_name(base_type);
        }
        if (tname.empty()) tname = "Variant";

        std::string aname;
        if (arg_name && (reinterpret_cast<uintptr_t>(arg_name) & (sizeof(uintptr_t) - 1)) == 0 &&
            arg_name->size() <= 256) {
            aname = *arg_name;
        }
        out.push_back({std::move(aname), std::move(tname)});
    }
    return out;
}

int l_cansignalreplicate(lua_State* L) {
    const void* desc = get_signal_event_descriptor(L, 1);
    if (!desc) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    g_api.pushboolean(L, can_remote_event_replicate(desc) ? 1 : 0);
    return 1;
}

void* get_signal_instance(lua_State* L, int idx) {
    if (!is_rbx_script_signal(L, idx)) return nullptr;
    void* ud = g_api.touserdata(L, idx);
    if (!is_valid_userspace_ptr(ud)) return nullptr;
    uintptr_t ev = 0;
    if (!safe_read_pod(reinterpret_cast<uintptr_t>(ud), ev) ||
        !is_valid_userspace_ptr(reinterpret_cast<const void*>(ev))) {
        return nullptr;
    }

    uintptr_t inst = 0;
    uintptr_t weak_cnt = 0;
    if (!safe_read_pod(ev + 0x18, inst)) inst = 0;
    if (!safe_read_pod(ev + 0x20, weak_cnt)) weak_cnt = 0;
    if (weak_cnt) {
        if (!is_valid_userspace_ptr(reinterpret_cast<const void*>(weak_cnt))) return nullptr;
        int64_t shared_owners = 0;
        if (!safe_read_pod(weak_cnt + 0x08, shared_owners) || shared_owners < 0) return nullptr;
    }
    if (!is_valid_userspace_ptr(reinterpret_cast<const void*>(inst))) {
        // Fallback if EventDescriptor was at +0x18
        if (!safe_read_pod(ev, inst) ||
            !is_valid_userspace_ptr(reinterpret_cast<const void*>(inst))) {
            return nullptr;
        }
    }
    uintptr_t cd = 0;
    if (!safe_read_pod(inst + rbx::offsets::instance::class_desc, cd)) return nullptr;
    const void* cd_ptr = reinterpret_cast<const void*>(cd);
    return (cd && get_descriptor_rtti_name(cd_ptr)) ? reinterpret_cast<void*>(inst) : nullptr;
}

int l_replicatesignal(lua_State* L) {
    if (!is_rbx_script_signal(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "expected RBXScriptSignal for replicatesignal");
            g_api.error(L);
        }
        return 0;
    }
    const void* desc = get_signal_event_descriptor(L, 1);
    if (!desc || !can_remote_event_replicate(desc)) {
        if (g_api.error) {
            g_api.pushstring(L, "signal cannot be replicated");
            g_api.error(L);
        }
        return 0;
    }
    void* inst = get_signal_instance(L, 1);
    if (!inst || !g_api.base) {
        if (g_api.error) {
            g_api.pushstring(L, "signal instance is no longer valid");
            g_api.error(L);
        }
        return 0;
    }

    const int top = g_api.gettop(L);
    const int argc = (top > 1) ? (top - 1) : 0;
    if (argc > 64) {
        if (g_api.error) {
            g_api.pushstring(L, "too many arguments for replicatesignal");
            g_api.error(L);
        }
        return 0;
    }

    struct alignas(16) VariantSlot {
        uint8_t bytes[0x50];
    };
    struct FakeVec {
        VariantSlot* begin;
        VariantSlot* end;
        VariantSlot* cap;
    };

    std::vector<VariantSlot> vars(static_cast<size_t>(argc));
    if (argc > 0) {
        std::memset(vars.data(), 0, vars.size() * sizeof(VariantSlot));
        using LuaToVarFn = bool (*)(lua_State*, int, VariantSlot*, int);
        auto conv_fn = resolve<LuaToVarFn>(g_api.base, rbx::offsets::signal_rep::lua_to_variant);
        using ClearVecFn = void (*)(FakeVec*, VariantSlot*);
        auto clear_fn = resolve<ClearVecFn>(g_api.base, rbx::offsets::signal_rep::event_vec_clear);

        const uintptr_t desc_addr = reinterpret_cast<uintptr_t>(desc);
        const uintptr_t sig_begin = *reinterpret_cast<const uintptr_t*>(
            desc_addr + rbx::offsets::reflection::event_sig_begin);
        const uintptr_t sig_end = *reinterpret_cast<const uintptr_t*>(
            desc_addr + rbx::offsets::reflection::event_sig_end);
        size_t sig_count = 0;
        if (sig_begin && sig_end >= sig_begin && (sig_begin & 7) == 0 && (sig_end & 7) == 0) {
            const uintptr_t diff = sig_end - sig_begin;
            if (diff % rbx::offsets::reflection::event_arg_stride == 0) {
                sig_count = diff / rbx::offsets::reflection::event_arg_stride;
                if (sig_count > 64) sig_count = 0;
            }
        }

        for (int i = 0; i < argc; ++i) {
            bool converted = false;
            const int arg_tt = g_api.type(L, 2 + i);
            if (static_cast<size_t>(i) < sig_count && arg_tt == LUA_TNUMBER) {
                const uintptr_t arg_desc =
                    sig_begin + static_cast<size_t>(i) * rbx::offsets::reflection::event_arg_stride;
                const void* obj_type = *reinterpret_cast<const void* const*>(
                    arg_desc + rbx::offsets::reflection::arg_obj_type);
                const void* base_type = *reinterpret_cast<const void* const*>(
                    arg_desc + rbx::offsets::reflection::arg_base_type);
                if (!obj_type && base_type &&
                    (reinterpret_cast<uintptr_t>(base_type) & (sizeof(uintptr_t) - 1)) == 0 &&
                    get_descriptor_rtti_name(base_type)) {
                    using ValueHolderFn = void* (*)();
                    const std::string tname = safe_descriptor_name(base_type);
                    const double num = g_api.tonumberx(L, 2 + i, nullptr);
                    if (tname == "int") {
                        const int32_t v = static_cast<int32_t>(num);
                        void* vh = resolve<ValueHolderFn>(g_api.base, rbx::offsets::signal_rep::vh_int)();
                        std::memcpy(vars[static_cast<size_t>(i)].bytes, &base_type, sizeof(base_type));
                        std::memcpy(vars[static_cast<size_t>(i)].bytes + 0x08, &vh, sizeof(vh));
                        std::memcpy(vars[static_cast<size_t>(i)].bytes + 0x10, &v, sizeof(v));
                        converted = true;
                    } else if (tname == "int64") {
                        const int64_t v = static_cast<int64_t>(num);
                        void* vh = resolve<ValueHolderFn>(g_api.base, rbx::offsets::signal_rep::vh_int64)();
                        std::memcpy(vars[static_cast<size_t>(i)].bytes, &base_type, sizeof(base_type));
                        std::memcpy(vars[static_cast<size_t>(i)].bytes + 0x08, &vh, sizeof(vh));
                        std::memcpy(vars[static_cast<size_t>(i)].bytes + 0x10, &v, sizeof(v));
                        converted = true;
                    } else if (tname == "float") {
                        const float v = static_cast<float>(num);
                        void* vh = resolve<ValueHolderFn>(g_api.base, rbx::offsets::signal_rep::vh_float)();
                        std::memcpy(vars[static_cast<size_t>(i)].bytes, &base_type, sizeof(base_type));
                        std::memcpy(vars[static_cast<size_t>(i)].bytes + 0x08, &vh, sizeof(vh));
                        std::memcpy(vars[static_cast<size_t>(i)].bytes + 0x10, &v, sizeof(v));
                        converted = true;
                    }
                }
            }
            if (!converted) {
                if (arg_tt == LUA_TNIL) {
                    conv_fn(L, 2 + i, &vars[static_cast<size_t>(i)], 0);
                    converted = true;
                } else {
                    converted = conv_fn(L, 2 + i, &vars[static_cast<size_t>(i)], 1);
                }
            }
            if (!converted) {
                if (i > 0) {
                    FakeVec fv{vars.data(), vars.data() + i, vars.data() + vars.size()};
                    clear_fn(&fv, fv.begin);
                }
                if (g_api.error) {
                    push_std_string(L, "unable to convert argument #" + std::to_string(i + 1));
                    g_api.error(L);
                }
                return 0;
            }
        }
    }

    void* event_args[3] = {nullptr, nullptr, nullptr};
    if (argc > 0) {
        using BuildArgsFn = void (*)(void*, const void*, const void*, size_t);
        resolve<BuildArgsFn>(g_api.base, rbx::offsets::signal_rep::event_args_build)(
            event_args, vars.data(), vars.data() + vars.size(), vars.size());
    }

    alignas(16) uint8_t target[16] = {};
    using RaiseFn = void (*)(void*, const void*, const void*, const void*);
    resolve<RaiseFn>(g_api.base, rbx::offsets::signal_rep::raise_event_invocation)(
        inst, desc, event_args, target);

    if (argc > 0) {
        void* ea_ptr = event_args;
        using DestroyArgsFn = void (*)(void**);
        resolve<DestroyArgsFn>(g_api.base, rbx::offsets::signal_rep::event_args_destroy)(&ea_ptr);

        FakeVec fv{vars.data(), vars.data() + vars.size(), vars.data() + vars.size()};
        using ClearVecFn = void (*)(FakeVec*, VariantSlot*);
        resolve<ClearVecFn>(g_api.base, rbx::offsets::signal_rep::event_vec_clear)(&fv, fv.begin);
    }

    // Also fire any local Lua connections registered on this RBXScriptSignal
    g_api.rawgetfield(L, LUA_REGISTRYINDEX, kRegGenv);
    if (g_api.type(L, -1) == LUA_TTABLE) {
        g_api.rawgetfield(L, -1, "firesignal");
        if (g_api.type(L, -1) == LUA_TFUNCTION) {
            const int total_args = 1 + argc;
            for (int i = 1; i <= total_args; ++i) {
                g_api.pushvalue(L, i);
            }
            safe_pcall(L, total_args, 0, 0);
        } else {
            pop(L, 1);
        }
    }
    pop(L, 1);
    return 0;
}

int l_validate_signal_args(lua_State* L) {
    set_last_api_breadcrumb("validate_signal_args");
    if (!is_rbx_script_signal(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "expected RBXScriptSignal");
            g_api.error(L);
        }
        return 0;
    }
    const int top = g_api.gettop(L);
    const int argc = (top > 1) ? (top - 1) : 0;
    if (argc <= 0) return 0;

    const void* desc = get_signal_event_descriptor(L, 1);
    if (!desc) return 0;

    const uintptr_t desc_addr = reinterpret_cast<uintptr_t>(desc);
    uintptr_t sig_begin = 0;
    uintptr_t sig_end = 0;
    if (!safe_read_pod(desc_addr + rbx::offsets::reflection::event_sig_begin, sig_begin) ||
        !safe_read_pod(desc_addr + rbx::offsets::reflection::event_sig_end, sig_end)) {
        return 0;
    }
    if (!is_valid_userspace_ptr(reinterpret_cast<const void*>(sig_begin)) ||
        sig_end <= sig_begin || (sig_end & 7) != 0) {
        return 0;
    }
    const uintptr_t diff = sig_end - sig_begin;
    if (diff % rbx::offsets::reflection::event_arg_stride != 0) return 0;
    const size_t sig_count = diff / rbx::offsets::reflection::event_arg_stride;
    if (sig_count > 64) return 0;

    for (size_t i = 0; i < static_cast<size_t>(argc) && i < sig_count; ++i) {
        const uintptr_t arg_desc = sig_begin + i * rbx::offsets::reflection::event_arg_stride;
        uintptr_t obj_type_addr = 0;
        if (!safe_read_pod(arg_desc + rbx::offsets::reflection::arg_obj_type, obj_type_addr)) continue;
        const void* obj_type = reinterpret_cast<const void*>(obj_type_addr);
        if (!is_valid_userspace_ptr(obj_type) || !get_descriptor_rtti_name(obj_type)) {
            continue;
        }
        const int stack_idx = static_cast<int>(2 + i);
        if (g_api.type(L, stack_idx) == LUA_TNIL) continue;
        void* arg_cd = is_userdata_type(L, stack_idx, "Instance") ? get_instance_class_desc(L, stack_idx) : nullptr;
        void* arg_inst = arg_cd ? instance_raw_ptr_at(L, stack_idx) : nullptr;
        bool match = false;
        uintptr_t inst_cd_check = 0;
        if (arg_cd && arg_inst && is_valid_userspace_ptr(arg_inst) &&
            safe_read_pod(reinterpret_cast<uintptr_t>(arg_inst) + rbx::offsets::instance::class_desc,
                          inst_cd_check) &&
            is_valid_userspace_ptr(reinterpret_cast<const void*>(inst_cd_check))) {
            const std::string expected_name = safe_descriptor_name(obj_type);
            const void* cur = arg_cd;
            for (int depth = 0; depth < 32 && is_valid_userspace_ptr(cur); ++depth) {
                if (cur == obj_type || (!expected_name.empty() && safe_descriptor_name(cur) == expected_name)) {
                    match = true;
                    break;
                }
                uintptr_t parent_addr = 0;
                if (!safe_read_pod(reinterpret_cast<uintptr_t>(cur) + rbx::offsets::reflection::cd_parent,
                                   parent_addr)) {
                    break;
                }
                const void* parent = reinterpret_cast<const void*>(parent_addr);
                if (!is_valid_userspace_ptr(parent) || !get_descriptor_rtti_name(parent)) {
                    break;
                }
                cur = parent;
            }
        }
        if (!match) {
            if (g_api.error) {
                const std::string expected_name = safe_descriptor_name(obj_type);
                push_std_string(L, "invalid instance argument #" + std::to_string(i + 1) +
                                       " (" + (expected_name.empty() ? "Instance" : expected_name) + " expected)");
                g_api.error(L);
            }
            return 0;
        }
    }
    return 0;
}

bool read_script_protected_bytecode(lua_State* L, int idx, std::string& out_bc, std::string& out_src) {
    set_last_api_breadcrumb("read_script_protected_bytecode");
    if (!g_api.base || !is_userdata_type(L, idx, "Instance")) return false;
    void* cd = get_instance_class_desc(L, idx);
    if (!is_valid_userspace_ptr(cd)) return false;
    const auto* cname_ptr = *reinterpret_cast<const std::string* const*>(
        reinterpret_cast<uintptr_t>(cd) + rbx::offsets::reflection::desc_name);
    if (!is_valid_userspace_ptr(cname_ptr) || cname_ptr->empty() || cname_ptr->size() > 128) {
        return false;
    }
    const std::string& cname = *cname_ptr;
    const bool is_script = (cname == "LocalScript" || cname == "ModuleScript" ||
                            cname == "Script" || cname == "CoreScript");
    if (!is_script) return false;

    void* ud = g_api.touserdata(L, idx);
    if (!is_valid_userspace_ptr(ud)) return false;
    void* inst = *reinterpret_cast<void* const*>(ud);
    if (!is_valid_userspace_ptr(inst)) return false;

    std::vector<size_t> candidate_offs;
    const auto base_ps_flag = [&]() -> bool {
        int32_t flag = 0;
        return safe_read_pod(
                   reinterpret_cast<uintptr_t>(inst) +
                       rbx::offsets::script_bytecode::basescript_ps_flag,
                   flag) &&
               flag == 1;
    };
    if (cname == "ModuleScript") {
        candidate_offs.push_back(rbx::offsets::script_bytecode::protected_string_off);
    } else if (cname == "CoreScript") {
        candidate_offs.push_back(rbx::offsets::script_bytecode::corescript_ps_off);
        candidate_offs.push_back(rbx::offsets::script_bytecode::localscript_ps_off);
        candidate_offs.push_back(rbx::offsets::script_bytecode::protected_string_off);
        candidate_offs.push_back(rbx::offsets::script_bytecode::basescript_ps_off);
    } else if (cname == "LocalScript") {
        candidate_offs.push_back(rbx::offsets::script_bytecode::localscript_ps_off);
        if (base_ps_flag()) {
            candidate_offs.push_back(rbx::offsets::script_bytecode::basescript_ps_off);
            candidate_offs.push_back(rbx::offsets::script_bytecode::protected_string_off);
        } else {
            candidate_offs.push_back(rbx::offsets::script_bytecode::protected_string_off);
            candidate_offs.push_back(rbx::offsets::script_bytecode::basescript_ps_off);
        }
    } else {
        if (base_ps_flag()) {
            candidate_offs.push_back(rbx::offsets::script_bytecode::basescript_ps_off);
            candidate_offs.push_back(rbx::offsets::script_bytecode::protected_string_off);
        } else {
            candidate_offs.push_back(rbx::offsets::script_bytecode::protected_string_off);
            candidate_offs.push_back(rbx::offsets::script_bytecode::basescript_ps_off);
        }
        candidate_offs.push_back(rbx::offsets::script_bytecode::localscript_ps_off);
    }

    struct BytecodeSpan {
        const char* data;
        size_t size;
    };
    using GetSpanFn = BytecodeSpan (*)(const void*);

    auto view_shared_string = [&](const void* ss_ptr, BytecodeSpan& out_span) -> bool {
        uintptr_t impl = 0;
        if (!safe_read_pod(reinterpret_cast<uintptr_t>(ss_ptr), impl) ||
            !is_valid_userspace_ptr(reinterpret_cast<const void*>(impl))) {
            return false;
        }
        // Check SharedStringImpl refcount/pointer look sane before calling ProtectedString::view
        uintptr_t probe = 0;
        if (!safe_read_pod(impl, probe)) return false;
        out_span = resolve<GetSpanFn>(
            g_api.base, rbx::offsets::script_bytecode::protected_string_view)(ss_ptr);
        return out_span.data != nullptr &&
               is_valid_userspace_ptr(reinterpret_cast<const void*>(
                   reinterpret_cast<uintptr_t>(out_span.data) & ~uintptr_t(7))) &&
               out_span.size > 0 && out_span.size <= 64u * 1024u * 1024u;
    };

    auto strip_roblox_header = [](const char*& p, size_t& sz) {
        constexpr uint64_t kRbxBcHeaderMagic = 0xe009325b4a107a52ULL;
        if (sz > 8) {
            uint64_t hdr = 0;
            std::memcpy(&hdr, p, sizeof(hdr));
            if (hdr == kRbxBcHeaderMagic) {
                p += 8;
                sz -= 8;
            }
        }
    };

    auto try_rsb1 = [&](const BytecodeSpan& span) -> bool {
        const char* p = span.data;
        size_t sz = span.size;
        strip_roblox_header(p, sz);
        if (sz < 12) return false;
        std::vector<uint8_t> tmp(sz);
        std::memcpy(tmp.data(), p, sz);
        uint8_t key4[4];
        for (int i = 0; i < 4; ++i) {
            key4[i] = static_cast<uint8_t>(
                (tmp[i] ^ static_cast<uint8_t>("RSB1"[i])) - i * 41);
        }
        for (size_t i = 0; i < tmp.size(); ++i) {
            tmp[i] ^= static_cast<uint8_t>(key4[i & 3] + i * 41);
        }
        uint32_t unc_size = 0;
        uint32_t zmagic = 0;
        std::memcpy(&unc_size, tmp.data() + 4, sizeof(unc_size));
        std::memcpy(&zmagic, tmp.data() + 8, sizeof(zmagic));
        if (zmagic == 0xFD2FB528u && unc_size > 0 && unc_size < 64u * 1024u * 1024u) {
            std::string raw(unc_size, '\0');
            using ZstdDecompressFn = size_t (*)(void*, size_t, const void*, size_t);
            const size_t dec_res = resolve<ZstdDecompressFn>(
                g_api.base, rbx::offsets::script_bytecode::zstd_decompress)(
                &raw[0], unc_size, tmp.data() + 8, tmp.size() - 8);
            if (dec_res > 0 && dec_res <= unc_size) {
                raw.resize(dec_res);
                out_bc = std::move(raw);
                return true;
            }
        }
        return false;
    };

    auto read_varint = [](const char* d, size_t s, size_t& pos, uint32_t& out) -> bool {
        uint32_t res = 0;
        uint32_t shift = 0;
        while (pos < s && shift < 35) {
            const uint8_t b = static_cast<uint8_t>(d[pos++]);
            res |= static_cast<uint32_t>(b & 0x7fu) << shift;
            if ((b & 0x80u) == 0) {
                out = res;
                return true;
            }
            shift += 7;
        }
        return false;
    };

    auto try_raw_luau = [&](const BytecodeSpan& span) -> bool {
        const char* p = span.data;
        size_t sz = span.size;
        strip_roblox_header(p, sz);
        if (sz < 4) return false;
        const uint8_t b0 = static_cast<uint8_t>(p[0]);
        if (b0 < 3 || b0 > 6) return false;
        size_t pos = 1;
        if (b0 >= 4) {
            const uint8_t b1 = static_cast<uint8_t>(p[1]);
            if (b1 > 3) return false;
            pos = 2;
        }
        uint32_t str_cnt = 0;
        if (!read_varint(p, sz, pos, str_cnt) || str_cnt > sz) return false;
        out_bc.assign(p, sz);
        return true;
    };

    // ProtectedString layout: +0x00 source SharedString, +0x08 bytecode SharedString
    // Pass 1: prefer RSB1 compressed bytecode across all candidate offsets
    for (size_t ps_off : candidate_offs) {
        const uintptr_t ps_addr = reinterpret_cast<uintptr_t>(inst) + ps_off;
        BytecodeSpan span{};
        if (view_shared_string(reinterpret_cast<const void*>(ps_addr + 8), span) && try_rsb1(span)) {
            return true;
        }
    }
    // Pass 2: validated uncompressed Luau bytecode and source fallback
    for (size_t ps_off : candidate_offs) {
        const uintptr_t ps_addr = reinterpret_cast<uintptr_t>(inst) + ps_off;
        BytecodeSpan span{};
        if (view_shared_string(reinterpret_cast<const void*>(ps_addr + 8), span) && try_raw_luau(span)) {
            return true;
        }

        if (out_src.empty()) {
            BytecodeSpan src_span{};
            if (view_shared_string(reinterpret_cast<const void*>(ps_addr), src_span)) {
                out_src.assign(src_span.data, src_span.size);
            }
        }
    }
    return false;
}

uint32_t build_decomp_proto_recursive(const uint8_t* proto,
                                      DecompModule& mod,
                                      std::unordered_map<const void*, uint32_t>& memo) {
    if (!proto) return UINT32_MAX;
    auto it = memo.find(proto);
    if (it != memo.end()) return it->second;

    const uint32_t idx = static_cast<uint32_t>(mod.protos.size());
    mod.protos.emplace_back();
    memo[proto] = idx;

    DecompProto dp;
    dp.maxstacksize = proto[rbx_struct::proto_maxstacksize];
    dp.numparams = proto[rbx_struct::proto_numparams];
    dp.numupvalues = proto[rbx_struct::proto_nups];
    dp.is_vararg = proto[rbx_struct::proto_is_vararg];
    dp.linedefined = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_linedefined);

    const auto* dbg_ts = *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_debugname);
    if (dbg_ts) {
        const uint32_t len = *reinterpret_cast<const uint32_t*>(dbg_ts + rbx_struct::tstr_len);
        if (len > 0 && len < 4096) {
            dp.debugname.assign(reinterpret_cast<const char*>(dbg_ts + rbx_struct::tstr_data), len);
        }
    }

    const int32_t sizecode = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizecode);
    const uint32_t* code = *reinterpret_cast<const uint32_t* const*>(proto + rbx_struct::proto_code);
    if (code && sizecode > 0 && sizecode < 1000000) {
        dp.code.assign(code, code + sizecode);
        for (uint32_t pc = 0; pc < dp.code.size();) {
            const uint8_t wire_op = static_cast<uint8_t>(dp.code[pc] & 0xffu);
            const uint8_t canon_op = static_cast<uint8_t>(
                (static_cast<uint32_t>(wire_op) * rbx::offsets::script_bytecode::decode_key) & 0xffu);
            dp.code[pc] = (dp.code[pc] & ~0xffu) | canon_op;
            const int step = (canon_op < LOP__COUNT) ? Luau::getOpLength(static_cast<LuauOpcode>(canon_op)) : 1;
            pc += static_cast<uint32_t>(step > 0 ? step : 1);
        }
    }

    const int32_t sizep = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizep);
    const uint8_t* const* children = *reinterpret_cast<const uint8_t* const* const*>(proto + rbx_struct::proto_p);
    if (children && sizep > 0 && sizep < 65536) {
        dp.child_protos.reserve(static_cast<size_t>(sizep));
        for (int32_t i = 0; i < sizep; ++i) {
            dp.child_protos.push_back(build_decomp_proto_recursive(children[i], mod, memo));
        }
    }

    const int32_t sizek = *reinterpret_cast<const int32_t*>(proto + rbx_struct::proto_sizek);
    const uint8_t* k = *reinterpret_cast<const uint8_t* const*>(proto + rbx_struct::proto_k);
    if (k && sizek > 0 && sizek < 1000000) {
        dp.k.resize(static_cast<size_t>(sizek));
        for (int32_t i = 0; i < sizek; ++i) {
            const uint8_t* tv = k + static_cast<size_t>(i) * rbx_struct::tvalue_size;
            const int32_t tt = *reinterpret_cast<const int32_t*>(tv + rbx_struct::tvalue_tt_off);
            DecompConstant& dc = dp.k[i];
            if (tt == LUA_TBOOLEAN) {
                dc.kind = DecompConstant::Kind::Boolean;
                dc.bool_val = (*reinterpret_cast<const int32_t*>(tv) != 0);
            } else if (tt == LUA_TNUMBER) {
                dc.kind = DecompConstant::Kind::Number;
                std::memcpy(&dc.num_val, tv, sizeof(double));
            } else if (tt == LUA_TVECTOR) {
                dc.kind = DecompConstant::Kind::Vector;
                float v[3] = {};
                std::memcpy(v, tv, sizeof(v));
                dc.vec_val[0] = v[0];
                dc.vec_val[1] = v[1];
                dc.vec_val[2] = v[2];
            } else if (tt == LUA_TSTRING) {
                const uint8_t* ts = *reinterpret_cast<const uint8_t* const*>(tv);
                dc.kind = DecompConstant::Kind::String;
                if (ts) {
                    const uint32_t len = *reinterpret_cast<const uint32_t*>(ts + rbx_struct::tstr_len);
                    if (len > 0 && len < 10000000) {
                        dc.str_val.assign(reinterpret_cast<const char*>(ts + rbx_struct::tstr_data), len);
                    }
                }
            } else if (tt == LUA_TTABLE) {
                dc.kind = DecompConstant::Kind::Table;
            } else if (tt == LUA_TFUNCTION) {
                const auto* cl = *reinterpret_cast<const uint8_t* const*>(tv);
                if (cl && cl[rbx_struct::cl_isC] == 0) {
                    const auto* cp = *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p);
                    dc.kind = DecompConstant::Kind::Closure;
                    dc.closure_proto_idx = build_decomp_proto_recursive(cp, mod, memo);
                }
            }
        }
    }

    mod.protos[idx] = std::move(dp);
    return idx;
}

int l_getscriptbytecode_raw(lua_State* L) {
    std::string bc;
    std::string src;
    if (!read_script_protected_bytecode(L, 1, bc, src) || bc.empty()) {
        g_api.pushnil(L);
        return 1;
    }
    push_std_string(L, bc);
    return 1;
}

int l_decompile(lua_State* L) {
    if (g_api.gettop(L) < 1) {
        if (g_api.error) {
            g_api.pushstring(L, "expected script Instance or function for decompile");
            g_api.error(L);
        }
        g_api.pushstring(L, "");
        return 1;
    }

    const int t = g_api.type(L, 1);
    if (t == LUA_TFUNCTION) {
        if (g_api.iscfunction(L, 1)) {
            g_api.pushstring(L, "-- C closure\n");
            return 1;
        }
        const auto* cl = unwrap_inactive_proto_closure(L, 1);
        const auto* proto = cl ? *reinterpret_cast<const uint8_t* const*>(cl + rbx_struct::cl_l_p) : nullptr;
        if (!proto) {
            g_api.pushstring(L, "-- Missing function prototype\n");
            return 1;
        }
        DecompModule mod;
        mod.version = LBC_VERSION_TARGET;
        std::unordered_map<const void*, uint32_t> memo;
        mod.main_proto = build_decomp_proto_recursive(proto, mod, memo);
        const std::string src = decompile_module(mod);
        push_std_string(L, src);
        return 1;
    }

    if (is_userdata_type(L, 1, "Instance")) {
        std::string bc;
        std::string plain;
        if (read_script_protected_bytecode(L, 1, bc, plain)) {
            const std::string src = decompile_luau_bytecode(bc, /*decode_wire_opcodes=*/true);
            push_std_string(L, src);
            return 1;
        }
        if (!plain.empty()) {
            push_std_string(L, plain);
            return 1;
        }
        g_api.pushstring(L, "-- Script has no bytecode\n");
        return 1;
    }

    if (g_api.error) {
        g_api.pushstring(L, "expected script Instance or function for decompile");
        g_api.error(L);
    }
    g_api.pushstring(L, "");
    return 1;
}

int l_getsignalarguments(lua_State* L) {
    const void* desc = get_signal_event_descriptor(L, 1);
    const auto args = collect_signal_args(desc);
    g_api.createtable(L, static_cast<int>(args.size()), 0);
    for (size_t i = 0; i < args.size(); ++i) {
        push_std_string(L, args[i].type);
        g_api.rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

int l_getsignalargumentsinfo(lua_State* L) {
    const void* desc = get_signal_event_descriptor(L, 1);
    const auto args = collect_signal_args(desc);
    g_api.createtable(L, static_cast<int>(args.size()), 0);
    for (size_t i = 0; i < args.size(); ++i) {
        g_api.createtable(L, 0, 2);
        push_std_string(L, args[i].name);
        g_api.setfield(L, -2, "Name");
        push_std_string(L, args[i].type);
        g_api.setfield(L, -2, "Type");
        g_api.rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

int l_getsignalwhitelist(lua_State* L) {
    g_api.createtable(L, 0, 0);
    if (!g_api.base) return 1;

    const void* root = nullptr;
    g_api.rawgetfield(L, LUA_GLOBALSINDEX, "game");
    if (g_api.type(L, -1) == LUA_TUSERDATA) {
        root = get_instance_class_desc(L, -1);
    }
    pop(L, 1);

    if (!root && g_api.getmetatable(L, LUA_GLOBALSINDEX)) {
        g_api.rawgetfield(L, -1, "__index");
        if (g_api.type(L, -1) == LUA_TTABLE) {
            g_api.rawgetfield(L, -1, "game");
            if (g_api.type(L, -1) == LUA_TUSERDATA) {
                root = get_instance_class_desc(L, -1);
            }
            pop(L, 1);
        }
        pop(L, 2);
    }

    if (root && get_descriptor_rtti_name(root)) {
        for (int depth = 0; depth < 32; ++depth) {
            const void* parent = *reinterpret_cast<const void* const*>(
                reinterpret_cast<uintptr_t>(root) + rbx::offsets::reflection::cd_parent);
            if (!parent || (reinterpret_cast<uintptr_t>(parent) & (sizeof(uintptr_t) - 1)) != 0 ||
                !get_descriptor_rtti_name(parent)) {
                break;
            }
            root = parent;
        }
    } else {
        const void* fallback_root = reinterpret_cast<const void*>(
            g_api.base + rbx::offsets::reflection::cd_root);
        if (get_descriptor_rtti_name(fallback_root)) {
            root = fallback_root;
        } else {
            root = nullptr;
        }
    }
    if (!root) return 1;

    struct EventContainerEntry {
        const void* name;
        const void* desc;
    };

    std::vector<const void*> queue;
    std::unordered_set<const void*> visited;
    std::unordered_set<const void*> seen_events;
    queue.push_back(root);
    visited.insert(root);

    int out_idx = 1;
    for (size_t qi = 0; qi < queue.size() && visited.size() < 16384; ++qi) {
        const void* cd = queue[qi];
        const uintptr_t cd_addr = reinterpret_cast<uintptr_t>(cd);
        if (!get_descriptor_rtti_name(cd)) continue;

        const void* const* sub_begin = *reinterpret_cast<const void* const* const*>(
            cd_addr + rbx::offsets::reflection::cd_subclasses_begin);
        const void* const* sub_end = *reinterpret_cast<const void* const* const*>(
            cd_addr + rbx::offsets::reflection::cd_subclasses_end);
        if (sub_begin && sub_end > sub_begin &&
            (reinterpret_cast<uintptr_t>(sub_begin) & (sizeof(uintptr_t) - 1)) == 0 &&
            static_cast<size_t>(sub_end - sub_begin) <= 8192) {
            for (const void* const* it = sub_begin; it < sub_end; ++it) {
                const void* child = *it;
                if (child && (reinterpret_cast<uintptr_t>(child) & (sizeof(uintptr_t) - 1)) == 0 &&
                    visited.insert(child).second) {
                    queue.push_back(child);
                }
            }
        }

        const std::string parent_name = safe_descriptor_name(cd);
        if (parent_name.empty()) continue;

        auto emit_if_replicable = [&](const void* desc) {
            if (!desc || (reinterpret_cast<uintptr_t>(desc) & (sizeof(uintptr_t) - 1)) != 0) return;
            if (!is_remote_event_desc(desc)) return;
            const void* owner = *reinterpret_cast<const void* const*>(
                reinterpret_cast<uintptr_t>(desc) + rbx::offsets::reflection::desc_owner);
            if (owner != cd) return;
            if (!can_remote_event_replicate(desc)) return;
            if (!seen_events.insert(desc).second) return;

            const std::string ev_name = safe_descriptor_name(desc);
            if (ev_name.empty()) return;

            g_api.createtable(L, 0, 2);
            push_std_string(L, ev_name);
            g_api.setfield(L, -2, "Event");
            push_std_string(L, parent_name);
            g_api.setfield(L, -2, "Parent");
            g_api.rawseti(L, -2, out_idx++);
        };

        // Primary: Events MemberDescriptorContainer (populated at static init even before class use)
        const uintptr_t ev_addr = cd_addr + rbx::offsets::reflection::cd_events;
        const auto* ev_begin = *reinterpret_cast<const EventContainerEntry* const*>(ev_addr + 0x00);
        const auto* ev_end = *reinterpret_cast<const EventContainerEntry* const*>(ev_addr + 0x08);
        if (ev_begin && ev_end > ev_begin &&
            (reinterpret_cast<uintptr_t>(ev_begin) & (sizeof(uintptr_t) - 1)) == 0 &&
            static_cast<size_t>(ev_end - ev_begin) <= 4096) {
            for (const EventContainerEntry* it = ev_begin; it < ev_end; ++it) {
                emit_if_replicable(it->desc);
            }
        }

        // Secondary: unified member map (when built)
        const uintptr_t map_addr = cd_addr + rbx::offsets::reflection::cd_member_map;
        const uint32_t count = *reinterpret_cast<const uint32_t*>(map_addr + 0x00);
        const MemberEntry* entries = *reinterpret_cast<const MemberEntry* const*>(map_addr + 0x20);
        if (entries && count > 0 && count <= 8192) {
            for (uint32_t mi = 0; mi < count; ++mi) {
                const MemberEntry& entry = entries[mi];
                if (entry.desc && entry.kind != 0) {
                    emit_if_replicable(entry.desc);
                }
            }
        }
    }
    return 1;
}

// Physics network ownership check against LocalPlayer's peerId (fallback ReceiveAge < 0).
int l_isnetworkowner_raw(lua_State* L) {
    if (!g_api.base || !is_userdata_type(L, 1, "Instance")) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* ud = g_api.touserdata(L, 1);
    void* part = ud ? *reinterpret_cast<void* const*>(ud) : nullptr;
    if (!part || (reinterpret_cast<uintptr_t>(part) & (sizeof(uintptr_t) - 1)) != 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* prim = *reinterpret_cast<void* const*>(
        reinterpret_cast<uintptr_t>(part) + rbx::offsets::network::part_primitive);
    if (!prim || (reinterpret_cast<uintptr_t>(prim) & (sizeof(uintptr_t) - 1)) != 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }

    uint32_t local_peer = 0;
    if (is_userdata_type(L, 2, "Instance")) {
        void* lp_ud = g_api.touserdata(L, 2);
        void* lp = lp_ud ? *reinterpret_cast<void* const*>(lp_ud) : nullptr;
        if (lp && (reinterpret_cast<uintptr_t>(lp) & (sizeof(uintptr_t) - 1)) == 0) {
            local_peer = *reinterpret_cast<const uint32_t*>(
                reinterpret_cast<uintptr_t>(lp) + rbx::offsets::network::player_peer_id);
        }
    }

    using GetRootPrimFn = void* (*)(void*);
    void* root_prim = resolve<GetRootPrimFn>(
        g_api.base, rbx::offsets::network::get_root_primitive)(prim);
    if (root_prim && (reinterpret_cast<uintptr_t>(root_prim) & (sizeof(uintptr_t) - 1)) == 0) {
        const bool use_alt = (*reinterpret_cast<const uint8_t*>(
            g_api.base + rbx::offsets::network::owner_offset_fflag) & 1) != 0;
        const size_t peer_off = use_alt ? rbx::offsets::network::owner_peer_alt
                                        : rbx::offsets::network::owner_peer_default;
        const uint32_t owner_peer = *reinterpret_cast<const uint32_t*>(
            reinterpret_cast<uintptr_t>(root_prim) + peer_off);
        if (local_peer != 0 && owner_peer != 0) {
            g_api.pushboolean(L, owner_peer == local_peer ? 1 : 0);
            return 1;
        }
    }

    using GetReceiveAgeFn = float (*)(void*);
    const float age = resolve<GetReceiveAgeFn>(
        g_api.base, rbx::offsets::network::get_receive_age)(prim);
    g_api.pushboolean(L, age < 0.0f ? 1 : 0);
    return 1;
}

// ---------------------------------------------------------------------------
// Teleport Queue & Parallel Luau (Actor) Execution
// ---------------------------------------------------------------------------

int l_queue_on_teleport(lua_State* L) {
    if (g_api.gettop(L) < 1 || !g_api.isstring(L, 1)) {
        if (g_api.error) {
            g_api.pushstring(L, "queue_on_teleport expects a string");
            g_api.error(L);
        }
        return 0;
    }
    enqueue_teleport_script(to_std_string(L, 1));
    return 0;
}

int l_clearteleportqueue(lua_State* /*L*/) {
    clear_teleport_queue();
    return 0;
}

bool is_instance_of_class(void* inst, const char* class_name) noexcept {
    if (!inst || !class_name) return false;
    if ((reinterpret_cast<uintptr_t>(inst) & (sizeof(uintptr_t) - 1)) != 0) return false;
    const void* cd = *reinterpret_cast<const void* const*>(
        reinterpret_cast<uintptr_t>(inst) + rbx::offsets::instance::class_desc);
    for (int depth = 0; cd && depth < 32; ++depth) {
        if ((reinterpret_cast<uintptr_t>(cd) & (sizeof(uintptr_t) - 1)) != 0) break;
        const std::string name = safe_descriptor_name(cd);
        if (name == class_name) return true;
        cd = *reinterpret_cast<const void* const*>(
            reinterpret_cast<uintptr_t>(cd) + rbx::offsets::reflection::cd_parent);
    }
    return false;
}

void push_value_across_vms(lua_State* src, int idx, lua_State* dst, bool same_global) {
    const int tt = g_api.type(src, idx);
    if (tt == LUA_TBOOLEAN) {
        g_api.pushboolean(dst, g_api.toboolean(src, idx) ? 1 : 0);
    } else if (tt == LUA_TNUMBER) {
        g_api.pushnumber(dst, g_api.tonumberx(src, idx, nullptr));
    } else if (tt == LUA_TSTRING) {
        size_t len = 0;
        const char* s = g_api.tolstring(src, idx, &len);
        g_api.pushlstring(dst, s ? s : "", len);
    } else if (same_global && tt != LUA_TNONE) {
        if (const uint8_t* tv = stack_tvalue_at(src, idx)) {
            push_raw_tvalue(dst, tv);
            return;
        }
        g_api.pushnil(dst);
    } else {
        g_api.pushnil(dst);
    }
}

void spawn_code_on_thread(lua_State* caller_L, lua_State* target_L,
                          const std::string& code, const char* chunk_name,
                          int first_extra_arg) {
    std::string bytecode;
    if (!compile_luau(code, bytecode)) {
        if (g_api.error) {
            push_std_string(caller_L, bytecode);
            g_api.error(caller_L);
        }
        return;
    }

    alterror::install_executor_env(g_api.base, target_L);

    const int saved_top = g_api.gettop(target_L);
    lua_State* T = g_api.newthread(target_L);
    if (!T) {
        g_api.settop(target_L, saved_top);
        if (g_api.error) {
            g_api.pushstring(caller_L, "failed to create execution thread");
            g_api.error(caller_L);
        }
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
    alterror::apply_executor_thread_env(g_api.base, T);

    if (alterror::load_luau_bytecode(g_api.base, T, chunk_name, bytecode.data(), bytecode.size()) != 0) {
        const std::string err = to_std_string(T, -1);
        g_api.settop(target_L, saved_top);
        if (g_api.error) {
            push_std_string(caller_L, err.empty() ? "luau_load failed" : err);
            g_api.error(caller_L);
        }
        return;
    }
    alterror::apply_executor_env(g_api.base, T);

    const uintptr_t src_global = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(caller_L) + rbx_struct::state_global);
    const uintptr_t dst_global = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(T) + rbx_struct::state_global);
    const bool same_global = (src_global != 0 && src_global == dst_global);

    const int caller_top = g_api.gettop(caller_L);
    for (int i = first_extra_arg; i <= caller_top; ++i) {
        push_value_across_vms(caller_L, i, T, same_global);
    }

    using TaskSpawnFn = int (*)(lua_State*);
    auto* p_task_spawn = resolve<TaskSpawnFn>(g_api.base, rbx::offsets::luau::task_spawn);
    auto* p_task_defer = resolve<TaskSpawnFn>(g_api.base, rbx::offsets::luau::task_defer);
    if (p_task_spawn) {
        p_task_spawn(T);
    } else if (p_task_defer) {
        p_task_defer(T);
    }
    g_api.settop(target_L, saved_top);
}

int l_isparallel(lua_State* L) {
    if (!g_api.base) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    using GetGsFn = void* (*)(lua_State*);
    using GetScFn = void* (*)(lua_State*);
    void* gs = resolve<GetGsFn>(g_api.base, rbx::offsets::actor::get_global_state_ptr)(L);
    if (!gs || (reinterpret_cast<uintptr_t>(gs) & (sizeof(uintptr_t) - 1)) != 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const bool is_actor_vm = (*reinterpret_cast<const uint8_t*>(
        reinterpret_cast<uintptr_t>(gs) + rbx::offsets::actor::gs_is_actor_vm) & 1u) != 0;
    if (!is_actor_vm) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* sc = resolve<GetScFn>(g_api.base, rbx::offsets::script_context::get_from_state)(L);
    if (!sc || (reinterpret_cast<uintptr_t>(sc) & (sizeof(uintptr_t) - 1)) != 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* par = *reinterpret_cast<void* const*>(
        reinterpret_cast<uintptr_t>(sc) + rbx::offsets::actor::sc_parallel_ptr);
    const bool in_parallel = par && (reinterpret_cast<uintptr_t>(par) & (sizeof(uintptr_t) - 1)) == 0 &&
                             (*reinterpret_cast<const uint8_t*>(
                                 reinterpret_cast<uintptr_t>(par) + rbx::offsets::actor::parallel_running_off) & 1u) != 0;
    g_api.pushboolean(L, in_parallel ? 1 : 0);
    return 1;
}

int l_run_on_actor(lua_State* L) {
    if (!g_api.base || g_api.gettop(L) < 2 || !is_userdata_type(L, 1, "Instance") || !g_api.isstring(L, 2)) {
        if (g_api.error) {
            g_api.pushstring(L, "run_on_actor expects (Actor, string, ...)");
            g_api.error(L);
        }
        return 0;
    }
    void* ud = g_api.touserdata(L, 1);
    void* actor_inst = ud ? *reinterpret_cast<void* const*>(ud) : nullptr;
    if (!is_instance_of_class(actor_inst, "Actor")) {
        if (g_api.error) {
            g_api.pushstring(L, "run_on_actor argument #1 must be an Actor");
            g_api.error(L);
        }
        return 0;
    }

    using GetScFn = void* (*)(lua_State*);
    void* sc = resolve<GetScFn>(g_api.base, rbx::offsets::script_context::get_from_state)(L);
    if (!sc) {
        if (g_api.error) {
            g_api.pushstring(L, "ScriptContext unavailable");
            g_api.error(L);
        }
        return 0;
    }

    using GetActorLuaStateFn = lua_State* (*)(void*, const uint32_t*, void**);
    const uint32_t actor_vm_identity = 2; // stateIndex 0 (client Actor VM shared with LocalScripts)
    void* actor_arg = actor_inst;
    lua_State* L_actor = resolve<GetActorLuaStateFn>(
        g_api.base, rbx::offsets::actor::get_actor_lua_state)(sc, &actor_vm_identity, &actor_arg);
    if (!L_actor) {
        if (g_api.error) {
            g_api.pushstring(L, "failed to acquire Actor Lua state");
            g_api.error(L);
        }
        return 0;
    }

    const std::string code = to_std_string(L, 2);
    spawn_code_on_thread(L, L_actor, code, "@alterror_actor", 3);
    return 0;
}

int l_run_on_thread(lua_State* L) {
    if (!g_api.base || g_api.gettop(L) < 2 || g_api.type(L, 1) != LUA_TTHREAD || !g_api.isstring(L, 2)) {
        if (g_api.error) {
            g_api.pushstring(L, "run_on_thread expects (thread, string, ...)");
            g_api.error(L);
        }
        return 0;
    }
    const uint8_t* tv = stack_tvalue_at(L, 1);
    lua_State* target_L = tv ? *reinterpret_cast<lua_State* const*>(tv) : nullptr;
    if (!target_L) {
        if (g_api.error) {
            g_api.pushstring(L, "invalid thread");
            g_api.error(L);
        }
        return 0;
    }
    const std::string code = to_std_string(L, 2);
    spawn_code_on_thread(L, target_L, code, "@alterror_thread", 3);
    return 0;
}

// ---------------------------------------------------------------------------
// FastFlags & FPS Cap
// ---------------------------------------------------------------------------

void* find_flog_var(const std::string& name) {
    if (!g_api.base || name.empty()) return nullptr;
    void** reg_ptr = resolve<void**>(g_api.base, rbx::offsets::flog::var_registry_ptr);
    void* registry = reg_ptr ? *reg_ptr : nullptr;
    if (!registry) return nullptr;
    using FindFn = void* (*)(void*, const std::string*);
    void* entry = resolve<FindFn>(g_api.base, rbx::offsets::flog::var_registry_find)(registry, &name);
    if (!entry) return nullptr;
    return *reinterpret_cast<void* const*>(reinterpret_cast<uintptr_t>(entry) + 0x28);
}

const char* flog_type_to_str(int t) noexcept {
    switch (t) {
        case 1: return "log";
        case 2: return "string";
        case 3: return "int";
        case 4: return "flag";
        default: return nullptr;
    }
}

int l_getfflagtype(lua_State* L) {
    const std::string name = to_std_string(L, 1);
    void* var = find_flog_var(name);
    if (!var) {
        g_api.pushnil(L);
        return 1;
    }
    void* const* vt = *reinterpret_cast<void* const* const*>(var);
    if (!vt) {
        g_api.pushnil(L);
        return 1;
    }
    using GetTypeFn = int (*)(void*);
    const int t = reinterpret_cast<GetTypeFn>(vt[0xc8 / 8])(var);
    const char* s = flog_type_to_str(t);
    if (s) {
        g_api.pushstring(L, s);
    } else {
        g_api.pushnil(L);
    }
    return 1;
}

int l_getfflag(lua_State* L) {
    const std::string name = to_std_string(L, 1);
    void* var = find_flog_var(name);
    if (!var) {
        g_api.pushnil(L);
        return 1;
    }
    void* const* vt = *reinterpret_cast<void* const* const*>(var);
    if (!vt) {
        g_api.pushnil(L);
        return 1;
    }
    using GetStrFn = std::string (*)(void*);
    const std::string val = reinterpret_cast<GetStrFn>(vt[0x68 / 8])(var);
    push_std_string(L, val);
    return 1;
}

int l_setfflag(lua_State* L) {
    const std::string name = to_std_string(L, 1);
    const std::string val = to_std_string(L, 2);
    using SetStrFn = bool (*)(const std::string*, const std::string*, int, int, int);
    // Use registry variable lookup + vtable if available, fallback cleanly
    if (g_api.base) {
        auto* fn = resolve<SetStrFn>(g_api.base, rbx::offsets::flog::var_set_str);
        if (fn) {
            const bool ok = fn(&name, &val, 0, 0, 0);
            g_api.pushboolean(L, ok ? 1 : 0);
            return 1;
        }
    }
    g_api.pushboolean(L, 0);
    return 1;
}

std::atomic<int32_t> g_configured_fps{60};

int l_setfpscap(lua_State* L) {
    int32_t cap = static_cast<int32_t>(g_api.tonumberx(L, 1, nullptr));
    if (cap < 0) cap = 0;
    g_configured_fps.store(cap, std::memory_order_relaxed);
    if (g_api.base) {
        *resolve<int32_t*>(g_api.base, rbx::offsets::task_scheduler::target_fps_fflag) = cap;
        void* const* ts_ptr = resolve<void* const*>(g_api.base, rbx::offsets::task_scheduler::singleton_ptr);
        if (ts_ptr && *ts_ptr) {
            *reinterpret_cast<int32_t*>(
                reinterpret_cast<uintptr_t>(*ts_ptr) + rbx::offsets::task_scheduler::fps_cap) = cap;
        }
    }
    return 0;
}

int l_getfpscap(lua_State* L) {
    g_api.pushinteger(L, g_configured_fps.load(std::memory_order_relaxed));
    return 1;
}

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

    apply_executor_thread_env(g_api.base, T);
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
    const int rc = safe_pcall(T, 0, 0, 0);
    if (rc != 0) {
        const int t = g_api.type(T, -1);
        const char* tname = g_api.typename_fn ? g_api.typename_fn(T, t) : "?";
        std::string err = to_std_string(T, -1);
        if (g_api.stdout_printf) {
            g_api.stdout_printf(3, "[Alterror] %s runtime error (rc=%d type=%s): %s",
                                name, rc, tname ? tname : "?", err.c_str());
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
        g_api.rawgetfield(L_vm, LUA_REGISTRYINDEX, kRegGenv);
        const bool already = (g_api.type(L_vm, -1) == LUA_TTABLE);
        pop(L_vm, 1);
        if (already) {
            return;
        }
    }

    const int saved_top = g_api.gettop(L_vm);

    // 1. Weak-keyed closure & thread tracking tables + hook target map in registry
    g_api.createtable(L_vm, 0, 0);
    g_api.createtable(L_vm, 0, 1);
    g_api.pushstring(L_vm, "k");
    g_api.setfield(L_vm, -2, "__mode");
    g_api.setmetatable(L_vm, -2);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegClosures);

    g_api.createtable(L_vm, 0, 0);
    g_api.createtable(L_vm, 0, 1);
    g_api.pushstring(L_vm, "k");
    g_api.setfield(L_vm, -2, "__mode");
    g_api.setmetatable(L_vm, -2);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegOurThreads);

    g_api.createtable(L_vm, 0, 0);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegHooks);

    g_api.createtable(L_vm, 0, 0);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegOrigHooks);

    g_api.createtable(L_vm, 0, 0);
    g_api.createtable(L_vm, 0, 1);
    g_api.pushstring(L_vm, "k");
    g_api.setfield(L_vm, -2, "__mode");
    g_api.setmetatable(L_vm, -2);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegInactiveProtos);

    // 2. Populate real Game VM _G / shared onto L_vm->gt before saving renv
    populate_renv_global_refs(L_vm, LUA_GLOBALSINDEX);

    // Save real Game VM globals as __alterror_renv
    g_api.pushvalue(L_vm, LUA_GLOBALSINDEX);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegRenv);

    // 3. Create executor global table __alterror_genv with __index = __alterror_renv
    g_api.createtable(L_vm, 0, 64);
    if (g_api.setsafeenv) g_api.setsafeenv(L_vm, -1, 0);
    g_genv_ptr.store(g_api.topointer(L_vm, -1), std::memory_order_release);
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
    register_fn(L_vm, -1, "getthreadidentity", l_getthreadidentity);
    register_fn(L_vm, -1, "setthreadidentity", l_setthreadidentity);
    register_fn(L_vm, -1, "__alterror_set_raw_identity", l_set_raw_identity);
    register_fn(L_vm, -1, "isrbxactive", l_isrbxactive);
    register_fn(L_vm, -1, "isourthread", l_isourthread);
    register_fn(L_vm, -1, "getscriptfromthread", l_getscriptfromthread);
    register_fn(L_vm, -1, "gethwid", l_gethwid);
    register_fn(L_vm, -1, "setfpscap", l_setfpscap);
    register_fn(L_vm, -1, "getfpscap", l_getfpscap);
    register_fn(L_vm, -1, "getfflag", l_getfflag);
    register_fn(L_vm, -1, "getfflagtype", l_getfflagtype);
    register_fn(L_vm, -1, "setfflag", l_setfflag);

    register_fn(L_vm, -1, "loadstring", l_loadstring);
    register_fn(L_vm, -1, "__alterror_compile_luau", l_compile_luau_helper);
    register_fn(L_vm, -1, "__alterror_load_bytecode", l_load_bytecode_helper);
    register_fn(L_vm, -1, "__alterror_getscriptbytecode_raw", l_getscriptbytecode_raw);
    register_fn(L_vm, -1, "decompile", l_decompile);
    register_fn(L_vm, -1, "getfunctionhash", l_getfunctionhash);
    register_fn(L_vm, -1, "iscclosure", l_iscclosure);
    register_fn(L_vm, -1, "islclosure", l_islclosure);
    register_fn(L_vm, -1, "isexecutorclosure", l_isexecutorclosure);
    register_fn(L_vm, -1, "newcclosure", l_newcclosure);
    register_fn(L_vm, -1, "isnewcclosure", l_isnewcclosure);
    register_fn(L_vm, -1, "newlclosure", l_newlclosure);
    register_fn(L_vm, -1, "clonefunction", l_clonefunction);
    register_fn(L_vm, -1, "hookfunction", l_hookfunction);
    register_fn(L_vm, -1, "restorefunction", l_restorefunction);
    register_fn(L_vm, -1, "isfunctionhooked", l_isfunctionhooked);
    register_fn(L_vm, -1, "__alterror_get_hook", l_get_hook);

    register_fn(L_vm, -1, "getrawmetatable", l_getrawmetatable);
    register_fn(L_vm, -1, "setrawmetatable", l_setrawmetatable);
    register_fn(L_vm, -1, "setreadonly", l_setreadonly);
    register_fn(L_vm, -1, "isreadonly", l_isreadonly);
    register_fn(L_vm, -1, "makereadonly", l_makereadonly);
    register_fn(L_vm, -1, "makewritable", l_makewritable);
    register_fn(L_vm, -1, "getnamecallmethod", l_getnamecallmethod);
    register_fn(L_vm, -1, "setnamecallmethod", l_setnamecallmethod);
    register_fn(L_vm, -1, "__alterror_disable_udatadirect", l_disable_udatadirect);
    register_fn(L_vm, -1, "__alterror_install_instance_hooks", l_install_instance_c_hooks);
    register_fn(L_vm, -1, "__alterror_install_signal_hooks", l_install_signal_c_hooks);
    register_fn(L_vm, -1, "__alterror_signal_key", l_signal_bucket_key);
    register_fn(L_vm, -1, "__alterror_log_line", l_log_line);

    register_fn(L_vm, -1, "getgc", l_getgc);
    register_fn(L_vm, -1, "filtergc", l_filtergc);
    register_fn(L_vm, -1, "getinstances", l_getinstances);
    register_fn(L_vm, -1, "isscriptable", l_isscriptable);
    register_fn(L_vm, -1, "setscriptable", l_setscriptable);
    register_fn(L_vm, -1, "gethiddenproperty", l_gethiddenproperty);
    register_fn(L_vm, -1, "sethiddenproperty", l_sethiddenproperty);
    register_fn(L_vm, -1, "getproperties", l_getproperties);
    register_fn(L_vm, -1, "gethiddenproperties", l_gethiddenproperties);
    register_fn(L_vm, -1, "cansignalreplicate", l_cansignalreplicate);
    register_fn(L_vm, -1, "replicatesignal", l_replicatesignal);
    register_fn(L_vm, -1, "getsignalarguments", l_getsignalarguments);
    register_fn(L_vm, -1, "getsignalargumentsinfo", l_getsignalargumentsinfo);
    register_fn(L_vm, -1, "getsignalwhitelist", l_getsignalwhitelist);
    register_fn(L_vm, -1, "__alterror_isnetworkowner_raw", l_isnetworkowner_raw);
    register_fn(L_vm, -1, "__alterror_debug_setsafeenv", l_debug_setsafeenv);
    register_fn(L_vm, -1, "__alterror_debug_getsafeenv", l_debug_getsafeenv);
    register_fn(L_vm, -1, "__alterror_debug_setname", l_debug_setname);
    register_fn(L_vm, -1, "__alterror_debug_setinfo", l_debug_setinfo);
    register_fn(L_vm, -1, "__alterror_getclosureenv", l_getclosureenv);
    register_fn(L_vm, -1, "__alterror_getsenv_raw", l_getsenv_raw);
    register_fn(L_vm, -1, "__alterror_getrunningscripts_raw", l_getrunningscripts_raw);
    register_fn(L_vm, -1, "__alterror_is_module_loaded_raw", l_is_module_loaded_raw);
    register_fn(L_vm, -1, "__alterror_fireproximityprompt_raw", l_fireproximityprompt_raw);
    register_fn(L_vm, -1, "__alterror_validate_signal_args", l_validate_signal_args);
    register_fn(L_vm, -1, "__alterror_make_debug_info_hook", l_make_debug_info_hook);
    register_fn(L_vm, -1, "__alterror_make_task_wait_hook", l_make_task_wait_hook);
    register_fn(L_vm, -1, "__alterror_apply_thread_env", l_apply_thread_env);

    register_fn(L_vm, -1, "__alterror_debug_getupvalue", l_debug_getupvalue);
    register_fn(L_vm, -1, "__alterror_debug_setupvalue", l_debug_setupvalue);
    register_fn(L_vm, -1, "__alterror_debug_getupvalues", l_debug_getupvalues);
    register_fn(L_vm, -1, "__alterror_debug_getconstant", l_debug_getconstant);
    register_fn(L_vm, -1, "__alterror_debug_getconstants", l_debug_getconstants);
    register_fn(L_vm, -1, "__alterror_debug_setconstant", l_debug_setconstant);
    register_fn(L_vm, -1, "__alterror_debug_getproto", l_debug_getproto);
    register_fn(L_vm, -1, "__alterror_debug_getprotos", l_debug_getprotos);
    register_fn(L_vm, -1, "__alterror_debug_getstack", l_debug_getstack);
    register_fn(L_vm, -1, "__alterror_debug_setstack", l_debug_setstack);

    register_fn(L_vm, -1, "cloneref", l_cloneref);
    register_fn(L_vm, -1, "compareinstances", l_compareinstances);
    register_fn(L_vm, -1, "getcustomasset", l_getcustomasset);

    g_api.createtable(L_vm, 0, 3);
    register_fn(L_vm, -1, "invalidate", l_cache_invalidate);
    register_fn(L_vm, -1, "iscached", l_cache_iscached);
    register_fn(L_vm, -1, "replace", l_cache_replace);
    g_api.setfield(L_vm, -2, "cache");

    register_fn(L_vm, -1, "__alterror_httpget", l_httpget);
    register_fn(L_vm, -1, "__alterror_httppost", l_httppost);
    register_fn(L_vm, -1, "__alterror_http_start", l_http_start);
    register_fn(L_vm, -1, "__alterror_http_poll", l_http_poll);
    register_fn(L_vm, -1, "__alterror_http_wait", l_http_wait);
    register_fn(L_vm, -1, "request", l_request);
    register_fn(L_vm, -1, "__alterror_ws_connect", l_ws_connect);
    register_fn(L_vm, -1, "__alterror_ws_send", l_ws_send);
    register_fn(L_vm, -1, "__alterror_ws_close", l_ws_close);
    register_fn(L_vm, -1, "__alterror_ws_poll", l_ws_poll);

    // Regex subtable
    g_api.createtable(L_vm, 0, 2);
    register_fn(L_vm, -1, "new", l_regex_new);
    register_fn(L_vm, -1, "Escape", l_regex_escape);
    g_api.setfield(L_vm, -2, "Regex");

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
    register_fn(L_vm, -1, "setrbxclipboard", l_setclipboard);
    register_fn(L_vm, -1, "messagebox", l_messagebox);
    register_fn(L_vm, -1, "queue_on_teleport", l_queue_on_teleport);
    register_fn(L_vm, -1, "queueonteleport", l_queue_on_teleport);
    register_fn(L_vm, -1, "clearteleportqueue", l_clearteleportqueue);
    register_fn(L_vm, -1, "clear_teleport_queue", l_clearteleportqueue);
    register_fn(L_vm, -1, "isparallel", l_isparallel);
    register_fn(L_vm, -1, "checkparallel", l_isparallel);
    register_fn(L_vm, -1, "run_on_actor", l_run_on_actor);
    register_fn(L_vm, -1, "run_on_thread", l_run_on_thread);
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
    register_fn(L_vm, -1, "hmac", l_crypt_hmac);
    register_fn(L_vm, -1, "random", l_crypt_random);
    register_fn(L_vm, -1, "generatebytes", l_crypt_generatebytes);
    register_fn(L_vm, -1, "generatekey", l_crypt_generatekey);
    g_api.setfield(L_vm, -2, "crypt");

    // Store __alterror_genv in registry
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegGenv);

    // Anchor reusable yield-continuation C closure and fast C hook tables in registry
    g_api.pushcclosurek(L_vm, c_yield_noop, "__alterror_yield_cont", 0, c_yield_cont);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegYieldCont);

    g_api.createtable(L_vm, 0, 8);
    g_api.pushvalue(L_vm, -1);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegRenderSteps);
    g_api.rawgetfield(L_vm, LUA_REGISTRYINDEX, kRegGenv);
    g_api.insert(L_vm, -2);
    g_api.setfield(L_vm, -2, "__alterror_render_steps");
    pop(L_vm, 1);

    g_api.createtable(L_vm, 0, 8);
    g_api.createtable(L_vm, 0, 1);
    g_api.pushstring(L_vm, "k");
    g_api.setfield(L_vm, -2, "__mode");
    g_api.setmetatable(L_vm, -2);
    g_api.pushvalue(L_vm, -1);
    g_api.rawsetfield(L_vm, LUA_REGISTRYINDEX, kRegCallbacks);
    g_api.rawgetfield(L_vm, LUA_REGISTRYINDEX, kRegGenv);
    g_api.insert(L_vm, -2);
    g_api.setfield(L_vm, -2, "__alterror_callbacks");
    pop(L_vm, 1);

    // 4. Run Lua init script to install C-backed hooks, async HTTP, Drawing, debug, etc.
    run_init_lua(L_vm);

    g_api.settop(L_vm, saved_top);
}

alignas(8) constexpr uint64_t kExecutorProtoCaps = 0xffffffffffffffffULL;

void set_proto_caps_recursive(void* proto) noexcept {
    if (!proto) return;
    const auto addr = reinterpret_cast<uintptr_t>(proto);
    auto** ud = reinterpret_cast<const uint64_t**>(addr + rbx_struct::proto_userdata);
    if (*ud == &kExecutorProtoCaps) return;
    *ud = &kExecutorProtoCaps;
    void* const* children = *reinterpret_cast<void* const* const*>(addr + rbx_struct::proto_p);
    const int32_t sizep = *reinterpret_cast<const int32_t*>(addr + rbx_struct::proto_sizep);
    if (!children || sizep <= 0 || sizep > 65536) return;
    for (int32_t i = 0; i < sizep; ++i) {
        set_proto_caps_recursive(children[i]);
    }
}

void apply_executor_env(uintptr_t base, void* L_thread) {
    if (!base || !L_thread) return;
    init_api(base);
    if (g_api.type(L_thread, -1) != LUA_TFUNCTION) return;

    if (!g_api.iscfunction(L_thread, -1)) {
        const void* cl = g_api.topointer(L_thread, -1);
        if (cl) {
            void* root = *reinterpret_cast<void* const*>(
                reinterpret_cast<uintptr_t>(cl) + rbx_struct::cl_l_p);
            set_proto_caps_recursive(root);
        }
    }

    mark_executor_closure(L_thread, -1);
    g_api.rawgetfield(L_thread, LUA_REGISTRYINDEX, kRegGenv);
    if (g_api.type(L_thread, -1) == LUA_TTABLE) {
        g_api.setfenv(L_thread, -2);
    } else {
        pop(L_thread, 1);
    }
}

void apply_executor_thread_env(uintptr_t base, void* L_thread) {
    if (!base || !L_thread) return;
    init_api(base);
    g_api.rawgetfield(L_thread, LUA_REGISTRYINDEX, kRegGenv);
    if (g_api.type(L_thread, -1) == LUA_TTABLE) {
        g_api.replace(L_thread, LUA_GLOBALSINDEX);
    } else {
        pop(L_thread, 1);
    }
    g_api.rawgetfield(L_thread, LUA_REGISTRYINDEX, kRegOurThreads);
    if (g_api.type(L_thread, -1) == LUA_TTABLE) {
        push_gc_object(L_thread, L_thread, LUA_TTHREAD);
        g_api.pushboolean(L_thread, 1);
        g_api.rawset(L_thread, -3);
    }
    pop(L_thread, 1);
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

} // namespace

bool is_game_datamodel(uintptr_t base, void* L_vm) {
    if (!base || !L_vm) return false;
    init_api(base);
    const int saved_top = g_api.gettop(L_vm);
    g_api.rawgetfield(L_vm, LUA_GLOBALSINDEX, "game");
    if (g_api.type(L_vm, -1) != LUA_TUSERDATA) {
        g_api.settop(L_vm, saved_top);
        return false;
    }
    auto get_dm_name = [](lua_State* L) -> int {
        g_api.getfield(L, 1, "Name");
        return 1;
    };
    g_api.pushcclosurek(L_vm, get_dm_name, nullptr, 0, nullptr);
    g_api.insert(L_vm, -2); // [fn, game]
    bool is_game = true;
    if (safe_pcall(L_vm, 1, 1, 0) == 0 && g_api.type(L_vm, -1) == LUA_TSTRING) {
        if (to_std_string(L_vm, -1) == "LuaApp") {
            is_game = false;
        }
    }
    g_api.settop(L_vm, saved_top);
    return is_game;
}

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

    void* gt_tbl = *reinterpret_cast<void* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_gt);
    void* env_tbl = const_cast<void*>(g_api.topointer(L, LUA_GLOBALSINDEX));
    if (!env_tbl) env_tbl = gt_tbl;
    if (!gt_tbl) gt_tbl = env_tbl;

    const uintptr_t global_state = *reinterpret_cast<const uintptr_t*>(
        reinterpret_cast<uintptr_t>(L) + rbx_struct::state_global);

    std::vector<void*> protos_vec(proto_count, nullptr);
    TempBuffer strings_tb{L, strings_vec.data(), strings_vec.size()};
    TempBuffer protos_tb{L, protos_vec.data(), protos_vec.size()};
    StringsAccessor strings_acc{L, &strings_tb, nullptr};
    ProtosAccessor protos_acc{&protos_tb, nullptr, nullptr, {}};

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
        const auto proto_addr = reinterpret_cast<uintptr_t>(proto);
        *reinterpret_cast<void**>(proto_addr + rbx_struct::proto_source) = source_str;
        *reinterpret_cast<uint32_t*>(proto_addr + rbx_struct::proto_id) = p;
        if (global_state) {
            auto* id_counter = reinterpret_cast<uint32_t*>(global_state + rbx_struct::global_bc_id_off);
            const uint32_t bc_id2 = *id_counter;
            if (bc_id2 != 0) {
                *id_counter = bc_id2 + 1;
            }
            *reinterpret_cast<uint32_t*>(proto_addr + rbx_struct::proto_bc_id2) = bc_id2;
        }
        protos_vec[p] = proto;

        g_api.read_proto(L, proto, version, types_version,
                         userdata_remap, &strings_acc, &protos_acc,
                         env_tbl, gt_tbl, data, &pos);

        if (version >= 12) {
            pos = proto_end;
        }
    }

    uint32_t main_id = 0;
    if (!bc_read_varint(data, size, pos, main_id) || main_id >= proto_count) {
        g_api.pushstring(L, "bytecode corrupted");
        return 1;
    }

    // Reserve a stack slot safely before allocating the closure, then populate it.
    g_api.pushnil(L);
    void* cl = g_api.newlclosure(L, 0, env_tbl, protos_vec[main_id]);
    uint8_t* slot = *reinterpret_cast<uint8_t* const*>(reinterpret_cast<uintptr_t>(L) + rbx_struct::state_top)
                    - rbx_struct::tvalue_size;
    *reinterpret_cast<void**>(slot) = cl;
    *reinterpret_cast<int32_t*>(slot + rbx_struct::tvalue_tt_off) = LUA_TFUNCTION;
    return 0;
}

} // namespace alterror
