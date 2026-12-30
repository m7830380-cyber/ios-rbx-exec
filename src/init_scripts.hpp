#pragma once

namespace alterror {

inline constexpr const char kHookThunkLua[] =
    "return function(...) return __alterror_get_hook(debug.info(1, 'f'))(...) end";

inline constexpr const char kInitHttpHookLua[] = R"LUA(
local genv = getgenv()
local render_steps = genv.__alterror_render_steps or {}
genv.__alterror_render_steps = render_steps
local cb_store = genv.__alterror_callbacks or setmetatable({}, { __mode = "k" })
genv.__alterror_callbacks = cb_store

local co_isyieldable = coroutine and coroutine.isyieldable
local task_wait = task and task.wait

local function async_http_call(url, method, headers, body, want_table)
    if type(__alterror_http_start) ~= "function" then
        if method == "POST" then
            return __alterror_httppost(url, body or "", "application/json")
        end
        return __alterror_httpget(url)
    end
    local id = __alterror_http_start(url, method, headers, body)
    if co_isyieldable and co_isyieldable() and task_wait then
        while true do
            local done, res = __alterror_http_poll(id, want_table)
            if done then
                return res
            end
            task_wait()
        end
    end
    return __alterror_http_wait(id, want_table)
end

local function httpget_fn(a, b, ...)
    if a == game then
        return async_http_call(b, "GET", nil, nil, false)
    end
    return async_http_call(a, "GET", nil, nil, false)
end

local function httppost_fn(a, b, c, ...)
    if a == game then
        local ctype = (type(c) == "string") and c or "application/json"
        return async_http_call(b, "POST", { ["Content-Type"] = ctype }, ..., false)
    end
    local ctype = (type(b) == "string") and b or "application/json"
    return async_http_call(a, "POST", { ["Content-Type"] = ctype }, c, false)
end

local function getobjects_fn(a, b)
    local id = (a == game) and b or a
    return { game:GetService("InsertService"):LoadLocalAsset(id) }
end

if type(__alterror_http_start) == "function" then
    genv.request = function(opts)
        if type(opts) ~= "table" then return nil end
        local url = opts.Url or opts.url or ""
        local method = type(opts.Method) == "string" and opts.Method or "GET"
        local body = type(opts.Body) == "string" and opts.Body or ""
        local headers = type(opts.Headers) == "table" and opts.Headers or nil
        return async_http_call(url, method, headers, body, true)
    end
end

if type(__alterror_install_instance_hooks) == "function" then
    __alterror_install_instance_hooks(game, httpget_fn, httppost_fn, getobjects_fn)
else
    local mt = getrawmetatable(game)
    if type(mt) == "table" then
        local was_ro = isreadonly(mt)
        setreadonly(mt, false)
        local orig_namecall = mt.__namecall
        local orig_index = mt.__index
        local orig_newindex = mt.__newindex

        if type(orig_namecall) == "function" then
            mt.__namecall = function(self, ...)
                if checkcaller() then
                    local method = getnamecallmethod()
                    if self == game then
                        if method == "HttpGet" or method == "HttpGetAsync" then
                            return httpget_fn(self, ...)
                        elseif method == "HttpPost" or method == "HttpPostAsync" then
                            return httppost_fn(self, ...)
                        elseif method == "GetObjects" then
                            return getobjects_fn(self, ...)
                        end
                    elseif method == "BindToRenderStep" then
                        local name, prio, fn = ...
                        if type(name) == "string" and type(fn) == "function" then
                            render_steps[name] = { Name = name, Priority = prio, Function = fn }
                        end
                    elseif method == "UnbindFromRenderStep" then
                        local name = ...
                        if type(name) == "string" then
                            render_steps[name] = nil
                        end
                    end
                end
                return orig_namecall(self, ...)
            end
        end

        if type(orig_index) == "function" then
            mt.__index = function(self, key)
                if checkcaller() then
                    if self == game then
                        if key == "HttpGet" or key == "HttpGetAsync" then
                            return httpget_fn
                        elseif key == "HttpPost" or key == "HttpPostAsync" then
                            return httppost_fn
                        elseif key == "GetObjects" then
                            return getobjects_fn
                        end
                    elseif key == "BindToRenderStep" then
                        local real_m = orig_index(self, key)
                        if type(real_m) == "function" then
                            return function(rs, name, prio, fn, ...)
                                if type(name) == "string" and type(fn) == "function" then
                                    render_steps[name] = { Name = name, Priority = prio, Function = fn }
                                end
                                return real_m(rs, name, prio, fn, ...)
                            end
                        end
                    elseif key == "UnbindFromRenderStep" then
                        local real_m = orig_index(self, key)
                        if type(real_m) == "function" then
                            return function(rs, name, ...)
                                if type(name) == "string" then
                                    render_steps[name] = nil
                                end
                                return real_m(rs, name, ...)
                            end
                        end
                    end
                end
                return orig_index(self, key)
            end
        end

        if type(orig_newindex) == "function" then
            mt.__newindex = function(self, key, val)
                if checkcaller() and (key == "OnInvoke" or key == "OnClientInvoke" or key == "OnServerInvoke") then
                    local t = cb_store[self]
                    if not t then
                        t = {}
                        cb_store[self] = t
                    end
                    t[key] = val
                end
                return orig_newindex(self, key, val)
            end
        end

        if was_ro then setreadonly(mt, true) end
    end
end
)LUA";

inline constexpr const char kInitLua[] = R"LUA(
local genv = getgenv()
local renv = getrenv()

-- Isolate executor _G / shared from renv._G
genv._G = {}
genv.shared = {}

-- Readonly helpers
genv.make_writeable = function(t) setreadonly(t, false) end
genv.make_readonly = function(t) setreadonly(t, true) end

-- hookmetamethod
genv.hookmetamethod = function(obj, method, hook)
    if type(__alterror_disable_udatadirect) == "function" then
        __alterror_disable_udatadirect(obj)
    end
    local mt = getrawmetatable(obj)
    assert(type(mt) == "table", "object has no metatable")
    local was_ro = isreadonly(mt)
    setreadonly(mt, false)
    local orig = mt[method]
    local res = hookfunction(orig, hook)
    if was_ro then setreadonly(mt, true) end
    return res
end

-- Closure / environment aliases
genv.replaceclosure = hookfunction
genv.checkclosure = isexecutorclosure
genv.isourclosure = isexecutorclosure
genv.getidentity = getthreadidentity
genv.getthreadcontext = getthreadidentity
genv.setidentity = setthreadidentity
genv.setthreadcontext = setthreadidentity
genv.isgameactive = isrbxactive

-- base64 / crypt / http aliases
genv.base64encode = crypt.base64encode
genv.base64decode = crypt.base64decode
genv.base64_encode = crypt.base64encode
genv.base64_decode = crypt.base64decode
genv.base64 = {
    encode = crypt.base64encode,
    decode = crypt.base64decode,
}
crypt.base64 = {
    encode = crypt.base64encode,
    decode = crypt.base64decode,
}
genv.http_request = request
genv.http = { request = request }
genv.httpget = function(url, ...)
    return game:HttpGet(url, ...)
end
genv.http_get = genv.httpget
genv.toclipboard = setclipboard
genv.consoleprint = rconsoleprint
genv.rconsoleinfo = rconsoleprint
genv.rconsoleerror = rconsoleerr
genv.rconsoleclear = function() end
genv.consoleclear = genv.rconsoleclear
genv.rconsolecreate = function() end
genv.consolecreate = genv.rconsolecreate
genv.rconsoledestroy = function() end
genv.consoledestroy = genv.rconsoledestroy
genv.rconsoleinput = function() return "" end
genv.consoleinput = genv.rconsoleinput
genv.rconsolename = function() end
genv.rconsolesettitle = genv.rconsolename
genv.consolesettitle = genv.rconsolename
if not genv.setfpscap then
    local _fps_cap = 60
    genv.setfpscap = function(cap)
        _fps_cap = tonumber(cap) or 0
    end
    genv.getfpscap = function()
        return _fps_cap
    end
end
if not genv.queue_on_teleport then
    local teleport_queue = {}
    genv.queue_on_teleport = function(code)
        assert(type(code) == "string", "queue_on_teleport expects a string")
        table.insert(teleport_queue, code)
    end
    genv.queueonteleport = genv.queue_on_teleport
    genv.clearteleportqueue = function()
        table.clear(teleport_queue)
    end
    genv.clear_teleport_queue = genv.clearteleportqueue
end

-- Actor enumeration
genv.getactors = function()
    local out = {}
    local seen = {}
    local function try_add(v)
        if seen[v] or typeof(v) ~= "Instance" then return end
        local ok, is_actor = pcall(function() return v:IsA("Actor") end)
        if ok and is_actor then
            seen[v] = true
            table.insert(out, v)
        end
    end
    local ok_desc, descs = pcall(function() return game:GetDescendants() end)
    if ok_desc and type(descs) == "table" then
        for _, v in ipairs(descs) do
            try_add(v)
        end
    end
    if type(getinstances) == "function" then
        for _, v in ipairs(getinstances()) do
            try_add(v)
        end
    end
    return out
end

if type(genv.isparallel) == "function" and type(genv.checkparallel) ~= "function" then
    genv.checkparallel = genv.isparallel
end

-- Input emulation via VirtualInputManager
do
    local cursor_x, cursor_y
    local function ensure_cursor()
        if cursor_x ~= nil and cursor_y ~= nil then return end
        local ok, cam = pcall(function() return workspace.CurrentCamera end)
        if ok and cam then
            local ok_vp, vp = pcall(function() return cam.ViewportSize end)
            if ok_vp and vp and type(vp.X) == "number" and type(vp.Y) == "number" then
                cursor_x = math.floor(vp.X * 0.5)
                cursor_y = math.floor(vp.Y * 0.5)
                return
            end
        end
        cursor_x = 0
        cursor_y = 0
    end

    local function get_vim()
        local ok, vim = pcall(function() return game:GetService("VirtualInputManager") end)
        return ok and vim or nil
    end

    local vk_names = {
        [0x08] = "Backspace", [0x09] = "Tab", [0x0D] = "Return",
        [0x10] = "LeftShift", [0x11] = "LeftControl", [0x12] = "LeftAlt",
        [0x13] = "Pause", [0x14] = "CapsLock", [0x1B] = "Escape",
        [0x20] = "Space", [0x21] = "PageUp", [0x22] = "PageDown",
        [0x23] = "End", [0x24] = "Home", [0x25] = "Left",
        [0x26] = "Up", [0x27] = "Right", [0x28] = "Down",
        [0x2D] = "Insert", [0x2E] = "Delete",
        [0x30] = "Zero", [0x31] = "One", [0x32] = "Two", [0x33] = "Three", [0x34] = "Four",
        [0x35] = "Five", [0x36] = "Six", [0x37] = "Seven", [0x38] = "Eight", [0x39] = "Nine",
        [0x60] = "KeypadZero", [0x61] = "KeypadOne", [0x62] = "KeypadTwo",
        [0x63] = "KeypadThree", [0x64] = "KeypadFour", [0x65] = "KeypadFive",
        [0x66] = "KeypadSix", [0x67] = "KeypadSeven", [0x68] = "KeypadEight",
        [0x69] = "KeypadNine",
        [0xA0] = "LeftShift", [0xA1] = "RightShift",
        [0xA2] = "LeftControl", [0xA3] = "RightControl",
        [0xA4] = "LeftAlt", [0xA5] = "RightAlt",
        [0xBA] = "Semicolon", [0xBB] = "Equals", [0xBC] = "Comma",
        [0xBD] = "Minus", [0xBE] = "Period", [0xBF] = "Slash",
        [0xC0] = "Backquote", [0xDB] = "LeftBracket", [0xDC] = "BackSlash",
        [0xDD] = "RightBracket", [0xDE] = "Quote",
    }
    for code = 0x41, 0x5A do
        vk_names[code] = string.char(code)
    end
    for idx = 1, 12 do
        vk_names[0x6F + idx] = "F" .. tostring(idx)
    end

    local function resolve_keycode(key)
        local ok_kc, kc_enum = pcall(function() return Enum and Enum.KeyCode end)
        if not ok_kc or not kc_enum then return key end
        if typeof(key) == "EnumItem" then
            return key
        end
        if type(key) == "string" then
            local ok, item = pcall(function() return kc_enum[key] end)
            return (ok and item) or kc_enum.Unknown
        end
        if type(key) == "number" then
            local vk_name = vk_names[key]
            if vk_name then
                local ok, item = pcall(function() return kc_enum[vk_name] end)
                if ok and item then return item end
            end
            local ok_list, items = pcall(function() return kc_enum:GetEnumItems() end)
            if ok_list and type(items) == "table" then
                for _, item in ipairs(items) do
                    if item.Value == key then return item end
                end
            end
        end
        return kc_enum.Unknown
    end

    genv.keypress = function(key)
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendKeyEvent(true, resolve_keycode(key), false, game) end)
        end
    end
    genv.keyrelease = function(key)
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendKeyEvent(false, resolve_keycode(key), false, game) end)
        end
    end
    genv.keytap = function(key)
        genv.keypress(key)
        genv.keyrelease(key)
    end
    genv.keyclick = genv.keytap

    genv.mousemoveabs = function(x, y)
        ensure_cursor()
        cursor_x = tonumber(x) or cursor_x
        cursor_y = tonumber(y) or cursor_y
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseMoveEvent(cursor_x, cursor_y, game) end)
        end
    end
    genv.mousemoverel = function(dx, dy)
        ensure_cursor()
        cursor_x = cursor_x + (tonumber(dx) or 0)
        cursor_y = cursor_y + (tonumber(dy) or 0)
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseMoveEvent(cursor_x, cursor_y, game) end)
        end
    end
    genv.mouse1press = function()
        ensure_cursor()
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseButtonEvent(cursor_x, cursor_y, 0, true, game, 1) end)
        end
    end
    genv.mouse1release = function()
        ensure_cursor()
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseButtonEvent(cursor_x, cursor_y, 0, false, game, 1) end)
        end
    end
    genv.mouse1click = function()
        genv.mouse1press()
        genv.mouse1release()
    end
    genv.mouse2press = function()
        ensure_cursor()
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseButtonEvent(cursor_x, cursor_y, 1, true, game, 1) end)
        end
    end
    genv.mouse2release = function()
        ensure_cursor()
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseButtonEvent(cursor_x, cursor_y, 1, false, game, 1) end)
        end
    end
    genv.mouse2click = function()
        genv.mouse2press()
        genv.mouse2release()
    end
    genv.mousescroll = function(delta)
        ensure_cursor()
        local vim = get_vim()
        if vim then
            pcall(function() vim:SendMouseWheelEvent(cursor_x, cursor_y, (tonumber(delta) or 0) >= 0, game) end)
        end
    end
end
genv.getcallingscript = function()
    if checkcaller and checkcaller() then
        return nil
    end
    for level = 2, 64 do
        local fn = debug.info(level, "f")
        if not fn then break end
        local is_exec = isexecutorclosure and isexecutorclosure(fn)
        if not is_exec and not iscclosure(fn) then
            local env = __alterror_getclosureenv and __alterror_getclosureenv(fn) or nil
            if type(env) == "table" then
                local scr = rawget(env, "script")
                if typeof(scr) == "Instance" and scr:IsA("LuaSourceContainer") then
                    return scr
                end
            end
        end
    end
    local env = __alterror_getclosureenv and __alterror_getclosureenv() or nil
    if type(env) == "table" then
        local scr = rawget(env, "script")
        if typeof(scr) == "Instance" and scr:IsA("LuaSourceContainer") then
            return scr
        end
    end
    if type(getscriptfromthread) == "function" then
        local ok, scr = pcall(getscriptfromthread, coroutine.running())
        if ok and typeof(scr) == "Instance" and scr:IsA("LuaSourceContainer") then
            return scr
        end
    end
    return nil
end
do
    genv.getscriptbytecode = function(scr)
        assert(typeof(scr) == "Instance", "expected Instance")
        if not scr:IsA("LuaSourceContainer") then return nil end
        if type(__alterror_getscriptbytecode_raw) == "function" then
            local raw = __alterror_getscriptbytecode_raw(scr)
            if type(raw) == "string" and #raw > 0 then
                return raw
            end
        end
        return nil
    end
    genv.dumpstring = genv.getscriptbytecode

    genv.getscripthash = function(scr)
        local bc = genv.getscriptbytecode(scr)
        if type(bc) ~= "string" or #bc == 0 then return nil end
        return crypt.hash(bc, "sha384")
    end

    genv.getscriptclosure = function(scr)
        assert(typeof(scr) == "Instance", "expected Instance")
        local bc = genv.getscriptbytecode(scr)
        if type(bc) ~= "string" or #bc == 0 then return nil end
        if type(__alterror_load_bytecode) == "function" then
            local fn = __alterror_load_bytecode(bc, "@" .. scr:GetFullName(), scr)
            if type(fn) == "function" then return fn end
        end
        return loadstring("return nil", "@" .. scr:GetFullName())
    end
    genv.getscriptfunction = genv.getscriptclosure
end

genv.getcallbackvalue = function(inst, prop)
    assert(typeof(inst) == "Instance", "expected Instance")
    local cb_store = genv.__alterror_callbacks
    if type(cb_store) == "table" then
        local t = cb_store[inst]
        if type(t) == "table" then
            return t[prop]
        end
    end
    return nil
end

genv.getscriptthread = function(scr)
    assert(typeof(scr) == "Instance", "expected Instance")
    if type(getscriptfromthread) ~= "function" then return nil end
    for _, v in pairs(getreg()) do
        if type(v) == "thread" then
            local ok, s = pcall(getscriptfromthread, v)
            if ok and s == scr then
                return v
            end
        end
    end
    return nil
end

genv.getproximitypromptduration = function(pp)
    assert(typeof(pp) == "Instance" and pp:IsA("ProximityPrompt"), "expected ProximityPrompt")
    return pp.HoldDuration
end

genv.setproximitypromptduration = function(pp, dur)
    assert(typeof(pp) == "Instance" and pp:IsA("ProximityPrompt"), "expected ProximityPrompt")
    pp.HoldDuration = tonumber(dur) or 0
end

genv.getsimulationradius = function()
    local lp = game:GetService("Players").LocalPlayer
    if not lp then return 0 end
    if type(gethiddenproperty) == "function" then
        local ok, v = pcall(gethiddenproperty, lp, "SimulationRadius")
        if ok and type(v) == "number" then return v end
    end
    local ok, v = pcall(function() return lp.SimulationRadius end)
    return (ok and type(v) == "number") and v or 0
end

genv.setsimulationradius = function(r, maxR)
    local lp = game:GetService("Players").LocalPlayer
    if not lp then return end
    local radius = tonumber(r) or 0
    if type(sethiddenproperty) == "function" then
        pcall(sethiddenproperty, lp, "SimulationRadius", radius)
        if maxR ~= nil then
            pcall(sethiddenproperty, lp, "MaximumSimulationRadius", tonumber(maxR) or radius)
        end
    else
        pcall(function() lp.SimulationRadius = radius end)
    end
end

genv.getrendersteppedlist = function()
    local steps = genv.__alterror_render_steps
    local out = {}
    if type(steps) == "table" then
        for name, entry in pairs(steps) do
            out[name] = entry
        end
    end
    return out
end

-- gethui
genv.gethui = function()
    local ok, cg = pcall(function() return game:GetService("CoreGui") end)
    if ok and cg then return cg end
    return game
end

-- Instance helpers
genv.getobjects = function(id)
    return game:GetObjects(id)
end

genv.getbspval = function(inst, prop)
    assert(typeof(inst) == "Instance", "getbspval expects an Instance")
    assert(type(prop) == "string", "getbspval expects a property name")
    local ok, val = pcall(gethiddenproperty, inst, prop)
    if not ok then
        error("failed to read BinaryString property " .. prop, 2)
    end
    return val
end

genv.getpcd = function(inst)
    assert(typeof(inst) == "Instance", "getpcd expects an Instance")
    local ok, val = pcall(gethiddenproperty, inst, "PhysicsData")
    if ok then return val end
    local ok2, val2 = pcall(gethiddenproperty, inst, "PhysicalConfigData")
    if ok2 then return val2 end
    error("instance has no physical configuration data", 2)
end

genv.fireproximityprompt = function(pp)
    assert(typeof(pp) == "Instance" and pp:IsA("ProximityPrompt"), "ProximityPrompt expected")
    if type(__alterror_fireproximityprompt_raw) == "function" then
        __alterror_fireproximityprompt_raw(pp)
        return
    end
    local players = game:GetService("Players")
    local lp = players and players.LocalPlayer or nil
    if pp.PromptButtonHoldBegan then
        genv.firesignal(pp.PromptButtonHoldBegan, lp)
    end
    pcall(function() pp:InputHoldBegin() end)
    task.wait(pp.HoldDuration or 0)
    pcall(function() pp:InputHoldEnd() end)
    if pp.Triggered then
        genv.firesignal(pp.Triggered, lp)
    end
    if pp.TriggerEnded then
        genv.firesignal(pp.TriggerEnded, lp)
    end
    if pp.PromptButtonHoldEnded then
        genv.firesignal(pp.PromptButtonHoldEnded, lp)
    end
end

genv.fireclickdetector = function(cd, dist, event_name)
    assert(typeof(cd) == "Instance" and cd:IsA("ClickDetector"), "ClickDetector expected")
    local sig_name = type(event_name) == "string" and event_name or "MouseClick"
    local sig = cd[sig_name]
    assert(typeof(sig) == "RBXScriptSignal", "invalid ClickDetector event")
    local players = game:GetService("Players")
    genv.firesignal(sig, players and players.LocalPlayer or nil)
end

genv.firetouchinterest = function(p1, p2, toggle)
    if typeof(p1) ~= "Instance" or typeof(p2) ~= "Instance" then return end
    local is_begin = (toggle == 0 or toggle == true)
    local is_end = (toggle == 1 or toggle == false)
    if is_begin then
        genv.firesignal(p2.Touched, p1)
        genv.firesignal(p1.Touched, p2)
    elseif is_end then
        genv.firesignal(p2.TouchEnded, p1)
        genv.firesignal(p1.TouchEnded, p2)
    end
end

if not genv.getinstances then
    genv.getinstances = function()
        local list = {}
        for _, v in ipairs(game:GetDescendants()) do
            table.insert(list, v)
        end
        return list
    end
end

genv.getnilinstances = function()
    local out = {}
    for _, v in ipairs(getinstances()) do
        if v ~= game and v.Parent == nil then
            table.insert(out, v)
        end
    end
    return out
end

genv.getscripts = function(include_core)
    local list = {}
    local inc = (include_core == true)
    local core_gui = game:FindFirstChildOfClass("CoreGui")
    local core_pkgs = game:FindFirstChild("CorePackages")
    local pool = (type(getinstances) == "function") and getinstances() or game:GetDescendants()
    for _, v in ipairs(pool) do
        if (inc and v:IsA("CoreScript"))
           or (not v:IsA("CoreScript") and (v:IsA("BaseScript") or v:IsA("ModuleScript"))) then
            local is_core = v:IsA("CoreScript")
                or (core_gui ~= nil and v:IsDescendantOf(core_gui))
                or (core_pkgs ~= nil and v:IsDescendantOf(core_pkgs))
            if inc or not is_core then
                table.insert(list, v)
            end
        end
    end
    return list
end

genv.getrunningscripts = function()
    local list = {}
    local seen = {}
    if type(__alterror_getrunningscripts_raw) == "function" then
        for _, scr in ipairs(__alterror_getrunningscripts_raw()) do
            if typeof(scr) == "Instance" and not seen[scr]
               and (scr:IsA("LocalScript") or scr:IsA("ModuleScript") or scr:IsA("Script")) then
                seen[scr] = true
                table.insert(list, scr)
            end
        end
    end
    if type(getgc) == "function" and type(__alterror_getclosureenv) == "function" then
        for _, v in ipairs(getgc(false)) do
            if type(v) == "function" and not iscclosure(v) and not (isexecutorclosure and isexecutorclosure(v)) then
                local env = __alterror_getclosureenv(v)
                if type(env) == "table" then
                    local scr = rawget(env, "script")
                    if typeof(scr) == "Instance" and not seen[scr]
                       and (scr:IsA("LocalScript") or scr:IsA("ModuleScript") or scr:IsA("Script"))
                       and scr.Parent ~= nil then
                        seen[scr] = true
                        table.insert(list, scr)
                    end
                end
            end
        end
    end
    return list
end
do
    local errored_modules = setmetatable({}, { __mode = "k" })
    local loaded_modules = setmetatable({}, { __mode = "k" })
    local orig_req = renv and renv.require or require
    if type(orig_req) == "function" then
        genv.require = function(mod, ...)
            local ok, res = pcall(orig_req, mod, ...)
            if not ok and type(res) == "string"
               and (res:find("Cannot require a non%-RobloxScript module", 1, false)
                    or res:find("Sandboxed property set to false", 1, false)) then
                if type(getthreadidentity) == "function" then
                    local prev_id = getthreadidentity()
                    if type(__alterror_set_raw_identity) == "function" then
                        __alterror_set_raw_identity(2)
                        local ok2, res2 = pcall(orig_req, mod, ...)
                        __alterror_set_raw_identity(prev_id)
                        ok, res = ok2, res2
                    elseif type(setthreadidentity) == "function" then
                        setthreadidentity(2)
                        local ok2, res2 = pcall(orig_req, mod, ...)
                        setthreadidentity(prev_id)
                        ok, res = ok2, res2
                    end
                end
            end
            if not ok then
                if typeof(mod) == "Instance" and mod:IsA("ModuleScript") then
                    errored_modules[mod] = true
                end
                error(res, 2)
            end
            if typeof(mod) == "Instance" and mod:IsA("ModuleScript") then
                loaded_modules[mod] = true
            end
            return res
        end
    end

    genv.getloadedmodules = function()
        local list = {}
        local seen = {}
        if type(getgc) == "function" and type(__alterror_getclosureenv) == "function" then
            for _, v in ipairs(getgc(false)) do
                if type(v) == "function" and not iscclosure(v) and not (isexecutorclosure and isexecutorclosure(v)) then
                    local env = __alterror_getclosureenv(v)
                    if type(env) == "table" then
                        local scr = rawget(env, "script")
                        if typeof(scr) == "Instance" and scr:IsA("ModuleScript")
                           and not seen[scr] and not errored_modules[scr] then
                            seen[scr] = true
                            table.insert(list, scr)
                        end
                    end
                end
            end
        end
        if type(__alterror_getrunningscripts_raw) == "function" then
            for _, scr in ipairs(__alterror_getrunningscripts_raw()) do
                if typeof(scr) == "Instance" and scr:IsA("ModuleScript")
                   and not seen[scr] and not errored_modules[scr] then
                    seen[scr] = true
                    table.insert(list, scr)
                end
            end
        end
        if type(__alterror_is_module_loaded_raw) == "function" then
            local pool = (type(getinstances) == "function") and getinstances() or game:GetDescendants()
            for _, v in ipairs(pool) do
                if typeof(v) == "Instance" and v:IsA("ModuleScript")
                   and not seen[v] and not errored_modules[v]
                   and __alterror_is_module_loaded_raw(v) then
                    seen[v] = true
                    table.insert(list, v)
                end
            end
        end
        for mod in pairs(loaded_modules) do
            if typeof(mod) == "Instance" and not seen[mod] and not errored_modules[mod] then
                seen[mod] = true
                table.insert(list, mod)
            end
        end
        return list
    end
end

genv.getsenv = function(scr)
    assert(typeof(scr) == "Instance", "expected Instance")
    if type(__alterror_getsenv_raw) == "function" then
        local env = __alterror_getsenv_raw(scr)
        if type(env) == "table" then
            return env
        end
    end
    if type(getgc) == "function" and type(__alterror_getclosureenv) == "function" then
        for _, v in ipairs(getgc(false)) do
            if type(v) == "function" and not iscclosure(v) and not (isexecutorclosure and isexecutorclosure(v)) then
                local env = __alterror_getclosureenv(v)
                if type(env) == "table" and rawget(env, "script") == scr then
                    return env
                end
            end
        end
    end
    return nil
end

do
    local orig_spawn = renv and renv.spawn or spawn
    if type(orig_spawn) == "function" and type(__alterror_apply_thread_env) == "function" then
        genv.spawn = function(fn, ...)
            assert(type(fn) == "function", "expected function")
            return orig_spawn(function(...)
                __alterror_apply_thread_env()
                return fn(...)
            end)
        end
    end
    local orig_delay = renv and renv.delay or delay
    if type(orig_delay) == "function" and type(__alterror_apply_thread_env) == "function" then
        genv.delay = function(sec, fn, ...)
            assert(type(fn) == "function", "expected function")
            return orig_delay(sec, function(...)
                __alterror_apply_thread_env()
                return fn(...)
            end)
        end
    end
    if type(__alterror_make_task_wait_hook) == "function" and type(renv) == "table" and type(renv.task) == "table" then
        local orig_task = renv.task
        if type(orig_task.wait) == "function" then
            local t = {}
            for k, v in pairs(orig_task) do
                t[k] = v
            end
            t.wait = __alterror_make_task_wait_hook(orig_task.wait)
            setreadonly(t, true)
            genv.task = t
        end
    end
    if type(__alterror_make_task_wait_hook) == "function" and type(renv) == "table" and type(renv.wait) == "function" then
        genv.wait = __alterror_make_task_wait_hook(renv.wait)
    end
end

if not genv.getgc then
    genv.getgc = function(includeTables)
        local out = {}
        for _, v in pairs(renv) do
            if type(v) == "function" or (includeTables and type(v) == "table") then
                table.insert(out, v)
            end
        end
        for _, v in pairs(genv) do
            if type(v) == "function" or (includeTables and type(v) == "table") then
                table.insert(out, v)
            end
        end
        return out
    end
end

do
    local signal_buckets = {}
    local function sig_eq(a, b)
        return a == b
    end
    local function bucket_key(sig)
        if type(__alterror_signal_key) == "function" then
            return __alterror_signal_key(sig) or 0
        end
        return 0
    end
    local function get_bucket(sig, create)
        local key = bucket_key(sig)
        local list = signal_buckets[key]
        if list then
            for i = #list, 1, -1 do
                local b = list[i]
                local entries = b.entries
                if #entries == 0 then
                    table.remove(list, i)
                else
                    local ok, eq = pcall(sig_eq, b.sig, sig)
                    if ok and eq then
                        return b
                    end
                end
            end
            if #list == 0 then
                signal_buckets[key] = nil
            end
        end
        if not create then return nil end
        local b = { sig = sig, key = key, entries = {} }
        if not list then
            list = { b }
            signal_buckets[key] = list
        else
            table.insert(list, b)
        end
        return b
    end

    local function remove_bucket_entry(b, entry)
        local entries = b.entries
        for i = #entries, 1, -1 do
            if entries[i] == entry then
                table.remove(entries, i)
            end
        end
        if #entries == 0 then
            local list = signal_buckets[b.key]
            if list then
                for i = #list, 1, -1 do
                    if list[i] == b then
                        table.remove(list, i)
                        break
                    end
                end
                if #list == 0 then
                    signal_buckets[b.key] = nil
                end
            end
        end
    end

    local cached_connect = nil
    local cached_once = nil
    local orig_idx_ref = nil

    local function wrapped_connect(sig, method_fn, is_once, fn)
        if type(fn) ~= "function" then
            return method_fn(sig, fn)
        end
        local b = get_bucket(sig, true)
        local entry
        entry = {
            Function = fn,
            Enabled = true,
            Thread = coroutine.running(),
            LuaConnection = not iscclosure(fn),
            ForeignState = false,
            _conn = nil,
        }
        function entry:Disable()
            self.Enabled = false
        end
        function entry:Enable()
            self.Enabled = true
        end
        function entry:Fire(...)
            if self.Enabled then
                task.spawn(self.Function, ...)
            end
        end
        function entry:Defer(...)
            if self.Enabled then
                task.defer(self.Function, ...)
            end
        end
        function entry:Disconnect()
            self.Enabled = false
            if self._conn and self._conn.Connected then
                self._conn:Disconnect()
            end
            remove_bucket_entry(b, self)
        end

        local is_exec_cb = (type(isexecutorclosure) == "function" and isexecutorclosure(fn))
        local real_conn = method_fn(sig, function(...)
            local should_run = entry.Enabled
            if is_once then
                entry.Enabled = false
                remove_bucket_entry(b, entry)
            end
            if should_run then
                if is_exec_cb and type(__alterror_apply_thread_env) == "function" then
                    __alterror_apply_thread_env()
                end
                return fn(...)
            end
        end)
        entry._conn = real_conn
        table.insert(b.entries, entry)
        return real_conn
    end

    local ok_sig, sample_sig = pcall(function() return game.Changed end)
    if ok_sig and sample_sig then
        local smt = getrawmetatable(sample_sig)
        if type(smt) == "table" then
            orig_idx_ref = smt.__index
            if type(orig_idx_ref) == "function" then
                local ok_c, c_fn = pcall(orig_idx_ref, sample_sig, "Connect")
                if ok_c and type(c_fn) == "function" then cached_connect = c_fn end
                local ok_o, o_fn = pcall(orig_idx_ref, sample_sig, "Once")
                if ok_o and type(o_fn) == "function" then cached_once = o_fn end
            elseif type(orig_idx_ref) == "table" then
                cached_connect = orig_idx_ref.Connect
                cached_once = orig_idx_ref.Once
            end

            if type(__alterror_install_signal_hooks) == "function" then
                local wrapped_method_cache = {
                    [false] = setmetatable({}, { __mode = "kv" }),
                    [true]  = setmetatable({}, { __mode = "kv" }),
                }
                local function wrap_sig_connect(sig, is_once, fn)
                    local m = is_once and cached_once or cached_connect
                    if type(m) ~= "function" and type(orig_idx_ref) == "function" then
                        m = orig_idx_ref(sig, is_once and "Once" or "Connect")
                    end
                    if type(m) ~= "function" then
                        return is_once and sig:Once(fn) or sig:Connect(fn)
                    end
                    return wrapped_connect(sig, m, is_once, fn)
                end
                local function wrap_sig_index(real_m, is_once)
                    local cache = wrapped_method_cache[is_once]
                    local cached = cache[real_m]
                    if cached then return cached end
                    local w = function(s, fn)
                        return wrapped_connect(s, real_m, is_once, fn)
                    end
                    cache[real_m] = w
                    return w
                end
                __alterror_install_signal_hooks(sample_sig, wrap_sig_connect, wrap_sig_index)
            else
                if type(__alterror_disable_udatadirect) == "function" then
                    __alterror_disable_udatadirect(sample_sig)
                end
                local was_ro = isreadonly(smt)
                setreadonly(smt, false)
                local orig_idx = smt.__index
                local orig_nc = smt.__namecall

                if type(orig_idx) == "function" then
                    smt.__index = function(self, key)
                        if checkcaller() and (key == "Connect" or key == "connect" or key == "Once") then
                            local m = orig_idx(self, key)
                            if type(m) == "function" then
                                return function(s, fn)
                                    return wrapped_connect(s, m, key == "Once", fn)
                                end
                            end
                            return m
                        end
                        return orig_idx(self, key)
                    end
                end

                if type(orig_nc) == "function" then
                    smt.__namecall = function(self, ...)
                        if checkcaller() then
                            local method = getnamecallmethod()
                            if method == "Connect" or method == "connect" or method == "Once" then
                                local m = type(orig_idx) == "function" and orig_idx(self, method) or orig_idx[method]
                                if type(m) == "function" then
                                    return wrapped_connect(self, m, method == "Once", ...)
                                end
                            end
                        end
                        return orig_nc(self, ...)
                    end
                end

                if was_ro then setreadonly(smt, true) end
            end
        end
    end

    if type(__alterror_log_line) == "function" then
        pcall(function()
            local ls = game:GetService("LogService")
            local sig = ls and ls.MessageOut
            if sig then
                local cb = function(msg)
                    if type(msg) == "string" and #msg > 0 then
                        __alterror_log_line(msg)
                    end
                end
                if type(cached_connect) == "function" then
                    cached_connect(sig, cb)
                else
                    sig:Connect(cb)
                end
            end
        end)
    end

    genv.getconnections = function(sig)
        local b = get_bucket(sig, false)
        if not b then return {} end
        local out = {}
        local entries = b.entries
        for i = #entries, 1, -1 do
            local e = entries[i]
            if e._conn and not e._conn.Connected then
                table.remove(entries, i)
            else
                table.insert(out, 1, e)
            end
        end
        if #entries == 0 then
            remove_bucket_entry(b, nil)
        end
        return out
    end

    genv.getconnection = function(sig, idx)
        local conns = genv.getconnections(sig)
        return conns[idx or 1]
    end

    genv.firesignal = function(sig, ...)
        assert(typeof(sig) == "RBXScriptSignal", "expected RBXScriptSignal")
        if type(__alterror_validate_signal_args) == "function" then
            __alterror_validate_signal_args(sig, ...)
        end
        local conns = genv.getconnections(sig)
        for _, e in ipairs(conns) do
            if e.Enabled and (not e._conn or e._conn.Connected) then
                task.spawn(e.Function, ...)
            end
        end
    end
end

-- cache library (invalidate / iscached / replace registered from C in init_env)
if type(genv.cache) ~= "table" then
    genv.cache = {}
end

-- debug library extensions
if type(debug) == "table" then
    local dbg = {}
    for k, v in pairs(debug) do dbg[k] = v end
    if type(__alterror_make_debug_info_hook) == "function" and type(dbg.info) == "function" then
        dbg.info = __alterror_make_debug_info_hook(dbg.info)
    end
    dbg.getmetatable = getrawmetatable
    dbg.setmetatable = setrawmetatable
    dbg.getupvalue = __alterror_debug_getupvalue
    dbg.setupvalue = __alterror_debug_setupvalue
    dbg.getupvalues = __alterror_debug_getupvalues
    dbg.getconstant = __alterror_debug_getconstant
    dbg.getconstants = __alterror_debug_getconstants
    dbg.setconstant = __alterror_debug_setconstant
    dbg.getproto = __alterror_debug_getproto
    dbg.getprotos = __alterror_debug_getprotos
    dbg.getstack = __alterror_debug_getstack
    dbg.setstack = __alterror_debug_setstack
    dbg.getregistry = getreg
    genv.getregistry = getreg
    dbg.setsafeenv = __alterror_debug_setsafeenv
    dbg.getsafeenv = __alterror_debug_getsafeenv or function(t)
        return type(t) == "table" and isreadonly(t) or false
    end
    if type(__alterror_debug_setname) == "function" then
        dbg.setname = __alterror_debug_setname
    end
    if type(__alterror_debug_setinfo) == "function" then
        dbg.setinfo = __alterror_debug_setinfo
    end
    local hidden_stack_funcs = setmetatable({}, { __mode = "k" })
    local function resolve_visible_level(visible_idx, thread)
        local is_thread = type(thread) == "thread"
        local cur = is_thread and 0 or 2
        local seen = 0
        for _ = 1, 256 do
            local ok, f
            if is_thread then
                ok, f = pcall(debug.info, thread, cur, "f")
            else
                ok, f = pcall(debug.info, cur, "f")
            end
            if not ok or type(f) ~= "function" then
                return nil
            end
            if not hidden_stack_funcs[f] then
                if seen == visible_idx then
                    return cur
                end
                seen = seen + 1
            end
            cur = cur + 1
        end
        return nil
    end

    genv.setstackhidden = function(target, hidden)
        if hidden == nil then hidden = true end
        assert(type(hidden) == "boolean", "Expected boolean for hidden flag")
        if type(target) == "number" then
            assert(target >= 0 and target % 1 == 0, "Invalid stack level")
            local ok, f = pcall(debug.info, target + 1, "f")
            assert(ok and type(f) == "function", "Invalid stack level")
            target = f
        elseif type(target) ~= "function" then
            error("Expected function or stack level as argument #1", 2)
        end
        hidden_stack_funcs[target] = hidden and true or nil
    end

    dbg.getcallstack = function(thread)
        local stack = {}
        local is_thread = type(thread) == "thread"
        local start_level = is_thread and 0 or 2
        for level = start_level, start_level + 127 do
            local ok, f, l, n, s
            if is_thread then
                ok, f, l, n, s = pcall(debug.info, thread, level, "flns")
            else
                ok, f, l, n, s = pcall(debug.info, level, "flns")
            end
            if not ok or type(f) ~= "function" then
                break
            end
            if not hidden_stack_funcs[f] then
                table.insert(stack, {
                    func = f,
                    line = l,
                    name = n or "",
                    source = s or "",
                })
            end
        end
        return stack
    end
    dbg.isvalidlevel = function(level)
        if type(level) ~= "number" or level < 0 then return false end
        if next(hidden_stack_funcs) ~= nil then
            return resolve_visible_level(level, nil) ~= nil
        end
        local ok, f = pcall(debug.info, level + 1, "f")
        return ok and f ~= nil
    end
    dbg.getinfo = function(fn)
        local target = fn
        if type(target) == "number" then
            if next(hidden_stack_funcs) ~= nil then
                target = resolve_visible_level(target, nil) or (target + 1)
            else
                target = target + 1
            end
        end
        local s, l, n, f, a, v = dbg.info(target, "slnfa")
        local nups = 0
        if type(f) == "function" then
            local up = __alterror_debug_getupvalues(f)
            for _ in pairs(up) do
                nups = nups + 1
            end
        end
        return {
            source = s or "",
            short_src = s or "",
            currentline = l or 0,
            name = n or "",
            func = f,
            numparams = a or 0,
            is_vararg = v and 1 or 0,
            nups = nups,
            what = type(f) == "function" and (iscclosure(f) and "C" or "Lua") or "Lua",
        }
    end
    genv.debug = dbg
end

-- Drawing library backed by CoreGui ScreenGui
do
    local drawing_objs = setmetatable({}, { __mode = "k" })
    local drawing_gui = nil
    local function get_drawing_gui()
        if drawing_gui and drawing_gui.Parent then return drawing_gui end
        local ok, sg = pcall(function()
            local g = Instance.new("ScreenGui")
            g.Name = "AlterrorDrawing"
            g.IgnoreGuiInset = true
            g.ResetOnSpawn = false
            g.DisplayOrder = 999999
            g.Parent = genv.gethui()
            return g
        end)
        if ok and sg then
            drawing_gui = sg
            return sg
        end
        return nil
    end

    local function new_drawing(kind)
        local gui = get_drawing_gui()
        local props = {
            Visible = false,
            ZIndex = 1,
            Transparency = 1,
            Color = Color3.new(1, 1, 1),
            Thickness = 1,
            Filled = false,
            Size = kind == "Text" and 16 or Vector2.new(0, 0),
            Position = Vector2.new(0, 0),
            From = Vector2.new(0, 0),
            To = Vector2.new(0, 0),
            Radius = 0,
            NumSides = 32,
            Text = "",
            TextBounds = Vector2.new(0, 0),
            Font = 0,
            Center = false,
            Outline = false,
            OutlineColor = Color3.new(0, 0, 0),
            Data = "",
            Rounding = 0,
            PointA = Vector2.new(0, 0),
            PointB = Vector2.new(0, 0),
            PointC = Vector2.new(0, 0),
            PointD = Vector2.new(0, 0),
        }

        local inst = nil
        pcall(function()
            if kind == "Text" then
                inst = Instance.new("TextLabel")
                inst.BackgroundTransparency = 1
                inst.TextColor3 = props.Color
                inst.TextSize = 16
            elseif kind == "Image" then
                inst = Instance.new("ImageLabel")
                inst.BackgroundTransparency = 1
            else
                inst = Instance.new("Frame")
                inst.BorderSizePixel = 0
                inst.BackgroundColor3 = props.Color
                inst.BackgroundTransparency = 1 - props.Transparency
                if kind == "Circle" then
                    local uc = Instance.new("UICorner")
                    uc.CornerRadius = UDim.new(1, 0)
                    uc.Parent = inst
                elseif kind == "Line" then
                    inst.AnchorPoint = Vector2.new(0.5, 0.5)
                end
            end
            inst.Visible = false
            inst.ZIndex = props.ZIndex
            if gui then
                inst.Parent = gui
            end
        end)

        local obj = {}
        local function apply_prop(k, v)
            if not inst or not inst.Parent then return end
            if k == "Visible" then
                inst.Visible = v
            elseif k == "ZIndex" then
                inst.ZIndex = v
            elseif k == "Transparency" then
                if kind == "Text" then
                    inst.TextTransparency = 1 - v
                else
                    inst.BackgroundTransparency = 1 - v
                end
            elseif k == "Color" then
                if kind == "Text" then
                    inst.TextColor3 = v
                else
                    inst.BackgroundColor3 = v
                end
            elseif kind == "Square" then
                if k == "Position" then
                    inst.Position = UDim2.fromOffset(v.X, v.Y)
                elseif k == "Size" then
                    inst.Size = UDim2.fromOffset(v.X, v.Y)
                end
            elseif kind == "Circle" then
                if k == "Position" or k == "Radius" then
                    local r = props.Radius
                    inst.Position = UDim2.fromOffset(props.Position.X - r, props.Position.Y - r)
                    if k == "Radius" then
                        local d = r * 2
                        inst.Size = UDim2.fromOffset(d, d)
                    end
                end
            elseif kind == "Text" then
                if k == "Text" then
                    inst.Text = v
                    pcall(function() props.TextBounds = inst.TextBounds end)
                elseif k == "Position" then
                    inst.Position = UDim2.fromOffset(v.X, v.Y)
                elseif k == "Size" and type(v) == "number" then
                    inst.TextSize = v
                    pcall(function() props.TextBounds = inst.TextBounds end)
                elseif k == "Font" then
                    pcall(function() props.TextBounds = inst.TextBounds end)
                end
            elseif kind == "Line" then
                if k == "From" or k == "To" or k == "Thickness" then
                    local dx = props.To.X - props.From.X
                    local dy = props.To.Y - props.From.Y
                    local len = math.sqrt(dx * dx + dy * dy)
                    inst.Position = UDim2.fromOffset((props.From.X + props.To.X) * 0.5, (props.From.Y + props.To.Y) * 0.5)
                    inst.Size = UDim2.fromOffset(len, math.max(1, props.Thickness))
                    inst.Rotation = math.deg(math.atan2(dy, dx))
                end
            end
        end

        local mt = {
            __index = function(_, k)
                if k == "Remove" or k == "Destroy" then
                    return function()
                        drawing_objs[obj] = nil
                        if inst then inst:Destroy(); inst = nil end
                    end
                end
                return props[k]
            end,
            __newindex = function(_, k, v)
                props[k] = v
                pcall(apply_prop, k, v)
            end,
        }
        setmetatable(obj, mt)
        drawing_objs[obj] = { props = props, apply = apply_prop }
        return obj
    end

    genv.Drawing = {
        new = new_drawing,
        Fonts = { UI = 0, System = 1, Plex = 2, Monospace = 3 },
    }
    genv.cleardrawcache = function()
        for obj in pairs(drawing_objs) do
            pcall(function() obj:Remove() end)
        end
    end
    genv.isrenderobj = function(o)
        return drawing_objs[o] ~= nil
    end
    genv.getrenderproperty = function(o, k)
        local rec = drawing_objs[o]
        assert(rec ~= nil, "invalid render object")
        return rec.props[k]
    end
    genv.setrenderproperty = function(o, k, v)
        local rec = drawing_objs[o]
        assert(rec ~= nil, "invalid render object")
        rec.props[k] = v
        pcall(rec.apply, k, v)
    end
end

-- DrawingImmediate.GetPaint
do
    local paint_signals = {}
    genv.DrawingImmediate = {
        GetPaint = function(zIndex)
            local key = tonumber(zIndex) or 0
            if paint_signals[key] then return paint_signals[key] end
            local callbacks = {}
            local sig = {}
            function sig:Connect(fn)
                assert(type(fn) == "function", "expected function")
                local entry = { fn = fn, Connected = true }
                table.insert(callbacks, entry)
                local rs_conn = game:GetService("RunService").RenderStepped:Connect(function()
                    if entry.Connected then
                        fn()
                    end
                end)
                local conn = { Connected = true }
                function conn:Disconnect()
                    conn.Connected = false
                    entry.Connected = false
                    pcall(function() rs_conn:Disconnect() end)
                end
                conn.disconnect = conn.Disconnect
                return conn
            end
            sig.connect = sig.Connect
            paint_signals[key] = sig
            return sig
        end,
    }
end

-- Physics network ownership check
if type(__alterror_isnetworkowner_raw) == "function" then
    genv.isnetworkowner = function(part)
        assert(typeof(part) == "Instance" and part:IsA("BasePart"), "Expected BasePart as argument #1")
        if part:IsA("Terrain") or part.Anchored then
            return false
        end
        local ws = game:GetService("Workspace")
        if not part:IsDescendantOf(ws) then
            return false
        end
        local ok_lp, lp = pcall(function() return game:GetService("Players").LocalPlayer end)
        return __alterror_isnetworkowner_raw(part, ok_lp and lp or nil)
    end
end

-- oth (Off-Thread Hook) library
do
    local oth_threads = setmetatable({}, { __mode = "k" })
    local oth_hooks = setmetatable({}, { __mode = "k" })

    genv.oth = {
        hook = function(target, hook_fn)
            assert(type(target) == "function", "expected target function")
            assert(type(hook_fn) == "function", "expected hook function")
            local orig = clonefunction(target)
            local old_ref
            local wrapper = newcclosure(function(...)
                local caller = coroutine.running()
                local co = coroutine.create(hook_fn)
                oth_threads[co] = {
                    original_thread = caller,
                    root_callback = orig,
                }
                local res = table.pack(coroutine.resume(co, ...))
                while coroutine.status(co) == "suspended" do
                    local yielded = table.pack(coroutine.yield(table.unpack(res, 2, res.n)))
                    res = table.pack(coroutine.resume(co, table.unpack(yielded, 1, yielded.n)))
                end
                oth_threads[co] = nil
                if not res[1] then
                    error(res[2], 2)
                end
                return table.unpack(res, 2, res.n)
            end)
            old_ref = hookfunction(target, wrapper)
            oth_hooks[target] = { orig = orig, old = old_ref }
            return orig
        end,
        unhook = function(target)
            local info = oth_hooks[target]
            if info then
                oth_hooks[target] = nil
                hookfunction(target, info.orig)
            elseif isfunctionhooked and isfunctionhooked(target) then
                restorefunction(target)
            end
        end,
        get_original_thread = function()
            local st = oth_threads[coroutine.running()]
            return st and st.original_thread or nil
        end,
        get_root_callback = function()
            local st = oth_threads[coroutine.running()]
            return st and st.root_callback or nil
        end,
        is_hook_thread = function()
            return oth_threads[coroutine.running()] ~= nil
        end,
    }
end

-- WebSocket library (backed by NSURLSessionWebSocketTask when available)
genv.WebSocket = {
    connect = function(url)
        if type(__alterror_ws_connect) ~= "function" then
            error("WebSocket not connected: " .. tostring(url))
        end
        local handle = __alterror_ws_connect(tostring(url))
        local msg_cbs = {}
        local close_cbs = {}
        local is_closed = false

        local function make_signal(list)
            local sig = {}
            function sig:Connect(fn)
                local entry = { fn = fn, Connected = true }
                table.insert(list, entry)
                local conn = { Connected = true }
                function conn:Disconnect()
                    conn.Connected = false
                    entry.Connected = false
                end
                conn.disconnect = conn.Disconnect
                return conn
            end
            sig.connect = sig.Connect
            return sig
        end

        local ws = {
            OnMessage = make_signal(msg_cbs),
            OnClose = make_signal(close_cbs),
        }

        function ws:Send(msg)
            if not is_closed then
                __alterror_ws_send(handle, tostring(msg))
            end
        end

        function ws:Close()
            if not is_closed then
                is_closed = true
                __alterror_ws_close(handle)
                for _, entry in ipairs(close_cbs) do
                    if entry.Connected then
                        task.spawn(entry.fn)
                    end
                end
            end
        end

        task.spawn(function()
            while not is_closed do
                local msgs, closed = __alterror_ws_poll(handle)
                if type(msgs) == "table" then
                    for _, m in ipairs(msgs) do
                        for _, entry in ipairs(msg_cbs) do
                            if entry.Connected then
                                task.spawn(entry.fn, m)
                            end
                        end
                    end
                end
                if closed then
                    if not is_closed then
                        is_closed = true
                        for _, entry in ipairs(close_cbs) do
                            if entry.Connected then
                                task.spawn(entry.fn)
                            end
                        end
                    end
                    break
                end
                task.wait()
            end
        end)

        return ws
    end,
}
)LUA";

} // namespace alterror
