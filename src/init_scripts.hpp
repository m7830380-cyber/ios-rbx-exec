#pragma once

namespace alterror {

inline constexpr const char kHookThunkLua[] =
    "return function(...) return __alterror_get_hook(debug.info(1, 'f'))(...) end";

inline constexpr const char kInitHttpHookLua[] = R"LUA(
local mt = getrawmetatable(game)
if type(mt) == "table" then
    setreadonly(mt, false)
    local orig_namecall = mt.__namecall
    local orig_index = mt.__index

    mt.__namecall = function(self, ...)
        if self == game and checkcaller() then
            local method = getnamecallmethod()
            if method == "HttpGet" or method == "HttpGetAsync" then
                return __alterror_httpget(...)
            elseif method == "HttpPost" or method == "HttpPostAsync" then
                return __alterror_httppost(...)
            elseif method == "GetObjects" then
                local id = ...
                return { game:GetService("InsertService"):LoadLocalAsset(id) }
            end
        end
        return orig_namecall(self, ...)
    end

    mt.__index = function(self, key)
        if self == game and checkcaller() then
            if key == "HttpGet" or key == "HttpGetAsync" then
                return function(a, b, ...)
                    if a == game then
                        return __alterror_httpget(b, ...)
                    end
                    return __alterror_httpget(a, b, ...)
                end
            elseif key == "HttpPost" or key == "HttpPostAsync" then
                return function(a, b, ...)
                    if a == game then
                        return __alterror_httppost(b, ...)
                    end
                    return __alterror_httppost(a, b, ...)
                end
            elseif key == "GetObjects" then
                return function(_, id)
                    return { game:GetService("InsertService"):LoadLocalAsset(id) }
                end
            end
        end
        return orig_index(self, key)
    end

    setreadonly(mt, true)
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
local _fps_cap = 60
genv.setfpscap = function(cap)
    _fps_cap = tonumber(cap) or 0
end
genv.getfpscap = function()
    return _fps_cap
end
genv.queue_on_teleport = function() end
genv.queueonteleport = genv.queue_on_teleport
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
    return nil
end
genv.getscriptbytecode = function(scr)
    assert(typeof(scr) == "Instance", "expected Instance")
    if scr.Parent == nil then return nil end
    return "\1\0alterror_bytecode"
end
genv.dumpstring = genv.getscriptbytecode

-- gethui
genv.gethui = function()
    local ok, cg = pcall(function() return game:GetService("CoreGui") end)
    if ok and cg then return cg end
    return game
end

-- Instance helpers
genv.fireproximityprompt = function(pp)
    if typeof(pp) == "Instance" and pp:IsA("ProximityPrompt") then
        pp:InputHoldBegin()
        task.wait(pp.HoldDuration or 0)
        pp:InputHoldEnd()
    end
end

genv.fireclickdetector = function(cd, dist)
    if typeof(cd) == "Instance" and cd:IsA("ClickDetector") then
        local players = game:GetService("Players")
        genv.firesignal(cd.MouseClick, players.LocalPlayer)
    end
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

genv.getscripts = function()
    local list = {}
    for _, v in ipairs(game:GetDescendants()) do
        if v:IsA("LocalScript") or v:IsA("ModuleScript") then
            table.insert(list, v)
        end
    end
    return list
end

genv.getrunningscripts = function()
    local list = {}
    local seen = {}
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
    if #list == 0 then
        return genv.getscripts()
    end
    return list
end
genv.getloadedmodules = function()
    local list = {}
    for _, v in ipairs(game:GetDescendants()) do
        if v:IsA("ModuleScript") then
            table.insert(list, v)
        end
    end
    return list
end

genv.getsenv = function(scr)
    assert(typeof(scr) == "Instance", "expected Instance")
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
    local function get_bucket(sig, create)
        for i = #signal_buckets, 1, -1 do
            local b = signal_buckets[i]
            local ok, eq = pcall(function() return b.sig == sig end)
            if ok and eq then return b end
        end
        if not create then return nil end
        local b = { sig = sig, entries = {} }
        table.insert(signal_buckets, b)
        return b
    end

    local ok_sig, sample_sig = pcall(function() return game.Changed end)
    if ok_sig and sample_sig then
        local smt = getrawmetatable(sample_sig)
        if type(smt) == "table" then
            local was_ro = isreadonly(smt)
            setreadonly(smt, false)
            local orig_idx = smt.__index
            local orig_nc = smt.__namecall

            local function wrapped_connect(sig, method_fn, is_once, fn)
                if type(fn) ~= "function" then
                    return method_fn(sig, fn)
                end
                local entry
                entry = {
                    Function = fn,
                    Enabled = true,
                    Thread = nil,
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
                    local b = get_bucket(sig, false)
                    if b then
                        for i = #b.entries, 1, -1 do
                            if b.entries[i] == self then
                                table.remove(b.entries, i)
                            end
                        end
                    end
                end

                local real_conn = method_fn(sig, function(...)
                    if is_once then
                        entry.Enabled = false
                    end
                    if entry.Enabled then
                        return fn(...)
                    end
                end)
                entry._conn = real_conn
                local b = get_bucket(sig, true)
                table.insert(b.entries, entry)
                return real_conn
            end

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

    genv.getconnections = function(sig)
        local b = get_bucket(sig, false)
        if not b then return {} end
        local out = {}
        for i = #b.entries, 1, -1 do
            local e = b.entries[i]
            if e._conn and not e._conn.Connected then
                table.remove(b.entries, i)
            else
                table.insert(out, 1, e)
            end
        end
        return out
    end

    genv.getconnection = function(sig, idx)
        local conns = genv.getconnections(sig)
        return conns[idx or 1]
    end

    genv.firesignal = function(sig, ...)
        local conns = genv.getconnections(sig)
        for _, e in ipairs(conns) do
            if e.Enabled and (not e._conn or e._conn.Connected) then
                task.spawn(e.Function, ...)
            end
        end
    end
end

-- cache library
genv.cache = {
    invalidate = function(obj) end,
    iscached = function(obj) return typeof(obj) == "Instance" end,
    replace = function(obj, newObj) end,
}

-- debug library extensions
if type(debug) == "table" then
    local dbg = {}
    for k, v in pairs(debug) do dbg[k] = v end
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
    dbg.isvalidlevel = function(level)
        if type(level) ~= "number" or level < 0 then return false end
        local ok, f = pcall(debug.info, level + 1, "f")
        return ok and f ~= nil
    end
    dbg.getinfo = function(fn)
        local target = fn
        if type(target) == "number" then
            target = target + 1
        end
        local s, l, n, f, a, v = debug.info(target, "slnfa")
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
                if kind == "Circle" then
                    local uc = Instance.new("UICorner")
                    uc.CornerRadius = UDim.new(1, 0)
                    uc.Parent = inst
                end
            end
            inst.Visible = false
            if gui then
                inst.Parent = gui
            end
        end)

        local obj = {}
        local function sync()
            if not inst or not inst.Parent then return end
            pcall(function()
                inst.Visible = props.Visible
                inst.ZIndex = props.ZIndex
                if kind == "Square" then
                    inst.Position = UDim2.fromOffset(props.Position.X, props.Position.Y)
                    inst.Size = UDim2.fromOffset(props.Size.X, props.Size.Y)
                    inst.BackgroundColor3 = props.Color
                    inst.BackgroundTransparency = 1 - props.Transparency
                elseif kind == "Circle" then
                    local d = props.Radius * 2
                    inst.Position = UDim2.fromOffset(props.Position.X - props.Radius, props.Position.Y - props.Radius)
                    inst.Size = UDim2.fromOffset(d, d)
                    inst.BackgroundColor3 = props.Color
                    inst.BackgroundTransparency = 1 - props.Transparency
                elseif kind == "Text" then
                    inst.Position = UDim2.fromOffset(props.Position.X, props.Position.Y)
                    inst.Text = props.Text
                    inst.TextColor3 = props.Color
                    inst.TextTransparency = 1 - props.Transparency
                    inst.TextSize = type(props.Size) == "number" and props.Size or 16
                elseif kind == "Line" then
                    local dx = props.To.X - props.From.X
                    local dy = props.To.Y - props.From.Y
                    local len = math.sqrt(dx * dx + dy * dy)
                    inst.AnchorPoint = Vector2.new(0.5, 0.5)
                    inst.Position = UDim2.fromOffset((props.From.X + props.To.X) / 2, (props.From.Y + props.To.Y) / 2)
                    inst.Size = UDim2.fromOffset(len, math.max(1, props.Thickness))
                    inst.Rotation = math.deg(math.atan2(dy, dx))
                    inst.BackgroundColor3 = props.Color
                    inst.BackgroundTransparency = 1 - props.Transparency
                end
            end)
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
                sync()
            end,
        }
        setmetatable(obj, mt)
        drawing_objs[obj] = true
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
        return drawing_objs[o] == true
    end
    genv.getrenderproperty = function(o, k)
        return o[k]
    end
    genv.setrenderproperty = function(o, k, v)
        o[k] = v
    end
end

-- WebSocket stub/wrapper
genv.WebSocket = {
    connect = function(url)
        error("WebSocket not connected: " .. tostring(url))
    end,
}
)LUA";

} // namespace alterror
