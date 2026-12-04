-- Trusted setup for the plugin sandbox. Runs once per plugin host with the
-- real globals, before any plugin code. It hardens the shared library tables
-- in place and returns replacements for the base functions that need them.
-- Plugins only ever get copies of those tables and these functions, and the
-- functions keep everything they need in upvalues, never in globals.

local check, normalize, max_elements = ...

local error, pcall, select, type = error, pcall, select, type
local rawget, getmetatable, setmetatable = rawget, getmetatable, setmetatable
local tointeger = math.tointeger
local string, table = string, table

local safe = {}

-- pcall and xpcall would let a plugin catch the error raised when its budget
-- runs out and carry on. `check` raises it again outside the protected call,
-- so it reaches the host however deeply the calls are nested. Host errors
-- arrive as userdata; plugins get their message as a plain string.
local function finish(ok, ...)
  check()
  if ok then
    return true, ...
  end
  return false, normalize((...))
end

function safe.pcall(f, ...)
  return finish(pcall(f, ...))
end

-- Lua runs a message handler from inside the hook that raised the error,
-- with hooks disabled, so a looping handler could never be stopped. Plugins
-- have no debug library and cannot tell where the handler runs, so call it
-- after the protected call has unwound instead. If the handler fails too,
-- its error is the result.
local function handled(handler, ok, ...)
  check()
  if ok then
    return true, ...
  end
  local _, result = pcall(handler, normalize((...)))
  check()
  return false, normalize(result)
end

function safe.xpcall(f, handler, ...)
  if type(handler) ~= "function" then
    error("bad argument #2 to 'xpcall' (function expected, got " .. type(handler) .. ")", 2)
  end
  return handled(handler, pcall(f, ...))
end

-- Finalizers run with debug hooks disabled, so a looping __gc could never be
-- stopped. Lua only honours a __gc field that is present when the metatable
-- is set, which makes checking here sufficient.
function safe.setmetatable(t, mt)
  if type(mt) == "table" and rawget(mt, "__gc") ~= nil then
    error("__gc metamethods are not available to plugins", 2)
  end
  return setmetatable(t, mt)
end

-- Plugins can only give metatables to tables, so that is all they may read.
-- The string metatable and host userdata stay out of reach.
function safe.getmetatable(v)
  if type(v) ~= "table" then
    return nil
  end
  return getmetatable(v)
end

-- Some C library functions loop for as long as their arguments say without
-- executing a VM instruction, so the hook never gets a chance to stop them.
-- Cap the loops whose length a plugin can choose without paying for it in
-- memory: a __len metamethod can claim any length, and indices are free.
-- Lengths and indices go through tointeger because C accepts integral
-- floats and numeric strings for them too.
local function too_many(n)
  n = tointeger(n)
  return n ~= nil and n > max_elements
end

local function span_too_long(first, last)
  first, last = tointeger(first), tointeger(last)
  -- Subtract as floats: integer subtraction could wrap around.
  return first ~= nil and last ~= nil and (last + 0.0) - (first + 0.0) >= max_elements
end

local rep = string.rep
string.rep = function(s, n, sep)
  -- Lua 5.4 still loops n times when every copy is empty.
  if s == "" and (sep == nil or sep == "") then
    local count = tointeger(n)
    if count and count > 1 then
      n = 1
    end
  end
  local result = rep(s, n, sep)
  return result
end
string.dump = nil

local insert, remove, move, concat, sort =
  table.insert, table.remove, table.move, table.concat, table.sort

table.insert = function(t, ...)
  if select("#", ...) >= 2 and type(t) == "table" and too_many(#t) then
    error("table too large for 'insert'", 2)
  end
  insert(t, ...)
end

table.remove = function(t, pos)
  if pos ~= nil and type(t) == "table" and too_many(#t) then
    error("table too large for 'remove'", 2)
  end
  local result = remove(t, pos)
  return result
end

table.move = function(a1, f, e, t, a2)
  if span_too_long(f, e) then
    error("too many elements to move", 2)
  end
  local result = move(a1, f, e, t, a2)
  return result
end

table.concat = function(list, sep, i, j)
  if type(list) == "table" then
    local first = i == nil and 1 or i
    local last = j == nil and #list or j
    if span_too_long(first, last) then
      error("too many elements to concatenate", 2)
    end
  end
  local result = concat(list, sep, i, j)
  return result
end

table.sort = function(t, comp)
  if type(t) == "table" and too_many(#t) then
    error("table too large for 'sort'", 2)
  end
  sort(t, comp)
end

-- Every string shares this metatable. Plugins cannot reach it through the
-- getmetatable above; lock it anyway.
getmetatable("").__metatable = false

return safe
