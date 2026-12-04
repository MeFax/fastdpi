-- Trusted setup for the plugin sandbox. Runs once per plugin host with the
-- real globals, before any plugin code. It hardens the shared library tables
-- in place and returns replacements for the base functions that need them.
-- Plugins only ever get copies of those tables and these functions, and the
-- functions keep everything they need in upvalues, never in globals.

local check, normalize, max_elements, charge = ...

local error, pcall, select, tostring, type = error, pcall, select, tostring, type
local rawget, getmetatable, setmetatable = rawget, getmetatable, setmetatable
local tointeger = math.tointeger
local string, table, utf8 = string, table, utf8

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

-- C library functions do their work without executing VM instructions, so
-- the instruction hook neither counts nor times it. The functions whose work
-- a plugin can make large are wrapped here:
--
-- * Loops whose length a plugin can choose without paying for it in memory
--   are capped: a __len metamethod can claim any length, and indices are
--   free. Lengths and indices go through tointeger because C accepts
--   integral floats and numeric strings for them too. A length is read once
--   and the loop runs over exactly that: C would read it again, and a __len
--   metamethod need not give the same answer twice.
-- * Work that grows with an argument is paid for before it starts: `charge`
--   spends instruction budget (a unit is about one VM instruction: an
--   element moved, 16 bytes converted, 64 bytes copied) and checks the time
--   limit. Small amounts are covered by the wrapper's own instructions.
-- * Comparisons that C would make itself, or through a comparator written
--   in C, run as Lua code, so every one of them executes instructions.
--
-- Wrapped functions are called through a local of the same name and never
-- in a tail call, so their error messages name them as before.

local function too_many(n)
  n = tointeger(n)
  return n ~= nil and n > max_elements
end

local function span_too_long(first, last)
  first, last = tointeger(first), tointeger(last)
  -- Subtract as floats: integer subtraction could wrap around.
  return first ~= nil and last ~= nil and (last + 0.0) - (first + 0.0) >= max_elements
end

local SMALL = 64

local function pay(units)
  if units > SMALL then
    charge(units)
  end
end

-- Returns its arguments; `return pass(f(...))` keeps f out of a tail call.
local function pass(...)
  return ...
end

-- The bytes of `s` that string.byte(s, i, j) would read (posrelatI and
-- getendpos in lstrlib.c); nil when C will reject the arguments.
local function byte_range(s, i, j)
  local len = #s
  local first = i == nil and 1 or tointeger(i)
  if first == nil then
    return nil
  elseif first < 0 then
    first = first < -len and 1 or len + first + 1
  elseif first == 0 then
    first = 1
  end
  local last = j == nil and first or tointeger(j)
  if last == nil then
    return nil
  elseif last > len then
    last = len
  elseif last < 0 then
    last = last < -len and 0 or len + last + 1
  end
  return first, last
end

local function range_size(s, i, j)
  local first, last = byte_range(s, i, j)
  return first and last - first + 1 or 0
end

-- The length of a table as lstrlib's aux_getn reads it.
local function length_of(t, name)
  local n = tointeger(#t)
  if n == nil then
    error("object length is not an integer", 3)
  elseif n > max_elements then
    error("table too large for '" .. name .. "'", 3)
  end
  return n
end

do
  local rep = string.rep
  string.rep = function(s, n, sep)
    local count = tointeger(n)
    if s == "" and (sep == nil or sep == "") then
      -- Lua 5.4 still loops n times when every copy is empty.
      if count and count > 1 then
        n = 1
      end
    elseif count and count > 0 then
      local size = (type(s) == "string" or type(s) == "number") and #tostring(s) or 0
      local gap = (type(sep) == "string" or type(sep) == "number") and #tostring(sep) or 0
      -- As floats, so the product cannot wrap around.
      pay(((size + 0.0) * count + (gap + 0.0) * (count - 1)) / 64)
    end
    local result = rep(s, n, sep)
    return result
  end
end
string.dump = nil

do
  local byte = string.byte
  string.byte = function(s, i, j)
    if type(s) == "string" then
      pay(range_size(s, i, j))
    end
    return pass(byte(s, i, j))
  end
end

do
  local sub = string.sub
  string.sub = function(s, i, j)
    if type(s) == "string" then
      pay(range_size(s, i, j == nil and -1 or j) / 64)
    end
    local result = sub(s, i, j)
    return result
  end
end

do
  local upper = string.upper
  string.upper = function(s)
    if type(s) == "string" then
      pay(#s / 16)
    end
    local result = upper(s)
    return result
  end
end

do
  local lower = string.lower
  string.lower = function(s)
    if type(s) == "string" then
      pay(#s / 16)
    end
    local result = lower(s)
    return result
  end
end

do
  local reverse = string.reverse
  string.reverse = function(s)
    if type(s) == "string" then
      pay(#s / 16)
    end
    local result = reverse(s)
    return result
  end
end

-- string.pack and string.unpack do a step per format item.
do
  local pack = string.pack
  string.pack = function(fmt, ...)
    if type(fmt) == "string" then
      pay(#fmt)
    end
    local result = pack(fmt, ...)
    return result
  end
end

do
  local unpack = string.unpack
  string.unpack = function(fmt, s, pos)
    if type(fmt) == "string" then
      pay(#fmt)
    end
    return pass(unpack(fmt, s, pos))
  end
end

do
  local len = utf8.len
  utf8.len = function(s, i, j, lax)
    if type(s) == "string" then
      pay(range_size(s, i, j == nil and -1 or j) / 16)
    end
    return pass(len(s, i, j, lax))
  end
end

do
  local codepoint = utf8.codepoint
  utf8.codepoint = function(s, i, j, lax)
    if type(s) == "string" then
      pay(range_size(s, i, j))
    end
    return pass(codepoint(s, i, j, lax))
  end
end

do
  local offset = utf8.offset
  utf8.offset = function(s, n, i)
    if type(s) == "string" then
      pay(#s / 16)
    end
    local result = offset(s, n, i)
    return result
  end
end

do
  local insert, move = table.insert, table.move
  table.insert = function(t, ...)
    if select("#", ...) ~= 2 or type(t) ~= "table" then
      -- Appending, or failing, takes no loop.
      insert(t, ...)
      return
    end
    local size = length_of(t, "insert")
    local pos, value = ...
    local at = tointeger(pos)
    if at == nil then
      -- C rejects the position before it loops.
      insert(t, pos, value)
      return
    end
    if at < 1 or at > size + 1 then
      error("bad argument #2 to 'insert' (position out of bounds)", 2)
    end
    pay(size - at + 1)
    move(t, at, size, at + 1)
    t[at] = value
  end
end

do
  local remove, move = table.remove, table.move
  table.remove = function(t, pos)
    if pos == nil or type(t) ~= "table" then
      -- Removing the last element, or failing, takes no loop.
      local result = remove(t, pos)
      return result
    end
    local size = length_of(t, "remove")
    local at = tointeger(pos)
    if at == nil then
      -- C rejects the position before it loops.
      local result = remove(t, pos)
      return result
    end
    if at ~= size and (at < 1 or at > size + 1) then
      error("bad argument #2 to 'remove' (position out of bounds)", 2)
    end
    local result = t[at]
    if at < size then
      pay(size - at)
      move(t, at + 1, size, at)
      at = size
    end
    t[at] = nil
    return result
  end
end

do
  local move = table.move
  table.move = function(a1, f, e, t, a2)
    if span_too_long(f, e) then
      error("too many elements to move", 2)
    end
    local first, last = tointeger(f), tointeger(e)
    if first and last then
      pay((last + 0.0) - first + 1)
    end
    local result = move(a1, f, e, t, a2)
    return result
  end
end

do
  local concat = table.concat
  table.concat = function(list, sep, i, j)
    if type(list) ~= "table" then
      local result = concat(list, sep, i, j)
      return result
    end
    local first = i == nil and 1 or i
    local last = j == nil and #list or j
    if span_too_long(first, last) then
      error("too many elements to concatenate", 2)
    end
    local a, b = tointeger(first), tointeger(last)
    if a and b then
      pay((b + 0.0) - a + 1)
    end
    local result = concat(list, sep, first, last)
    return result
  end
end

do
  local unpack = table.unpack
  table.unpack = function(list, i, j)
    local first, last = i == nil and 1 or i, j
    if last == nil then
      if type(list) ~= "table" and type(list) ~= "string" then
        return pass(unpack(list, i, j))
      end
      last = #list
    end
    if span_too_long(first, last) then
      error("too many results to unpack", 2)
    end
    local a, b = tointeger(first), tointeger(last)
    if a and b then
      pay((b + 0.0) - a + 1)
    end
    return pass(unpack(list, first, last))
  end
end

do
  local sort = table.sort
  local function less(a, b)
    return a < b
  end
  table.sort = function(t, comp)
    if type(t) == "table" and too_many(#t) then
      error("table too large for 'sort'", 2)
    end
    if comp == nil then
      sort(t, less)
    elseif type(comp) == "function" then
      sort(t, function(a, b)
        local result = comp(a, b)
        return result
      end)
    else
      -- C rejects it (when there is anything to sort).
      sort(t, comp)
    end
  end
end

-- Every string shares this metatable. Plugins cannot reach it through the
-- getmetatable above; lock it anyway.
getmetatable("").__metatable = false

return safe
