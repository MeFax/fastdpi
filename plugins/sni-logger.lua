-- sni-logger.lua - log which application talks to which host.
--
-- Logs one line per (application, host) pair the first time it is seen, plus
-- (optionally) every success / failure fastdpi detects. Never changes a
-- decision, so it is safe to enable next to any other plugin.
--
-- Settings ([plugins.settings.sni-logger] in a profile):
--   level        log level for connection lines     (default "info")
--   once         log each app/host pair only once  (default true)
--   max_entries  pairs remembered before the memory is reset (default 4096)
--   results      also log on_result outcomes        (default true)
--   apps         only log these executables, e.g. ["chrome.exe"] (default: all)

local level = "info"
local once = true
local max_entries = 4096
local log_results = true
local only_apps = nil -- set of lower-cased executable names, or nil for all

local seen = {}
local seen_count = 0

local function wanted(app)
  if only_apps == nil then
    return true
  end
  return app ~= nil and only_apps[string.lower(app)] == true
end

return {
  name = "sni-logger",
  version = "1.0.0",
  description = "Logs the hosts (TLS SNI, HTTP Host, QUIC SNI) contacted by each application",
  author = "fastdpi",

  on_load = function(settings)
    if type(settings.level) == "string" then
      level = settings.level
    end
    if settings.once == false then
      once = false
    end
    if math.type(settings.max_entries) == "integer" and settings.max_entries > 0 then
      max_entries = settings.max_entries
    end
    if settings.results == false then
      log_results = false
    end
    if type(settings.apps) == "table" then
      only_apps = {}
      for _, app in ipairs(settings.apps) do
        if type(app) == "string" then
          only_apps[string.lower(app)] = true
        end
      end
    end
  end,

  on_connection = function(ev)
    if ev.host == nil or not wanted(ev.app) then
      return nil
    end
    local app = ev.app or "unknown app"

    if once then
      local key = app .. "\0" .. ev.host
      if seen[key] then
        return nil
      end
      -- Keep memory bounded: forget everything once the table is full.
      if seen_count >= max_entries then
        seen, seen_count = {}, 0
      end
      seen[key] = true
      seen_count = seen_count + 1
    end

    fastdpi.log(level, string.format(
      "%s -> %s (%s %s:%d, pid %s, strategy: %s, level %d)",
      app, ev.host, ev.protocol, ev.remote_ip, ev.remote_port,
      tostring(ev.pid), ev.strategy or "pass", ev.level
    ))
    return nil -- never change fastdpi's decision
  end,

  on_result = function(ev)
    if not log_results or not wanted(ev.app) then
      return
    end
    fastdpi.log(ev.success and level or "warn", string.format(
      "%s %s for %s (%s, strategy: %s)",
      ev.success and "success" or "failure", ev.reason, ev.host,
      ev.app or "unknown app", ev.strategy or "pass"
    ))
  end,
}
