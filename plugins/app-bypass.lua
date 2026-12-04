-- app-bypass: never touch connections from the listed programs.
--
-- Useful for programs that break when their traffic is modified, or that
-- do not need it (a work VPN client, a game launcher). The profile's own
-- scope settings can do this too; the plugin shows the "pass" decision.
--
-- Settings ([plugins.settings.app-bypass] in the profile):
--   apps = ["steam.exe", "Teams.exe"]   executable names, case-insensitive

local apps = {}

return {
  name = "app-bypass",
  version = "1.0.0",
  description = "Leave traffic from the listed programs alone",
  author = "fastdpi",

  on_load = function(settings)
    local list = settings.apps or {}
    if type(list) ~= "table" then
      error("settings.apps must be a list of executable names")
    end
    for _, app in ipairs(list) do
      if type(app) ~= "string" then
        error("settings.apps must only contain strings")
      end
      apps[app:lower()] = true
    end
  end,

  on_connection = function(ev)
    if ev.app and apps[ev.app:lower()] then
      return "pass"
    end
    return nil
  end,
}
