-- game-guard.lua - never touch traffic of known games.
--
-- Anti-cheat systems and game servers may treat fake packets, unusual
-- segmentation or TTL tricks as tampering. This plugin forces "pass" for
-- every connection made by a known game or anti-cheat executable, whatever
-- the profile says. Enable it FIRST in the plugin list: the first plugin
-- returning a decision wins.
--
-- This complements fastdpi's built-in anti-cheat guard (which pauses the
-- whole engine while an anti-cheat process runs); game-guard keeps the engine
-- running for everything else and only exempts the games themselves.
--
-- Settings ([plugins.settings.game-guard] in a profile):
--   extra   additional executables to protect, e.g. ["mygame.exe"]
--   allow   built-in executables NOT to protect, e.g. ["gta5.exe"]
--   log     log the first connection of each protected game (default true)

local games = {
  -- Riot (VALORANT, League of Legends)
  "valorant.exe", "valorant-win64-shipping.exe", "league of legends.exe",
  "leagueclient.exe", "leagueclientux.exe", "riotclientservices.exe", "vgc.exe",
  -- Valve
  "cs2.exe", "csgo.exe", "dota2.exe", "deadlock.exe",
  -- Epic / Unreal titles
  "fortniteclient-win64-shipping.exe", "fortnitelauncher.exe",
  "rocketleague.exe", "deadbydaylight-win64-shipping.exe",
  -- EA / Respawn
  "r5apex.exe", "r5apex_dx12.exe", "bf2042.exe", "bf6.exe", "fc25.exe", "fc26.exe",
  -- Activision / Blizzard
  "cod.exe", "cod24-cod.exe", "overwatch.exe", "wow.exe", "diablo iv.exe",
  -- Ubisoft
  "rainbowsix.exe", "rainbowsix_be.exe", "rainbowsix_vulkan.exe",
  -- Krafton / Bungie / Rockstar / others
  "tslgame.exe", "destiny2.exe", "gta5.exe", "gta5_enhanced.exe",
  "eldenring.exe", "rustclient.exe", "dayz_x64.exe", "arma3_x64.exe",
  "escapefromtarkov.exe", "pathofexile.exe", "pathofexile_x64.exe",
  "genshinimpact.exe", "zenlesszonezero.exe", "starrail.exe",
  "marvel-win64-shipping.exe", "thefinals.exe",
  -- Anti-cheat services
  "easyanticheat.exe", "easyanticheat_eos.exe", "beservice.exe", "beservice_x64.exe",
  "eaanticheat.gameservice.exe", "faceit.exe", "faceitclient.exe", "sguard64.exe",
}

local protected = {}
for _, exe in ipairs(games) do
  protected[exe] = true
end

local log_hits = true
local logged = {}

return {
  name = "game-guard",
  version = "1.0.0",
  description = "Forces pass for known game and anti-cheat executables",
  author = "fastdpi",

  on_load = function(settings)
    if type(settings.extra) == "table" then
      for _, exe in ipairs(settings.extra) do
        if type(exe) == "string" then
          protected[string.lower(exe)] = true
        end
      end
    end
    if type(settings.allow) == "table" then
      for _, exe in ipairs(settings.allow) do
        if type(exe) == "string" then
          protected[string.lower(exe)] = nil
        end
      end
    end
    if settings.log == false then
      log_hits = false
    end
  end,

  on_connection = function(ev)
    if ev.app == nil then
      return nil
    end
    local exe = string.lower(ev.app)
    if not protected[exe] then
      return nil
    end
    if log_hits and not logged[exe] then
      logged[exe] = true
      fastdpi.log("info", "protecting " .. ev.app .. ": its traffic is never modified")
    end
    return "pass"
  end,
}
