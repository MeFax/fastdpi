-- youtube-boost.lua - a stronger strategy for YouTube video traffic.
--
-- Video segments are served from *.googlevideo.com, which some DPI boxes
-- throttle harder than the YouTube front page. This plugin applies a more
-- aggressive TLS strategy to those hosts and, by default, drops their QUIC
-- traffic so browsers fall back to TLS over TCP where the strategy applies.
--
-- It only boosts connections fastdpi already decided to desync (ev.strategy
-- is set), so app scoping, exclusions and the anti-cheat guard still decide
-- what is touched at all.
--
-- Settings ([plugins.settings.youtube-boost] in a profile):
--   strategy       TLS strategy to apply
--                  (default "fake(fooling=badseq, repeat=3) disorder(1, midsni)")
--   quic           "drop" (default), "keep" (leave QUIC alone) or a strategy
--   hosts          extra host patterns to boost, e.g. ["ytimg.com"]
--   only_targeted  boost only what fastdpi would desync anyway (default true)

local strategy = "fake(fooling=badseq, repeat=3) disorder(1, midsni)"
local quic = "drop"
local only_targeted = true
local hosts = { "googlevideo.com" }

return {
  name = "youtube-boost",
  version = "1.0.0",
  description = "Stronger strategy for googlevideo.com (YouTube video) traffic",
  author = "fastdpi",

  on_load = function(settings)
    if type(settings.strategy) == "string" and settings.strategy ~= "" then
      strategy = settings.strategy
    end
    if type(settings.quic) == "string" and settings.quic ~= "" then
      quic = settings.quic
    end
    if settings.only_targeted == false then
      only_targeted = false
    end
    if type(settings.hosts) == "table" then
      for _, pattern in ipairs(settings.hosts) do
        if type(pattern) == "string" then
          hosts[#hosts + 1] = pattern
        end
      end
    end
  end,

  on_connection = function(ev)
    if not fastdpi.match_host(ev.host, hosts) then
      return nil
    end
    if only_targeted and ev.strategy == nil then
      return nil -- out of scope for fastdpi: leave it alone
    end

    if ev.protocol == "quic" then
      if quic == "keep" then
        return nil
      elseif quic == "drop" then
        return "drop"
      end
      return { strategy = quic }
    end

    if ev.protocol == "tls" then
      return { strategy = strategy }
    end
    return nil
  end,
}
