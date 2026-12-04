-- youtube-boost: a stronger strategy for YouTube video streams.
--
-- googlevideo.com serves the video itself and is often throttled harder
-- than the rest of YouTube. This plugin gives those TLS connections a more
-- aggressive strategy than the profile's own.
--
-- Settings, all optional ([plugins.settings.youtube-boost] in the profile):
--   strategy = "..."         strategy to apply instead of the default below
--   hosts = ["pattern", ...] host patterns to boost (host-list syntax)

local strategy = "fake(fooling=badseq, repeat=3) disorder(1, midsni)"
local hosts = { "googlevideo.com" }

return {
  name = "youtube-boost",
  version = "1.0.0",
  description = "Stronger strategy for googlevideo.com",
  author = "fastdpi",

  on_load = function(settings)
    if settings.strategy ~= nil then
      if type(settings.strategy) ~= "string" or settings.strategy == "" then
        error("settings.strategy must be a non-empty string")
      end
      strategy = settings.strategy
    end
    if settings.hosts ~= nil then
      if type(settings.hosts) ~= "table" or #settings.hosts == 0 then
        error("settings.hosts must be a non-empty list of host patterns")
      end
      for _, pattern in ipairs(settings.hosts) do
        -- match_host raises an error for an invalid pattern; catch it here,
        -- at load time, rather than on every connection.
        if type(pattern) ~= "string" or not pcall(fastdpi.match_host, nil, pattern) then
          error("invalid host pattern in settings.hosts: " .. tostring(pattern))
        end
      end
      hosts = settings.hosts
    end
  end,

  on_connection = function(ev)
    if ev.protocol ~= "tls" then
      return nil
    end
    for _, pattern in ipairs(hosts) do
      if fastdpi.match_host(ev.host, pattern) then
        return { strategy = strategy }
      end
    end
    return nil
  end,
}
