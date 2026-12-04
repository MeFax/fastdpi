-- result-log: log what happened to the connections fastdpi worked on.
--
-- Failures are logged at warn level with the strategy that was tried,
-- which helps when tuning a profile's fallback chain.
--
-- Settings ([plugins.settings.result-log] in the profile):
--   successes = true   also log successful connections (at info level)

local log_successes = false

return {
  name = "result-log",
  version = "1.0.0",
  description = "Log connection outcomes with the strategy that was used",
  author = "fastdpi",

  on_load = function(settings)
    log_successes = settings.successes == true
  end,

  on_result = function(ev)
    if ev.success and not log_successes then
      return
    end
    local message = string.format(
      "%s %s with %s (%s)%s",
      ev.host,
      ev.success and "worked" or "failed",
      ev.strategy or "no strategy",
      ev.reason,
      ev.app and (" from " .. ev.app) or ""
    )
    fastdpi.log(ev.success and "info" or "warn", message)
  end,
}
