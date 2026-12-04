//! `fastdpi.log` / `print` reach `tracing` tagged with the plugin name.

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use fastdpi_plugin::{ConnectionEvent, Decision, PluginHost, PluginLimits};

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

fn capture(f: impl FnOnce()) -> String {
    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    buffer.text()
}

fn conn<'a>() -> ConnectionEvent<'a> {
    ConnectionEvent {
        protocol: "http",
        host: Some("example.com"),
        app: Some("curl.exe"),
        pid: None,
        remote_ip: "93.184.216.34".parse().expect("ip"),
        remote_port: 80,
        local_port: 50000,
        strategy: None,
        level: 0,
        payload_len: 100,
    }
}

#[test]
fn plugin_logs_carry_the_plugin_name_and_level() {
    let output = capture(|| {
        let mut host = PluginHost::new(PluginLimits::default());
        host.load_source(
            "C:\\plugins\\file-stem.lua",
            r#"
            fastdpi.log("info", "top level code runs")
            return {
              name = "chatty",
              on_connection = function(ev)
                fastdpi.log("warn", "saw " .. ev.host)
                fastdpi.log("error", "an error line")
                fastdpi.log("debug", 12.5)
                print("printed", ev.local_port)
              end,
            }
            "#,
            None,
        )
        .expect("load");
        assert_eq!(host.on_connection(&conn()), Decision::Default);
    });

    let line = |needle: &str| {
        output
            .lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no line containing {needle:?} in:\n{output}"))
            .to_owned()
    };
    let top = line("top level code runs");
    assert!(top.contains("INFO") && top.contains("file-stem"), "{top}");
    let warn = line("saw example.com");
    assert!(
        warn.contains("WARN") && warn.contains("chatty") && warn.contains("fastdpi::plugin"),
        "{warn}"
    );
    assert!(line("an error line").contains("ERROR"));
    assert!(line("12.5").contains("DEBUG"));
    assert!(line("printed\t50000").contains("chatty"));
    assert!(line("plugin loaded").contains("chatty"));
}

#[test]
fn hook_failures_and_disabling_are_logged() {
    let output = capture(|| {
        let mut host = PluginHost::new(PluginLimits {
            max_consecutive_errors: 2,
            ..PluginLimits::default()
        });
        host.load_source(
            "x.lua",
            "return { name = 'faulty', on_connection = function() error('kaputt') end }",
            None,
        )
        .expect("load");
        host.on_connection(&conn());
        host.on_connection(&conn());
    });
    let failure = output
        .lines()
        .find(|l| l.contains("kaputt"))
        .unwrap_or_else(|| panic!("{output}"));
    assert!(
        failure.contains("WARN") && failure.contains("faulty") && failure.contains("on_connection"),
        "{failure}"
    );
    let disabled = output
        .lines()
        .find(|l| l.contains("disabled"))
        .unwrap_or_else(|| panic!("{output}"));
    assert!(
        disabled.contains("ERROR") && disabled.contains("faulty"),
        "{disabled}"
    );
}

#[test]
fn huge_log_messages_are_truncated() {
    let output = capture(|| {
        let mut host = PluginHost::new(PluginLimits::default());
        host.load_source(
            "x.lua",
            "fastdpi.log('info', string.rep('z', 100000)) return { name = 'big' }",
            None,
        )
        .expect("load");
    });
    let line = output
        .lines()
        .find(|l| l.contains("zzzz"))
        .unwrap_or_else(|| panic!("{output}"));
    assert!(line.len() < 5000, "line has {} bytes", line.len());
}
