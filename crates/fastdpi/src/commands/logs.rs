//! `fastdpi logs`: live events from the background engine.

use super::events::{self, EventFilter};
use crate::cli::LogsArgs;
use crate::client::{Client, StreamItem};
use crate::ctx::Ctx;
use crate::error::{hinted, usage};
use crate::signal;
use crate::ui::{self, Glyph};
use std::time::Duration;

pub fn run(ctx: &Ctx, args: &LogsArgs) -> anyhow::Result<()> {
    let kinds = events::parse_kinds(&args.kind)
        .map_err(|e| usage(e, "example: `fastdpi logs --kind desync,failure`"))?;
    let Some(mut client) = Client::connect()? else {
        return Err(hinted(
            anyhow::anyhow!("fastdpi is not running"),
            "start it with `fastdpi on`, or use `fastdpi run` for a foreground session with a live log",
        ));
    };
    let profile = client.status()?.profile;
    let stream = client.subscribe()?;
    let interrupts = signal::interrupts();
    if !ctx.json() {
        ui::say(ui::note(&format!(
            "Streaming events from profile {profile} {} press Ctrl+C to stop",
            ui::g(Glyph::Sep)
        )));
    }
    let ui = ui::get();
    let mut filter = EventFilter::new(kinds, false);
    loop {
        if interrupts.try_recv().is_ok() || signal::interrupted() {
            return Ok(());
        }
        match stream.next_timeout(Duration::from_millis(200)) {
            StreamItem::Event(event) => {
                if !filter.accept(&event) {
                    continue;
                }
                if ctx.json() {
                    println!("{}", serde_json::to_string(&*event)?);
                } else {
                    println!("{}", events::format_event(&event, ui.color_out, ui.unicode));
                }
            }
            StreamItem::Idle => {}
            StreamItem::Closed => {
                if !ctx.json() {
                    ui::say(format!("{} the engine stopped", ui::mark(Glyph::Stop)));
                }
                return Ok(());
            }
        }
    }
}
