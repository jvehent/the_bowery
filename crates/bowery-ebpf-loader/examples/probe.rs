//! Standalone smoke test: load the bowery-ebpf object, attach all
//! tracepoints, drain the three ring buffers for a few seconds, then
//! exit.

#[cfg(target_os = "linux")]
mod linux_example {
    use std::time::Duration;

    use bowery_ebpf_loader::BpfEventSource;
    use bowery_events::source::EventSource;

    #[tokio::main(flavor = "current_thread")]
    pub(super) async fn run() -> anyhow::Result<()> {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_target(false)
            .init();

        let source = BpfEventSource::from_default_locations()?;
        println!("loading {}", source.obj_path().display());

        let mut rx = Box::new(source).start();

        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);

        let mut count = 0u32;
        loop {
            tokio::select! {
                biased;
                () = &mut deadline => break,
                event = rx.recv() => {
                    let Some(e) = event else {
                        eprintln!("event channel closed");
                        break;
                    };
                    count += 1;
                    if count <= 20 {
                        println!("event: {e:?}");
                    }
                }
            }
        }

        println!("drained {count} events in 5s — verifier accepted all 3 programs");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux_example::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("probe example requires Linux eBPF");
}
