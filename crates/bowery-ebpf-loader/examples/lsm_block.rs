//! Phase-7 LSM blocker smoke test.

#[cfg(target_os = "linux")]
mod linux_example {
    use std::time::Duration;

    use bowery_ebpf_loader::{BpfBlocker, BpfEventSource};

    #[tokio::main(flavor = "current_thread")]
    pub(super) async fn run() -> anyhow::Result<()> {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_target(false)
            .init();

        let comm = std::env::args()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("usage: lsm_block <comm-to-block>"))?;

        let path = BpfEventSource::from_default_locations()?
            .obj_path()
            .to_path_buf();
        println!("loading {}", path.display());
        let mut blocker = BpfBlocker::load(&path)?;

        println!("blocking comm = {comm:?}");
        blocker.block_comm(&comm)?;
        println!("entries in BLOCKED_COMMS: {}", blocker.len()?);

        println!("LSM hook is now denying execve from any task whose comm matches.");
        println!("Test in another shell, then ctrl-c here to unblock.");
        let _ = tokio::signal::ctrl_c().await;

        println!("\nunblocking…");
        blocker.unblock_comm(&comm)?;
        println!("entries: {}", blocker.len()?);

        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux_example::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("lsm_block example requires Linux BPF-LSM");
}
