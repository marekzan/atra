use aya::{Ebpf, include_bytes_aligned, programs::TracePoint};
use aya_log::EbpfLogger;
use tokio::signal;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // memlock limit
    if let Err(e) = rlimit::setrlimit(
        rlimit::Resource::MEMLOCK,
        rlimit::INFINITY,
        rlimit::INFINITY,
    ) {
        log::warn!("remove limit on locked memory failed, load may fail: {}", e);
    }

    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/atra-ebpf"
    ))?;

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        log::warn!("failed to initialize eBPF logger: {}", e);
    }

    {
        let program_execve: &mut TracePoint = bpf.program_mut("atra_execve").unwrap().try_into()?;
        program_execve.load()?;
        program_execve.attach("syscalls", "sys_enter_execve")?;
    }

    {
        let program_execveat: &mut TracePoint =
            bpf.program_mut("atra_execveat").unwrap().try_into()?;
        program_execveat.load()?;
        program_execveat.attach("syscalls", "sys_enter_execveat")?;
    }

    signal::ctrl_c().await?;

    Ok(())
}
