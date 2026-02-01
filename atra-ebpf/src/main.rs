#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_comm,
    macros::{map, tracepoint},
    maps::Array,
    programs::TracePointContext,
};
use aya_log_ebpf::info;

#[map]
static EVENT_COUNTER: Array<u32> = Array::with_max_entries(1, 0);

#[inline(always)]
fn log_comm(ctx: &TracePointContext, event_type: &str) {
    let mut comm = [0u8; 16];
    if let Ok(name) = bpf_get_current_comm() {
        comm = name;
    }

    let comm_str = unsafe { core::str::from_utf8_unchecked(&comm) };

    info!(ctx, "{} | COMM: {}", event_type, comm_str);
}

#[tracepoint]
pub fn atra_execve(ctx: TracePointContext) -> u32 {
    log_comm(&ctx, "EXECVE");
    0
}

#[tracepoint]
pub fn atra_execveat(ctx: TracePointContext) -> u32 {
    log_comm(&ctx, "EXECVEAT");
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
