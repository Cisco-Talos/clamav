#![deny(unsafe_code)]
use std::sync::Arc;
fn main() {
    // Block externally delivered SIGSEGV before Tokio creates any threads;
    // all workers inherit the mask and the CLI consumes it through signalfd.
    if let Err(error) = clamonacc::fanotify::signals::prepare_external_signals() {
        eprintln!("ERROR: Clamonacc: installing signals: {error}");
        std::process::exit(2);
    }
    if let Err(error) = clamonacc::fanotify::signals::ignore_unused_signals() {
        eprintln!("ERROR: Clamonacc: installing signals: {error}");
        std::process::exit(2);
    }
    // Tokio can panic while launching runtime workers as well as returning an
    // I/O error while building its drivers. Match C's process-resource startup
    // failure: exit 2 without output, before any client or watch admission.
    // catch_unwind alone still invokes the default panic hook. Suppress it only
    // during construction, before application tasks exist, and restore it before
    // running the scanner so subsequent panics keep their normal diagnostics.
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let runtime = std::panic::catch_unwind(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
    });
    std::panic::set_hook(previous_hook);
    let runtime = match runtime {
        Ok(Ok(runtime)) => runtime,
        Ok(Err(_)) | Err(_) => std::process::exit(2),
    };
    let code = runtime.block_on(run());
    // A directory walk or a file copy on a blocking thread cannot be cancelled;
    // it must not hold the exit past the stop window's margin.
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    std::process::exit(code);
}
async fn run() -> i32 {
    let args = match std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(args) => args,
        Err(arg) => {
            eprintln!("ERROR: Clamonacc: CLI argument is not UTF-8: {arg:?}");
            std::process::exit(2);
        }
    };
    clamonacc::cli::run(
        clamonacc::cli::compiled_config_defaults(),
        args,
        Arc::new(clamonacc::fanotify::LinuxFanotify),
        Arc::new(clamonacc::fanotify::live_handles::LinuxHandleResolver::default()),
        vec![],
    )
    .await
}
