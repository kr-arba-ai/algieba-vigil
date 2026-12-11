//! Windows service mode (`vigil-agent --service`). The installer registers
//! the service as `VigilAgent` running as LocalSystem, which can read the
//! Security channel. Stop and shutdown requests end the agent the same way
//! Ctrl+C does on the console: sources stop, pending lines are flushed.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::watch;
use tracing::{error, info};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "VigilAgent";
/// The log file is renamed to `agent.log.1` at start once it passes this.
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the Service Control Manager. Returns when the
/// service has stopped. Fails if not started by the SCM.
pub fn run(config: PathBuf) -> Result<()> {
    let _ = CONFIG.set(config);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    let config = CONFIG.get().cloned().unwrap_or_default();
    init_file_log(&config);
    if let Err(e) = run_service(config) {
        error!(error = %format!("{e:#}"), "service failed");
    }
}

fn run_service(config: PathBuf) -> Result<()> {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    set_state(&handle, ServiceState::Running, 0)?;
    info!("service started");

    let shutdown = async move {
        let _ = stop_rx.wait_for(|stop| *stop).await;
        info!("stop requested by the service manager");
    };
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(crate::run(config, shutdown)));
    if let Err(e) = &result {
        error!(error = %format!("{e:#}"), "agent stopped with an error");
    }
    set_state(&handle, ServiceState::Stopped, u32::from(result.is_err()))?;
    result
}

fn set_state(handle: &ServiceStatusHandle, state: ServiceState, exit_code: u32) -> Result<()> {
    let accept = if state == ServiceState::Running {
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
    } else {
        ServiceControlAccept::empty()
    };
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(20),
        process_id: None,
    })?;
    Ok(())
}

/// Services have no console: log to `agent.log` beside the config file.
fn init_file_log(config: &Path) {
    let dir = config.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let path = dir.join("agent.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = std::fs::rename(&path, dir.join("agent.log.1"));
    }
    let Ok(file) = OpenOptions::new().create(true).append(true).open(&path) else { return };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(false)
        .with_writer(Mutex::new(file))
        .try_init();
}
