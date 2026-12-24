//! Running as a Windows service, and installing or removing that service.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{say, text};

const NAME: &str = "win-mmproxy";
const DISPLAY_NAME: &str = "win-mmproxy";
/// The argument the service manager starts the program with.
pub const RUN_ARGUMENT: &str = "service";
/// How long starting may take: the driver's first open is retried for a few seconds.
const START_WAIT: Duration = Duration::from_secs(30);

static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the service manager. Returns once the service stops.
pub fn dispatch(config_path: PathBuf) -> Result<(), String> {
    let _ = CONFIG_PATH.set(config_path);
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_arguments: Vec<OsString>) {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let stop_tx = std::sync::Mutex::new(Some(stop_tx));
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let report = |state, exit_code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: match state {
                ServiceState::StartPending => START_WAIT,
                ServiceState::StopPending => crate::proxy::STOP_WAIT,
                _ => Duration::default(),
            },
            process_id: None,
        });
    };

    // Running is reported only once the ports are bound and the driver is
    // open, so a start that fails shows as a failure to whoever started it.
    report(ServiceState::StartPending, 0);
    let config_path = CONFIG_PATH.get().expect("set by dispatch");
    let result = crate::load_config(config_path).and_then(|config| {
        crate::run(
            config,
            String::new(),
            || report(ServiceState::Running, 0),
            async {
                let _ = stop_rx.await;
                report(ServiceState::StopPending, 0);
            },
        )
    });
    match result {
        Ok(()) => report(ServiceState::Stopped, 0),
        Err(message) => {
            crate::log::write_line(&message);
            crate::log::flush();
            // A non-zero exit makes the service manager apply the restart policy.
            report(ServiceState::Stopped, 1);
        }
    }
}

pub fn install(config_path: &std::path::Path) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(manager_error)?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable,
        launch_arguments: vec![
            RUN_ARGUMENT.into(),
            "--config".into(),
            config_path.as_os_str().to_owned(),
        ],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| {
            text!(
                "Cannot install the service: {}. If it is already installed, run \"win-mmproxy \
                 uninstall\" first.",
                "無法安裝服務：{}。如果已經安裝過，請先執行「win-mmproxy uninstall」。",
                "サービスを登録できません：{}。すでに登録されている場合は、先に「win-mmproxy uninstall」を実行してください。",
                describe(&e)
            )
        })?;
    let _ = service
        .set_description("A PROXY protocol gateway for Windows that preserves the real client IP");
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        // Windows repeats the last action for every later failure: a quick
        // retry for a passing fault, then once a minute, so a fault that
        // stays does not fill the log.
        actions: Some(
            [5, 30, 60]
                .map(|seconds| ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(seconds),
                })
                .to_vec(),
        ),
    });
    let _ = service.set_failure_actions_on_non_crash_failures(true);
    let not_started = |detail: String| {
        text!(
            "The service is installed but did not start: {}. See win-mmproxy.log next to the \
             program.",
            "服務已安裝但沒有啟動成功：{}。請看程式旁邊的 win-mmproxy.log。",
            "サービスは登録されましたが、起動しませんでした：{}。プログラムと同じフォルダーの win-mmproxy.log を確認してください。",
            detail
        )
    };
    service
        .start::<&str>(&[])
        .map_err(|e| not_started(describe(&e)))?;
    // Starting returns as soon as the process is up; wait for its verdict.
    let deadline = std::time::Instant::now() + START_WAIT;
    loop {
        match service.query_status().map(|status| status.current_state) {
            Ok(ServiceState::Running) => break,
            Ok(ServiceState::StartPending) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Ok(_) => {
                return Err(not_started(text!(
                    "it stopped while starting",
                    "它在啟動過程中停止了",
                    "起動の途中で停止しました"
                )));
            }
            Err(e) => return Err(not_started(describe(&e))),
        }
    }
    say!(
        "Installed and started the \"{}\" service. It starts with Windows and writes to \
         win-mmproxy.log.",
        "已安裝並啟動「{}」服務。它會隨 Windows 開機啟動，記錄寫在 win-mmproxy.log。",
        "「{}」サービスを登録し、起動しました。Windows と一緒に起動し、win-mmproxy.log に記録します。",
        NAME
    );
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(manager_error)?;
    let service = manager
        .open_service(
            NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .map_err(|e| {
            text!(
                "The service is not installed ({}).",
                "服務沒有安裝（{}）。",
                "サービスは登録されていません（{}）。",
                describe(&e)
            )
        })?;
    if service
        .query_status()
        .is_ok_and(|s| s.current_state != ServiceState::Stopped)
    {
        let _ = service.stop();
        for _ in 0..50 {
            if service
                .query_status()
                .is_ok_and(|s| s.current_state == ServiceState::Stopped)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    service.delete().map_err(|e| describe(&e))?;
    say!(
        "Removed the \"{}\" service.",
        "已移除「{}」服務。",
        "「{}」サービスを削除しました。",
        NAME
    );
    Ok(())
}

fn manager_error(error: windows_service::Error) -> String {
    text!(
        "Cannot reach the Windows service manager: {}. Run this command as administrator.",
        "無法連上 Windows 服務管理員：{}。請以系統管理員身分執行這個指令。",
        "Windows のサービス マネージャーに接続できません：{}。このコマンドを管理者として実行してください。",
        describe(&error)
    )
}

/// The underlying Windows error where there is one; the crate's own text only names the call.
fn describe(error: &windows_service::Error) -> String {
    match error {
        windows_service::Error::Winapi(io) => io.to_string(),
        other => other.to_string(),
    }
}
