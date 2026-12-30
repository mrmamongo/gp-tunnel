use crate::notify;
use serde::Serialize;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    thread,
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::UpdaterExt;

const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CHECK_ERROR: &str = "Не удалось проверить обновление. Проверьте подключение и повторите позже.";
const INSTALL_ERROR: &str = "Не удалось установить обновление. Попробуйте позже.";

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum UpdateStatus {
    Checking,
    Available {
        version: String,
        notes: Option<String>,
    },
    None,
    Error {
        message: String,
    },
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    version: String,
    notes: Option<String>,
    date: Option<String>,
}

#[derive(Default)]
pub struct UpdateState {
    status: Mutex<Option<UpdateStatus>>,
    installing: AtomicBool,
    notified: Mutex<Option<String>>,
}

fn log(error: &dyn std::fmt::Display) {
    #[cfg(debug_assertions)]
    eprintln!("[gp-relay][update] {error}");
    #[cfg(not(debug_assertions))]
    let _ = error;
}

fn set_status(app: &AppHandle, status: UpdateStatus) {
    *app.state::<UpdateState>().status.lock().unwrap() = Some(status.clone());
    let _ = app.emit("update://status", status);
}

fn format_date(date: time::OffsetDateTime) -> String {
    date.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| date.to_string())
}

fn notify_available(app: &AppHandle, version: &str) {
    let state = app.state::<UpdateState>();
    let mut notified = state.notified.lock().unwrap();
    if notified.as_deref() == Some(version) {
        return;
    }
    *notified = Some(version.to_string());
    drop(notified);
    notify(
        app,
        "GP Relay",
        &format!("Новая версия доступна (v{version})"),
    );
}

async fn check(app: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    set_status(app, UpdateStatus::Checking);
    let updater = match app.updater() {
        Ok(updater) => updater,
        Err(error) => {
            log(&error);
            set_status(
                app,
                UpdateStatus::Error {
                    message: CHECK_ERROR.into(),
                },
            );
            return Err(CHECK_ERROR.into());
        }
    };
    match updater.check().await {
        Ok(Some(update)) => {
            let info = UpdateInfo {
                version: update.version.clone(),
                notes: update
                    .body
                    .clone()
                    .filter(|notes| !notes.trim().is_empty()),
                date: update.date.map(format_date),
            };
            set_status(
                app,
                UpdateStatus::Available {
                    version: info.version.clone(),
                    notes: info.notes.clone(),
                },
            );
            notify_available(app, &info.version);
            Ok(Some(info))
        }
        Ok(None) => {
            set_status(app, UpdateStatus::None);
            Ok(None)
        }
        Err(error) => {
            log(&error);
            set_status(
                app,
                UpdateStatus::Error {
                    message: CHECK_ERROR.into(),
                },
            );
            Err(CHECK_ERROR.into())
        }
    }
}

async fn install(app: &AppHandle) -> Result<(), String> {
    let updater = app.updater().map_err(|error| {
        log(&error);
        INSTALL_ERROR
    })?;
    let update = updater.check().await.map_err(|error| {
        log(&error);
        INSTALL_ERROR
    })?;
    let Some(update) = update else {
        return Err("Обновление не найдено. Возможно, версия уже актуальна.".into());
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|error| {
            log(&error);
            INSTALL_ERROR
        })?;
    app.restart()
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    check(&app).await
}

#[tauri::command]
pub fn update_status(app: AppHandle) -> Option<UpdateStatus> {
    app.state::<UpdateState>().status.lock().unwrap().clone()
}

#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    if app
        .state::<UpdateState>()
        .installing
        .swap(true, Ordering::SeqCst)
    {
        return Err("Обновление уже устанавливается".into());
    }
    match install(&app).await {
        Ok(()) => Ok(()),
        Err(message) => {
            app.state::<UpdateState>()
                .installing
                .store(false, Ordering::SeqCst);
            set_status(
                &app,
                UpdateStatus::Error {
                    message: message.clone(),
                },
            );
            Err(message)
        }
    }
}

/// Checks once at startup and then every 24 hours; failures stay silent.
pub fn spawn_background_checks(app: AppHandle) {
    thread::spawn(move || loop {
        let _ = tauri::async_runtime::block_on(check(&app));
        thread::sleep(CHECK_INTERVAL);
    });
}
