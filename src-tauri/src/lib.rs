mod credentials;
mod docker;
mod protocol;
mod session_log;
mod tray;
mod update;

use protocol::{
    decode_utf8_chunk, detect_interactive_prompt, disconnect_bytes, parse_gateway_choices,
    parse_openconnect_status, validate_token, OpenConnectStatus,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::{Child, ChildStdin, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionConfig {
    portal: String,
    socks_port: u16,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    client_os: Option<String>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthInput {
    username: String,
    password: String,
    remember_password: bool,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PromptKind {
    Username,
    Password,
    Mfa,
    Challenge,
    Gateway,
    Text,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Prompt {
    request_id: String,
    kind: PromptKind,
    message: String,
    choices: Vec<String>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    revision: u64,
    state: String,
    message: String,
    active: bool,
    cleanup_required: bool,
    portal: String,
    socks_port: u16,
    prompt: Option<Prompt>,
    has_log: bool,
}
impl Default for Snapshot {
    fn default() -> Self {
        Self {
            revision: 0,
            state: "idle".into(),
            message: "Не подключён".into(),
            active: false,
            cleanup_required: false,
            portal: String::new(),
            socks_port: 1080,
            prompt: None,
            has_log: false,
        }
    }
}
struct Runtime {
    snapshot: Snapshot,
    operation: u64,
    cancel: Arc<AtomicBool>,
    responses: Option<Sender<(String, String)>>,
    quitting: bool,
    last_log_path: Option<std::path::PathBuf>,
}
impl Default for Runtime {
    fn default() -> Self {
        Self {
            snapshot: Snapshot::default(),
            operation: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            responses: None,
            quitting: false,
            last_log_path: None,
        }
    }
}
impl Runtime {
    fn update(&mut self, id: u64, edit: impl FnOnce(&mut Runtime)) -> Option<Snapshot> {
        if self.operation != id {
            return None;
        }
        edit(self);
        if self.cancel.load(Ordering::SeqCst) && self.snapshot.active {
            self.snapshot.state = "disconnecting".into();
            self.snapshot.message = "Отключение…".into();
            self.snapshot.prompt = None;
        }
        self.snapshot.revision += 1;
        Some(self.snapshot.clone())
    }
}
#[derive(Clone, Default)]
pub struct AppState {
    inner: Arc<Mutex<Runtime>>,
}

pub(crate) fn notify(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app.notification().builder().title(title).body(body).show();
}

fn prompt_title(kind: &PromptKind) -> &'static str {
    match kind {
        PromptKind::Username => "Логин",
        PromptKind::Password => "Пароль",
        PromptKind::Mfa => "Одноразовый код",
        PromptKind::Challenge | PromptKind::Text => "Ответ сервера",
        PromptKind::Gateway => "Шлюз",
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Notice {
    Connected,
    Error(String),
    Prompt(&'static str),
}

fn transition_notice(previous: &Snapshot, next: &Snapshot, hidden: bool) -> Option<Notice> {
    if next.state == "connected" && previous.state != "connected" {
        return hidden.then_some(Notice::Connected);
    }
    if next.state == "idle" && previous.state == "connected" {
        return Some(Notice::Error("VPN отключился".into()));
    }
    if next.state == "error" && previous.state != "error" {
        let unexpected = previous.state == "connected"
            || (previous.active && previous.state != "disconnecting");
        if !unexpected {
            return None;
        }
        let body = if previous.state == "connected" {
            format!("VPN отключился: {}", next.message)
        } else {
            format!("Не удалось подключиться: {}", next.message)
        };
        return Some(Notice::Error(body));
    }
    if let Some(prompt) = next.prompt.as_ref() {
        let fresh = previous.prompt.as_ref().map(|p| p.request_id.as_str())
            != Some(prompt.request_id.as_str());
        if fresh && hidden {
            return Some(Notice::Prompt(prompt_title(&prompt.kind)));
        }
    }
    None
}

fn notify_transition(app: &AppHandle, previous: &Snapshot, next: &Snapshot) {
    let hidden = !app
        .get_webview_window("main")
        .map(|window| window.is_visible().unwrap_or(false))
        .unwrap_or(false);
    match transition_notice(previous, next, hidden) {
        Some(Notice::Connected) => notify(app, "GP Relay", "VPN подключён"),
        Some(Notice::Error(body)) => notify(app, "GP Relay", &body),
        Some(Notice::Prompt(title)) => {
            notify(app, "GP Relay", &format!("Требуется ввод: {title}"))
        }
        None => {}
    }
}

fn publish(app: &AppHandle, state: &AppState, id: u64, edit: impl FnOnce(&mut Runtime)) {
    let mut runtime = state.inner.lock().unwrap();
    let previous = runtime.snapshot.clone();
    let Some(snapshot) = runtime.update(id, edit) else {
        return;
    };
    let _ = app.emit("vpn://status", snapshot.clone());
    drop(runtime);
    tray::refresh(app);
    notify_transition(app, &previous, &snapshot);
}
fn phase(app: &AppHandle, state: &AppState, id: u64, name: &str, message: &str) {
    publish(app, state, id, |r| {
        r.snapshot.state = name.into();
        r.snapshot.message = message.into();
    });
}
fn finish(
    app: &AppHandle,
    state: &AppState,
    id: u64,
    result: Result<(), String>,
    cleanup_required: bool,
) {
    publish(app, state, id, |r| {
        r.snapshot.active = false;
        r.snapshot.cleanup_required = cleanup_required;
        r.snapshot.prompt = None;
        r.responses = None;
        match result {
            Ok(()) => {
                r.snapshot.state = "idle".into();
                r.snapshot.message = "Не подключён".into();
            }
            Err(message) => {
                r.snapshot.state = "error".into();
                r.snapshot.message = message;
                r.quitting = false;
            }
        }
    });
    let exit = {
        let r = state.inner.lock().unwrap();
        r.operation == id && r.quitting && !r.snapshot.active && !r.snapshot.cleanup_required
    };
    if exit {
        app.exit(0);
    }
}

fn validate_response(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 4096
        || value.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
    {
        return Err("Введите непустое значение одной строкой".into());
    }
    Ok(())
}
fn validate_config(config: &ConnectionConfig) -> Result<(), String> {
    validate_token(&config.portal, "Хост")?;
    if config.portal.starts_with('-') {
        return Err("Некорректный адрес портала".into());
    }
    if config.socks_port == 0 {
        return Err("Порт должен быть от 1 до 65535".into());
    }
    if let Some(os) = config.client_os.as_deref() {
        if !matches!(os, "win" | "mac-intel" | "linux") {
            return Err("Неподдерживаемая клиентская ОС".into());
        }
    }
    Ok(())
}

fn openconnect_args(portal: &str, client_os: Option<&str>, dump: bool) -> String {
    let mut args = String::from("openconnect --protocol=gp");
    if dump {
        args.push_str(" --dump-http-traffic");
    }
    if let Some(os) = client_os {
        args.push_str(&format!(" --os={os}"));
    }
    args.push(' ');
    args.push_str(portal);
    args
}
fn write_response(stdin: &mut ChildStdin, value: &str) -> Result<(), String> {
    validate_response(value)?;
    stdin
        .write_all(format!("{value}\n").as_bytes())
        .and_then(|_| stdin.flush())
        .map_err(|_| "Не удалось передать ответ VPN".into())
}

#[tauri::command]
fn vpn_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: ConnectionConfig,
    auth: AuthInput,
) -> Result<(), String> {
    validate_config(&settings)?;
    validate_response(&auth.username)?;
    validate_response(&auth.password)?;
    if auth.username.len() > 255 {
        return Err("Логин слишком длинный".into());
    }
    let state = state.inner().clone();
    let (tx, rx) = mpsc::channel();
    let (id, cancel) = {
        let mut r = state.inner.lock().unwrap();
        if r.snapshot.active || r.snapshot.cleanup_required || r.quitting {
            return Err("Сначала завершите текущую сессию".into());
        }
        r.operation += 1;
        r.cancel = Arc::new(AtomicBool::new(false));
        r.responses = Some(tx);
        r.snapshot.active = true;
        r.snapshot.portal = settings.portal.clone();
        r.snapshot.socks_port = settings.socks_port;
        r.snapshot.prompt = None;
        r.snapshot.has_log = false;
        (r.operation, r.cancel.clone())
    };
    phase(&app, &state, id, "preparing", "Подготовка подключения…");
    thread::spawn(move || {
        if !auth.remember_password {
            if let Err(error) = credentials::credential_delete(app.clone()) {
                finish(&app, &state, id, Err(error), false);
                return;
            }
        }
        match docker::prepare(settings.socks_port, &cancel) {
            Err(error) => {
                finish(
                    &app,
                    &state,
                    id,
                    if cancel.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        Err(error)
                    },
                    false,
                );
            }
            Ok(()) if cancel.load(Ordering::SeqCst) => finish(&app, &state, id, Ok(()), false),
            Ok(()) => {
                phase(&app, &state, id, "connecting", "Подключение…");
                let result = run_session(&app, &state, id, &settings, auth, &cancel, rx);
                match result {
                    Ok(()) => finish(&app, &state, id, Ok(()), false),
                    Err((error, uncertain)) => finish(&app, &state, id, Err(error), uncertain),
                }
            }
        }
    });
    Ok(())
}

struct AutomaticAuth {
    input: AuthInput,
    username_sent: bool,
    password_sent: bool,
    gateway_started: bool,
    gateway: Option<String>,
}
impl AutomaticAuth {
    fn begin_gateway(&mut self) {
        // Selecting a gateway proves that portal authentication succeeded.
        // Allow one fresh submission there, but never reset for retries or MFA.
        if !self.gateway_started {
            self.gateway_started = true;
            self.username_sent = false;
            self.password_sent = false;
        }
    }
    fn take_gateway(&mut self, choices: &[String]) -> Option<String> {
        let saved = self.gateway.clone()?;
        if !choices.contains(&saved) {
            return None;
        }
        self.begin_gateway();
        Some(saved)
    }
    fn take(&mut self, kind: &PromptKind) -> Option<String> {
        match kind {
            PromptKind::Username if !self.username_sent => {
                self.username_sent = true;
                Some(self.input.username.clone())
            }
            PromptKind::Password if !self.password_sent => {
                self.password_sent = true;
                Some(self.input.password.clone())
            }
            _ => None,
        }
    }
}
fn read_output(mut reader: impl Read + Send + 'static, tx: Sender<String>) {
    thread::spawn(move || {
        let mut bytes = [0; 4096];
        let mut pending = Vec::new();
        while let Ok(n) = reader.read(&mut bytes) {
            if n == 0 {
                break;
            }
            let text = decode_utf8_chunk(&mut pending, &bytes[..n]);
            if tx.send(text).is_err() {
                break;
            }
        }
    });
}
fn stop_session(child: &mut Child, stdin: &mut ChildStdin) -> Result<(), String> {
    let _ = stdin.write_all(disconnect_bytes());
    let _ = stdin.flush();
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if docker::vpn_stopped().unwrap_or(false) {
        let _ = child.kill();
        let _ = child.wait();
        return Ok(());
    }
    docker::signal_stop();
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !docker::vpn_stopped().unwrap_or(false) {
        let _ = docker::force_stop();
    }
    let confirmed = docker::vpn_stopped().unwrap_or(false);
    let _ = child.kill();
    let _ = child.wait();
    if confirmed {
        Ok(())
    } else {
        Err(
            "Не удалось подтвердить отключение VPN. Проверьте Docker и повторите отключение."
                .into(),
        )
    }
}

fn run_session(
    app: &AppHandle,
    state: &AppState,
    id: u64,
    settings: &ConnectionConfig,
    auth: AuthInput,
    cancel: &AtomicBool,
    responses: Receiver<(String, String)>,
) -> Result<(), (String, bool)> {
    let exec = format!(
        "EXEC:\"{}\",pty,stderr,setsid,ctty,sigint,sane,echo=0",
        openconnect_args(
            &settings.portal,
            settings.client_os.as_deref(),
            cfg!(debug_assertions),
        )
    );
    let mut child = docker::command()
        .args(["exec", "-i", docker::CONTAINER, "socat", "-", &exec])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| ("Не удалось запустить OpenConnect".into(), false))?;
    let mut stdin = child.stdin.take().unwrap();
    let (tx, output) = mpsc::channel();
    read_output(child.stdout.take().unwrap(), tx.clone());
    read_output(child.stderr.take().unwrap(), tx);
    let log_dir = app
        .path()
        .app_data_dir()
        .map(|dir| dir.join("logs"))
        .unwrap_or_else(|_| std::env::temp_dir().join("gp-relay-logs"));
    let mut log = session_log::SessionLog::create(
        &log_dir,
        &[auth.username.clone(), auth.password.clone()],
    )
    .ok();
    if let Some(l) = log.as_ref() {
        let path = l.path().to_path_buf();
        state.inner.lock().unwrap().last_log_path = Some(path);
        publish(app, state, id, |r| {
            r.snapshot.has_log = true;
        });
    }
    let mut tail = String::new();
    let mut automatic = AutomaticAuth {
        input: auth,
        username_sent: false,
        password_sent: false,
        gateway_started: false,
        gateway: settings.gateway.clone(),
    };
    let mut analysis = String::new();
    let mut last_chunk = Instant::now();
    let mut pending: Option<Prompt> = None;
    let mut prompt_number = 0;
    let mut connected = false;
    let mut failure: Option<String> = None;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return stop_session(&mut child, &mut stdin).map_err(|e| (e, true));
        }
        while let Ok((request, value)) = responses.try_recv() {
            if let Some(prompt) = pending.as_ref().filter(|p| p.request_id == request) {
                if let Err(error) = write_response(&mut stdin, &value) {
                    stop_session(&mut child, &mut stdin).map_err(|e| (e, true))?;
                    return Err((error, false));
                }
                if let Some(l) = log.as_mut() {
                    l.add_secret(&value);
                    l.push(&format!("\n--- ответ на запрос {:?} ---\n", prompt.kind));
                    l.flush_pending();
                }
                match prompt.kind {
                    PromptKind::Username => automatic.input.username = value,
                    PromptKind::Password => automatic.input.password = value,
                    PromptKind::Gateway => automatic.begin_gateway(),
                    _ => {}
                }
                pending = None;
                analysis.clear();
                publish(app, state, id, |r| {
                    r.snapshot.prompt = None;
                    r.snapshot.message = "Подключение…".into();
                    r.snapshot.state = "connecting".into();
                });
            }
        }
        let mut read_any = false;
        while let Ok(text) = output.try_recv() {
            #[cfg(debug_assertions)]
            {
                let mut redacted = text.clone();
                if !automatic.input.password.is_empty() {
                    redacted = redacted.replace(&automatic.input.password, "••••");
                    redacted = redacted.replace(&session_log::urlencode(&automatic.input.password), "••••");
                }
                eprintln!("[gp-relay][output] {redacted:?}");
            }
            if let Some(l) = log.as_mut() {
                l.push(&text);
            }
            push_tail(&mut tail, &text, 8192);
            analysis.push_str(&text);
            read_any = true;
        }
        if read_any {
            last_chunk = Instant::now();
            if let Some(l) = log.as_mut() {
                l.flush_pending();
            }
        }
        if analysis.len() > 32768 {
            analysis = analysis
                .chars()
                .rev()
                .take(8192)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
        }
        // Wait for the end of a burst, including prompts without a final newline.
        if !analysis.is_empty() && last_chunk.elapsed() >= Duration::from_millis(80) {
            match parse_openconnect_status(&analysis) {
                Some(OpenConnectStatus::Connected) if !connected => {
                    connected = true;
                    failure = None;
                    pending = None;
                    let mut message = "Подключён".to_string();
                    if automatic.input.remember_password && !cancel.load(Ordering::SeqCst) {
                        if credentials::save(
                            app,
                            settings.portal.clone(),
                            automatic.input.username.clone(),
                            automatic.input.password.clone(),
                        )
                        .is_err()
                        {
                            message = "Подключён. Не удалось сохранить пароль.".into();
                        }
                    }
                    publish(app, state, id, |r| {
                        r.snapshot.state = "connected".into();
                        r.snapshot.message = message;
                        r.snapshot.prompt = None;
                    });
                }
                Some(OpenConnectStatus::Failed) => {
                    failure = Some("Ошибка авторизации или подключения к VPN".into());
                }
                _ => {}
            }
            let last_line = analysis
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim();
            if !connected && pending.is_none() && prompt_complete(last_line) {
                if let Some(kind) = detect_interactive_prompt(&analysis) {
                    let choices = if kind == PromptKind::Gateway {
                        parse_gateway_choices(last_line).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let auto_value = match automatic.take(&kind) {
                        Some(value) => Some(value),
                        None if kind == PromptKind::Gateway => automatic.take_gateway(&choices),
                        None => None,
                    };
                    if let Some(value) = auto_value {
                        #[cfg(debug_assertions)]
                        eprintln!("[gp-relay][auto] kind={kind:?} last_line={last_line:?}");
                        if let Err(error) = write_response(&mut stdin, &value) {
                            stop_session(&mut child, &mut stdin).map_err(|e| (e, true))?;
                            return Err((error, false));
                        }
                        if let Some(l) = log.as_mut() {
                            l.add_secret(&value);
                            l.push(&format!("\n--- авто-ответ на запрос {kind:?} ---\n"));
                            l.flush_pending();
                        }
                    } else {
                        #[cfg(debug_assertions)]
                        eprintln!("[gp-relay][prompt-ui] kind={kind:?} last_line={last_line:?}");
                        prompt_number += 1;
                        let message = match kind {
                            PromptKind::Username => "Повторите логин",
                            PromptKind::Password => "Повторите пароль",
                            PromptKind::Mfa => "Одноразовый код",
                            PromptKind::Challenge => "Ответ на запрос сервера",
                            PromptKind::Gateway => "Шлюз",
                            PromptKind::Text => "Ответ сервера",
                        };
                        // Only generic server challenges are shown; redact credentials from them.
                        let message = if matches!(kind, PromptKind::Text | PromptKind::Challenge) {
                            let server_message = if kind == PromptKind::Challenge {
                                analysis
                                    .lines()
                                    .rev()
                                    .map(str::trim)
                                    .filter(|l| !l.is_empty())
                                    .nth(1)
                                    .unwrap_or(message)
                            } else {
                                last_line
                            };
                            server_message
                                .replace(&automatic.input.password, "••••")
                                .replace(&automatic.input.username, "••••")
                                .chars()
                                .take(240)
                                .collect()
                        } else {
                            message.to_string()
                        };
                        let prompt = Prompt {
                            request_id: format!("{id}-{prompt_number}"),
                            kind,
                            message,
                            choices,
                        };
                        pending = Some(prompt.clone());
                        publish(app, state, id, |r| {
                            r.snapshot.prompt = Some(prompt);
                            r.snapshot.state = "connecting".into();
                            r.snapshot.message = "Ожидается ввод".into();
                        });
                    }
                }
            }
            if prompt_complete(last_line) || parse_openconnect_status(&analysis).is_some() {
                analysis.clear();
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut drained = String::new();
                drain_output(&output, Duration::from_millis(800), |chunk| {
                    drained.push_str(&chunk);
                    push_tail(&mut tail, &chunk, 8192);
                    if let Some(l) = log.as_mut() {
                        l.push(&chunk);
                    }
                });
                if parse_openconnect_status(&drained) == Some(OpenConnectStatus::Failed)
                    && failure.is_none()
                {
                    failure = Some("Ошибка авторизации или подключения к VPN".into());
                }
                if let Some(l) = log.as_mut() {
                    l.finish();
                }
                if !docker::vpn_stopped().unwrap_or(false) {
                    stop_session(&mut child, &mut stdin).map_err(|e| (e, true))?;
                }
                if cancel.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let patterns = log.as_ref().map(|l| l.patterns()).unwrap_or(&[]);
                return if failure.is_some() || !status.success() {
                    Err((exit_error_message(&tail, failure.as_deref(), patterns), false))
                } else {
                    Ok(())
                };
            }
            Err(_) => {
                stop_session(&mut child, &mut stdin).map_err(|e| (e, true))?;
                return Err(("Не удалось получить состояние VPN".into(), false));
            }
            Ok(None) => {}
        }
        thread::sleep(Duration::from_millis(30));
    }
}
fn prompt_complete(line: &str) -> bool {
    line.ends_with(':') || line.ends_with('?') || line.ends_with(']')
}

fn push_tail(tail: &mut String, chunk: &str, max_chars: usize) {
    tail.push_str(chunk);
    let count = tail.chars().count();
    if count > max_chars {
        let skip = count - max_chars;
        if let Some((pos, _)) = tail.char_indices().nth(skip) {
            tail.drain(..pos);
        }
    }
}

fn drain_output(
    output: &mpsc::Receiver<String>,
    timeout: Duration,
    mut on_chunk: impl FnMut(String),
) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match output.recv_timeout(remaining) {
            Ok(chunk) => on_chunk(chunk),
            Err(_) => break,
        }
    }
}

fn exit_error_message(tail: &str, failure: Option<&str>, patterns: &[String]) -> String {
    if protocol::portal_has_no_gateways(tail) {
        return "Портал принял логин и код, но не выдал конфигурацию VPN для этой учётной записи. Проверьте доступ у администратора VPN, зайдите в веб-портал или укажите шлюз вручную в разделе «О приложении».".into();
    }
    let redacted = session_log::redact(tail, patterns);
    let detail = redacted
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.to_lowercase().contains("socat"))
        .last();
    if let Some(line) = detail {
        let trimmed = line.trim_end_matches([':', '?']).trim();
        let bare_prompt = trimmed.len() < 40
            && (line.ends_with(':') || line.ends_with('?'))
            && !trimmed.to_lowercase().contains("fail")
            && !trimmed.to_lowercase().contains("error");
        if !bare_prompt {
            return format!(
                "OpenConnect завершился с ошибкой: {}",
                line.chars().take(180).collect::<String>()
            );
        }
    }
    match failure {
        Some(error) => error.to_string(),
        None => "OpenConnect завершился с ошибкой. Проверьте хост и данные входа.".into(),
    }
}

#[tauri::command]
fn open_session_log(state: State<'_, AppState>) -> Result<(), String> {
    let path = state
        .inner
        .lock()
        .unwrap()
        .last_log_path
        .clone()
        .ok_or("Журнал этой сессии ещё не создан")?;
    if !path.exists() {
        return Err("Файл журнала не найден".into());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("explorer")
            .arg(format!("/select,{}", path.display()))
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|e| format!("Не удалось открыть проводник: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("-R")
            .arg(&path)
            .spawn()
            .map_err(|e| format!("Не удалось открыть Finder: {e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(parent) = path.parent() {
            std::process::Command::new("xdg-open")
                .arg(parent)
                .spawn()
                .map_err(|e| format!("Не удалось открыть папку: {e}"))?;
        }
    }
    Ok(())
}

#[tauri::command]
fn vpn_status(state: State<'_, AppState>) -> Snapshot {
    state.inner.lock().unwrap().snapshot.clone()
}
#[tauri::command]
fn vpn_submit_prompt(
    state: State<'_, AppState>,
    request_id: String,
    value: String,
) -> Result<(), String> {
    validate_response(&value)?;
    let r = state.inner.lock().unwrap();
    let p = r
        .snapshot
        .prompt
        .as_ref()
        .filter(|p| p.request_id == request_id)
        .ok_or("Запрос уже завершён")?;
    if r.cancel.load(Ordering::SeqCst) {
        return Err("Подключение отменяется".into());
    }
    if !p.choices.is_empty() && !p.choices.contains(&value) {
        return Err("Выберите шлюз из списка".into());
    }
    r.responses
        .as_ref()
        .ok_or("Нет активной сессии")?
        .send((request_id, value))
        .map_err(|_| "Сессия завершилась".into())
}
#[tauri::command]
fn vpn_disconnect(app: AppHandle, state: State<'_, AppState>) {
    request_stop(&app, state.inner(), false);
}

pub(crate) fn request_stop(app: &AppHandle, state: &AppState, quit: bool) {
    let (id, cleanup, idle) = {
        let mut r = state.inner.lock().unwrap();
        r.quitting |= quit;
        if r.snapshot.active {
            r.cancel.store(true, Ordering::SeqCst);
            (r.operation, false, false)
        } else if r.snapshot.cleanup_required {
            r.snapshot.active = true;
            (r.operation, true, false)
        } else {
            (r.operation, false, true)
        }
    };
    if idle {
        if quit {
            app.exit(0);
        }
        return;
    }
    phase(app, state, id, "disconnecting", "Отключение…");
    if cleanup {
        let app = app.clone();
        let state = state.clone();
        thread::spawn(move || {
            docker::signal_stop();
            if !docker::vpn_stopped().unwrap_or(false) {
                let _ = docker::force_stop();
            }
            let stopped = docker::vpn_stopped().unwrap_or(false);
            finish(
                &app,
                &state,
                id,
                if stopped {
                    Ok(())
                } else {
                    Err("Не удалось подтвердить отключение VPN. Проверьте Docker.".into())
                },
                !stopped,
            );
        });
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SocksStatus {
    port: u16,
    listening: bool,
}
#[tauri::command]
async fn socks_status(state: State<'_, AppState>) -> Result<SocksStatus, String> {
    let port = state.inner.lock().unwrap().snapshot.socks_port;
    tauri::async_runtime::spawn_blocking(move || SocksStatus {
        port,
        listening: docker::socks_probe(port).is_ok(),
    })
    .await
    .map_err(|e| e.to_string())
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SpeedTestResult {
    latency_ms: u64,
    mbps: f64,
}
const SPEED_TEST_ERROR: &str = "Не удалось выполнить замер. Проверьте подключение.";
fn parse_speed_test(stdout: &str) -> Result<SpeedTestResult, String> {
    let fields: Vec<&str> = stdout.split_whitespace().collect();
    let [time, speed, size] = fields.as_slice() else {
        return Err(SPEED_TEST_ERROR.into());
    };
    let parse = |value: &str| {
        value
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
    };
    let (Some(time), Some(speed), Some(size)) = (parse(time), parse(speed), parse(size)) else {
        return Err(SPEED_TEST_ERROR.into());
    };
    if size <= 0.0 {
        return Err(SPEED_TEST_ERROR.into());
    }
    let mbps = (speed * 8.0 / 1_000_000.0 * 10.0).round() / 10.0;
    Ok(SpeedTestResult {
        latency_ms: (time * 1000.0).round() as u64,
        mbps,
    })
}
fn run_speed_test() -> Result<SpeedTestResult, String> {
    let output = docker::run(
        &[
            "exec",
            docker::CONTAINER,
            "curl",
            "-x",
            "socks5h://127.0.0.1:1080",
            "-sS",
            "-o",
            "/dev/null",
            "--max-time",
            "15",
            "-w",
            "%{time_starttransfer} %{speed_download} %{size_download}",
            "https://speed.cloudflare.com/__down?bytes=5000000",
        ],
        None,
        &AtomicBool::new(false),
        Duration::from_secs(25),
    )?;
    if !output.status.success() {
        #[cfg(debug_assertions)]
        eprintln!(
            "[gp-relay][speed] curl failed: {}",
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(200)
                .collect::<String>()
        );
        return Err(SPEED_TEST_ERROR.into());
    }
    parse_speed_test(&String::from_utf8_lossy(&output.stdout))
}
#[tauri::command]
async fn speed_test(state: State<'_, AppState>) -> Result<SpeedTestResult, String> {
    let connected = state.inner.lock().unwrap().snapshot.state == "connected";
    if !connected {
        return Err("VPN не подключён. Сначала подключитесь.".into());
    }
    tauri::async_runtime::spawn_blocking(run_speed_test)
        .await
        .map_err(|_| SPEED_TEST_ERROR.to_string())?
}

pub fn run() {
    #[cfg(debug_assertions)]
    eprintln!("GP Relay: initializing");
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState::default())
        .manage(update::UpdateState::default())
        .manage(tray::PanelState::default())
        .setup(|app| {
            #[cfg(debug_assertions)]
            eprintln!("GP Relay: creating tray");
            tray::setup(app.handle())?;
            update::spawn_background_checks(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vpn_connect,
            vpn_disconnect,
            vpn_status,
            vpn_submit_prompt,
            socks_status,
            speed_test,
            open_session_log,
            update::check_update,
            update::install_update,
            update::update_status,
            credentials::credential_load,
            credentials::credential_delete,
            tray::panel_hide,
            tray::panel_resize
        ])
        .on_window_event(|window, event| {
            tray::window_event(window, event);
        })
        .build(tauri::generate_context!())
        .expect("Не удалось запустить GP Relay");
    #[cfg(debug_assertions)]
    eprintln!("GP Relay: ready");
    app.run(|app, event| {
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            let state = app.state::<AppState>();
            let needs_cleanup = {
                let r = state.inner.lock().unwrap();
                r.snapshot.active || r.snapshot.cleanup_required
            };
            if needs_cleanup {
                api.prevent_exit();
                request_stop(app, &state, true);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn automatic_auth_is_once_per_kind_and_authentication_stage() {
        let mut auth = AutomaticAuth {
            input: AuthInput {
                username: "u".into(),
                password: "p".into(),
                remember_password: false,
            },
            username_sent: false,
            password_sent: false,
            gateway_started: false,
            gateway: None,
        };
        assert_eq!(auth.take(&PromptKind::Username).as_deref(), Some("u"));
        assert!(auth.take(&PromptKind::Username).is_none());
        assert_eq!(auth.take(&PromptKind::Password).as_deref(), Some("p"));
        assert!(auth.take(&PromptKind::Password).is_none());
        assert!(auth.take(&PromptKind::Mfa).is_none());
        assert!(auth.take(&PromptKind::Challenge).is_none());
        assert!(auth.take(&PromptKind::Password).is_none());
        auth.begin_gateway();
        assert_eq!(auth.take(&PromptKind::Password).as_deref(), Some("p"));
        assert_eq!(auth.take(&PromptKind::Username).as_deref(), Some("u"));
        assert!(auth.take(&PromptKind::Password).is_none());
        auth.begin_gateway();
        assert!(auth.take(&PromptKind::Password).is_none());
    }
    #[test]
    fn gateway_autoselect_uses_saved_choice_only_from_offered_list() {
        let mut auth = AutomaticAuth {
            input: AuthInput {
                username: "u".into(),
                password: "p".into(),
                remember_password: false,
            },
            username_sent: true,
            password_sent: true,
            gateway_started: false,
            gateway: Some("gpm.example".into()),
        };
        let choices = vec!["gp.example".to_string(), "gpm.example".to_string()];
        assert_eq!(auth.take_gateway(&choices).as_deref(), Some("gpm.example"));
        assert!(auth.gateway_started);
        assert_eq!(auth.take(&PromptKind::Password).as_deref(), Some("p"));
        auth.gateway_started = false;
        auth.password_sent = true;
        let other = vec!["gp.example".to_string()];
        assert!(auth.take_gateway(&other).is_none());
        assert!(!auth.gateway_started);
    }
    #[test]
    fn config_rejects_zero_port_and_options() {
        for (portal, port, valid) in [
            ("gp.domru.ru", 1080, true),
            ("gp.domru.ru", 65535, true),
            ("gp.domru.ru", 0, false),
            ("--help", 1080, false),
            ("x;whoami", 1080, false),
        ] {
            assert_eq!(
                validate_config(&ConnectionConfig {
                    portal: portal.into(),
                    socks_port: port,
                    gateway: None,
                    client_os: None,
                })
                .is_ok(),
                valid
            );
        }
    }
    #[test]
    fn config_accepts_only_known_client_os_values() {
        for (client_os, valid) in [
            (None, true),
            (Some("win"), true),
            (Some("mac-intel"), true),
            (Some("linux"), true),
            (Some("win; whoami"), false),
            (Some("--help"), false),
            (Some("windows"), false),
        ] {
            let config = ConnectionConfig {
                portal: "gp.domru.ru".into(),
                socks_port: 1080,
                gateway: None,
                client_os: client_os.map(str::to_string),
            };
            assert_eq!(validate_config(&config).is_ok(), valid, "{client_os:?}");
        }
    }
    #[test]
    fn openconnect_args_put_flags_before_validated_host() {
        assert_eq!(
            openconnect_args("gp.domru.ru", None, false),
            "openconnect --protocol=gp gp.domru.ru"
        );
        assert_eq!(
            openconnect_args("gpm.domru.ru", Some("win"), false),
            "openconnect --protocol=gp --os=win gpm.domru.ru"
        );
        assert_eq!(
            openconnect_args("gp.domru.ru", Some("mac-intel"), true),
            "openconnect --protocol=gp --dump-http-traffic --os=mac-intel gp.domru.ru"
        );
    }
    #[test]
    fn responses_cannot_inject_a_second_line() {
        assert!(validate_response("a\nb").is_err());
        assert!(validate_response("secret").is_ok());
    }
    #[test]
    fn partial_prompts_are_not_submitted() {
        assert!(!prompt_complete("Passwo"));
        assert!(prompt_complete("Password:"));
    }
    #[test]
    fn tail_keeps_last_chars_on_char_boundaries() {
        let mut tail = String::new();
        push_tail(&mut tail, "привет мир ", 100);
        push_tail(&mut tail, "1234567890", 10);
        assert_eq!(tail, "1234567890", "{tail}");
        assert_eq!(tail.chars().count(), 10);
        push_tail(&mut tail, "абвгд", 4);
        assert_eq!(tail, "бвгд", "{tail}");
        assert_eq!(tail.chars().count(), 4);
    }
    #[test]
    fn drain_output_collects_chunks_arriving_after_child_exit() {
        let (tx, rx) = mpsc::channel();
        let sender = thread::spawn(move || {
            tx.send("Server certificate verify failed: self-signed\n".to_string())
                .unwrap();
            thread::sleep(Duration::from_millis(60));
            tx.send("Connection closed.\n".to_string()).unwrap();
            drop(tx);
        });
        let mut collected = String::new();
        drain_output(&rx, Duration::from_secs(1), |chunk| collected.push_str(&chunk));
        sender.join().unwrap();
        assert_eq!(
            collected,
            "Server certificate verify failed: self-signed\nConnection closed.\n"
        );
    }
    #[test]
    fn exit_error_message_prefers_real_reason_over_socat_noise_and_redacts_secrets() {
        let patterns = session_log::build_patterns(&["Secret123".to_string()]);
        let tail = "POST https://portal/ssl-vpn/login.esp\nLogin failed with Secret123\nsocat[42] W read(7, 0x0, 4096): Input/output error\n";
        let msg = exit_error_message(tail, Some("Ошибка авторизации или подключения к VPN"), &patterns);
        assert!(msg.contains("Login failed with ***"), "{msg}");
        assert!(!msg.contains("Secret123"), "{msg}");
        assert!(!msg.contains("socat"), "{msg}");

        let empty = exit_error_message("", Some("Ошибка авторизации или подключения к VPN"), &patterns);
        assert_eq!(empty, "Ошибка авторизации или подключения к VPN");

        let generic = exit_error_message("", None, &[]);
        assert!(generic.contains("OpenConnect завершился с ошибкой"), "{generic}");
    }
    #[test]
    fn exit_error_message_explains_missing_portal_configuration() {
        let tail = "POST https://gp.domru.ru/global-protect/getconfig.esp\n<has-config>no</has-config>\nGlobalProtect portal configuration lists no gateway servers.\nFailed to parse XML server response\nFailed to complete authentication\n";
        let msg = exit_error_message(tail, Some("Ошибка авторизации или подключения к VPN"), &[]);
        assert!(msg.contains("не выдал конфигурацию"), "{msg}");
        assert!(msg.contains("администратора"), "{msg}");
        assert!(!msg.contains("Failed to complete authentication"), "{msg}");
    }
    #[test]
    fn cancellation_wins_over_late_connection_events() {
        let mut runtime = Runtime::default();
        runtime.operation = 7;
        runtime.snapshot.active = true;
        runtime.cancel.store(true, Ordering::SeqCst);
        let snapshot = runtime
            .update(7, |r| {
                r.snapshot.state = "connected".into();
            })
            .unwrap();
        assert_eq!(snapshot.state, "disconnecting");
        assert!(snapshot.prompt.is_none());
    }
    #[test]
    fn previous_session_cannot_overwrite_current_state() {
        let mut runtime = Runtime::default();
        runtime.operation = 2;
        assert!(runtime
            .update(1, |r| r.snapshot.state = "error".into())
            .is_none());
        assert_eq!(runtime.snapshot.state, "idle");
        assert_eq!(runtime.snapshot.revision, 0);
    }
    #[test]
    fn speed_test_parses_curl_metrics() {
        let result = parse_speed_test("0.412000 12500000 5000000\n").unwrap();
        assert_eq!(
            result,
            SpeedTestResult {
                latency_ms: 412,
                mbps: 100.0
            }
        );
        let result = parse_speed_test("0.4126 1234567 5000000").unwrap();
        assert_eq!(result.latency_ms, 413);
        assert_eq!(result.mbps, 9.9);
    }
    #[test]
    fn speed_test_rejects_garbage_and_empty_downloads() {
        for output in [
            "",
            "garbage",
            "0.4 1000",
            "0.4 1000 5 extra",
            "NaN 1000 5000000",
            "-1 1000 5000000",
            "0.4 1000 0",
            "0.4 1000 -5",
        ] {
            assert!(parse_speed_test(output).is_err(), "{output:?}");
        }
    }
    fn snapshot(state: &str, active: bool, prompt: Option<&str>) -> Snapshot {
        Snapshot {
            state: state.into(),
            active,
            prompt: prompt.map(|id| Prompt {
                request_id: id.into(),
                kind: PromptKind::Mfa,
                message: "Одноразовый код".into(),
                choices: Vec::new(),
            }),
            ..Snapshot::default()
        }
    }
    #[test]
    fn connected_notifies_only_when_panel_is_hidden() {
        let next = snapshot("connected", true, None);
        assert_eq!(
            transition_notice(&snapshot("connecting", true, None), &next, true),
            Some(Notice::Connected)
        );
        assert_eq!(
            transition_notice(&snapshot("connecting", true, None), &next, false),
            None
        );
        assert_eq!(
            transition_notice(&snapshot("connected", true, None), &next, true),
            None
        );
    }
    #[test]
    fn unexpected_disconnect_always_notifies_but_user_cancel_does_not() {
        let mut failed = Snapshot::default();
        failed.state = "error".into();
        failed.message = "OpenConnect завершился".into();
        assert_eq!(
            transition_notice(&snapshot("connected", true, None), &failed, false),
            Some(Notice::Error(
                "VPN отключился: OpenConnect завершился".into()
            ))
        );
        assert_eq!(
            transition_notice(&snapshot("disconnecting", true, None), &failed, true),
            None
        );
        assert_eq!(
            transition_notice(&snapshot("error", false, None), &failed, true),
            None
        );
        assert_eq!(
            transition_notice(
                &snapshot("connected", true, None),
                &snapshot("idle", false, None),
                false
            ),
            Some(Notice::Error("VPN отключился".into()))
        );
        assert_eq!(
            transition_notice(
                &snapshot("disconnecting", true, None),
                &snapshot("idle", false, None),
                false
            ),
            None
        );
    }
    #[test]
    fn new_prompt_notifies_only_when_hidden() {
        let prompt = snapshot("connecting", true, Some("1-1"));
        assert_eq!(
            transition_notice(&snapshot("connecting", true, None), &prompt, true),
            Some(Notice::Prompt("Одноразовый код"))
        );
        assert_eq!(
            transition_notice(&snapshot("connecting", true, None), &prompt, false),
            None
        );
        assert_eq!(
            transition_notice(&prompt, &prompt, true),
            None
        );
    }
}
