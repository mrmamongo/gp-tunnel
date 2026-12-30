use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const KEEP_FILES: usize = 5;
pub const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MIN_SECRET_LEN: usize = 3;

static SEQ: AtomicU64 = AtomicU64::new(0);

pub fn urlencode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn redact(text: &str, patterns: &[String]) -> String {
    let mut out = text.to_string();
    for pattern in patterns {
        if !pattern.is_empty() {
            out = out.replace(pattern, "***");
        }
    }
    out
}

pub fn build_patterns(secrets: &[String]) -> Vec<String> {
    let mut patterns: Vec<String> = Vec::new();
    for secret in secrets {
        if secret.chars().count() < MIN_SECRET_LEN {
            continue;
        }
        for variant in [secret.clone(), urlencode(secret)] {
            if !patterns.contains(&variant) {
                patterns.push(variant);
            }
        }
    }
    patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
    patterns
}

fn prune_old_logs(dir: &Path) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<std::ffi::OsString> = read_dir
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name())
        .filter(|name| {
            name.to_str()
                .map(|s| s.starts_with("session-") && s.ends_with(".log"))
                .unwrap_or(false)
        })
        .collect();
    names.sort();
    let excess = names.len().saturating_sub(KEEP_FILES.saturating_sub(1));
    for name in names.into_iter().take(excess) {
        let _ = fs::remove_file(dir.join(name));
    }
}

pub struct SessionLog {
    path: PathBuf,
    file: File,
    pending: String,
    patterns: Vec<String>,
    written: u64,
    capped: bool,
}

impl SessionLog {
    pub fn create(dir: &Path, initial_secrets: &[String]) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        prune_old_logs(dir);
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("session-{millis:013}-{seq:05}.log"));
        let mut file = File::create(&path)?;
        let header = format!("GP Relay OpenConnect session log (unix ms {millis})\n");
        let _ = file.write_all(header.as_bytes());
        let written = header.len() as u64;
        Ok(Self {
            path,
            file,
            pending: String::new(),
            patterns: build_patterns(initial_secrets),
            written,
            capped: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn add_secret(&mut self, secret: &str) {
        if secret.chars().count() < MIN_SECRET_LEN {
            return;
        }
        let mut added = Vec::new();
        for variant in [secret.to_string(), urlencode(secret)] {
            if !self.patterns.contains(&variant) {
                self.patterns.push(variant.clone());
                added.push(variant);
            }
        }
        if !added.is_empty() {
            self.patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        }
    }

    fn write_chunk(&mut self, text: &str) {
        if self.capped || text.is_empty() {
            return;
        }
        let remaining = MAX_LOG_BYTES.saturating_sub(self.written) as usize;
        if text.len() <= remaining {
            if self.file.write_all(text.as_bytes()).is_ok() {
                self.written += text.len() as u64;
            }
        } else {
            let mut end = remaining.min(text.len());
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            let notice = "\n...[журнал обрезан по лимиту размера]\n";
            let _ = self.file.write_all(&text.as_bytes()[..end]);
            let _ = self.file.write_all(notice.as_bytes());
            self.written = MAX_LOG_BYTES;
            self.capped = true;
        }
        let _ = self.file.flush();
    }

    fn flush_lines(&mut self, force_all: bool) {
        while let Some(pos) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=pos).collect();
            let clean = line.trim_end_matches(['\r', '\n']);
            let redacted = format!("{}\n", redact(clean, &self.patterns));
            self.write_chunk(&redacted);
        }
        if self.pending.is_empty() {
            return;
        }
        let ends_like_prompt = self
            .pending
            .chars()
            .last()
            .map(|c| matches!(c, ':' | '?' | ']') || c.is_whitespace())
            .unwrap_or(false);
        if force_all || ends_like_prompt || self.capped {
            let rest = std::mem::take(&mut self.pending);
            let clean = rest.trim_end_matches(['\r', '\n']);
            let redacted = format!("{}\n", redact(clean, &self.patterns));
            self.write_chunk(&redacted);
        }
    }

    pub fn push(&mut self, text: &str) {
        if self.capped {
            return;
        }
        self.pending.push_str(text);
        self.flush_lines(false);
    }

    pub fn flush_pending(&mut self) {
        self.flush_lines(false);
    }

    pub fn finish(&mut self) {
        self.flush_lines(true);
        let _ = self.file.flush();
    }
}

impl Drop for SessionLog {
    fn drop(&mut self) {
        self.flush_lines(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gp-relay-log-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn redacts_password_otp_and_urlencoded_form_even_across_line_flush() {
        let dir = temp_dir("redact");
        let secrets = vec!["MyPass!42".to_string(), "481516".to_string()];
        let mut log = SessionLog::create(&dir, &secrets).unwrap();
        let path = log.path().to_path_buf();
        log.push("Username: alice\nPass");
        log.flush_pending();
        log.push("word: MyPass!42 and again MyPass");
        log.add_secret("MyPass");
        log.flush_pending();
        log.push("!42 and OTP 481516\n");
        log.push("url encoded: MyPass%2142\n");
        log.finish();

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("Username: alice"), "{content}");
        assert!(!content.contains("MyPass"), "{content}");
        assert!(!content.contains("MyPass%2142"), "{content}");
        assert!(!content.contains("481516"), "{content}");
        assert!(content.contains("***"), "{content}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keeps_only_recent_session_files_and_leaves_unrelated_files() {
        let dir = temp_dir("prune");
        for i in 1..=7 {
            let name = format!("session-{i:013}-00000.log");
            fs::write(dir.join(name), b"old").unwrap();
        }
        fs::write(dir.join("keep-me.txt"), b"unrelated").unwrap();

        let mut log = SessionLog::create(&dir, &[]).unwrap();
        log.finish();

        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), KEEP_FILES + 1, "{names:?}");
        assert!(names.contains(&"keep-me.txt".to_string()));
        assert!(!names.iter().any(|n| n.starts_with("session-0000000000001")));
        assert!(!names.iter().any(|n| n.starts_with("session-0000000000002")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stops_writing_cleanly_at_size_cap() {
        let dir = temp_dir("cap");
        let mut log = SessionLog::create(&dir, &[]).unwrap();
        let path = log.path().to_path_buf();
        let line = "x".repeat(4095) + "\n";
        let pushes = (MAX_LOG_BYTES / line.len() as u64 + 100) as usize;
        for _ in 0..pushes {
            log.push(&line);
        }
        log.finish();
        let size = fs::metadata(&path).unwrap().len();
        assert!(size <= MAX_LOG_BYTES + 512, "size={size}");
        fs::remove_dir_all(&dir).ok();
    }
}
