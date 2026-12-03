//! Clipboard helpers for the CLI.
//!
//! The secret is written to the tool's stdin, never placed in argv.
//! Clearing later replaces the clipboard contents. If the user copied something
//! else during the wait, that copy is replaced too. Other programs may already
//! have read the secret. Wayland and X11 do not offer a reliable secure clipboard.

use crate::error::{CoreError, CoreResult};
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ClipboardReport {
    pub tool: String,
    pub clear_after_secs: u64,
    pub limitation: String,
}

pub fn copy_to_clipboard(secret: &str, clear_after_secs: u64) -> CoreResult<ClipboardReport> {
    let tool = if command_exists("wl-copy") {
        "wl-copy"
    } else if command_exists("xclip") {
        "xclip"
    } else {
        return Err(CoreError::Clipboard(
            "neither wl-copy nor xclip is installed".to_string(),
        ));
    };
    write_clip(tool, secret)?;
    if clear_after_secs > 0 {
        let tool = tool.to_string();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(clear_after_secs));
            let _ = write_clip(&tool, "");
        });
    }
    Ok(ClipboardReport {
        tool: tool.to_string(),
        clear_after_secs,
        limitation: "clearing replaces whatever is on the clipboard, and other programs may have copied the secret already".to_string(),
    })
}

fn command_exists(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn write_clip(tool: &str, value: &str) -> CoreResult<()> {
    let mut cmd = Command::new(tool);
    if tool == "xclip" {
        cmd.args(["-selection", "clipboard"]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| CoreError::Clipboard(err.to_string()))?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin
            .write_all(value.as_bytes())
            .map_err(|err| CoreError::Clipboard(err.to_string()))?;
    }
    let status = child
        .wait()
        .map_err(|err| CoreError::Clipboard(err.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(CoreError::Clipboard(format!("{tool} exited with {status}")))
    }
}
