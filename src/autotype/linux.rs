//! Linux Auto-Type keystroke injection backend supporting X11 (`xdotool`) and Wayland (`wtype`).

use crate::autotype::{AutoTypeAction, VirtualSpecialKey};
use crate::error::{Result, RustPassError};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxBackend {
    WaylandWtype,
    X11Xdotool,
}

fn tool_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn detect_backend() -> Result<LinuxBackend> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());

    if wayland && tool_exists("wtype") {
        return Ok(LinuxBackend::WaylandWtype);
    }
    if x11 && tool_exists("xdotool") {
        return Ok(LinuxBackend::X11Xdotool);
    }
    if wayland {
        return Err(RustPassError::UnsupportedFeature(
            "Wayland Auto-Type requires `wtype` (or XWayland with `xdotool`) on PATH".to_string(),
        ));
    }
    Err(RustPassError::UnsupportedFeature(
        "Linux Auto-Type requires `xdotool` (X11) or `wtype` (Wayland) on PATH".to_string(),
    ))
}

fn run_tool(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| RustPassError::UnsupportedFeature(format!("{program} failed: {e}")))?;
    if !status.success() {
        return Err(RustPassError::UnsupportedFeature(format!(
            "{program} exited with status {status}"
        )));
    }
    Ok(())
}

/// Injects `actions` on Linux via `wtype` (Wayland) or `xdotool` (X11).
pub(super) fn execute_autotype_linux(
    actions: &[AutoTypeAction],
    switch_previous_window: bool,
) -> Result<()> {
    let backend = detect_backend()?;

    if switch_previous_window {
        match backend {
            LinuxBackend::X11Xdotool => {
                run_tool("xdotool", &["key", "--clearmodifiers", "alt+Tab"])?;
                thread::sleep(Duration::from_millis(250));
            }
            LinuxBackend::WaylandWtype => {
                run_tool("wtype", &["-M", "alt", "-k", "Tab", "-m", "alt"])?;
                thread::sleep(Duration::from_millis(250));
            }
        }
    }

    for action in actions {
        match action {
            AutoTypeAction::DelayMs(ms) => thread::sleep(Duration::from_millis(*ms)),
            AutoTypeAction::VirtualKey(vk) => {
                let key_name = match vk {
                    VirtualSpecialKey::Tab => "Tab",
                    VirtualSpecialKey::Enter => "Return",
                    VirtualSpecialKey::Space => "space",
                    VirtualSpecialKey::Backspace => "BackSpace",
                    VirtualSpecialKey::Escape => "Escape",
                };
                match backend {
                    LinuxBackend::X11Xdotool => {
                        run_tool("xdotool", &["key", "--clearmodifiers", key_name])?;
                    }
                    LinuxBackend::WaylandWtype => {
                        run_tool("wtype", &["-k", key_name])?;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            AutoTypeAction::ClearField => {
                match backend {
                    LinuxBackend::X11Xdotool => {
                        run_tool("xdotool", &["key", "--clearmodifiers", "ctrl+a", "Delete"])?;
                    }
                    LinuxBackend::WaylandWtype => {
                        run_tool(
                            "wtype",
                            &["-M", "ctrl", "-k", "a", "-m", "ctrl", "-k", "Delete"],
                        )?;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            AutoTypeAction::Text(secret) => match backend {
                LinuxBackend::X11Xdotool => {
                    run_tool(
                        "xdotool",
                        &[
                            "type",
                            "--clearmodifiers",
                            "--delay",
                            "10",
                            "--",
                            secret.as_str(),
                        ],
                    )?;
                }
                LinuxBackend::WaylandWtype => {
                    run_tool("wtype", &["-d", "10", "--", secret.as_str()])?;
                }
            },
        }
    }
    Ok(())
}
