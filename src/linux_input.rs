#![allow(clippy::collapsible_if)]
use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::protocol::xproto::{
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

use crate::{Direction, MouseButton, NativeError, NativePoint};

fn secure_command(name: &str) -> Result<Command, NativeError> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(NativeError);
    }
    for directory in ["/usr/bin", "/usr/sbin", "/bin", "/sbin"] {
        let path = std::path::PathBuf::from(directory).join(name);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        return Ok(Command::new(path));
    }
    Err(NativeError)
}

fn display_session() -> &'static str {
    detect_session(
        std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
        std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var_os("WAYLAND_SOCKET").is_some(),
        std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()),
    )
}

fn detect_session(kind: Option<&str>, wayland: bool, x11: bool) -> &'static str {
    if wayland || kind.is_some_and(|v| v.eq_ignore_ascii_case("wayland")) {
        "wayland"
    } else if x11 && kind.is_none_or(|v| v.eq_ignore_ascii_case("x11")) {
        "x11"
    } else {
        "unknown"
    }
}

// Capabilities must only expose sessions where we can actually inject input.
// Wayland requires portal request responses and an authorized absolute stream.
pub(crate) fn session_type() -> &'static str {
    if input_connection().is_ok() {
        "x11"
    } else {
        "unknown"
    }
}

fn input_connection() -> Result<(RustConnection, usize), NativeError> {
    if display_session() != "x11" {
        return Err(NativeError);
    }
    let (connection, screen) = connect_x11()?;
    connection
        .xtest_get_version(2, 2)
        .map_err(|_| NativeError)?
        .reply()
        .map_err(|_| NativeError)?;
    Ok((connection, screen))
}

// ── X11 connection ──────────────────────────────────────────────────────────

fn connect_x11() -> Result<(RustConnection, usize), NativeError> {
    let (connection, screen) = RustConnection::connect(None).map_err(|_| NativeError)?;
    Ok((connection, screen))
}

fn keysym_for_name(name: &str) -> Option<u32> {
    KEY_NAME_TO_KEYSYM.get(name).copied()
}

fn character_to_keysym(ch: char) -> u32 {
    match ch {
        ' '..='~' => ch as u32,
        '\t' => 0xff09,
        '\n' => 0xff0d,
        _ => ch as u32,
    }
}

fn keysym_to_keycode(connection: &RustConnection, keysym: u32) -> Result<u8, NativeError> {
    let setup = connection.setup();
    let min_keycode = setup.min_keycode;
    let max_keycode = setup.max_keycode;
    let count = max_keycode - min_keycode + 1;
    let mapping = connection
        .get_keyboard_mapping(min_keycode, count)
        .map_err(|_| NativeError)?
        .reply()
        .map_err(|_| NativeError)?;
    let per_keycode = mapping.keysyms_per_keycode as usize;
    if per_keycode == 0 {
        return Err(NativeError);
    }
    for keycode_offset in 0..count as usize {
        for level in 0..per_keycode {
            let idx = keycode_offset * per_keycode + level;
            if idx < mapping.keysyms.len() && mapping.keysyms[idx] == keysym {
                return u8::try_from(min_keycode as u32 + keycode_offset as u32)
                    .map_err(|_| NativeError);
            }
        }
    }
    Err(NativeError)
}

fn send_event(
    connection: &RustConnection,
    root: u32,
) -> impl FnMut(u8, u8) -> Result<(), NativeError> + '_ {
    move |kind, detail| {
        connection
            .xtest_fake_input(kind, detail, 0, root, 0, 0, 0)
            .map_err(|_| NativeError)?
            .check()
            .map_err(|_| NativeError)
    }
}

fn chord(
    keys: &[u8],
    mut send: impl FnMut(u8, u8) -> Result<(), NativeError>,
) -> Result<(), NativeError> {
    let mut pressed = 0;
    let mut result = Ok(());
    for &key in keys {
        result = send(KEY_PRESS_EVENT, key);
        if result.is_err() {
            break;
        }
        pressed += 1;
    }
    // Attempt every outstanding release even if a later press or release failed.
    for &key in keys[..pressed].iter().rev() {
        result = result.and(send(KEY_RELEASE_EVENT, key));
    }
    result
}

// ── public API ──────────────────────────────────────────────────────────────

pub(crate) fn native_click(point: &NativePoint, button: MouseButton) -> Result<(), NativeError> {
    let (connection, screen) = input_connection()?;
    let root = connection.setup().roots[screen].root;
    let detail: u8 = match button {
        MouseButton::Left => 1,
        MouseButton::Middle => 2,
        MouseButton::Right => 3,
    };
    warp(&connection, root, point)?;
    let mut send = send_event(&connection, root);
    send(BUTTON_PRESS_EVENT, detail)?;
    send(BUTTON_RELEASE_EVENT, detail)
}

fn warp(connection: &RustConnection, root: u32, point: &NativePoint) -> Result<(), NativeError> {
    let x = i16::try_from(point.x).map_err(|_| NativeError)?;
    let y = i16::try_from(point.y).map_err(|_| NativeError)?;
    connection
        .warp_pointer(0u32, root, 0, 0, 0, 0, x, y)
        .map_err(|_| NativeError)?
        .check()
        .map_err(|_| NativeError)
}

pub(crate) fn native_move(point: &NativePoint) -> Result<(), NativeError> {
    let (connection, screen) = input_connection()?;
    let root = connection.setup().roots[screen].root;
    warp(&connection, root, point)
}

pub(crate) fn native_type_text(
    text: &str,
    clear: bool,
    press_return: bool,
    delay_ms: Option<u64>,
) -> Result<(), NativeError> {
    if text.contains('\0') {
        return Err(NativeError);
    }
    if clear {
        native_hotkey(&["ctrl", "a"])?;
        std::thread::sleep(std::time::Duration::from_millis(10));
        native_press("backspace", 1, None)?;
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (connection, screen) = input_connection()?;
    let root = connection.setup().roots[screen].root;
    for ch in text.chars() {
        let keysym = character_to_keysym(ch);
        let keycode = keysym_to_keycode(&connection, keysym)?;
        let send = send_event(&connection, root);
        if ch.is_uppercase() || is_shift_symbol(ch) {
            let shift = keysym_to_keycode(&connection, XK_SHIFT_L)?;
            chord(&[shift, keycode], send)?;
        } else {
            chord(&[keycode], send)?;
        }
        if let Some(delay) = delay_ms {
            if delay > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
        }
    }
    if press_return {
        let return_kc = keysym_to_keycode(&connection, XK_RETURN)?;
        chord(&[return_kc], send_event(&connection, root))?;
    }
    Ok(())
}

pub(crate) fn native_press(
    key: &str,
    count: u32,
    delay_ms: Option<u64>,
) -> Result<(), NativeError> {
    if count == 0 || key.is_empty() {
        return Err(NativeError);
    }
    let (connection, screen) = input_connection()?;
    let root = connection.setup().roots[screen].root;
    let keysym = keysym_for_name(key)
        .unwrap_or_else(|| key.chars().next().map(character_to_keysym).unwrap_or(0));
    if keysym == 0 {
        return Err(NativeError);
    }
    let keycode = keysym_to_keycode(&connection, keysym)?;
    for i in 0..count {
        if i > 0 {
            if let Some(delay) = delay_ms {
                if delay > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                }
            }
        }
        chord(&[keycode], send_event(&connection, root))?;
    }
    Ok(())
}

pub(crate) fn paste_available() -> bool {
    secure_command("xclip").is_ok()
}

pub(crate) fn native_paste(text: &str) -> Result<(), NativeError> {
    if text.contains('\0') {
        return Err(NativeError);
    }
    if session_type() != "x11" {
        return Err(NativeError);
    }
    let status = secure_command("xclip")?
        .args(["-selection", "clipboard"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            if let Some(ref mut stdin) = child.stdin {
                stdin.write_all(text.as_bytes())?;
            }
            child.wait_with_output()
        })
        .map_err(|_| NativeError)?;
    if !status.status.success() {
        return Err(NativeError);
    }
    native_hotkey(&["ctrl", "v"])
}

pub(crate) fn native_hotkey(keys: &[&str]) -> Result<(), NativeError> {
    if keys.is_empty() {
        return Err(NativeError);
    }
    let (connection, screen) = input_connection()?;
    let root = connection.setup().roots[screen].root;
    let mut keycodes = Vec::with_capacity(keys.len());
    for key in keys {
        let keysym = keysym_for_name(key)
            .or_else(|| key.chars().next().map(character_to_keysym))
            .ok_or(NativeError)?;
        let keycode = keysym_to_keycode(&connection, keysym)?;
        keycodes.push(keycode);
    }
    chord(&keycodes, send_event(&connection, root))
}

pub(crate) fn native_scroll(direction: Direction, amount: u32) -> Result<(), NativeError> {
    if amount == 0 {
        return Err(NativeError);
    }
    let (connection, screen) = input_connection()?;
    let root = connection.setup().roots[screen].root;
    scroll(direction, amount, send_event(&connection, root))
}

fn scroll(
    direction: Direction,
    amount: u32,
    mut send: impl FnMut(u8, u8) -> Result<(), NativeError>,
) -> Result<(), NativeError> {
    let button = match direction {
        Direction::Up => 4,
        Direction::Down => 5,
        Direction::Left => 6,
        Direction::Right => 7,
    };
    for _ in 0..amount {
        send(BUTTON_PRESS_EVENT, button)?;
        send(BUTTON_RELEASE_EVENT, button)?;
    }
    Ok(())
}

pub(crate) fn native_screenshot() -> Result<Vec<u8>, NativeError> {
    match display_session() {
        "x11" => x11_screenshot(),
        "wayland" => wayland_screenshot(),
        _ => Err(NativeError),
    }
}

fn x11_screenshot() -> Result<Vec<u8>, NativeError> {
    let output = secure_command("scrot")?
        .args(["-o", "/dev/stdout"])
        .output()
        .map_err(|_| NativeError)?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(NativeError);
    }
    Ok(output.stdout)
}

fn wayland_screenshot() -> Result<Vec<u8>, NativeError> {
    // portal Screenshot returns fd; fall back to grim for simplicity
    // ponytail: grim subprocess, portal FD handling if grim unavailable
    let output = secure_command("grim")?
        .args(["-"])
        .output()
        .map_err(|_| NativeError)?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(NativeError);
    }
    Ok(output.stdout)
}

pub(crate) fn native_screen_content_hash() -> Result<String, NativeError> {
    let png = native_screenshot()?;
    let mut hasher = Sha256::new();
    hasher.update(&png);
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn native_screens() -> Result<Value, NativeError> {
    match display_session() {
        "x11" => x11_screens(),
        "wayland" => wayland_screens(),
        _ => Err(NativeError),
    }
}

fn x11_screens() -> Result<Value, NativeError> {
    use x11rb::protocol::randr::ConnectionExt as _;

    let (connection, screen_index) = connect_x11()?;
    let screen = &connection.setup().roots[screen_index];
    let root = screen.root;
    let resources = connection
        .randr_get_screen_resources(root)
        .map_err(|_| NativeError)?
        .reply()
        .map_err(|_| NativeError)?;
    let mut displays = Vec::new();
    for &crtc in &resources.crtcs {
        let info = connection
            .randr_get_crtc_info(crtc, resources.config_timestamp)
            .map_err(|_| NativeError)?
            .reply()
            .map_err(|_| NativeError)?;
        if info.width > 0 && info.height > 0 {
            displays.push(serde_json::json!({
                "display_id": crtc.to_string(),
                "x": info.x as i64,
                "y": info.y as i64,
                "width": info.width as i64,
                "height": info.height as i64,
            }));
        }
    }
    if displays.is_empty() {
        displays.push(serde_json::json!({
            "display_id": "0",
            "x": 0_i64,
            "y": 0_i64,
            "width": screen.width_in_pixels as i64,
            "height": screen.height_in_pixels as i64,
        }));
    }
    Ok(Value::Array(displays))
}

fn wayland_screens() -> Result<Value, NativeError> {
    // Use wlr-randr or swaymsg if available, fall back to single screen guess
    // ponytail: portal Settings or wlr-output-management for proper multi-monitor
    if let Ok(mut cmd) = secure_command("wlr-randr") {
        if let Ok(output) = cmd.output() {
            if output.status.success() {
                return parse_wlr_randr(&output.stdout);
            }
        }
    }
    if let Ok(mut cmd) = secure_command("swaymsg") {
        if let Ok(output) = cmd.args(["-t", "get_outputs", "-r"]).output() {
            if output.status.success() {
                return parse_swaymsg_outputs(&output.stdout);
            }
        }
    }
    Ok(Value::Array(vec![serde_json::json!({
        "display_id": "0",
        "x": 0_i64,
        "y": 0_i64,
        "width": 1920_i64,
        "height": 1080_i64,
    })]))
}

fn parse_wlr_randr(stdout: &[u8]) -> Result<Value, NativeError> {
    let text = std::str::from_utf8(stdout).map_err(|_| NativeError)?;
    let mut displays = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_enabled = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.is_empty() {
            if let Some(name) = current_name.take() {
                if current_enabled {
                    displays.push(serde_json::json!({
                        "display_id": name,
                        "x": 0_i64, "y": 0_i64,
                        "width": 1920_i64, "height": 1080_i64,
                    }));
                }
            }
            current_name = Some(trimmed.split_whitespace().next().unwrap_or("").to_string());
            current_enabled = false;
        } else if trimmed.starts_with("Enabled:") {
            current_enabled = trimmed.contains("yes");
        } else if trimmed.starts_with("Position:") {
            // wlr-randr: "Position: 0,0"
            // wlr-randr: "Current: 1920x1080 px"
        }
    }
    if let Some(name) = current_name {
        if current_enabled {
            displays.push(serde_json::json!({
                "display_id": name,
                "x": 0_i64, "y": 0_i64,
                "width": 1920_i64, "height": 1080_i64,
            }));
        }
    }
    if displays.is_empty() {
        return Err(NativeError);
    }
    Ok(Value::Array(displays))
}

fn parse_swaymsg_outputs(stdout: &[u8]) -> Result<Value, NativeError> {
    let text = std::str::from_utf8(stdout).map_err(|_| NativeError)?;
    let outputs: Vec<Value> = serde_json::from_str(text).map_err(|_| NativeError)?;
    let mut displays = Vec::new();
    for output in &outputs {
        let name = output
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let rect = output.get("rect");
        let x = rect
            .and_then(|r| r.get("x"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let y = rect
            .and_then(|r| r.get("y"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let width = rect
            .and_then(|r| r.get("width"))
            .and_then(Value::as_i64)
            .unwrap_or(1920);
        let height = rect
            .and_then(|r| r.get("height"))
            .and_then(Value::as_i64)
            .unwrap_or(1080);
        if width > 0 && height > 0 {
            displays.push(serde_json::json!({
                "display_id": name,
                "x": x,
                "y": y,
                "width": width,
                "height": height,
            }));
        }
    }
    if displays.is_empty() {
        return Err(NativeError);
    }
    Ok(Value::Array(displays))
}

// ── keysym table ────────────────────────────────────────────────────────────

fn is_shift_symbol(ch: char) -> bool {
    matches!(
        ch,
        '!' | '@'
            | '#'
            | '$'
            | '%'
            | '^'
            | '&'
            | '*'
            | '('
            | ')'
            | '_'
            | '+'
            | '{'
            | '}'
            | '|'
            | ':'
            | '"'
            | '<'
            | '>'
            | '?'
            | '~'
    )
}

const XK_BACKSPACE: u32 = 0xff08;
const XK_TAB: u32 = 0xff09;
const XK_RETURN: u32 = 0xff0d;
const XK_ESCAPE: u32 = 0xff1b;
const XK_DELETE: u32 = 0xffff;
const XK_HOME: u32 = 0xff50;
const XK_LEFT: u32 = 0xff51;
const XK_UP: u32 = 0xff52;
const XK_RIGHT: u32 = 0xff53;
const XK_DOWN: u32 = 0xff54;
const XK_PAGE_UP: u32 = 0xff55;
const XK_PAGE_DOWN: u32 = 0xff56;
const XK_END: u32 = 0xff57;
const XK_INSERT: u32 = 0xff63;
const XK_PRINT: u32 = 0xff61;
const XK_SCROLL_LOCK: u32 = 0xff14;
const XK_PAUSE: u32 = 0xff13;
const XK_NUM_LOCK: u32 = 0xff7f;
const XK_F1: u32 = 0xffbe;
const XK_F2: u32 = 0xffbf;
const XK_F3: u32 = 0xffc0;
const XK_F4: u32 = 0xffc1;
const XK_F5: u32 = 0xffc2;
const XK_F6: u32 = 0xffc3;
const XK_F7: u32 = 0xffc4;
const XK_F8: u32 = 0xffc5;
const XK_F9: u32 = 0xffc6;
const XK_F10: u32 = 0xffc7;
const XK_F11: u32 = 0xffc8;
const XK_F12: u32 = 0xffc9;
const XK_SHIFT_L: u32 = 0xffe1;
const XK_SHIFT_R: u32 = 0xffe2;
const XK_CTRL_L: u32 = 0xffe3;
const XK_CTRL_R: u32 = 0xffe4;
const XK_ALT_L: u32 = 0xffe9;
const XK_ALT_R: u32 = 0xffea;
const XK_SUPER_L: u32 = 0xffeb;
const XK_SUPER_R: u32 = 0xffec;
const XK_SPACE: u32 = 0x0020;

static KEY_NAME_TO_KEYSYM: phf::Map<&'static str, u32> = phf::phf_map! {
    "backspace" => XK_BACKSPACE,
    "tab" => XK_TAB,
    "return" => XK_RETURN,
    "enter" => XK_RETURN,
    "escape" => XK_ESCAPE,
    "esc" => XK_ESCAPE,
    "delete" => XK_DELETE,
    "del" => XK_DELETE,
    "home" => XK_HOME,
    "end" => XK_END,
    "pageup" => XK_PAGE_UP,
    "page_up" => XK_PAGE_UP,
    "pagedown" => XK_PAGE_DOWN,
    "page_down" => XK_PAGE_DOWN,
    "insert" => XK_INSERT,
    "printscreen" => XK_PRINT,
    "print" => XK_PRINT,
    "scrolllock" => XK_SCROLL_LOCK,
    "pause" => XK_PAUSE,
    "numlock" => XK_NUM_LOCK,
    "left" => XK_LEFT,
    "up" => XK_UP,
    "right" => XK_RIGHT,
    "down" => XK_DOWN,
    "f1" => XK_F1,
    "f2" => XK_F2,
    "f3" => XK_F3,
    "f4" => XK_F4,
    "f5" => XK_F5,
    "f6" => XK_F6,
    "f7" => XK_F7,
    "f8" => XK_F8,
    "f9" => XK_F9,
    "f10" => XK_F10,
    "f11" => XK_F11,
    "f12" => XK_F12,
    "shift" => XK_SHIFT_L,
    "shift_l" => XK_SHIFT_L,
    "shift_r" => XK_SHIFT_R,
    "ctrl" => XK_CTRL_L,
    "ctrl_l" => XK_CTRL_L,
    "ctrl_r" => XK_CTRL_R,
    "control" => XK_CTRL_L,
    "alt" => XK_ALT_L,
    "alt_l" => XK_ALT_L,
    "alt_r" => XK_ALT_R,
    "super" => XK_SUPER_L,
    "super_l" => XK_SUPER_L,
    "super_r" => XK_SUPER_R,
    "win" => XK_SUPER_L,
    "meta" => XK_SUPER_L,
    "space" => XK_SPACE,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_never_falls_back_to_xwayland_input() {
        assert_eq!(detect_session(Some("Wayland"), false, true), "wayland");
        assert_eq!(detect_session(None, true, true), "wayland");
        assert_eq!(detect_session(Some("x11"), true, true), "wayland");
        assert_eq!(detect_session(Some("x11"), false, false), "unknown");
        assert_eq!(detect_session(Some("x11"), false, true), "x11");
    }

    #[test]
    fn secure_command_rejects_path_injection_and_usr_local() {
        assert!(secure_command("../bin/sh").is_err());
        assert!(secure_command("/usr/bin/true").is_err());
        assert!(secure_command("true\0x").is_err());
        if let Ok(command) = secure_command("true") {
            let program = command.get_program().to_string_lossy();
            assert!(
                program == "/usr/bin/true"
                    || program == "/bin/true"
                    || program == "/usr/sbin/true"
                    || program == "/sbin/true"
            );
            assert!(!program.contains("/usr/local/"));
        }
    }

    #[test]
    fn character_to_keysym_ascii_range() {
        assert_eq!(character_to_keysym('a'), 0x61);
        assert_eq!(character_to_keysym('Z'), 0x5a);
        assert_eq!(character_to_keysym('0'), 0x30);
        assert_eq!(character_to_keysym(' '), 0x20);
        assert_eq!(character_to_keysym('~'), 0x7e);
        assert_eq!(character_to_keysym('\t'), 0xff09);
        assert_eq!(character_to_keysym('\n'), 0xff0d);
    }

    #[test]
    fn keysym_for_name_common_keys() {
        assert_eq!(keysym_for_name("return"), Some(0xff0d));
        assert_eq!(keysym_for_name("enter"), Some(0xff0d));
        assert_eq!(keysym_for_name("tab"), Some(0xff09));
        assert_eq!(keysym_for_name("escape"), Some(0xff1b));
        assert_eq!(keysym_for_name("backspace"), Some(0xff08));
        assert_eq!(keysym_for_name("delete"), Some(0xffff));
        assert_eq!(keysym_for_name("space"), Some(0x0020));
        assert_eq!(keysym_for_name("shift"), Some(0xffe1));
        assert_eq!(keysym_for_name("ctrl"), Some(0xffe3));
        assert_eq!(keysym_for_name("alt"), Some(0xffe9));
        assert_eq!(keysym_for_name("f1"), Some(0xffbe));
        assert_eq!(keysym_for_name("f12"), Some(0xffc9));
        assert_eq!(keysym_for_name("left"), Some(0xff51));
        assert_eq!(keysym_for_name("nonexistent"), None);
    }

    #[test]
    fn needs_shift_contains_uppercase_and_symbols() {
        assert!(is_shift_symbol('!'));
        assert!(is_shift_symbol('@'));
        assert!(is_shift_symbol('#'));
        assert!(!is_shift_symbol('a'));
        assert!(!is_shift_symbol('1'));
    }

    #[test]
    fn typing_releases_the_character_before_shift() {
        let mut events = Vec::new();
        for keys in [&[38][..], &[50, 38][..]] {
            chord(keys, |event, key| {
                events.push((event, key));
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(
            events,
            [(2, 38), (3, 38), (2, 50), (2, 38), (3, 38), (3, 50)]
        );
    }

    #[test]
    fn chord_releases_shift_after_character_failure() {
        for failed in [KEY_PRESS_EVENT, KEY_RELEASE_EVENT] {
            let mut events = Vec::new();
            let result = chord(&[50, 38], |event, key| {
                events.push((event, key));
                if key == 38 && event == failed {
                    Err(NativeError)
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert_eq!(events.last(), Some(&(KEY_RELEASE_EVENT, 50)));
        }
    }

    #[test]
    fn scroll_releases_the_same_button_every_step() {
        for (direction, button) in [
            (Direction::Up, 4),
            (Direction::Down, 5),
            (Direction::Left, 6),
            (Direction::Right, 7),
        ] {
            let mut events = Vec::new();
            scroll(direction, 2, |event, detail| {
                events.push((event, detail));
                Ok(())
            })
            .unwrap();
            assert_eq!(events, [(4, button), (5, button), (4, button), (5, button)]);
        }
    }
}
