//! Small OS clipboard reader for the "粘贴" button, using platform tools
//! so the GUI stays free of extra native dependencies.

use std::process::Command;

/// Read text from the system clipboard. Never logs clipboard contents.
pub fn read_text() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("pbpaste")
            .output()
            .map_err(|e| format!("cannot run pbpaste: {e}"))?;
        if !output.status.success() {
            return Err("pbpaste failed".into());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-Clipboard -Raw"])
            .output()
            .map_err(|e| format!("cannot run powershell: {e}"))?;
        if !output.status.success() {
            return Err("Get-Clipboard failed".into());
        }
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates: [(&str, &[&str]); 3] = [
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-selection", "clipboard", "-o"]),
            ("xsel", &["--clipboard", "--output"]),
        ];
        for (program, args) in candidates {
            match Command::new(program).args(args).output() {
                Ok(output) if output.status.success() => {
                    return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
                }
                Ok(_) => continue,
                Err(_) => continue,
            }
        }
        Err("no clipboard tool available".into())
    }
}
