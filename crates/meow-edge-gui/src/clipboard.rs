//! System clipboard reader for the "粘贴" button.
//!
//! Uses arboard (the same cross-platform clipboard backend fenestra uses) so
//! macOS, Windows and Linux desktops no longer depend on external CLI tools
//! (`pbpaste`, PowerShell, `xclip`, …) being installed. Never logs contents.

/// Read text from the system clipboard. Never logs clipboard contents.
///
/// An empty clipboard is `Ok("")` so the UI can tell the user there is no
/// text to paste, distinct from a clipboard that could not be read at all.
pub fn read_text() -> Result<String, String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| format!("clipboard: {e}"))?;
    match clipboard.get_text() {
        Ok(text) => Ok(text),
        Err(arboard::Error::ContentNotAvailable) => Ok(String::new()),
        Err(err) => Err(format!("clipboard: {err}")),
    }
}
