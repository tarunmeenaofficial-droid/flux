//! Turning a name chosen by the remote side into a safe file name inside the receive folder.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates a remote file name. Only a plain name is allowed: no folders, no `..`,
/// no control characters, no characters Windows forbids, no device names.
pub fn sanitize(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name == "." || name == ".." {
        bail!("empty or relative file name");
    }
    if name.len() > 255 {
        bail!("file name longer than 255 bytes");
    }
    if let Some(c) = name.chars().find(|c| {
        c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    }) {
        bail!("file name contains a forbidden character {c:?}");
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        bail!("{name:?} is a reserved device name on Windows");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        bail!("file name may not end with a dot or space");
    }
    Ok(name.to_string())
}

/// `dir/name`, or `dir/name (1).ext`, `dir/name (2).ext`, … if that already exists.
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .expect("unbounded range")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_names() {
        for n in [
            "video.mov",
            "IMG_0001.HEIC",
            "नमस्ते.txt",
            "archive.tar.gz",
            ".bashrc",
        ] {
            assert_eq!(sanitize(n).unwrap(), n);
        }
    }

    #[test]
    fn rejects_dangerous_names() {
        for n in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "C:evil",
            "con",
            "COM1.txt",
            "nul.tar.gz",
            "x\u{0}y",
            "trailing.",
            "bad|pipe",
        ] {
            assert!(sanitize(n).is_err(), "{n:?} should be rejected");
        }
        assert!(sanitize(&"a".repeat(256)).is_err());
    }

    #[test]
    fn unique_names() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(unique_path(d.path(), "a.txt"), d.path().join("a.txt"));
        std::fs::write(d.path().join("a.txt"), b"").unwrap();
        assert_eq!(unique_path(d.path(), "a.txt"), d.path().join("a (1).txt"));
        std::fs::write(d.path().join("a (1).txt"), b"").unwrap();
        assert_eq!(unique_path(d.path(), "a.txt"), d.path().join("a (2).txt"));
        std::fs::write(d.path().join("noext"), b"").unwrap();
        assert_eq!(unique_path(d.path(), "noext"), d.path().join("noext (1)"));
    }
}
