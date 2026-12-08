use std::{
    fs::{File, OpenOptions},
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

/// The parent is an operator-controlled input or a private staging directory.
/// Reject symlinks and reparse points in its path and open only a regular file.
pub fn require_directory(path: &Path) -> Result<()> {
    let absolute = std::path::absolute(path)?;
    for ancestor in absolute.ancestors() {
        let meta = ancestor
            .symlink_metadata()
            .context("open input directory")?;
        ensure!(
            meta.is_dir() && !is_redirect(&meta),
            "unsafe input directory"
        );
    }
    Ok(())
}

pub fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    require_directory(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let initial = path.symlink_metadata().context("inspect input file")?;
    ensure!(
        initial.is_file() && !is_redirect(&initial),
        "unsafe input file"
    );
    let file = open_file(path).context("open input file")?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && !is_redirect(&meta), "unsafe input file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(meta.nlink() == 1, "input file has hard links");
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The open File keeps the handle valid and info is writable for the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error()).context("read input file link count");
        }
        ensure!(info.nNumberOfLinks == 1, "input file has hard links");
    }
    let length = usize::try_from(meta.len())?;
    ensure!(length <= limit, "input exceeds byte limit");
    let mut bytes = Vec::with_capacity(length);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds byte limit");
    ensure!(bytes.len() == length, "input size changed during reading");
    Ok(bytes)
}

fn open_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(0x1);
    }
    options.open(path)
}

fn is_redirect(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(output, "{byte:02x}").expect("write into String");
    }
    output
}
