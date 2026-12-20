use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, OpenOptions},
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::Storage::FileSystem::*;
pub const FILE_LIMIT: u64 = 16 * 1024 * 1024;

/// Apply the same local file checks and a read-time ceiling to auxiliary data.
pub(crate) fn control_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = canonical_local(&std::path::absolute(path)?)?;
    let mut data = Vec::new();
    open_bounded(&file, &file, limit)?
        .take(limit + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= limit, "Control file is too large");
    Ok(data)
}
pub fn options<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&control_file(path, 65536)?).map_err(|e| {
        anyhow::anyhow!(
            "Invalid options at line {}, column {}",
            e.line(),
            e.column()
        )
    })
}

fn limit(path: &Path, har_mib: u64) -> u64 {
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("har"))
    {
        har_mib * 1024 * 1024
    } else {
        FILE_LIMIT
    }
}
pub fn local(p: &Path) -> Result<()> {
    ensure!(p.is_absolute(), "an absolute local path is required");
    let disk = match p.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(c) | Prefix::VerbatimDisk(c) => Some(c),
            _ => None,
        },
        _ => None,
    }
    .context("Select an absolute local drive path")?;
    let root = [disk as u16, 58, 92, 0];
    ensure!(
        matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6),
        "a local disk is required"
    );
    Ok(())
}
fn canonical_local(root: &Path) -> Result<PathBuf> {
    local(root)?;
    for parent in root.ancestors() {
        ensure!(
            !linked(parent),
            "select a directory without links in its path"
        );
    }
    let path = root.canonicalize()?;
    local(&path)?;
    Ok(path)
}
pub fn authorize_file(selected: &Path) -> Result<PathBuf> {
    authorize_file_with(selected, 1024)
}
pub(crate) fn authorize_file_with(selected: &Path, har_mib: u64) -> Result<PathBuf> {
    let path = canonical_local(selected)?;
    ensure!(path.is_file(), "The selected file was moved or replaced.");
    ensure!(
        path.file_name()
            .and_then(|n| n.to_str())
            .and_then(crate::analyze::kind)
            .is_some(),
        "Choose a supported capture, source, configuration, dependency, or structured log file."
    );
    ensure!(
        path.metadata()?.len() <= limit(&path, har_mib),
        "File exceeds the {} MiB import limit.",
        limit(&path, har_mib) / (1024 * 1024)
    );
    Ok(path)
}
pub fn authorize(root: &Path) -> Result<PathBuf> {
    let path = canonical_local(root)?;
    ensure!(
        path.is_dir() && path.file_name().is_some(),
        "select a project directory below the drive root"
    );
    Ok(path)
}
pub fn linked(path: &Path) -> bool {
    path.symlink_metadata()
        .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(true)
}
fn opened_path(f: &File) -> Result<PathBuf> {
    let handle = f.as_raw_handle();
    let mut buf = vec![0u16; 32768];
    let len = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) }
        as usize;
    ensure!(
        len > 0 && len < buf.len(),
        "unable to verify opened file location"
    );
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    ensure!(
        unsafe { GetFileInformationByHandle(handle, &mut info) } != 0
            && info.nNumberOfLinks == 1
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "linked files are excluded"
    );
    Ok(std::ffi::OsString::from_wide(&buf[..len]).into())
}
pub fn open_file(root: &Path, path: &Path) -> Result<File> {
    open_with(root, path, 1024)
}
pub(crate) fn open_with(root: &Path, path: &Path, har_mib: u64) -> Result<File> {
    open_bounded(root, path, limit(path, har_mib))
}
pub(crate) fn open_bounded(root: &Path, path: &Path, bytes: u64) -> Result<File> {
    ensure!(path.starts_with(root), "outside approved directory");
    let f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let final_path = opened_path(&f)?;
    ensure!(
        final_path.starts_with(root) && (path != root || final_path == root),
        "opened file is outside approved directory"
    );
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.len() <= bytes,
        "file exceeds its size limit or is not regular"
    );
    Ok(f)
}
