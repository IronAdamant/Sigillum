//! Trusted OS `ssh-keygen` binary resolution, strict file-size caps, and
//! deadline-bounded subprocess execution for detached signature verification.
//!
//! Security invariants:
//! - NEVER resolves `ssh-keygen` from `PATH` or `SystemRoot` environment variables.
//! - On Windows, queries Win32 `GetSystemDirectoryW` directly and resolves
//!   `<System32>\OpenSSH\ssh-keygen.exe`, rejecting symlinks and reparse points
//!   on both ancestors and the binary itself.
//! - On Unix, resolves only immutable root-owned non-symlink `/usr/bin/ssh-keygen`
//!   or `/bin/ssh-keygen` (non-group/world-writable).
//! - Always invokes `ssh-keygen` with `env_clear()`, bounded output capture, and a
//!   hard wall-clock deadline (`SSH_KEYGEN_TIMEOUT = 5s`).

use crate::velum::root::is_windows_device_path;
use crate::verify_sig::check_abs_ancestors;
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum detached SSH signature file size (64 KiB).
pub const MAX_SIG_BYTES: u64 = 64 * 1024;
/// Maximum `allowed_signers` file size (1 MiB).
pub const MAX_SIGNERS_BYTES: u64 = 1024 * 1024;
/// Maximum policy/manifest/allowlist/unlock file size (16 MiB).
pub const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum wall-clock time allowed for a single `ssh-keygen` invocation.
pub const SSH_KEYGEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum bytes captured from `ssh-keygen` stdout or stderr.
const MAX_CAPTURE_BYTES: u64 = 64 * 1024;

/// Stdin input streamed to `ssh-keygen -Y verify`.
pub enum StdinFeed {
    None,
    Bytes(Vec<u8>),
    File(PathBuf),
}

/// True when `meta` is a symbolic link or a Windows NTFS reparse point (junction/symlink).
pub fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Verify `path` is a non-device, non-symlink regular file with length `<= max_bytes`.
pub fn check_regular_file_capped(path: &Path, label: &str, max_bytes: u64) -> Result<u64, String> {
    let raw = path.to_string_lossy();
    if is_windows_device_path(&raw) {
        return Err(format!("refusing Windows device path {label}"));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot read {label}: {e}"))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "{label} is a symbolic link; pass the real file instead"
        ));
    }
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({} > {} bytes)",
            meta.len(),
            max_bytes
        ));
    }
    Ok(meta.len())
}

/// Read a regular non-symlink file capped strictly at `max_bytes`.
pub fn read_capped_file(path: &Path, label: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    check_regular_file_capped(path, label, max_bytes)?;
    let f = fs::File::open(path).map_err(|e| format!("cannot read {label}: {e}"))?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size (> {max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

/// Validate a candidate OS `ssh-keygen` binary path (non-symlink ancestors & leaf,
/// regular file, and on Unix root-owned and non-group/world-writable).
pub fn validate_ssh_keygen_binary(path: &Path) -> Result<PathBuf, String> {
    let label = path.display().to_string();
    if !path.is_absolute() {
        return Err(format!("ssh-keygen path must be absolute: {label}"));
    }
    check_abs_ancestors(path, &label)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("trusted ssh-keygen not found at {label}: {e}"))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "refusing symlink/reparse ssh-keygen binary at {label}"
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "trusted ssh-keygen at {label} is not a regular file"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 {
            return Err(format!(
                "refusing non-root-owned ssh-keygen at {label} (uid={})",
                meta.uid()
            ));
        }
        if (meta.mode() & 0o022) != 0 {
            return Err(format!(
                "refusing group/world-writable ssh-keygen at {label} (mode={:#o})",
                meta.mode() & 0o777
            ));
        }
    }
    Ok(path.to_path_buf())
}

/// Resolve the trusted OS `ssh-keygen` binary without consulting `PATH` or `SystemRoot`.
pub fn trusted_ssh_keygen() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let sys_dir = windows_system_dir().ok_or_else(|| {
            "cannot resolve Windows System32 directory via GetSystemDirectoryW".to_string()
        })?;
        let candidate = sys_dir.join("OpenSSH").join("ssh-keygen.exe");
        validate_ssh_keygen_binary(&candidate)
    }
    #[cfg(unix)]
    {
        let mut last_err = String::new();
        for cand in ["/usr/bin/ssh-keygen", "/bin/ssh-keygen"] {
            match validate_ssh_keygen_binary(Path::new(cand)) {
                Ok(p) => return Ok(p),
                Err(e) => last_err = e,
            }
        }
        Err(format!(
            "no trusted OS ssh-keygen found at /usr/bin/ssh-keygen or /bin/ssh-keygen ({last_err})"
        ))
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err("trusted ssh-keygen resolution is not supported on this platform".into())
    }
}

#[cfg(windows)]
pub(crate) fn windows_system_dir() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }

    // SAFETY: Calling with null/0 queries the required UTF-16 buffer length including NUL.
    let needed = unsafe { GetSystemDirectoryW(std::ptr::null_mut(), 0) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` has capacity `needed` UTF-16 units matching the `u_size` argument.
    let written = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), needed) };
    if written == 0 || written >= needed {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..written as usize])))
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(p) = pipe {
            let _ = p.take(MAX_CAPTURE_BYTES).read_to_end(&mut out);
        }
        out
    })
}

fn write_stdin_feed(feed: StdinFeed, mut stdin: impl Write) -> io::Result<()> {
    let res = match feed {
        StdinFeed::None => Ok(()),
        StdinFeed::Bytes(b) => stdin.write_all(&b),
        StdinFeed::File(p) => {
            let mut f = fs::File::open(p)?;
            io::copy(&mut f, &mut stdin).map(|_| ())
        }
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn windows_program_data(sys_dir: &Path) -> PathBuf {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    // FOLDERID_ProgramData = {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}
    const FOLDERID_PROGRAM_DATA: Guid = Guid {
        data1: 0x62AB_5D82,
        data2: 0xFDC1,
        data3: 0x4DC3,
        data4: [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97],
    };
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            flags: u32,
            token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    let mut raw_ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `FOLDERID_PROGRAM_DATA` is a valid static GUID and `raw_ptr` receives an OS-allocated UTF-16 string.
    let hr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_PROGRAM_DATA,
            0,
            std::ptr::null_mut(),
            &mut raw_ptr,
        )
    };
    if hr >= 0 && !raw_ptr.is_null() {
        let mut len = 0usize;
        // SAFETY: `raw_ptr` is NUL-terminated UTF-16 returned by `SHGetKnownFolderPath`.
        unsafe {
            while *raw_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(raw_ptr, len);
            let out = PathBuf::from(OsString::from_wide(slice));
            CoTaskMemFree(raw_ptr.cast::<c_void>());
            if !out.as_os_str().is_empty() {
                return out;
            }
        }
    }
    // Fallback derived purely from `GetSystemDirectoryW` drive root (never from env).
    let mut root = PathBuf::new();
    for comp in sys_dir.components() {
        match comp {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                root.push(comp.as_os_str())
            }
            _ => break,
        }
    }
    root.join("ProgramData")
}

/// Run a verified `ssh-keygen` binary with `env_clear()`, OS-derived minimal Windows
/// runtime vars (never from caller env), bounded output capture, and a hard `timeout`.
pub fn run_ssh_keygen_with_timeout(
    bin: &Path,
    args: &[OsString],
    stdin_feed: StdinFeed,
    timeout: Duration,
) -> Result<Output, String> {
    let has_stdin = !matches!(stdin_feed, StdinFeed::None);
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    #[cfg(windows)]
    if let Some(sys_dir) = windows_system_dir() {
        if let Some(win_root) = sys_dir.parent() {
            cmd.env("SystemRoot", win_root);
        }
        cmd.env("ProgramData", windows_program_data(&sys_dir));
    }
    cmd.args(args)
        .stdin(if has_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to run {}: {e}", bin.display()))?;

    let out_handle = spawn_pipe_reader(child.stdout.take());
    let err_handle = spawn_pipe_reader(child.stderr.take());
    let in_handle = if has_stdin {
        let pipe = child.stdin.take().expect("piped stdin");
        Some(thread::spawn(move || write_stdin_feed(stdin_feed, pipe)))
    } else {
        None
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "ssh-keygen timed out after {}s",
                        timeout.as_secs().max(1)
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to wait for ssh-keygen: {e}"));
            }
        }
    };

    if let Some(h) = in_handle {
        if let Ok(Err(e)) = h.join() {
            return Err(format!("cannot feed payload to ssh-keygen: {e}"));
        }
    }
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Resolve the trusted OS `ssh-keygen` binary and run it with `SSH_KEYGEN_TIMEOUT`.
pub fn run_ssh_keygen(args: &[OsString], stdin_feed: StdinFeed) -> Result<Output, String> {
    let bin = trusted_ssh_keygen()?;
    run_ssh_keygen_with_timeout(&bin, args, stdin_feed, SSH_KEYGEN_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_trusted_ssh_keygen_and_rejects_relative_or_missing() {
        assert!(validate_ssh_keygen_binary(Path::new("ssh-keygen")).is_err());
        let missing = std::env::temp_dir().join("sigillum-definitely-missing-ssh-keygen.exe");
        assert!(validate_ssh_keygen_binary(&missing).is_err());
        let bin = trusted_ssh_keygen().expect("OS trusted ssh-keygen must resolve");
        assert!(bin.is_absolute());
        assert!(bin.is_file());
    }

    #[test]
    fn enforces_file_size_cap_before_read() {
        let p = std::env::temp_dir().join(format!("sigillum-cap-{}.bin", std::process::id()));
        fs::write(&p, vec![b'x'; 1024]).unwrap();
        assert!(check_regular_file_capped(&p, "big.sig", 512).is_err());
        assert!(read_capped_file(&p, "big.sig", 512).is_err());
        assert_eq!(read_capped_file(&p, "ok.sig", 1024).unwrap().len(), 1024);
        let _ = fs::remove_file(&p);
    }
}
