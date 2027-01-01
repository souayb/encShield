//! Read-only access to a volume or disk image. Nothing in this module (or in
//! `recovery` as a whole) ever opens a source for writing.
//!
//! Raw volumes normally need administrator rights. Each OS gets there differently:
//!   macOS    `/usr/libexec/authopen`, Apple's own helper: it shows the password
//!            prompt and hands back a read-only descriptor. EncShield never runs as root.
//!   Linux    `pkexec` starts one small `dd` loop that only serves reads.
//!   Windows  the app itself has to run as administrator.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Mutex;

/// Every read is a whole number of these, at a multiple of it. Raw devices refuse
/// anything smaller than a sector, and 4096 covers both 512-byte and 4K sectors.
const ALIGN: u64 = 4096;
const WINDOW: u64 = 1024 * 1024;

/// Error text the UI recognises to offer "restart as administrator" (Windows).
pub const NEEDS_ADMIN: &str = "Reading a drive directly needs administrator rights";

enum Backend {
    File(File),
    #[cfg(target_os = "linux")]
    Helper(Mutex<linux::Helper>),
    #[cfg(test)]
    Memory(Vec<u8>),
}

struct Window {
    start: u64,
    data: Vec<u8>,
}

/// Something that can be read at any offset. Shared between the scan, previews and saving.
pub struct Source {
    backend: Backend,
    size: u64,
    window: Mutex<Window>,
}

impl Source {
    fn new(backend: Backend, size: u64) -> Self {
        Self {
            backend,
            size,
            window: Mutex::new(Window {
                start: 0,
                data: Vec::new(),
            }),
        }
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let size = bytes.len() as u64;
        Self::new(Backend::Memory(bytes), size)
    }

    /// Opens a disk image, a normal file.
    pub fn open_image(path: &Path) -> Result<Self, String> {
        let meta =
            std::fs::metadata(path).map_err(|e| format!("Couldn't open {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err("Choose a disk image file".into());
        }
        let file = File::open(path).map_err(|e| format!("Couldn't open {}: {e}", path.display()))?;
        Ok(Self::new(Backend::File(file), meta.len()))
    }

    /// Opens a raw volume, asking for permission when the OS requires it.
    /// `device` must come from `volumes::list`, never straight from the UI.
    pub fn open_device(device: &str, size: u64) -> Result<Self, String> {
        if size == 0 {
            return Err("This drive reports no size, so there is nothing to read".into());
        }
        match File::open(device) {
            Ok(file) => Ok(Self::new(Backend::File(file), size)),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Self::elevated(device, size),
            Err(e) => Err(format!("Couldn't open {device}: {e}")),
        }
    }

    #[cfg(target_os = "macos")]
    fn elevated(device: &str, size: u64) -> Result<Self, String> {
        let file = macos::authopen(device)?;
        Ok(Self::new(Backend::File(file), size))
    }

    #[cfg(target_os = "linux")]
    fn elevated(device: &str, size: u64) -> Result<Self, String> {
        let helper = linux::Helper::start(device)?;
        let source = Self::new(Backend::Helper(Mutex::new(helper)), size);
        // The first read waits for the password prompt, so a refusal shows up here.
        source
            .read_at(0, &mut [0u8; 512])
            .map_err(|_| "Permission was declined, so the drive wasn't read.".to_string())?;
        Ok(source)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn elevated(_device: &str, _size: u64) -> Result<Self, String> {
        Err(format!("{NEEDS_ADMIN}."))
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Fills `buf` from `offset`; returns how much was read, short only at the end of the source.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        // Large reads (scanning, saving) skip the window, which exists for small metadata reads.
        if want as u64 >= WINDOW {
            return self.aligned_read(offset, &mut buf[..want]);
        }
        let mut done = 0;
        let mut window = self.window.lock().unwrap_or_else(|p| p.into_inner());
        while done < want {
            let at = offset + done as u64;
            let end = window.start + window.data.len() as u64;
            if at < window.start || at >= end {
                let start = at / WINDOW * WINDOW;
                let len = WINDOW.min(self.size - start) as usize;
                let mut data = std::mem::take(&mut window.data);
                data.resize(len, 0);
                match self.aligned_read(start, &mut data) {
                    Ok(n) => data.truncate(n),
                    // A bad sector elsewhere in the window must not fail this read:
                    // retry with only the bytes that were asked for.
                    Err(_) => return self.aligned_read(offset, &mut buf[..want]),
                }
                window.start = start;
                window.data = data;
                if at >= start + window.data.len() as u64 {
                    break;
                }
            }
            let from = (at - window.start) as usize;
            let n = (window.data.len() - from).min(want - done);
            buf[done..done + n].copy_from_slice(&window.data[from..from + n]);
            done += n;
        }
        Ok(done)
    }

    /// Like `read_at` without filling the window: for many small reads far apart.
    pub fn read_small(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.size - offset) as usize;
        self.aligned_read(offset, &mut buf[..want])
    }

    /// Exactly `len` bytes, or an error. For filesystem structures.
    pub fn read_vec(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut data = vec![0; len];
        if self.read_at(offset, &mut data)? != len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(data)
    }

    fn aligned_read(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let start = offset / ALIGN * ALIGN;
        let end = offset + buf.len() as u64;
        if start == offset && buf.len() as u64 % ALIGN == 0 {
            return self.raw_read(offset, buf);
        }
        let mut tmp = vec![0; (end.div_ceil(ALIGN) * ALIGN - start) as usize];
        let got = self.raw_read(start, &mut tmp)?;
        let skip = (offset - start) as usize;
        let n = got.saturating_sub(skip).min(buf.len());
        buf[..n].copy_from_slice(&tmp[skip..skip + n]);
        Ok(n)
    }

    fn raw_read(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            if at >= self.size {
                break;
            }
            let n = match &self.backend {
                Backend::File(f) => match file_read(f, at, &mut buf[done..]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // The last sectors of a volume can be a partial block.
                    Err(_) if done > 0 && self.size - at < ALIGN => 0,
                    r => r?,
                },
                #[cfg(target_os = "linux")]
                Backend::Helper(h) => h
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .read(at, &mut buf[done..], self.size)?,
                #[cfg(test)]
                Backend::Memory(m) => {
                    let from = at as usize;
                    let n = (m.len() - from).min(buf.len() - done);
                    buf[done..done + n].copy_from_slice(&m[from..from + n]);
                    n
                }
            };
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }
}

#[cfg(unix)]
fn file_read(f: &File, at: u64, buf: &mut [u8]) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, at)
}

#[cfg(windows)]
fn file_read(f: &File, at: u64, buf: &mut [u8]) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, at)
}

#[cfg(target_os = "macos")]
mod macos {
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    /// Opens `device` read-only through Apple's `authopen`, which asks for an
    /// administrator password and passes the open descriptor over a socket.
    pub fn authopen(device: &str) -> Result<File, String> {
        let (ours, theirs) = UnixStream::pair().map_err(|e| e.to_string())?;
        let child = Command::new("/usr/libexec/authopen")
            .args(["-stdoutpipe", "-o", "0", device]) // 0 = O_RDONLY
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(theirs)))
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Couldn't ask for permission: {e}"))?;
        // Returns with no descriptor once authopen exits and its end of the socket closes.
        let fd = receive_fd(&ours);
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let out = String::from_utf8_lossy(&out.stderr);
        fd.ok_or_else(|| {
            if out.contains("Operation not permitted") {
                "macOS blocked access to this drive. Allow EncShield under System Settings › Privacy & Security › Full Disk Access (or Removable Volumes), then try again.".into()
            } else {
                "Permission was declined, so the drive wasn't read.".into()
            }
        })
    }

    fn receive_fd(socket: &UnixStream) -> Option<File> {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // u64s so the buffer is aligned for a cmsghdr.
        let mut control = [0u64; 8];
        // SAFETY: an all-zero msghdr is valid; the pointers set below outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: msg describes buffers owned by this frame with their real lengths, and the
        // control message is only read after checking its presence, level and type.
        unsafe {
            loop {
                let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, 0);
                if n >= 0 {
                    break;
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    return None;
                }
            }
            let header = libc::CMSG_FIRSTHDR(&msg);
            if header.is_null()
                || (*header).cmsg_level != libc::SOL_SOCKET
                || (*header).cmsg_type != libc::SCM_RIGHTS
            {
                return None;
            }
            let fd = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::c_int>());
            (fd >= 0).then(|| File::from_raw_fd(fd))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Read, Write};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    const BLOCK: u64 = 65536;
    /// Serves "skip count" lines by writing exactly `count` 64 KiB blocks. `noerror,sync`
    /// turns unreadable sectors into zeros, so the reply length never depends on the drive.
    const SCRIPT: &str = r#"while read -r skip count; do
  [ -b "$1" ] || exit 1
  dd if="$1" bs=65536 skip="$skip" count="$count" conv=noerror,sync 2>/dev/null
done"#;

    /// A root `dd` loop behind one `pkexec` prompt. It exits when its stdin closes.
    pub struct Helper {
        child: Child,
        stdin: Option<ChildStdin>,
        stdout: ChildStdout,
    }

    impl Helper {
        pub fn start(device: &str) -> Result<Self, String> {
            let mut child = Command::new("pkexec")
                .args(["/bin/sh", "-c", SCRIPT, "encshield-read", device])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("Couldn't ask for permission (is pkexec installed?): {e}"))?;
            let stdin = child.stdin.take();
            let stdout = child.stdout.take().ok_or("The read helper didn't start")?;
            Ok(Self {
                child,
                stdin,
                stdout,
            })
        }

        pub fn read(&mut self, at: u64, buf: &mut [u8], size: u64) -> io::Result<usize> {
            let end = (at + buf.len() as u64).min(size);
            let first = at / BLOCK;
            let count = end.div_ceil(BLOCK) - first;
            let stdin = self.stdin.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            writeln!(stdin, "{first} {count}")?;
            stdin.flush()?;
            let mut data = vec![0; (count * BLOCK) as usize];
            self.stdout.read_exact(&mut data)?;
            let skip = (at - first * BLOCK) as usize;
            let n = (end - at) as usize;
            buf[..n].copy_from_slice(&data[skip..skip + n]);
            Ok(n)
        }
    }

    impl Drop for Helper {
        fn drop(&mut self) {
            self.stdin.take();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_across_windows_and_stops_at_the_end() {
        let bytes: Vec<u8> = (0..3 * 1024 * 1024 + 700u32).map(|i| (i % 251) as u8).collect();
        let s = Source::from_bytes(bytes.clone());
        for (at, len) in [(0, 10), (1024 * 1024 - 5, 10), (4097, 2 * 1024 * 1024), (3 * 1024 * 1024, 700)] {
            assert_eq!(s.read_vec(at, len).unwrap(), &bytes[at as usize..at as usize + len]);
        }
        let mut buf = [0; 100];
        assert_eq!(s.read_at(bytes.len() as u64 - 40, &mut buf).unwrap(), 40);
        assert_eq!(s.read_at(bytes.len() as u64, &mut buf).unwrap(), 0);
        assert!(s.read_vec(bytes.len() as u64 - 40, 41).is_err());
        assert!(s.read_vec(u64::MAX - 2, 10).is_err());
    }
}
