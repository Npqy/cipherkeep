// SPDX-License-Identifier: MIT

#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicI32, Ordering};

#[cfg(target_os = "linux")]
static READ_FD: AtomicI32 = AtomicI32::new(-1);
#[cfg(target_os = "linux")]
static WRITE_FD: AtomicI32 = AtomicI32::new(-1);
#[cfg(target_os = "linux")]
static INSTALLED: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
extern "C" fn notify_shutdown(_signal: libc::c_int) {
    let fd = WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = 1_u8;
        // SAFETY: write(2) is async-signal-safe and fd is a valid pipe endpoint.
        unsafe {
            libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1);
        }
    }
}

#[cfg(target_os = "linux")]
pub fn install_shutdown_handlers() {
    let mut fds = [-1_i32; 2];
    // SAFETY: fds points to two writable integers.
    let pipe_result = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if pipe_result != 0 {
        return;
    }
    READ_FD.store(fds[0], Ordering::Relaxed);
    WRITE_FD.store(fds[1], Ordering::Relaxed);

    let mut installed = true;
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        // SAFETY: sigaction is zero-initialized and populated with valid values.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = notify_shutdown as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                installed = false;
            }
        }
    }
    INSTALLED.store(installed, Ordering::Relaxed);
}

#[cfg(not(target_os = "linux"))]
pub fn install_shutdown_handlers() {}

#[cfg(target_os = "linux")]
pub fn shutdown_requested() -> bool {
    if !INSTALLED.load(Ordering::Relaxed) {
        return false;
    }
    let fd = READ_FD.load(Ordering::Relaxed);
    if fd < 0 {
        return false;
    }
    let mut buffer = [0_u8; 16];
    // SAFETY: buffer is valid for writes and fd is nonblocking.
    let bytes_read =
        unsafe { libc::read(fd, buffer.as_mut_ptr().cast::<libc::c_void>(), buffer.len()) };
    bytes_read > 0
}

#[cfg(not(target_os = "linux"))]
pub fn shutdown_requested() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn supported() -> bool {
    INSTALLED.load(Ordering::Relaxed)
}

#[cfg(not(target_os = "linux"))]
pub fn supported() -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn captures_termination_signal_without_terminating_process() {
        install_shutdown_handlers();
        assert!(supported());
        // SAFETY: the test installs a handler immediately before raising it.
        unsafe {
            libc::raise(libc::SIGTERM);
        }
        assert!(shutdown_requested());
    }
}
