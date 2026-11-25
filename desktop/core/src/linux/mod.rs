//! Linux backends for pages built on PowerShell on Windows. Like `crate::macos`, this compiles on
//! every platform and is chosen at runtime; readers take the filesystem root so they are tested
//! against fixture trees on any host.

pub mod power;
