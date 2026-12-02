// Compile the actual vendored Windows adapter implementation, with the exact
// already-locked winapi/bitflags dependencies emitted by Cargo. No native mocks.
#![cfg(target_os = "windows")]
#[macro_use]
extern crate bitflags;
#[path = "../vendor/webrtc-util/src/ifaces/mod.rs"]
mod ifaces;
