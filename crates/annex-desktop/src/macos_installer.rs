//! A sandboxed desktop replaces its bundle through the authenticated XPC installer.
use std::{ffi::CString, io, os::fd::AsRawFd};
use annex_pq::release::AdmittedRelease;
use tauri_plugin_updater::{Error, Update};
extern "C" {
    fn annex_macos_install(bytes:*const u8,length:usize,signature:*const i8,version:*const i8,
        provenance:*const u8,provenance_length:usize,release_custody:i32)->i32;
}
pub(crate) fn install(update:&Update,bytes:&[u8],admitted:&AdmittedRelease)->Result<(),Error>{
    update.verify(bytes)?;
    admitted.verify_bytes(bytes).map_err(|_|io::Error::new(io::ErrorKind::PermissionDenied,"Release authority refused"))?;
    let provenance=serde_json::to_vec(admitted.envelope()).map_err(|_|io::Error::other("Release provenance refused"))?;
    if provenance.len()>annex_pq::release::MAX_PROVENANCE_BYTES{return Err(io::Error::other("Release provenance exceeds bound").into());}
    let descriptor=admitted.authority().configuration_descriptor().map_err(|_|io::Error::other("Release custody unavailable"))?;
    let string=|v:&str|CString::new(v).map_err(|_|io::Error::new(io::ErrorKind::InvalidData,"Invalid update metadata"));
    let signature=string(&update.signature)?;let version=string(&update.version)?;
    let result=unsafe{annex_macos_install(bytes.as_ptr(),bytes.len(),signature.as_ptr(),version.as_ptr(),
        provenance.as_ptr(),provenance.len(),descriptor.as_raw_fd())};
    match result{0=>Ok(()),3=>Err(io::Error::new(io::ErrorKind::TimedOut,"Installation service timed out").into()),
        _=>Err(io::Error::other("Installation service refused replacement").into())}
}
