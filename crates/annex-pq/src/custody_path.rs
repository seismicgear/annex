use std::fs::File;
use std::path::Path;

use crate::{Error as CustodyError, Result};

/// Open an existing owner-custody file without following a link in any path
/// component. This never creates, truncates, or repairs provisioning material.
#[cfg(unix)]
pub fn open_owner_custody_file(path: &Path, write: bool, secret: bool) -> Result<File> {
    open_unix(path,write,secret,false)
}
#[cfg(unix)]
fn open_unix(path: &Path, write: bool, secret: bool, final_directory:bool) -> Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 4096 {
        return Err(CustodyError::Custody);
    }
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) { return Err(CustodyError::Custody); }
    let names: Vec<_> = components.collect();
    if (!final_directory&&names.is_empty()) || names.len() > 128 { return Err(CustodyError::Custody); }
    let user = unsafe { libc::geteuid() };
    let descriptor = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if descriptor < 0 { return Err(CustodyError::Custody); }
    let mut directory = unsafe { File::from_raw_fd(descriptor) };
    let trusted = |file: &File, is_directory: bool, is_secret: bool| -> Result<()> {
        let metadata = file.metadata().map_err(|_| CustodyError::Custody)?;
        if (metadata.uid() != user && metadata.uid() != 0) || metadata.mode() & 0o022 != 0
            || (is_secret && metadata.mode() & 0o077 != 0)
            || (is_directory && !metadata.is_dir())
            || (!is_directory && (!metadata.is_file() || metadata.nlink() != 1))
        { return Err(CustodyError::Custody); }
        Ok(())
    };
    trusted(&directory, true, false)?;
    if names.is_empty(){return Ok(directory);}
    for (index, component) in names.iter().enumerate() {
        let Component::Normal(name) = component else { return Err(CustodyError::Custody); };
        let name = CString::new(name.as_bytes()).map_err(|_| CustodyError::Custody)?;
        let final_file = index + 1 == names.len();
        let access = if final_file && write && !final_directory { libc::O_RDWR } else { libc::O_RDONLY };
        let flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK
            | if final_file&&!final_directory { 0 } else { libc::O_DIRECTORY };
        let descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if descriptor < 0 { return Err(CustodyError::Custody); }
        let file = unsafe { File::from_raw_fd(descriptor) };
        trusted(&file, !final_file||final_directory, final_file && secret)?;
        if final_file { return Ok(file); }
        directory = file;
    }
    Err(CustodyError::Custody)
}

#[cfg(windows)]
pub fn open_owner_custody_file(path: &Path, write: bool, secret: bool) -> Result<File> {
    windows_custody::open(path, write, secret,false,false)
}

pub fn open_owner_custody_directory(path:&Path)->Result<File>{
    #[cfg(unix)] {return open_unix(path,false,false,true);}
    #[cfg(windows)] {return windows_custody::open(path,false,false,true,false);}
    #[cfg(not(any(unix,windows)))] {let _=path;Err(CustodyError::Custody)}
}

pub fn prepare_owner_replacement(path:&Path)->Result<()> {
    #[cfg(windows)] {
        let file=windows_custody::open(path,false,false,false,true)?;
        let mut permissions=file.metadata().map_err(|_|CustodyError::Custody)?.permissions();
        if permissions.readonly(){
            permissions.set_readonly(false);
            file.set_permissions(permissions).map_err(|_|CustodyError::Custody)?;
        }
    }
    #[cfg(not(windows))] let _=path;
    Ok(())
}

pub fn create_owner_custody_file(path:&Path)->Result<File>{
    #[cfg(unix)] {
        use std::{ffi::CString,os::{fd::{AsRawFd,FromRawFd},unix::ffi::OsStrExt}};
        let parent=open_owner_custody_directory(path.parent().ok_or(CustodyError::Custody)?)?;
        let name=CString::new(path.file_name().ok_or(CustodyError::Custody)?.as_bytes()).map_err(|_|CustodyError::Custody)?;
        let descriptor=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_CLOEXEC,0o600)};
        if descriptor<0{return Err(CustodyError::Custody);}
        return Ok(unsafe{File::from_raw_fd(descriptor)});
    }
    #[cfg(windows)] {return windows_custody::create(path,false);}
    #[cfg(not(any(unix,windows)))] {let _=path;Err(CustodyError::Custody)}
}

pub fn create_owner_custody_directory(path:&Path)->Result<File>{
    if path.exists(){return open_owner_custody_directory(path);}
    #[cfg(unix)] {
        use std::{ffi::CString,os::{fd::AsRawFd,unix::ffi::OsStrExt}};
        let parent=open_owner_custody_directory(path.parent().ok_or(CustodyError::Custody)?)?;
        let name=CString::new(path.file_name().ok_or(CustodyError::Custody)?.as_bytes()).map_err(|_|CustodyError::Custody)?;
        if unsafe{libc::mkdirat(parent.as_raw_fd(),name.as_ptr(),0o700)}!=0{
            return open_owner_custody_directory(path);
        }
        parent.sync_all().map_err(|_|CustodyError::Custody)?;
        return open_owner_custody_directory(path);
    }
    #[cfg(windows)] {return windows_custody::create(path,true);}
    #[cfg(not(any(unix,windows)))] {let _=path;Err(CustodyError::Custody)}
}

#[cfg(not(any(unix, windows)))]
pub fn open_owner_custody_file(_path: &Path, _write: bool, _secret: bool) -> Result<File> {
    Err(CustodyError::Custody)
}

#[cfg(windows)]
mod windows_custody {
    use super::{CustodyError, File, Path, Result};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Component, PathBuf, Prefix};
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE,
        GetLastError, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT,
        ConvertSidToStringSidW,ConvertStringSecurityDescriptorToSecurityDescriptorW,SDDL_REVISION_1};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) { unsafe { LocalFree(self.0); } }
    }

    struct Sid(Vec<u32>);
    impl Sid {
        fn pointer(&self) -> PSID { self.0.as_ptr().cast_mut().cast() }
        fn copy(pointer: PSID) -> Result<Self> {
            if pointer.is_null() || unsafe { IsValidSid(pointer) } == 0 { return Err(CustodyError::Custody); }
            let length = unsafe { GetLengthSid(pointer) } as usize;
            if length < 8 || length > SECURITY_MAX_SID_SIZE as usize { return Err(CustodyError::Custody); }
            let mut sid = Self(vec![0; length.div_ceil(4)]);
            unsafe { ptr::copy_nonoverlapping(pointer.cast::<u8>(), sid.0.as_mut_ptr().cast::<u8>(), length); }
            Ok(sid)
        }
        fn well_known(kind: WELL_KNOWN_SID_TYPE) -> Result<Self> {
            let mut sid = Self(vec![0; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)]);
            let mut length = SECURITY_MAX_SID_SIZE;
            if unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid.0.as_mut_ptr().cast(), &mut length) } == 0 {
                return Err(CustodyError::Custody);
            }
            Ok(sid)
        }
        fn account(name: &str) -> Result<Self> {
            let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut length = 0;
            let mut domain_length = 0;
            let mut kind = 0;
            unsafe { LookupAccountNameW(ptr::null(), name.as_ptr(), ptr::null_mut(), &mut length,
                ptr::null_mut(), &mut domain_length, &mut kind); }
            if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || length < 8
                || length > SECURITY_MAX_SID_SIZE || domain_length > 256
            { return Err(CustodyError::Custody); }
            let mut sid = Self(vec![0; (length as usize).div_ceil(4)]);
            let mut domain = vec![0; domain_length as usize];
            if unsafe { LookupAccountNameW(ptr::null(), name.as_ptr(), sid.0.as_mut_ptr().cast(), &mut length,
                domain.as_mut_ptr(), &mut domain_length, &mut kind) } == 0
            { return Err(CustodyError::Custody); }
            Self::copy(sid.pointer())
        }
    }

    fn current_user() -> Result<Sid> {
        let mut token = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            if unsafe { GetLastError() } != ERROR_NO_TOKEN
                || unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            { return Err(CustodyError::Custody); }
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut length = 0;
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, ptr::null_mut(), 0, &mut length); }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || length < std::mem::size_of::<TOKEN_USER>() as u32 || length > 65536
        { return Err(CustodyError::Custody); }
        let mut buffer = vec![0_usize; (length as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buffer.as_mut_ptr().cast(), length, &mut length) } == 0 {
            return Err(CustodyError::Custody);
        }
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        Sid::copy(user.User.Sid)
    }

    fn trusted_sid(sid: PSID, trusted: &[Sid]) -> bool {
        !sid.is_null() && unsafe { IsValidSid(sid) } != 0
            && trusted.iter().any(|candidate| unsafe { EqualSid(sid, candidate.pointer()) } != 0)
    }

    fn check(file: &File, directory: bool, secret: bool, trusted: &[Sid]) -> Result<()> {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0
            || information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && information.nNumberOfLinks != 1)
        { return Err(CustodyError::Custody); }
        let mut owner = ptr::null_mut();
        let mut acl = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        if unsafe { GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner, ptr::null_mut(), &mut acl, ptr::null_mut(), &mut descriptor) } != 0
        { return Err(CustodyError::Custody); }
        let descriptor = Descriptor(descriptor);
        if descriptor.0.is_null() || !trusted_sid(owner, trusted) || acl.is_null() || unsafe { IsValidAcl(acl) } == 0 {
            return Err(CustodyError::Custody);
        }
        let mut control = 0;
        let mut revision = 0;
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
            || (!directory && control & SE_DACL_PROTECTED == 0)
        { return Err(CustodyError::Custody); }
        // An unrelated account may create a different subdirectory on a shared
        // volume. It may not delete this held component, alter its ACL, write
        // file data/reparse metadata, or read a private signing key.
        let forbidden = GENERIC_ALL | GENERIC_WRITE | 0x0200_0000 | DELETE | WRITE_DAC | WRITE_OWNER
            | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_DELETE_CHILD
            | if directory { 0 } else { FILE_APPEND_DATA }
            | if secret { GENERIC_READ | FILE_READ_DATA } else { 0 };
        for index in 0..u32::from(unsafe { (*acl).AceCount }) {
            let mut ace: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() { return Err(CustodyError::Custody); }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 { continue; }
            match header.AceType {
                1 => continue, // ACCESS_DENIED_ACE_TYPE cannot grant a capability.
                0 => {},       // ACCESS_ALLOWED_ACE_TYPE.
                _ => return Err(CustodyError::Custody),
            }
            if header.AceSize < 16 { return Err(CustodyError::Custody); }
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = ptr::addr_of!(allowed.SidStart).cast_mut().cast();
            let sid_length = unsafe { GetLengthSid(sid) } as usize;
            if sid_length < 8 || sid_length > SECURITY_MAX_SID_SIZE as usize
                || 8 + sid_length > usize::from(header.AceSize)
            { return Err(CustodyError::Custody); }
            if allowed.Mask & forbidden != 0 && !trusted_sid(sid, trusted) { return Err(CustodyError::Custody); }
        }
        Ok(())
    }

    pub(super) fn open(path: &Path, write: bool, secret: bool, final_directory:bool, attributes_only:bool) -> Result<File> {
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else { return Err(CustodyError::Custody); };
        let Prefix::Disk(drive) = prefix.kind() else { return Err(CustodyError::Custody); };
        if components.next() != Some(Component::RootDir) || !drive.is_ascii_alphabetic() {
            return Err(CustodyError::Custody);
        }
        let names: Vec<_> = components.collect();
        if (!final_directory&&names.is_empty()) || names.len() > 128 || path.as_os_str().encode_wide().count() > 32760 {
            return Err(CustodyError::Custody);
        }
        let trusted = [current_user()?, Sid::well_known(WinLocalSystemSid)?,
            Sid::well_known(WinBuiltinAdministratorsSid)?, Sid::account(r"NT SERVICE\TrustedInstaller")?];
        let mut current = PathBuf::from(format!("\\\\?\\{}:\\", drive as char));
        let mut held_ancestors = Vec::new();
        for index in 0..=names.len() {
            if index != 0 {
                let Component::Normal(name) = names[index - 1] else { return Err(CustodyError::Custody); };
                let encoded: Vec<_> = name.encode_wide().collect();
                if encoded.is_empty() || encoded.iter().any(|value| *value == 0 || *value == b':' as u16)
                    || matches!(encoded.last(), Some(&32) | Some(&46))
                { return Err(CustodyError::Custody); }
                current.push(name);
            }
            let final_file = index == names.len();
            let encoded: Vec<_> = current.as_os_str().encode_wide().chain(Some(0)).collect();
            let access = READ_CONTROL | FILE_READ_ATTRIBUTES
                | if final_file&&!final_directory { GENERIC_READ | if write { GENERIC_WRITE } else { 0 }
                    |if attributes_only{FILE_WRITE_ATTRIBUTES}else{0} } else { 0 };
            let share = FILE_SHARE_READ | if final_file&&!final_directory { 0 } else { FILE_SHARE_WRITE };
            let handle = unsafe { CreateFileW(encoded.as_ptr(), access, share, ptr::null(), OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, ptr::null_mut()) };
            if handle == INVALID_HANDLE_VALUE { return Err(CustodyError::Custody); }
            let file = unsafe { File::from_raw_handle(handle) };
            check(&file, !final_file||final_directory, final_file && secret, &trusted)?;
            if final_file { return Ok(file); }
            // Excluding FILE_SHARE_DELETE holds every traversed directory in
            // place until the final file has been opened and checked.
            held_ancestors.push(file);
        }
        Err(CustodyError::Custody)
    }

    pub(super) fn create(path:&Path,directory:bool)->Result<File>{
        let _parent=super::open_owner_custody_directory(path.parent().ok_or(CustodyError::Custody)?)?;
        let name=path.file_name().ok_or(CustodyError::Custody)?;
        let name:Vec<_>=name.encode_wide().collect();
        if name.is_empty()||name.iter().any(|v|*v==0||*v==b':' as u16)
            ||matches!(name.last(),Some(&32)|Some(&46)){return Err(CustodyError::Custody);}
        let user=current_user()?;let mut encoded_sid=ptr::null_mut();
        if unsafe{ConvertSidToStringSidW(user.pointer(),&mut encoded_sid)}==0{return Err(CustodyError::Custody);}
        let sid_allocation=Descriptor(encoded_sid.cast());
        let mut length=0usize;
        while length<256&&unsafe{*encoded_sid.add(length)}!=0{length+=1;}
        if length==256{return Err(CustodyError::Custody);}
        let sid=String::from_utf16(unsafe{std::slice::from_raw_parts(encoded_sid,length)}).map_err(|_|CustodyError::Custody)?;
        drop(sid_allocation);
        let inheritance=if directory{"OICI"}else{""};
        let sddl:Vec<u16>=format!("O:{sid}D:P(A;{inheritance};FA;;;{sid})").encode_utf16().chain(Some(0)).collect();
        let mut descriptor=ptr::null_mut();
        if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut descriptor,ptr::null_mut())}==0{
            return Err(CustodyError::Custody);
        }
        let descriptor=Descriptor(descriptor);
        let attributes=SECURITY_ATTRIBUTES{nLength:std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor:descriptor.0,bInheritHandle:0};
        let path_text:Vec<_>=[92u16,92,63,92].into_iter().chain(path.as_os_str().encode_wide()).chain(Some(0)).collect();
        if directory{
            if unsafe{CreateDirectoryW(path_text.as_ptr(),&attributes)}==0{
                return open(path,false,false,true,false);
            }
            return open(path,false,false,true,false);
        }
        let handle=unsafe{CreateFileW(path_text.as_ptr(),READ_CONTROL|GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,
            &attributes,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,ptr::null_mut())};
        if handle==INVALID_HANDLE_VALUE{return Err(CustodyError::Custody);}
        let file=unsafe{File::from_raw_handle(handle)};
        check(&file,false,true,&[user])?;
        Ok(file)
    }
}
