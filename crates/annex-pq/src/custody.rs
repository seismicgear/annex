//! Descriptor-based owner custody, short publication leases, and sealed secrets.
use crate::{custody_path as path, Error, Result};
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::{fs::{self, File, Metadata}, io::Write, path::{Path, PathBuf}};
use zeroize::Zeroizing;

const MAX_ALLOCATED: usize = 4 * 1024 * 1024;
const MAX_CONTEXT: usize = 64 * 1024;
const MAX_FILE: u64 = 16 * 1024 * 1024 * 1024;
fn identity(file: &File) -> Result<(u64,u64)> {
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let value=file.metadata()?; Ok((value.dev(),value.ino()))
    }
    #[cfg(windows)] {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
        let mut value=BY_HANDLE_FILE_INFORMATION::default();
        if unsafe{GetFileInformationByHandle(file.as_raw_handle(),&mut value)}==0 { return Err(Error::Custody); }
        Ok((u64::from(value.dwVolumeSerialNumber),(u64::from(value.nFileIndexHigh)<<32)|u64::from(value.nFileIndexLow)))
    }
    #[cfg(not(any(unix,windows)))] { let _=file; Err(Error::Custody) }
}
fn unchanged(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len() && left.modified().ok() == right.modified().ok()
}
fn read_at(file:&File,offset:u64,buffer:&mut[u8])->Result<usize> {
    #[cfg(unix)] { use std::os::unix::fs::FileExt; Ok(file.read_at(buffer,offset)?) }
    #[cfg(windows)] { use std::os::windows::fs::FileExt; Ok(file.seek_read(buffer,offset)?) }
    #[cfg(not(any(unix,windows)))] { let _=(file,offset,buffer); Err(Error::Custody) }
}
fn read_descriptor(file: &File, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    if maximum == 0 || maximum > MAX_ALLOCATED { return Err(Error::new("custody allocation limit")); }
    let before = file.metadata()?;
    if before.len() > maximum as u64 { return Err(Error::new("custody file exceeds its bound")); }
    let mut bytes = Zeroizing::new(vec![0u8;before.len() as usize]);
    let mut offset=0;
    while offset<bytes.len() {
        let read=read_at(file,offset as u64,&mut bytes[offset..])?;
        if read==0 { return Err(Error::Custody); } offset+=read;
    }
    if !unchanged(&before,&file.metadata()?) { return Err(Error::Custody); }
    Ok(bytes)
}

/// Keep this descriptor alive while using the admitted file. Never substitute a reopened pathname.
pub struct HeldFile { path: PathBuf, file: File, metadata: Metadata, identity: (u64,u64), maximum: usize, secret: bool }
impl std::fmt::Debug for HeldFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("HeldFile").field("length",&self.metadata.len()).finish_non_exhaustive() }
}
impl HeldFile {
    pub fn open(pathname: &Path, maximum: usize, secret: bool) -> Result<Self> {
        if maximum == 0 || maximum as u64 > MAX_FILE { return Err(Error::new("invalid custody bound")); }
        let file = path::open_owner_custody_file(pathname,false,secret)?;
        fs2::FileExt::try_lock_shared(&file).map_err(|_| Error::new("custody publication is in progress"))?;
        let metadata = file.metadata()?;
        if metadata.len() > maximum as u64 { return Err(Error::new("custody file exceeds its bound")); }
        let identity=identity(&file)?;
        Ok(Self { path: pathname.to_path_buf(), file, metadata, identity, maximum, secret })
    }
    pub fn len(&self) -> u64 { self.metadata.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn check(&self) -> Result<()> {
        let selected = path::open_owner_custody_file(&self.path,false,self.secret)?;
        if identity(&self.file)? != self.identity || identity(&selected)? != self.identity
            || !unchanged(&self.metadata,&self.file.metadata()?) || !unchanged(&self.metadata,&selected.metadata()?) { return Err(Error::Custody); }
        Ok(())
    }
    pub fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let bytes = read_descriptor(&self.file,self.maximum.min(MAX_ALLOCATED))?;
        self.check()?; Ok(bytes)
    }
    pub fn sha256(&self) -> Result<[u8;32]> {
        self.check()?;
        let mut total = 0_u64;
        let mut buffer = Zeroizing::new(vec![0u8;64 * 1024]);
        let mut digest = Sha256::new();
        loop {
            let read = read_at(&self.file,total,&mut buffer)?;
            if read == 0 { break; }
            total = total.checked_add(read as u64).ok_or(Error::Custody)?;
            if total > self.metadata.len() { return Err(Error::Custody); }
            digest.update(&buffer[..read]);
        }
        if total != self.metadata.len() { return Err(Error::Custody); }
        self.check()?; Ok(digest.finalize().into())
    }
    pub fn try_clone_file(&self) -> Result<File> { self.check()?; Ok(self.file.try_clone()?) }
}

/// An owned short read lease. Keep it only through one synchronous effect.
pub struct AtomicLease { _lock: Lock, current: HeldFile, bytes: Zeroizing<Vec<u8>> }
impl AtomicLease {
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn check(&self)->Result<()>{self.current.check()}
}

#[derive(Clone, Debug)]
pub struct AtomicFile { file: PathBuf, lock: PathBuf, maximum: usize }
struct Lock(File);
impl Drop for Lock { fn drop(&mut self) { let _ = fs2::FileExt::unlock(&self.0); } }
fn lock_file(lock: &Path, exclusive: bool) -> Result<Lock> {
    let file = path::open_owner_custody_file(lock,false,true)?;
    let locked = if exclusive { fs2::FileExt::try_lock_exclusive(&file) } else { fs2::FileExt::try_lock_shared(&file) };
    locked.map_err(|_| Error::new("custody effects or publication are still active; retry the same operation"))?;
    Ok(Lock(file))
}
impl AtomicFile {
    pub fn open(file: &Path, lock: &Path, maximum: usize) -> Result<Self> {
        if maximum == 0 || maximum > MAX_ALLOCATED || file == lock { return Err(Error::Custody); }
        let selected = Self { file: file.to_path_buf(), lock: lock.to_path_buf(), maximum };
        let _lock = lock_file(lock,false)?;
        let _ = HeldFile::open(file,maximum,false)?;
        Ok(selected)
    }
    /// Explicit producer initialization only. Runtime readers always use open.
    pub fn initialize(file: &Path, lock: &Path, maximum: usize) -> Result<Self> {
        if maximum == 0 || maximum > MAX_ALLOCATED || file == lock { return Err(Error::Custody); }
        let _parent = path::open_owner_custody_directory(file.parent().ok_or(Error::Custody)?)?;
        let _lock_parent = path::open_owner_custody_directory(lock.parent().ok_or(Error::Custody)?)?;
        match path::create_owner_custody_file(lock) {
            Ok(value) => value.sync_all()?,
            Err(_) => { let _ = path::open_owner_custody_file(lock,false,true)?; }
        }
        let _lease = lock_file(lock,true)?;
        match path::create_owner_custody_file(file) {
            Ok(value) => value.sync_all()?,
            Err(_) => { let _ = path::open_owner_custody_file(file,false,false)?; }
        }
        Ok(Self { file:file.to_path_buf(),lock:lock.to_path_buf(),maximum })
    }
    pub fn lease(&self,expected:Option<&[u8;32]>)->Result<AtomicLease>{
        let lock=lock_file(&self.lock,false)?;
        let current=HeldFile::open(&self.file,self.maximum,false)?;
        let bytes=current.bytes()?;
        if expected.is_some_and(|value|value!=&<[u8;32]>::from(Sha256::digest(&bytes))){return Err(Error::new("custody revision is no longer current"));}
        Ok(AtomicLease{_lock:lock,current,bytes})
    }
    pub fn with_current<T>(&self, expected: Option<&[u8;32]>, effect: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        let lease=self.lease(expected)?;
        let result=effect(lease.bytes());lease.check()?;result
    }
    /// Initial creation uses None and requires an empty initialized file.
    /// Every later publication names the exact previous bytes by SHA256.
    pub fn publish(&self, expected: Option<&[u8;32]>, next: &[u8]) -> Result<()> {
        if next.is_empty() || next.len() > self.maximum { return Err(Error::new("custody publication exceeds its bound")); }
        let _lease = lock_file(&self.lock,true)?;
        let previous = {
            let file = HeldFile::open(&self.file,self.maximum,false)?;
            file.bytes()?
        };
        let digest: [u8;32] = Sha256::digest(&previous).into();
        match expected {
            None if !previous.is_empty() => return Err(Error::new("custody was already initialized")),
            Some(value) if value != &digest => return Err(Error::new("custody compare-and-swap conflict")),
            _ => {}
        }
        let parent_path = self.file.parent().ok_or(Error::Custody)?;
        let parent = path::open_owner_custody_directory(parent_path)?;
        let mut nonce = [0u8;16];
        getrandom::fill(&mut nonce).map_err(|_| Error::new("system entropy unavailable"))?;
        let name = nonce.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let temporary = parent_path.join(format!(".annex-custody-{name}.tmp"));
        let result = (|| {
            let mut output = path::create_owner_custody_file(&temporary)?;
            output.write_all(next)?; output.sync_all()?; drop(output);
            path::prepare_owner_replacement(&self.file)?;
            fs::rename(&temporary,&self.file)?;
            #[cfg(unix)] parent.sync_all()?;
            Ok(())
        })();
        if result.is_err() { let _ = fs::remove_file(&temporary); }
        result
    }
    pub fn file(&self) -> &Path { &self.file }
    pub fn lock(&self) -> &Path { &self.lock }
}

pub fn create_owner_directory(pathname: &Path) -> Result<()> {
    path::create_owner_custody_directory(pathname).map(|_| ())
}
pub fn create_owner_file(pathname: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_ALLOCATED { return Err(Error::new("custody publication exceeds its bound")); }
    let mut file = path::create_owner_custody_file(pathname)?;
    file.write_all(bytes)?; file.sync_all()?; Ok(())
}
pub fn open_owner_file(pathname: &Path, write: bool, secret: bool) -> Result<File> {
    path::open_owner_custody_file(pathname,write,secret)
}
fn capsule_key(unlock: &[u8;32], salt: &[u8], context: &[u8]) -> Result<Zeroizing<[u8;32]>> {
    let mut key = Zeroizing::new([0u8;32]);
    Hkdf::<Sha256>::new(Some(salt),unlock)
        .expand(&[b"annex-secret-custody-v3\0".as_slice(),context].concat(),key.as_mut())
        .map_err(|_| Error::new("secret custody derivation failed"))?;
    Ok(key)
}
pub fn seal_secret(unlock: &[u8;32], context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if context.is_empty() || context.len() > MAX_CONTEXT || plaintext.is_empty() || plaintext.len() > MAX_ALLOCATED - 96 { return Err(Error::new("secret capsule bound")); }
    let mut salt=[0u8;32]; let mut nonce=[0u8;12];
    getrandom::fill(&mut salt).map_err(|_| Error::new("system entropy unavailable"))?;
    getrandom::fill(&mut nonce).map_err(|_| Error::new("system entropy unavailable"))?;
    let mut header=Vec::with_capacity(88);
    header.extend_from_slice(b"ANXKEY3\0");
    header.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    header.extend_from_slice(&salt); header.extend_from_slice(&nonce);
    header.extend_from_slice(&Sha256::digest(context));
    let key=capsule_key(unlock,&salt,context)?;
    let encrypted=ChaCha20Poly1305::new(key.as_slice().into()).encrypt(Nonce::from_slice(&nonce),
        Payload{msg:plaintext,aad:&[header.as_slice(),context].concat()}).map_err(|_|Error::new("secret capsule sealing failed"))?;
    header.extend_from_slice(&encrypted); Ok(header)
}
pub fn open_secret(unlock: &[u8;32], context: &[u8], capsule: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if context.is_empty() || context.len()>MAX_CONTEXT || capsule.len()<104 || capsule.len()>MAX_ALLOCATED
        || &capsule[..8]!=b"ANXKEY3\0" { return Err(Error::new("invalid secret capsule")); }
    let length=u32::from_be_bytes(capsule[8..12].try_into().map_err(|_|Error::Custody)?) as usize;
    if length==0 || capsule.len()!=88+length+16 || capsule[56..88]!=Sha256::digest(context)[..] { return Err(Error::new("secret capsule context mismatch")); }
    let key=capsule_key(unlock,&capsule[12..44],context)?;
    let clear=ChaCha20Poly1305::new(key.as_slice().into()).decrypt(Nonce::from_slice(&capsule[44..56]),
        Payload{msg:&capsule[88..],aad:&[&capsule[..88],context].concat()}).map_err(|_|Error::new("secret capsule authentication failed"))?;
    Ok(Zeroizing::new(clear))
}
