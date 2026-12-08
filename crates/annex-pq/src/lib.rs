//! Shared maintained primitives and protected owner custody for Annex.
pub mod custody;
pub mod custody_path;
pub mod signatures;
pub mod transport;
pub mod release;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error { pub code: &'static str }
impl Error {
    pub const fn new(code: &'static str) -> Self { Self { code } }
    #[allow(non_snake_case)]
    pub const fn Invalid(code: &'static str) -> Self { Self::new(code) }
    #[allow(non_upper_case_globals)]
    pub const Custody: Self = Self::new("protected custody changed or is unavailable");
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.code) }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self { Self::new("protected custody I/O failed") }
}
pub type Result<T> = std::result::Result<T, Error>;
