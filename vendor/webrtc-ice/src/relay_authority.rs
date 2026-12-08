//! Local binding from a native carrier's fresh ICE credentials to its current
//! effect capability. No key or remote assertion is accepted here.
use std::{collections::HashMap, io, sync::{Arc, Mutex, OnceLock, Weak}};
use annex_pq::transport::TransportEffectGuard;

const PREFIX: &str = "annexpq";
const MAX_SCOPES: usize = 256;
type Entries = HashMap<String, Weak<dyn TransportEffectGuard>>;
fn entries() -> &'static Mutex<Entries> {
    static VALUE: OnceLock<Mutex<Entries>> = OnceLock::new();
    VALUE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "native relay authority retired")
}

/// Keep this handle alive until the owning peer stops. The supplied capability
/// is captured by the ICE agent and each actual TURN socket poll.
pub struct RelayAuthorityScope {
    ufrag: String,
    guard: Arc<dyn TransportEffectGuard>,
}
impl RelayAuthorityScope {
    pub fn ufrag(&self) -> &str { &self.ufrag }
}
impl Drop for RelayAuthorityScope {
    fn drop(&mut self) {
        if let Ok(mut values) = entries().lock() {
            if values.get(&self.ufrag).and_then(Weak::upgrade)
                .is_some_and(|held| Arc::ptr_eq(&held, &self.guard)) {
                values.remove(&self.ufrag);
            }
        }
    }
}
pub fn register(guard: Arc<dyn TransportEffectGuard>) -> io::Result<RelayAuthorityScope> {
    guard.with_current(&mut || {})?;
    let mut values = entries().lock().map_err(|_| refused())?;
    values.retain(|_, value| value.strong_count() > 0);
    if values.len() >= MAX_SCOPES { return Err(refused()); }
    let ufrag = format!("{PREFIX}{}", uuid::Uuid::new_v4().simple());
    if values.contains_key(&ufrag) { return Err(refused()); }
    values.insert(ufrag.clone(), Arc::downgrade(&guard));
    Ok(RelayAuthorityScope { ufrag, guard })
}
pub(crate) fn capture(ufrag: &str) -> io::Result<Option<Arc<dyn TransportEffectGuard>>> {
    if !ufrag.starts_with(PREFIX) { return Ok(None); }
    let guard = entries().lock().map_err(|_| refused())?
        .get(ufrag).and_then(Weak::upgrade).ok_or_else(refused)?;
    guard.with_current(&mut || {})?;
    Ok(Some(guard))
}
