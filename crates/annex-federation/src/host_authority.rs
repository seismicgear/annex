//! Synchronous effect leases shared by hosted and native transport callers.
use std::{future::Future,sync::Arc,task::Poll,time::{SystemTime,UNIX_EPOCH}};
pub trait HostAuthorityFence:Send+Sync {
    fn with_current(&self,effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>;
}
#[derive(Clone)]
pub struct EffectGate {fences:Arc<Vec<Arc<dyn HostAuthorityFence>>>,not_after:u64}
impl EffectGate {
    pub fn from_fence(fence:Arc<dyn HostAuthorityFence>,not_after:u64)->Self{
        Self{fences:Arc::new(vec![fence]),not_after}
    }
    pub fn and(&self,other:Self)->Self{
        let mut fences=self.fences.as_ref().clone();fences.extend(other.fences.iter().cloned());
        Self{fences:Arc::new(fences),not_after:self.not_after.min(other.not_after)}
    }
    fn check_deadline(&self)->Result<(),String>{
        let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"invalid authority clock")?.as_secs();
        if now>=self.not_after{Err("transport authority expired".into())}else{Ok(())}
    }
    pub fn with_current<T>(&self,effect:impl FnOnce()->Result<T,String>)->Result<T,String>{
        self.check_deadline()?;
        fn enter(fences:&[Arc<dyn HostAuthorityFence>],effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>{
            if let Some((fence,rest))=fences.split_first(){fence.with_current(&mut ||enter(rest,effect))}else{effect()}
        }
        let mut effect=Some(effect);let mut result=None;
        enter(&self.fences,&mut ||{
            self.check_deadline()?;
            let next=effect.take().ok_or("authority fence invoked an effect more than once")?()?;
            result=Some(next);Ok(())
        })?;
        result.ok_or_else(||"authority fence omitted the effect".into())
    }
    /// No lease crosses Pending: every actual future poll reacquires all fences.
    pub async fn run<F:Future>(&self,future:F)->Result<F::Output,String>{
        let mut future=Box::pin(future);
        std::future::poll_fn(|context|{
            match self.with_current(||Ok(future.as_mut().poll(context))){
                Ok(Poll::Pending)=>Poll::Pending,
                Ok(Poll::Ready(value))=>Poll::Ready(Ok(value)),
                Err(error)=>Poll::Ready(Err(error)),
            }
        }).await
    }
}



/// The same retained effect source is used by native ICE, TURN and TLS. It
/// admits the actual socket poll without exporting signing keys.
impl annex_pq::transport::TransportEffectGuard for EffectGate {
    fn with_current(&self,effect:&mut dyn FnMut())->std::io::Result<()>{
        EffectGate::with_current(self,||{effect();Ok(())})
            .map_err(|_|std::io::Error::new(std::io::ErrorKind::PermissionDenied,"current host transport authority refused"))
    }
}
pub fn checkpoint_gate(checkpoint:&crate::host_checkpoint::HostCheckpoint)->EffectGate{
    struct PublicHost(crate::host_checkpoint::HostCheckpoint);
    impl HostAuthorityFence for PublicHost{
        fn with_current(&self,effect:&mut dyn FnMut()->Result<(),String>)->Result<(),String>{
            self.0.require_direct(crate::host_custody::now()?)?;effect()
        }
    }
    EffectGate::from_fence(Arc::new(PublicHost(checkpoint.clone())),checkpoint.expires_at)
}
