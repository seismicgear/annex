//! Optional owner-selected local HTTPS/WSS ingress. The ordinary backend remains
//! available to its existing host/proxy architecture. Tool clients select this
//! distinct endpoint explicitly; no plaintext request is upgraded in place.
use crate::{device_authority::{self,DeviceAuthority},AppState};
use annex_pq::custody::{AtomicFile,HeldFile};
use anyhow::{anyhow,bail,Context,Result};
use axum::{body::Body,extract::ConnectInfo,Extension,Router};
use hyper::{body::Incoming,header::HOST,service::{service_fn,Service},Request,Response,StatusCode};
use hyper_util::{rt::{TokioIo,TokioTimer},service::TowerToHyperService};
use rustls::{pki_types::{CertificateDer,PrivateKeyDer,PrivatePkcs8KeyDer},ServerConfig,ServerConnection};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{convert::Infallible,future::Future,io,net::SocketAddr,path::{Path,PathBuf},pin::Pin,
    sync::Arc,task::{Context as TaskContext,Poll},time::{Duration,SystemTime,UNIX_EPOCH}};
use tokio::{io::{AsyncRead,AsyncWrite,ReadBuf},net::{TcpListener,TcpStream},sync::{OwnedSemaphorePermit,Semaphore},task::JoinSet};
use tokio_rustls::{server::TlsStream,TlsAcceptor};
use tokio_util::sync::CancellationToken;

const MAX_CONFIGURATION:usize=64*1024;
const MAX_CERTIFICATE:usize=32*1024;
const MAX_KEY:usize=32*1024;
const MAX_CONNECTIONS:usize=64;
const HANDSHAKE_TIMEOUT:Duration=Duration::from_secs(10);

fn refused()->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,"native HTTPS custody or negotiated transport is no longer admitted")}
fn now()->Result<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())}
fn digest(value:&str)->Result<[u8;32]>{
    if value.len()!=64||!value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){bail!("native HTTPS digest is not canonical");}
    hex::decode(value)?.try_into().map_err(|_|anyhow!("native HTTPS digest length"))
}
fn selected_path(value:&Path)->Result<()>{
    let text=value.to_str().context("native HTTPS custody path must be UTF-8")?;
    if !value.is_absolute()||text.is_empty()||text.len()>4096||text.chars().any(char::is_control)
        ||value.components().any(|part|matches!(part,std::path::Component::ParentDir|std::path::Component::CurDir)){
        bail!("native HTTPS custody path must be bounded and absolute");
    }Ok(())
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateInput{pub file:PathBuf,pub sha256:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeHttpsConfiguration{
    pub schema:String,pub listen_address:SocketAddr,pub advertised_origin:String,
    pub publication_lock_file:PathBuf,pub certificate_chain:Vec<CertificateInput>,
    pub private_key_file:PathBuf,pub private_key_sha256:String,
    pub server_identity:String,pub trust_epoch:u64,pub authority_checkpoint_sha256:String,
    pub not_before:u64,pub expires_at:u64,
}
struct Origin{host:String,authority:String,dns:bool}
fn configuration(value:&NativeHttpsConfiguration,path:&Path)->Result<Origin>{
    selected_path(path)?;selected_path(&value.publication_lock_file)?;selected_path(&value.private_key_file)?;
    if value.schema!="annex-native-https-v1"||!value.listen_address.ip().is_loopback()||value.listen_address.port()==0
        ||value.advertised_origin.len()>512||value.trust_epoch==0||value.not_before>=value.expires_at
        ||value.expires_at-value.not_before>31*24*60*60||value.certificate_chain.is_empty()||value.certificate_chain.len()>8{
        bail!("native HTTPS configuration bounds");
    }
    digest(&value.server_identity)?;digest(&value.authority_checkpoint_sha256)?;digest(&value.private_key_sha256)?;
    let target=url::Url::parse(&value.advertised_origin)?;
    if target.scheme()!="https"||!target.username().is_empty()||target.password().is_some()||target.query().is_some()
        ||target.fragment().is_some()||target.path()!="/"||target.origin().ascii_serialization()!=value.advertised_origin
        ||target.port_or_known_default()!=Some(value.listen_address.port()){
        bail!("native HTTPS origin must identify its exact selected listener");
    }
    let (host,dns)=match target.host(){
        Some(url::Host::Domain("localhost"))=>("localhost".to_owned(),true),
        Some(url::Host::Ipv4(address)) if std::net::IpAddr::V4(address)==value.listen_address.ip()=>(address.to_string(),false),
        Some(url::Host::Ipv6(address)) if std::net::IpAddr::V6(address)==value.listen_address.ip()=>(address.to_string(),false),
        _=>bail!("native HTTPS origin does not select the protected local listener"),
    };
    let mut paths=std::collections::BTreeSet::new();
    for selected in std::iter::once(path).chain([value.publication_lock_file.as_path(),value.private_key_file.as_path()]){
        if !paths.insert(selected.to_path_buf()){bail!("native HTTPS custody files must be distinct");}
    }
    for certificate in &value.certificate_chain{
        selected_path(&certificate.file)?;digest(&certificate.sha256)?;
        if !paths.insert(certificate.file.clone()){bail!("native HTTPS certificate custody overlaps");}
    }
    Ok(Origin{host,authority:value.advertised_origin.trim_start_matches("https://").into(),dns})
}

struct Custody{
    configuration:NativeHttpsConfiguration,file:AtomicFile,file_sha256:[u8;32],
    authority:Arc<DeviceAuthority>,shutdown:CancellationToken,origin:Origin,
}
impl Custody{
    fn with_current<T>(&self,effect:impl FnOnce(&[HeldFile],&HeldFile)->Result<T>)->io::Result<T>{
        let result=(||{
            if self.shutdown.is_cancelled(){bail!("native HTTPS stopped");}
            self.authority.with_current(|lease|{
                let time=now()?;
                if time<self.configuration.not_before||time>=self.configuration.expires_at
                    ||lease.server_identity()!=self.configuration.server_identity||lease.epoch()!=self.configuration.trust_epoch
                    ||device_authority::checkpoint_digest(lease.checkpoint())!=self.configuration.authority_checkpoint_sha256
                    ||self.configuration.not_before<lease.checkpoint().not_before||self.configuration.expires_at>lease.checkpoint().expires_at{
                    bail!("native HTTPS configuration has no current local authority");
                }
                let configuration=self.file.lease(Some(&self.file_sha256))?;
                let mut certificates=Vec::with_capacity(self.configuration.certificate_chain.len());
                for selected in &self.configuration.certificate_chain{
                    let file=HeldFile::open(&selected.file,MAX_CERTIFICATE,false)?;
                    if file.is_empty()||file.sha256()?!=digest(&selected.sha256)?{bail!("native HTTPS certificate custody changed");}
                    certificates.push(file);
                }
                let key=HeldFile::open(&self.configuration.private_key_file,MAX_KEY,true)?;
                if key.is_empty()||key.sha256()?!=digest(&self.configuration.private_key_sha256)?{bail!("native HTTPS key custody changed");}
                let result=effect(&certificates,&key)?;
                for file in &certificates{file.check()?;}key.check()?;configuration.check()?;
                if self.shutdown.is_cancelled()||now()? >= self.configuration.expires_at{bail!("native HTTPS effect retired");}
                Ok(result)
            })
        })();
        result.map_err(|_|{self.shutdown.cancel();refused()})
    }
    fn current(&self)->io::Result<()>{self.with_current(|_,_|Ok(()))}
    fn tls_configuration(&self)->io::Result<Arc<ServerConfig>>{
        self.with_current(|certificates,key|{
            let certificates=certificates.iter().map(|file|Ok(CertificateDer::from(file.bytes()?.to_vec())))
                .collect::<Result<Vec<_>>>()?;
            let key=PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.bytes()?.to_vec()));
            let mut provider=rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups=vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
            provider.cipher_suites.retain(|suite|matches!(suite.suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384|rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
            let mut tls=ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?.with_no_client_auth().with_single_cert(certificates,key)?;
            tls.session_storage=Arc::new(rustls::server::NoServerSessionStorage{});
            tls.send_tls13_tickets=0;tls.max_early_data_size=0;tls.send_half_rtt_data=false;
            tls.alpn_protocols=vec![b"http/1.1".to_vec()];
            Ok(Arc::new(tls))
        })
    }
    fn admit(&self,connection:&ServerConnection)->io::Result<()>{
        if connection.is_handshaking()||connection.protocol_version()!=Some(rustls::ProtocolVersion::TLSv1_3)
            ||connection.negotiated_key_exchange_group().map(|group|group.name())!=Some(rustls::NamedGroup::X25519MLKEM768)
            ||!matches!(connection.negotiated_cipher_suite().map(|suite|suite.suite()),
                Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384|rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256))
            ||!matches!(connection.handshake_kind(),Some(rustls::HandshakeKind::Full|rustls::HandshakeKind::FullWithHelloRetryRequest))
            ||connection.alpn_protocol().is_some_and(|protocol|protocol!=b"http/1.1"){
            return Err(refused());
        }
        match connection.server_name(){
            Some(name) if !name.eq_ignore_ascii_case(&self.origin.host)=>Err(refused()),
            None if self.origin.dns=>Err(refused()),
            _=>Ok(()),
        }
    }
}

/// The semaphore permit follows this stream through an HTTP upgrade. A live
/// WebSocket therefore continues to count against the listener's finite bound.
struct AdmittedIo{
    stream:TlsStream<TcpStream>,custody:Arc<Custody>,closed:bool,
    retirement:Pin<Box<dyn Future<Output=()>+Send>>,_permit:OwnedSemaphorePermit,
}
impl AdmittedIo{
    fn poll_effect<T>(&mut self,cx:&mut TaskContext<'_>,effect:impl FnOnce(&mut TlsStream<TcpStream>,&mut TaskContext<'_>)->Poll<io::Result<T>>)->Poll<io::Result<T>>{
        if self.closed||self.retirement.as_mut().poll(cx).is_ready(){self.closed=true;return Poll::Ready(Err(refused()));}
        let custody=self.custody.clone();
        let result=custody.with_current(|_,_|{
            custody.admit(self.stream.get_ref().1)?;
            Ok(effect(&mut self.stream,cx))
        });
        match result{
            Ok(poll)=>{if matches!(&poll,Poll::Ready(Err(_))){self.closed=true;}poll},
            Err(error)=>{self.closed=true;Poll::Ready(Err(error))},
        }
    }
}
impl AsyncRead for AdmittedIo{
    fn poll_read(self:Pin<&mut Self>,cx:&mut TaskContext<'_>,buffer:&mut ReadBuf<'_>)->Poll<io::Result<()>>{
        let this=self.get_mut();let before=buffer.filled().len();
        let result=this.poll_effect(cx,|stream,cx|Pin::new(stream).poll_read(cx,buffer));
        if matches!(&result,Poll::Ready(Ok(())))&&buffer.filled().len()==before{this.closed=true;}result
    }
}
impl AsyncWrite for AdmittedIo{
    fn poll_write(self:Pin<&mut Self>,cx:&mut TaskContext<'_>,bytes:&[u8])->Poll<io::Result<usize>>{self.get_mut().poll_effect(cx,|stream,cx|Pin::new(stream).poll_write(cx,bytes))}
    fn poll_write_vectored(self:Pin<&mut Self>,cx:&mut TaskContext<'_>,bytes:&[io::IoSlice<'_>])->Poll<io::Result<usize>>{self.get_mut().poll_effect(cx,|stream,cx|Pin::new(stream).poll_write_vectored(cx,bytes))}
    fn is_write_vectored(&self)->bool{self.stream.is_write_vectored()}
    fn poll_flush(self:Pin<&mut Self>,cx:&mut TaskContext<'_>)->Poll<io::Result<()>>{self.get_mut().poll_effect(cx,|stream,cx|Pin::new(stream).poll_flush(cx))}
    fn poll_shutdown(self:Pin<&mut Self>,cx:&mut TaskContext<'_>)->Poll<io::Result<()>>{if self.closed{return Poll::Ready(Ok(()));}self.get_mut().poll_effect(cx,|stream,cx|Pin::new(stream).poll_shutdown(cx))}
}

pub struct NativeHttpsListener{listener:TcpListener,custody:Arc<Custody>,tls:Arc<ServerConfig>}
impl std::fmt::Debug for NativeHttpsListener{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("NativeHttpsListener").field("origin",&self.custody.configuration.advertised_origin).finish_non_exhaustive()}
}
impl NativeHttpsListener{
    pub fn spawn(self,router:Router)->tokio::task::JoinHandle<io::Result<()>>{
        let shutdown=self.custody.shutdown.clone();
        tokio::spawn(async move{let result=self.serve(router).await;if result.is_err(){shutdown.cancel();}result})
    }
    pub async fn from_environment(state:&AppState)->Result<Option<Self>>{
        let Some(path)=std::env::var_os("ANNEX_NATIVE_HTTPS_CONFIG")else{return Ok(None)};
        let path=PathBuf::from(path);selected_path(&path)?;
        let held=HeldFile::open(&path,MAX_CONFIGURATION,false)?;
        let value:NativeHttpsConfiguration=serde_json::from_slice(&held.bytes()?)?;
        let origin=configuration(&value,&path)?;let expected=held.sha256()?;drop(held);
        let custody=Arc::new(Custody{file:AtomicFile::open(&path,&value.publication_lock_file,MAX_CONFIGURATION)?,file_sha256:expected,
            authority:device_authority::current(state)?,shutdown:state.shutdown.clone(),configuration:value,origin});
        let tls=custody.tls_configuration()?;
        let listener=TcpListener::bind(custody.configuration.listen_address).await?;
        custody.current()?;
        tracing::info!(origin=%custody.configuration.advertised_origin,"selected native hybrid HTTPS/WSS listener bound");
        Ok(Some(Self{listener,custody,tls}))
    }
    pub async fn serve(self,router:Router)->io::Result<()>{
        let permits=Arc::new(Semaphore::new(MAX_CONNECTIONS));let mut connections=JoinSet::new();
        let mut retirement=tokio::time::interval(Duration::from_millis(250));
        retirement.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let result=loop{
            tokio::select!{
                _=self.custody.shutdown.cancelled()=>break Ok(()),
                _=retirement.tick()=>{if let Err(error)=self.custody.current(){break Err(error);}},
                _=connections.join_next(),if !connections.is_empty()=>{},
                accepted=self.listener.accept()=>{
                    let (stream,peer)=match accepted{Ok(value)=>value,Err(error)=>break Err(error)};
                    let permit=match permits.clone().try_acquire_owned(){Ok(value)=>value,Err(_)=>{drop(stream);continue;}};
                    let custody=self.custody.clone();let configuration=self.tls.clone();let app=router.clone();
                    connections.spawn(async move{
                        let shutdown=custody.shutdown.clone();
                        let operation=async{
                            stream.set_nodelay(true)?;
                            let handshake=TlsAcceptor::from(configuration).accept(stream);tokio::pin!(handshake);
                            let stream=tokio::time::timeout(HANDSHAKE_TIMEOUT,std::future::poll_fn(|cx|{
                                custody.with_current(|_,_|Ok(handshake.as_mut().poll(cx))).unwrap_or_else(|error|Poll::Ready(Err(error)))
                            })).await.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"native TLS handshake deadline"))??;
                            custody.admit(stream.get_ref().1)?;
                            let io=AdmittedIo{stream,custody:custody.clone(),closed:false,
                                retirement:Box::pin(custody.shutdown.clone().cancelled_owned()),_permit:permit};
                            let tower=TowerToHyperService::new(app.layer(Extension(ConnectInfo(peer))));
                            let service=service_fn(move|mut request:Request<Incoming>|{
                                let tower=tower.clone();let custody=custody.clone();
                                async move{
                                    let host=request.headers().get(HOST).and_then(|value|value.to_str().ok());
                                    if request.uri().scheme().is_some()||request.uri().authority().is_some()
                                        ||request.headers().get_all(HOST).iter().count()!=1
                                        ||!host.is_some_and(|host|host.eq_ignore_ascii_case(&custody.origin.authority)){
                                        let mut response=Response::new(Body::empty());*response.status_mut()=StatusCode::BAD_REQUEST;
                                        return Ok::<_,Infallible>(response);
                                    }
                                    if custody.current().is_err(){let mut response=Response::new(Body::empty());*response.status_mut()=StatusCode::SERVICE_UNAVAILABLE;return Ok(response);}
                                    for header in ["forwarded","x-forwarded-for","x-real-ip","x-forwarded-proto","x-forwarded-host"]{request.headers_mut().remove(header);}
                                    tower.call(request).await
                                }
                            });
                            hyper::server::conn::http1::Builder::new().timer(TokioTimer::new())
                                .header_read_timeout(HANDSHAKE_TIMEOUT).max_buf_size(64*1024).keep_alive(true)
                                .serve_connection(TokioIo::new(io),service).with_upgrades().await
                                .map_err(|_|io::Error::other("native HTTPS connection ended"))
                        };
                        tokio::select!{_=shutdown.cancelled()=>{},result=operation=>{let _=result;}}
                    });
                },
            }
        };
        connections.abort_all();while connections.join_next().await.is_some(){}result
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallOperation{
    schema:String,configuration_file:PathBuf,configuration:NativeHttpsConfiguration,
    device_authority_configuration:PathBuf,expected_configuration_sha256:Option<String>,
}
/// Owner command publishes only the supplied public selection and exact hashes.
/// It never creates a TLS key, certificate, native identity or trust root.
pub fn provision(input:&Path)->Result<serde_json::Value>{
    let input=HeldFile::open(input,MAX_CONFIGURATION,true)?;
    let operation:InstallOperation=serde_json::from_slice(&input.bytes()?)?;
    if operation.schema!="annex-native-https-install-v1"{bail!("native HTTPS owner operation version");}
    let origin=configuration(&operation.configuration,&operation.configuration_file)?;
    selected_path(&operation.device_authority_configuration)?;
    let authority=Arc::new(DeviceAuthority::open(&operation.device_authority_configuration,&operation.configuration.server_identity)?);
    let bytes=serde_json::to_vec(&operation.configuration)?;
    let expected=operation.expected_configuration_sha256.as_deref().map(digest).transpose()?;
    let selected=if expected.is_some(){AtomicFile::open(&operation.configuration_file,&operation.configuration.publication_lock_file,MAX_CONFIGURATION)?}
        else{AtomicFile::initialize(&operation.configuration_file,&operation.configuration.publication_lock_file,MAX_CONFIGURATION)?};
    // Asset validation uses the same provider/key parser. The temporary public
    // selection is not treated as current until its atomic publication finishes.
    authority.with_current(|lease|{
        let configuration=&operation.configuration;let time=now()?;
        if lease.epoch()!=configuration.trust_epoch||device_authority::checkpoint_digest(lease.checkpoint())!=configuration.authority_checkpoint_sha256
            ||time<configuration.not_before||time>=configuration.expires_at||configuration.not_before<lease.checkpoint().not_before||configuration.expires_at>lease.checkpoint().expires_at{
            bail!("native HTTPS installation does not match current authority");
        }
        let mut certs=Vec::new();let mut held=Vec::new();
        for certificate in &configuration.certificate_chain{
            let file=HeldFile::open(&certificate.file,MAX_CERTIFICATE,false)?;
            if file.sha256()?!=digest(&certificate.sha256)?{bail!("native HTTPS certificate pin differs");}
            certs.push(CertificateDer::from(file.bytes()?.to_vec()));held.push(file);
        }
        let key=HeldFile::open(&configuration.private_key_file,MAX_KEY,true)?;
        if key.sha256()?!=digest(&configuration.private_key_sha256)?{bail!("native HTTPS key pin differs");}
        let provider=rustls::crypto::aws_lc_rs::default_provider();
        let _=ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth().with_single_cert(certs,PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.bytes()?.to_vec())))?;
        input.check()?;selected.publish(expected.as_ref(),&bytes)?;
        for file in &held{file.check()?;}key.check()?;Ok(())
    })?;
    Ok(serde_json::json!({"schema":"annex-native-https-installed-v1","origin":operation.configuration.advertised_origin,
        "configuration_sha256":hex::encode(Sha256::digest(&bytes)),"server_identity":operation.configuration.server_identity,
        "trust_epoch":operation.configuration.trust_epoch,"host":origin.host}))
}
