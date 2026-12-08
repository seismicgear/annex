//! In-process host forwarding. The capability is inserted by the actual
//! admitted connection; no network header can reconstruct it.
use annex_federation::host_custody::HostConnectionAuthority;
use axum::{Router,body::Body,extract::ConnectInfo,http::{Request,Response,HeaderMap,Method}};
use hyper::{body::Incoming,service::service_fn};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible,io,net::{Ipv4Addr,SocketAddr},pin::Pin,task::{Context,Poll}};
use tokio::io::{AsyncRead,AsyncWrite,ReadBuf,DuplexStream};
use tokio_tungstenite::{WebSocketStream,tungstenite::{client::IntoClientRequest,protocol::WebSocketConfig}};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

#[derive(Clone)]
pub(crate) struct HostBridge{router:Router,shutdown:CancellationToken}
impl HostBridge{
    pub(crate) fn new(router:Router,shutdown:CancellationToken)->Self{Self{router,shutdown}}
    fn open(&self,authority:HostConnectionAuthority)->Result<GuardedIo,String>{
        authority.check_current()?;
        if self.shutdown.is_cancelled(){return Err("Embedded server stopped".into());}
        let (client,server)=tokio::io::duplex(64*1024);
        let server=GuardedIo{inner:server,authority:authority.clone(),shutdown:self.shutdown.clone(),failed:false};
        let router=self.router.clone();let stop=self.shutdown.clone();let dispatch=authority.clone();
        tokio::spawn(async move{
            let service=service_fn(move|mut request:Request<Incoming>|{
                let router=router.clone();let authority=dispatch.clone();
                request.extensions_mut().insert(authority.clone());
                request.extensions_mut().insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST,1))));
                async move{
                    let response=authority.gate().run(annex_federation::host_custody::scope_request(authority.clone(),router.oneshot(request.map(Body::new)))).await;
                    Ok::<_,Infallible>(match response{
                        Ok(Ok(response))=>response,
                        _=>Response::builder().status(403).body(Body::from("Host authority retired")).expect("fixed response"),
                    })
                }
            });
            let connection=hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server),service).with_upgrades();
            tokio::select!{_ = stop.cancelled()=>{},_ = connection=>{}}
        });
        Ok(GuardedIo{inner:client,authority,shutdown:self.shutdown.clone(),failed:false})
    }
    pub(crate) async fn request(&self,authority:HostConnectionAuthority,method:Method,path:&str,headers:HeaderMap,body:Body)->Result<Response<Incoming>,String>{
        let io=self.open(authority.clone())?;
        let (mut sender,connection)=authority.gate().run(hyper::client::conn::http1::handshake(TokioIo::new(io))).await?
            .map_err(|_|"Private host request handshake failed")?;
        let stop=self.shutdown.clone();
        tokio::spawn(async move{tokio::select!{_ = stop.cancelled()=>{},_ = connection.with_upgrades()=>{}}});
        let mut request=Request::builder().method(method).uri(path).body(body).map_err(|_|"Invalid host request")?;
        *request.headers_mut()=headers;
        request.headers_mut().insert("host","annex.inprocess".parse().expect("fixed host"));
        authority.gate().run(sender.send_request(request)).await?.map_err(|_|"Private host request ended".into())
    }
    pub(crate) async fn socket(&self,authority:HostConnectionAuthority,path:&str,headers:HeaderMap)->Result<WebSocketStream<GuardedIo>,String>{
        let io=self.open(authority.clone())?;
        let mut request=format!("ws://annex.inprocess{path}").into_client_request().map_err(|_|"Invalid private WebSocket request")?;
        for(name,value)in headers.iter(){request.headers_mut().insert(name.clone(),value.clone());}
        let mut config=WebSocketConfig::default();config.max_message_size=Some(4*1024*1024);config.max_frame_size=Some(4*1024*1024);
        let (socket,_)=authority.gate().run(tokio_tungstenite::client_async_with_config(request,io,Some(config))).await?
            .map_err(|_|"Private host WebSocket admission failed")?;
        Ok(socket)
    }
}
pub(crate) struct GuardedIo{inner:DuplexStream,authority:HostConnectionAuthority,shutdown:CancellationToken,failed:bool}
impl GuardedIo{
    fn effect<T>(&mut self,effect:impl FnOnce(&mut DuplexStream)->Poll<io::Result<T>>)->Poll<io::Result<T>>{
        if self.failed||self.shutdown.is_cancelled(){return Poll::Ready(Err(io::Error::new(io::ErrorKind::PermissionDenied,"Host connection ended")));}
        let gate=self.authority.gate();
        match gate.with_current(||Ok(effect(&mut self.inner))){
            Ok(poll)=>{if matches!(&poll,Poll::Ready(Err(_))){self.failed=true;}poll}
            Err(_)=>{self.failed=true;Poll::Ready(Err(io::Error::new(io::ErrorKind::PermissionDenied,"Host authority retired")))}
        }
    }
}
impl AsyncRead for GuardedIo{
    fn poll_read(self:Pin<&mut Self>,cx:&mut Context<'_>,buffer:&mut ReadBuf<'_>)->Poll<io::Result<()>>{self.get_mut().effect(|io|Pin::new(io).poll_read(cx,buffer))}
}
impl AsyncWrite for GuardedIo{
    fn poll_write(self:Pin<&mut Self>,cx:&mut Context<'_>,bytes:&[u8])->Poll<io::Result<usize>>{self.get_mut().effect(|io|Pin::new(io).poll_write(cx,bytes))}
    fn poll_write_vectored(self:Pin<&mut Self>,cx:&mut Context<'_>,bytes:&[io::IoSlice<'_>])->Poll<io::Result<usize>>{self.get_mut().effect(|io|Pin::new(io).poll_write_vectored(cx,bytes))}
    fn is_write_vectored(&self)->bool{self.inner.is_write_vectored()}
    fn poll_flush(self:Pin<&mut Self>,cx:&mut Context<'_>)->Poll<io::Result<()>>{self.get_mut().effect(|io|Pin::new(io).poll_flush(cx))}
    fn poll_shutdown(self:Pin<&mut Self>,cx:&mut Context<'_>)->Poll<io::Result<()>>{self.get_mut().effect(|io|Pin::new(io).poll_shutdown(cx))}
}
