//! Main-window bridge to the native data-only carrier. TURN credentials stay
//! inside the compiled TLS path; IPC transports only protected inner records.
use annex_voice::{IceServer, native_carrier::{CarrierAuthority, CarrierEvent, CarrierPacket, NativeCarrier}, RTCIceCandidateInit};
use serde::Deserialize;
use std::{collections::HashMap, io, sync::{Arc, Mutex, RwLock}};
use tauri::{State, WebviewWindow};

fn refused()->String{"The protected native carrier could not continue.".into()}
fn trusted(window:&WebviewWindow)->Result<(),String>{
    if window.label()!="main"{return Err(refused());}
    let url=window.url().map_err(|_|refused())?;
    let packaged=(url.scheme()=="tauri"&&url.host_str()==Some("localhost"))
        ||(url.scheme()=="https"&&url.host_str()==Some("tauri.localhost"));
    let development=cfg!(debug_assertions)&&url.scheme()=="http"
        &&matches!(url.host_str(),Some("localhost"|"127.0.0.1"))&&url.port()==Some(5173);
    if !packaged&&!development{return Err(refused());}Ok(())
}
struct Owner(RwLock<bool>);
impl CarrierAuthority for Owner{
    fn with_current(&self,effect:&mut dyn FnMut())->io::Result<()>{
        let active=self.0.read().map_err(|_|io::Error::other("carrier owner unavailable"))?;
        if !*active{return Err(io::Error::new(io::ErrorKind::PermissionDenied,"carrier owner retired"));}
        effect();Ok(())
    }
}
struct Entry{window:String,owner:Arc<Owner>,carrier:Arc<NativeCarrier>}
impl Entry{fn stop(&self){if let Ok(mut active)=self.owner.0.write(){*active=false;}self.carrier.stop();}}
#[derive(Default)]
pub struct NativeCarrierState{entries:Mutex<HashMap<String,Arc<Entry>>>}
impl NativeCarrierState{
    fn get(&self,window:&WebviewWindow,id:&str)->Result<Arc<Entry>,String>{
        trusted(window)?;
        if id.len()!=32||!id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(refused());}
        let entry=self.entries.lock().map_err(|_|refused())?.get(id).filter(|v|v.window==window.label()).cloned().ok_or_else(refused)?;
        if !entry.carrier.current(){return Err(refused());}Ok(entry)
    }
    pub fn shutdown_window(&self,label:&str){
        let values=self.entries.lock().map(|mut entries|{
            let ids=entries.iter().filter(|(_,value)|value.window==label).map(|(id,_)|id.clone()).collect::<Vec<_>>();
            ids.into_iter().filter_map(|id|entries.remove(&id)).collect::<Vec<_>>()
        }).unwrap_or_default();
        for value in values{value.stop();}
    }
    pub fn shutdown(&self){
        let values=self.entries.lock().map(|mut v|v.drain().map(|(_,e)|e).collect::<Vec<_>>()).unwrap_or_default();
        for value in values{value.stop();}
    }
}
#[derive(Deserialize)]
#[serde(tag="type",rename_all="kebab-case",deny_unknown_fields)]
pub enum Action{
    Answer{sdp:String},Candidate{candidate:RTCIceCandidateInit},Read,
    Write{packet:CarrierPacket},Intent{kind:u8,revision:u64,enabled:bool},Close,
}
#[tauri::command]
pub async fn native_carrier_open(window:WebviewWindow,state:State<'_,NativeCarrierState>,servers:Vec<IceServer>)->Result<String,String>{
    trusted(&window)?;
    {let mut entries=state.entries.lock().map_err(|_|refused())?;entries.retain(|_,value|value.carrier.current());
     if entries.len()>=8{return Err(refused());}}
    let owner=Arc::new(Owner(RwLock::new(true)));
    let carrier=NativeCarrier::open(servers,owner.clone()).await.map_err(|_|refused())?;
    if trusted(&window).is_err(){carrier.stop();return Err(refused());}
    let entry=Arc::new(Entry{window:window.label().into(),owner,carrier});
    let mut entries=state.entries.lock().map_err(|_|refused())?;
    if entries.len()>=8{entry.stop();return Err(refused());}
    let id=uuid::Uuid::new_v4().simple().to_string();entries.insert(id.clone(),entry);Ok(id)
}
#[tauri::command]
pub async fn native_carrier_command(window:WebviewWindow,state:State<'_,NativeCarrierState>,id:String,action:Action)->Result<serde_json::Value,String>{
    trusted(&window)?;
    if matches!(action,Action::Close){
        let entry={let mut entries=state.entries.lock().map_err(|_|refused())?;
            if entries.get(&id).is_some_and(|v|v.window!=window.label()){return Err(refused());}entries.remove(&id)};
        if let Some(entry)=entry{entry.stop();}return Ok(serde_json::json!({"closed":true}));
    }
    let entry=state.get(&window,&id)?;
    let result=async{Ok::<_,annex_voice::VoiceError>(match action{
        Action::Answer{sdp}=>serde_json::json!({"sdp":entry.carrier.answer(sdp).await?}),
        Action::Candidate{candidate}=>{entry.carrier.candidate(candidate).await?;serde_json::json!({"accepted":true})},
        Action::Read=>{entry.carrier.heartbeat()?;serde_json::to_value::<Vec<CarrierEvent>>(entry.carrier.read().await?).map_err(|_|annex_voice::VoiceError::WebRtc("carrier response serialization failed".into()))?},
        Action::Write{packet}=>serde_json::json!({"sent":entry.carrier.write(packet).await?}),
        Action::Intent{kind,revision,enabled}=>{entry.carrier.intent(kind,revision,enabled)?;serde_json::json!({"accepted":true})},
        Action::Close=>unreachable!(),
    })}.await;
    match result{
        Ok(value) if entry.carrier.current()=>Ok(value),
        _=>{entry.stop();if let Ok(mut entries)=state.entries.lock(){entries.remove(&id);}Err(refused())},
    }
}
