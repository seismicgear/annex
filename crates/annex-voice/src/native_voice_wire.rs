//! Bounded browser DTOs over the maintained native peer's actual state.
use super::native_voice::{refused,VoiceResult};
use protected_rtc::{peer_connection::{sdp::RTCSessionDescription,configuration::{RTCConfiguration,RTCConfigurationBuilder,RTCIceServer,RTCBundlePolicy,RTCIceTransportPolicy,RTCRtcpMuxPolicy}},
    rtp_transceiver::rtp_sender::{RTCRtpCodec,RTCRtpCodecParameters,RTCRtpParameters,RTCRtpSendParameters},
    statistics::report::{RTCStatsReport,RTCStatsReportEntry}};
use serde::Deserialize;
use serde_json::{Value,json};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(tag="type",deny_unknown_fields)]
pub(super) enum Operation {
    #[serde(rename="create-offer")] CreateOffer{options:Value},
    #[serde(rename="create-answer")] CreateAnswer{options:Value},
    #[serde(rename="set-local-description")] SetLocalDescription{description:Value},
    #[serde(rename="set-remote-description")] SetRemoteDescription{description:Value},
    #[serde(rename="candidate")] Candidate{candidate:Value},
    #[serde(rename="codecs")] Codecs{codecs:Vec<Value>},
    #[serde(rename="direction")] Direction{direction:String},
    #[serde(rename="input")] Input{input:Option<Input>},
    #[serde(rename="parameters")] Parameters{parameters:Value},
    #[serde(rename="dtmf")] Dtmf{tones:String,duration:u64,#[serde(rename="interToneGap")]inter_tone_gap:u64},
    #[serde(rename="stats")] Stats,
    #[serde(rename="capture")] Capture{#[serde(rename="samplesBase64")]samples_base64:String,
        #[serde(rename="timestampUs")]timestamp_us:u64,revision:u64},
    #[serde(rename="restart-ice")] RestartIce,
    #[serde(rename="close")] Close,
}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(super) struct Input{pub trackId:String,pub streamIds:Vec<String>}
pub(super) fn bounded(value:&Value,max:usize)->VoiceResult<()>{
    if serde_json::to_vec(value).map_err(|_|refused())?.len()>max{return Err(refused());}Ok(())
}
pub(super) fn exact_keys(value:&Value,names:&[&str])->VoiceResult<()>{
    let map=value.as_object().ok_or_else(refused)?;
    if map.keys().any(|name|!names.contains(&name.as_str())){return Err(refused());}Ok(())
}
pub(super) fn description(value:&Value)->VoiceResult<RTCSessionDescription>{
    bounded(value,132*1024)?;exact_keys(value,&["type","sdp"])?;
    let text=value["sdp"].as_str().ok_or_else(refused)?;
    if text.len()>128*1024||(!text.is_empty()&&(!text.starts_with("v=0\r\n")||text.contains('\0'))){return Err(refused());}
    match value["type"].as_str(){
        Some("offer")=>RTCSessionDescription::offer(text.into()),
        Some("answer")=>RTCSessionDescription::answer(text.into()),
        Some("pranswer")=>RTCSessionDescription::pranswer(text.into()),
        Some("rollback") if text.is_empty()=>RTCSessionDescription::rollback(None),
        _=>return Err(refused()),
    }.map_err(|_|refused())
}
/// Codec preference munging cannot replace the observed provider's addresses,
/// ICE credentials, fingerprints, SFrame declaration, media identity or role.
pub(super) fn same_signaling_facts(observed:&str,selected:&str)->VoiceResult<()>{
    fn facts(s:&str)->VoiceResult<(Vec<String>,BTreeSet<String>,BTreeSet<u8>)>{
        if s.len()>128*1024||!s.starts_with("v=0\r\n")||s.contains('\0'){return Err(refused());}
        let mut fixed=Vec::new();let mut mappings=BTreeSet::new();let mut payloads=BTreeSet::new();let mut sections=0usize;
        for line in s.split("\r\n"){
            if line.is_empty(){continue;}
            if line.len()>8192||line.contains('\n')||line.contains('\r'){return Err(refused());}
            if let Some(value)=line.strip_prefix("m="){
                sections+=1;let p:Vec<_>=value.split_ascii_whitespace().collect();
                if p.len()<4||p[0]!="audio"||sections>1{return Err(refused());}
                fixed.push(format!("m={} {} {}",p[0],p[1],p[2]));
                for n in &p[3..]{let pt=n.parse::<u8>().map_err(|_|refused())?;
                    if pt>127||!payloads.insert(pt){return Err(refused());}}
            }else if line.starts_with("a=rtpmap:"){mappings.insert(line.to_owned());}
            else if line.starts_with("a=fmtp:")||line.starts_with("a=rtcp-fb:"){
                if line.len()>2048{return Err(refused());}
            }else{fixed.push(line.to_owned());}
        }
        if sections!=1||payloads.is_empty(){return Err(refused());}
        for mapping in &mappings{
            let pt=mapping.strip_prefix("a=rtpmap:").and_then(|v|v.split_ascii_whitespace().next())
                .and_then(|v|v.parse::<u8>().ok()).ok_or_else(refused)?;
            if !payloads.contains(&pt){return Err(refused());}
        }
        Ok((fixed,mappings,payloads))
    }
    let(a,codecs,payloads)=facts(observed)?;let(b,selected_codecs,selected_payloads)=facts(selected)?;
    if a!=b||!selected_payloads.is_subset(&payloads)||!selected_codecs.is_subset(&codecs)
        ||selected_payloads.iter().any(|pt|*pt!=0&&!selected_codecs.iter().any(|line|line.starts_with(&format!("a=rtpmap:{pt} ")))){
        return Err(refused());
    }Ok(())
}
pub(super) fn codec(mime:&str)->VoiceResult<RTCRtpCodecParameters>{
    let (clock,channels,fmtp,pt)=match mime{
        "audio/opus"=>(48000,2,"minptime=10;useinbandfec=1",111),
        "audio/pcmu"=>(8000,1,"",0),
        "audio/telephone-event"=>(8000,1,"0-15",101),
        _=>return Err(refused()),
    };
    Ok(RTCRtpCodecParameters{rtp_codec:RTCRtpCodec{mime_type:mime.into(),clock_rate:clock,channels,
        sdp_fmtp_line:fmtp.into(),rtcp_feedback:vec![]},payload_type:pt})
}
fn codec_json(c:&RTCRtpCodecParameters)->Value{json!({"mimeType":c.rtp_codec.mime_type,
    "clockRate":c.rtp_codec.clock_rate,"channels":c.rtp_codec.channels,
    "sdpFmtpLine":c.rtp_codec.sdp_fmtp_line,"payloadType":c.payload_type})}
pub(super) fn parameters(p:&RTCRtpParameters)->Value{json!({
    "codecs":p.codecs.iter().map(codec_json).collect::<Vec<_>>(),
    "headerExtensions":p.header_extensions.iter().map(|h|json!({"id":h.id,"uri":h.uri,"encrypted":h.encrypted})).collect::<Vec<_>>(),
    "rtcp":{"cname":p.rtcp.cname,"reducedSize":p.rtcp.reduced_size}
})}
pub(super) fn sender_parameters(p:&RTCRtpSendParameters)->Value{
    let mut value=parameters(&p.rtp_parameters);
    value["transactionId"]=json!(p.transaction_id);
    value["encodings"]=json!(p.encodings.iter().map(|e|{
        let mut v=json!({"active":e.active});
        if !e.rtp_coding_parameters.rid.is_empty(){v["rid"]=json!(e.rtp_coding_parameters.rid);}
        if let Some(ssrc)=e.rtp_coding_parameters.ssrc{v["ssrc"]=json!(ssrc);}
        if e.max_bitrate!=0{v["maxBitrate"]=json!(e.max_bitrate);}
        if let Some(f)=e.max_framerate{v["maxFramerate"]=json!(f);}
        if let Some(f)=e.scale_resolution_down_by{v["scaleResolutionDownBy"]=json!(f);}
        v
    }).collect::<Vec<_>>());value
}
pub(super) fn update_sender(value:&Value,current:&mut RTCRtpSendParameters)->VoiceResult<()>{
    bounded(value,32*1024)?;let mut proposed=value.clone();let old=sender_parameters(current);
    let encodings=proposed["encodings"].as_array().ok_or_else(refused)?.clone();
    let original=old["encodings"].as_array().ok_or_else(refused)?;
    if encodings.len()!=current.encodings.len()||encodings.len()>2{return Err(refused());}
    for (i,encoding) in encodings.iter().enumerate(){
        let mut fixed=encoding.clone();fixed["active"]=original[i]["active"].clone();
        if let Some(map)=fixed.as_object_mut(){map.remove("maxBitrate");}
        let mut previous=original[i].clone();previous.as_object_mut().ok_or_else(refused)?.remove("maxBitrate");
        if fixed!=previous{return Err(refused());}
        let active=encoding["active"].as_bool().ok_or_else(refused)?;
        let bitrate=encoding.get("maxBitrate").map(|v|v.as_u64().ok_or_else(refused)).transpose()?;
        if bitrate.is_some_and(|v|!(6000..=128000).contains(&v)){return Err(refused());}
        current.encodings[i].active=active;
        if let Some(bitrate)=bitrate{current.encodings[i].max_bitrate=bitrate as u32;}
    }
    proposed["encodings"]=old["encodings"].clone();
    if proposed!=old{return Err(refused());}Ok(())
}
pub(super) fn stats(report:&RTCStatsReport)->VoiceResult<Vec<Value>>{
    if report.len()>1024{return Err(refused());}
    let mut out=Vec::with_capacity(report.len());
    for value in report.iter(){
        let value=match value{
            RTCStatsReportEntry::PeerConnection(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::Transport(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::IceCandidatePair(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::LocalCandidate(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::RemoteCandidate(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::Certificate(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::Codec(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::DataChannel(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::InboundRtp(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::OutboundRtp(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::RemoteInboundRtp(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::RemoteOutboundRtp(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::AudioSource(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::VideoSource(v)=>serde_json::to_value(v),
            RTCStatsReportEntry::AudioPlayout(v)=>serde_json::to_value(v),
        }.map_err(|_|refused())?;
        out.push(value);
    }
    out.sort_by(|a,b|a["id"].as_str().cmp(&b["id"].as_str()));
    bounded(&json!(out),1024*1024)?;Ok(out)
}
pub(super) fn configuration(owner:&Value,requested:&Value)->VoiceResult<RTCConfiguration>{
    bounded(owner,32*1024)?;bounded(requested,32*1024)?;
    exact_keys(owner,&["iceServers","iceTransportPolicy","bundlePolicy","rtcpMuxPolicy","iceCandidatePoolSize"])?;
    exact_keys(requested,&["iceServers","iceTransportPolicy","bundlePolicy","rtcpMuxPolicy","iceCandidatePoolSize","sdpSemantics"])?;
    for(name,value)in requested.as_object().ok_or_else(refused)?{
        if name=="sdpSemantics"{if value!="unified-plan"{return Err(refused());}}
        else if owner.get(name)!=Some(value){return Err(refused());}
    }
    let servers:Vec<RTCIceServer>=serde_json::from_value(owner["iceServers"].clone()).map_err(|_|refused())?;
    if servers.len()>16||servers.iter().any(|s|s.urls.len()>8||s.username.len()>4096||s.credential.len()>4096
        ||s.urls.iter().any(|url|url.len()>2048)){return Err(refused());}
    // Credential-bearing relay allocation is native hybrid TURNS only.
    for server in &servers{
        for url in &server.urls{
            if url.starts_with("turn:")||!url.starts_with("stun:")&&!url.starts_with("turns:"){return Err(refused());}
            if url.starts_with("turns:")&&!url.ends_with("?transport=tcp"){return Err(refused());}
            if url.starts_with("stun:")&&(!server.username.is_empty()||!server.credential.is_empty()){return Err(refused());}
        }
    }
    let policy=match owner["iceTransportPolicy"].as_str(){Some("all")=>RTCIceTransportPolicy::All,
        Some("relay")=>RTCIceTransportPolicy::Relay,_=>return Err(refused())};
    let bundle=match owner["bundlePolicy"].as_str(){Some("max-bundle")=>RTCBundlePolicy::MaxBundle,
        Some("balanced")=>RTCBundlePolicy::Balanced,_=>return Err(refused())};
    if owner["rtcpMuxPolicy"]!="require"{return Err(refused());}
    let pool=owner["iceCandidatePoolSize"].as_u64().filter(|v|*v<=4).ok_or_else(refused)?;
    Ok(RTCConfigurationBuilder::new().with_ice_servers(servers).with_ice_transport_policy(policy)
        .with_bundle_policy(bundle).with_rtcp_mux_policy(RTCRtcpMuxPolicy::Require)
        .with_ice_candidate_pool_size(pool as u8).build())
}
pub(super) fn ice_from_sdp(sdp:&str)->Vec<Value>{
    sdp.split("\r\n").filter_map(|line|line.strip_prefix("a=candidate:"))
        .take(128).map(|line|json!({"candidate":format!("candidate:{line}"),"sdpMid":null,
            "sdpMLineIndex":0,"usernameFragment":null})).collect()
}
pub(super) fn selected_pair(records:&[Value],local:&[Value],remote:&[Value])->Value{
    let Some(transport)=records.iter().find(|v|v["type"]=="transport")else{return Value::Null};
    let Some(pair)=records.iter().find(|v|v["id"]==transport["selectedCandidatePairId"])else{return Value::Null};
    fn find(records:&[Value],id:&Value,candidates:&[Value])->Option<Value>{
        let stats=records.iter().find(|v|&v["id"]==id)?;
        candidates.iter().find(|candidate|{
            let p:Vec<_>=candidate["candidate"].as_str().unwrap_or("").split_ascii_whitespace().collect();
            p.len()>=8&&p[0].strip_prefix("candidate:")==stats["foundation"].as_str()
                &&Some(p[4])==stats["address"].as_str()
                &&p[5].parse::<u64>().ok()==stats["port"].as_u64()
                &&p[2].eq_ignore_ascii_case(stats["protocol"].as_str().unwrap_or(""))
        }).cloned()
    }
    match(find(records,&pair["localCandidateId"],local),find(records,&pair["remoteCandidateId"],remote)){
        (Some(local),Some(remote))=>json!({"local":local,"remote":remote}),_=>Value::Null,
    }
}
