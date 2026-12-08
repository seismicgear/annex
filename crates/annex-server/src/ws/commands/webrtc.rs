//! Authenticated signaling for the existing ICE carrier and current inner
//! hybrid DTLS, bilateral native possession and protected media session.
use crate::services::ChannelService;
use crate::ws::context::CommandContext;
use crate::ws::dispatch::{check_ws_membership,MembershipResult};
use crate::ws::error::send_ws_error;
use crate::ws::protocol::OutgoingMessage;

async fn enter(ctx:&CommandContext<'_>,channel:&str,token:Option<&str>)->bool {
    if !matches!(check_ws_membership(ctx.state.pool.clone(),ctx.state.server_id,channel,ctx.pseudonym).await,MembershipResult::Allowed){
        send_ws_error(ctx.tx,format!("Not a member of channel {channel}"));return false;
    }
    if let Err(error)=ChannelService::new(ctx.state.clone()).ensure_voice_allowed(ctx.identity,channel).await{
        send_ws_error(ctx.tx,error.to_string());return false;
    }
    // An existing, still-current peer may renew its five-minute leaf without
    // obtaining a second entry token. Every renewal rechecks current membership.
    if !ctx.state.voice_service.has_peer(channel,ctx.pseudonym){
        let Some(token)=token.map(str::trim).filter(|v|!v.is_empty())else{
            send_ws_error(ctx.tx,"A voice join grant is required: join the channel before preparing media".into());return false;
        };
        if annex_voice::verify_join_token(token,&ctx.state.voice_token_secret,Some(channel),Some(ctx.pseudonym)).is_err(){
            send_ws_error(ctx.tx,"Your voice join grant is invalid or expired. Rejoin the call.".into());return false;
        }
    }
    true
}
async fn refresh(ctx:&CommandContext<'_>,channel:&str)->bool{
    if let Err(error)=crate::services::channel_replication::refresh_for_request(ctx.state.clone(),ctx.identity,channel,None).await{
        send_ws_error(ctx.tx,error.to_string());return false;
    }true
}
pub(crate) async fn handle_prepare(ctx:&CommandContext<'_>,channel_id:String,voice_token:Option<String>,certificate:crate::device_certificates::DeviceCertificate){
    if !refresh(ctx,&channel_id).await{return;}
    let _lifecycle=ctx.state.connection_manager.lock_lifecycle(ctx.pseudonym).await;
    if !enter(ctx,&channel_id,voice_token.as_deref()).await{return;}
    let state=ctx.state.clone();let identity=ctx.identity.clone();let channel=channel_id.clone();
    let result=tokio::task::spawn_blocking(move||crate::native_media::prepare_voice(state,identity,channel,certificate)).await;
    match result{
        Ok(Ok(context))=>{
            let out=OutgoingMessage::WebRtcNativeContext{channel_id,context};
            if let Ok(json)=serde_json::to_string(&out){let _=ctx.tx.send(json).await;}
        }
        _=>send_ws_error(ctx.tx,"Native media preparation requires a current independently admitted device and channel".into()),
    }
}
pub(crate) async fn handle_offer(ctx:&CommandContext<'_>,channel_id:String,voice_token:Option<String>,native_offer:Option<crate::native_media::NativeMediaOffer>){
    let Some(native_offer)=native_offer else{send_ws_error(ctx.tx,"A current native media preparation and dedicated leaf possession are required".into());return;};
    if !refresh(ctx,&channel_id).await{return;}
    let _lifecycle=ctx.state.connection_manager.lock_lifecycle(ctx.pseudonym).await;
    if !enter(ctx,&channel_id,voice_token.as_deref()).await{return;}
    let state=ctx.state.clone();let identity=ctx.identity.clone();let channel=channel_id.clone();
    let admitted=match tokio::task::spawn_blocking(move||crate::native_media::admit_voice(state,&identity,&channel,native_offer)).await{
        Ok(Ok(value))=>value,_=>{send_ws_error(ctx.tx,"Native media possession or its current preparation was refused".into());return;}
    };
    let negotiated=ctx.state.voice_service.initiate_connection_admitted(&channel_id,ctx.pseudonym,admitted.admission.clone(),None).await;
    match negotiated{
        Ok(offer)=>{
            if admitted.admission.current().is_err(){
                let _=ctx.state.voice_service.remove_participant(&channel_id,ctx.pseudonym).await;
                send_ws_error(ctx.tx,"Native media authority changed during signaling".into());return;
            }
            if let Err(error)=ChannelService::new(ctx.state.clone()).ensure_room_transcription(&channel_id).await{
                tracing::warn!(channel_id=%channel_id,error=%error,"could not start room captions");
            }
            let out=OutgoingMessage::WebRtcOffer{channel_id:channel_id.clone(),sdp:offer.sdp,native_media_answer:Some(admitted.answer)};
            if let Ok(json)=serde_json::to_string(&out){let _=ctx.tx.send(json).await;}
            for event in ctx.state.voice_service.media_states(&channel_id){
                if let Ok(json)=serde_json::to_string(&OutgoingMessage::WebRtcMediaState{event}){let _=ctx.tx.send(json).await;}
            }
        }
        Err(error)=>send_ws_error(ctx.tx,format!("Native media carrier setup failed: {error}")),
    }
}

/// The client's answer to an offer the SERVER initiated.
///
/// The server offers when a peer's track set changes — somebody joined or left
/// the call — because adding a track to an established connection needs a
/// fresh offer/answer. Membership is re-checked here for the same reason it is
/// on the initial offer: the answer mutates a live peer connection, and a
/// member can be removed from a channel while a call is in progress.
pub(crate) async fn handle_answer(ctx: &CommandContext<'_>, channel_id: String, sdp: String) {
    // A non-member is dropped silently: an answer responds to something the
    // server asked for, so a refusal is not something the user did and not
    // something they can act on. The offer simply goes unanswered and the peer
    // keeps the track set it had.
    if !matches!(
        check_ws_membership(
            ctx.state.pool.clone(),
            ctx.state.server_id,
            &channel_id,
            ctx.pseudonym,
        )
        .await,
        MembershipResult::Allowed
    ) {
        return;
    }

    if let Err(e) = ctx
        .state
        .voice_service
        .handle_renegotiation_answer(&channel_id, ctx.pseudonym, &sdp)
        .await
    {
        tracing::debug!(
            pseudonym = %ctx.pseudonym,
            error = %e,
            "renegotiation answer rejected",
        );
    }
}

pub(crate) async fn handle_media_state(
    ctx: &CommandContext<'_>,
    channel_id: String,
    generation: u64,
    state: annex_voice::media_state::MediaState,
) {
    let _lifecycle = ctx
        .state
        .connection_manager
        .lock_lifecycle(ctx.pseudonym)
        .await;
    if !matches!(
        check_ws_membership(
            ctx.state.pool.clone(),
            ctx.state.server_id,
            &channel_id,
            ctx.pseudonym
        )
        .await,
        MembershipResult::Allowed
    ) {
        send_ws_error(ctx.tx, format!("Not a member of channel {channel_id}"));
        return;
    }
    if let Err(error) = ChannelService::new(ctx.state.clone())
        .ensure_voice_allowed(ctx.identity, &channel_id)
        .await
    {
        send_ws_error(ctx.tx, error.to_string());
        return;
    }
    if !ctx
        .state
        .voice_service
        .update_media_state(&channel_id, ctx.pseudonym, generation, state)
    {
        send_ws_error(
            ctx.tx,
            "This voice connection is no longer active. Rejoin the call.".to_owned(),
        );
    }
}

pub(crate) async fn handle_ice(
    ctx: &CommandContext<'_>,
    channel_id: String,
    candidate: String,
    sdp_mid: Option<String>,
    sdp_m_line_index: Option<u16>,
    username_fragment: Option<String>,
) {
    let candidate = annex_voice::RTCIceCandidateInit {
        candidate,
        sdp_mid,
        sdp_mline_index: sdp_m_line_index,
        username_fragment,
    };

    if let Err(e) = ctx
        .state
        .voice_service
        .add_ice_candidate(&channel_id, ctx.pseudonym, candidate)
        .await
    {
        send_ws_error(ctx.tx, format!("Failed to add ICE candidate: {e}"));
    }
}
