pub(crate) mod datachannel;
pub(crate) mod demuxer;
pub(crate) mod dtls;
pub(crate) mod endpoint;
pub(crate) mod ice;
pub(crate) mod interceptor;
pub(crate) mod peer_auth;
pub(crate) mod sctp;
pub(crate) mod srtp;

use crate::peer_connection::RTCPeerConnection;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::event::{RTCEvent, RTCEventInternal};
use crate::peer_connection::handler::datachannel::{DataChannelHandler, DataChannelHandlerContext};
use crate::peer_connection::handler::demuxer::{DemuxerHandler, DemuxerHandlerContext};
use crate::peer_connection::handler::dtls::{DtlsHandler, DtlsHandlerContext};
use crate::peer_connection::handler::endpoint::{EndpointHandler, EndpointHandlerContext};
use crate::peer_connection::handler::ice::{IceHandler, IceHandlerContext};
use crate::peer_connection::handler::interceptor::{InterceptorHandler, InterceptorHandlerContext};
use crate::peer_connection::handler::sctp::{SctpHandler, SctpHandlerContext};
use crate::peer_connection::handler::srtp::{SrtpHandler, SrtpHandlerContext};
use crate::peer_connection::message::{
    RTCMessage,
    internal::{
        ApplicationMessage, DTLSMessage, DataChannelEvent, RTCMessageInternal, RTPMessage,
        TaggedRTCMessageInternal,
    },
};
use crate::peer_connection::state::peer_connection_state::RTCPeerConnectionState;
use crate::peer_connection::state::signaling_state::RTCSignalingState;
use crate::statistics::accumulator::RTCStatsAccumulator;
use ::interceptor::Interceptor;
use ::interceptor::Packet;
use log::warn;
use shared::TaggedBytesMut;
use shared::error::{Error, flatten_errs};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub(crate) const DEFAULT_TIMEOUT_DURATION: Duration = Duration::from_secs(86400); // 1 day duration

/// Forward handler list - invokes callback with handler list
macro_rules! forward_handlers {
    ($callback:ident!($($args:tt)*)) => {
        $callback!(
            $($args)*,
            [
                get_demuxer_handler,
                get_ice_handler,
                get_dtls_handler,
                get_sctp_handler,
                get_datachannel_handler,
                get_srtp_handler,
                get_interceptor_handler,
                get_endpoint_handler
            ]
        )
    };
}

/// Reverse handler list - invokes callback with handler list
macro_rules! reverse_handlers {
    ($callback:ident!($($args:tt)*)) => {
        $callback!(
            $($args)*,
            [
                get_endpoint_handler,
                get_interceptor_handler,
                get_srtp_handler,
                get_datachannel_handler,
                get_sctp_handler,
                get_dtls_handler,
                get_ice_handler,
                get_demuxer_handler
            ]
        )
    };
}

/// Helper macro that processes a list of handlers with code blocks
macro_rules! process_handler_list {
    (call_macro: process_handler!($self:expr, $handler:ident, $code:block), [$($getter:ident),+]) => {{
        $(
            {
                let mut $handler = $self.$getter();
                $code
            }
        )+
    }};
}

/// Unified macro to iterate over handlers with code blocks
macro_rules! for_each_handler {
    // Forward order: execute code block for each handler
    (forward: $macro:ident!($($args:tt)*)) => {
        forward_handlers!(process_handler_list!(call_macro: $macro!($($args)*)))
    };

    // Reverse order: execute code block for each handler
    (reverse: $macro:ident!($($args:tt)*)) => {
        reverse_handlers!(process_handler_list!(call_macro: $macro!($($args)*)))
    };
}

#[derive(Default)]
pub(crate) struct PipelineContext {
    // Handler contexts
    pub(crate) demuxer_handler_context: DemuxerHandlerContext,
    pub(crate) ice_handler_context: IceHandlerContext,
    pub(crate) dtls_handler_context: DtlsHandlerContext,
    pub(crate) sctp_handler_context: SctpHandlerContext,
    pub(crate) datachannel_handler_context: DataChannelHandlerContext,
    pub(crate) srtp_handler_context: SrtpHandlerContext,
    pub(crate) interceptor_handler_context: InterceptorHandlerContext,
    pub(crate) endpoint_handler_context: EndpointHandlerContext,

    // Pipeline
    pub(crate) read_outs: VecDeque<RTCMessage>,
    pub(crate) write_outs: VecDeque<TaggedBytesMut>,
    pub(crate) event_outs: VecDeque<RTCPeerConnectionEvent>,

    // Statistics accumulator
    pub(crate) stats: RTCStatsAccumulator,
}

impl<I> RTCPeerConnection<I>
where
    I: Interceptor,
{
    pub fn data_channel_plaintext_limit(&self) -> usize { self.sctp_transport().plaintext_limit() }

    /// Retire the current peer epoch while retaining ICE and media objects.
    pub fn suspend_dtls_for_rekey(&mut self) -> shared::error::Result<()> {
        if self.terminal_stopped { return Err(Error::ErrConnectionClosed); }
        self.retire_peer_epoch()
    }

    pub fn restart_dtls_with_peer_authenticator(&mut self,
        authenticator: std::sync::Arc<dyn crate::peer_connection::security::DtlsPeerAuthenticator>) -> shared::error::Result<()> {
        if self.terminal_stopped || !self.security_suspended || !self.security_retirement_complete {
            return Err(Error::Other("native peer epoch has not been retired".to_owned()));
        }
        self.pipeline_context.dtls_handler_context.restart(authenticator, Instant::now())?;
        self.security_suspended = false;
        self.security_retirement_complete = false;
        self.used_data_channel_ids.clear();
        self.update_connection_state(false);
        Ok(())
    }

    fn retire_peer_epoch(&mut self) -> shared::error::Result<()> {
        if self.security_suspended && self.security_retirement_complete { return Ok(()); }
        self.security_suspended = true;
        self.security_retirement_complete = false;
        self.pipeline_context.dtls_handler_context.suspend();
        let sctp_result = self.pipeline_context.sctp_handler_context.sctp_transport.suspend_for_rekey();
        self.pipeline_context.sctp_handler_context.read_outs.clear();
        self.pipeline_context.sctp_handler_context.write_outs.clear();
        self.pipeline_context.sctp_handler_context.event_outs.clear();
        self.pipeline_context.srtp_handler_context = SrtpHandlerContext::default();
        self.pipeline_context.datachannel_handler_context = DataChannelHandlerContext::default();
        self.pipeline_context.interceptor_handler_context = InterceptorHandlerContext::default();
        self.pipeline_context.endpoint_handler_context = EndpointHandlerContext::default();
        self.pipeline_context.demuxer_handler_context = DemuxerHandlerContext::default();
        self.pipeline_context.ice_handler_context.read_outs.clear();
        self.pipeline_context.ice_handler_context.write_outs.clear();
        self.pipeline_context.read_outs.clear();
        self.pipeline_context.write_outs.clear();
        self.pipeline_context.event_outs.retain(|event| !matches!(event,
            RTCPeerConnectionEvent::OnTrack(_) | RTCPeerConnectionEvent::OnConnectionStateChangeEvent(_) |
            RTCPeerConnectionEvent::OnDataChannel(crate::peer_connection::event::RTCDataChannelEvent::OnOpen(_) |
                crate::peer_connection::event::RTCDataChannelEvent::OnBufferedAmountLow(_) |
                crate::peer_connection::event::RTCDataChannelEvent::OnBufferedAmountHigh(_))));
        for (id, _) in self.data_channels.drain() {
            if self.pending_data_channel_closes.insert(id) {
                self.pipeline_context.event_outs.push_back(RTCPeerConnectionEvent::OnDataChannel(
                    crate::peer_connection::event::RTCDataChannelEvent::OnClosing(id)));
                self.pipeline_context.event_outs.push_back(RTCPeerConnectionEvent::OnDataChannel(
                    crate::peer_connection::event::RTCDataChannelEvent::OnClose(id)));
            }
        }
        let interceptor_result = self.interceptor.retire_epoch();
        self.update_connection_state(false);
        sctp_result?;
        interceptor_result?;
        self.security_retirement_complete = true;
        Ok(())
    }

    fn enforce_peer_epoch(&mut self) -> shared::error::Result<()> {
        if self.terminal_stopped { return Err(Error::ErrConnectionClosed); }
        let gate = self.pipeline_context.dtls_handler_context.security.clone();
        if gate.admitted() { let _ = gate.check(); }
        let remote_drained = self.pipeline_context.dtls_handler_context.remote_closed
            && self.pipeline_context.read_outs.is_empty();
        if (remote_drained || gate.suspended() || self.pipeline_context.dtls_handler_context.needs_retirement) && !self.security_suspended {
            self.retire_peer_epoch()?;
            if remote_drained {
                self.pipeline_context.dtls_handler_context.dtls_transport.state_change(
                    crate::peer_connection::transport::dtls::state::RTCDtlsTransportState::Closed);
                self.update_connection_state(false);
            }
        }
        if self.security_suspended { return Err(crate::peer_connection::security::denied()); }
        Ok(())
    }
    /*
     Pipeline Flow (Read Path):
     Raw Bytes -> Demuxer -> ICE -> DTLS -> SCTP -> DataChannel -> SRTP -> Interceptor -> Endpoint -> Application

     Pipeline Flow (Write Path):
     Application -> Endpoint -> Interceptor -> SRTP -> DataChannel -> SCTP -> DTLS -> ICE -> Demuxer -> Raw Bytes
    */

    pub(crate) fn get_demuxer_handler(&mut self) -> DemuxerHandler<'_> {
        DemuxerHandler::new(
            &mut self.pipeline_context.demuxer_handler_context,
            &mut self.pipeline_context.stats,
        )
    }

    pub(crate) fn get_ice_handler(&mut self) -> IceHandler<'_> {
        IceHandler::new(
            &mut self.pipeline_context.ice_handler_context,
            &mut self.pipeline_context.stats,
        )
    }

    pub(crate) fn get_dtls_handler(&mut self) -> DtlsHandler<'_> {
        DtlsHandler::new(
            &mut self.pipeline_context.dtls_handler_context,
            &mut self.pipeline_context.stats,
        )
    }

    pub(crate) fn get_sctp_handler(&mut self) -> SctpHandler<'_> {
        SctpHandler::new(&mut self.pipeline_context.sctp_handler_context,
            self.pipeline_context.dtls_handler_context.security.clone())
    }

    pub(crate) fn get_datachannel_handler(&mut self) -> DataChannelHandler<'_> {
        DataChannelHandler::new(
            &mut self.pipeline_context.datachannel_handler_context,
            &mut self.data_channels,
            &mut self.pipeline_context.stats,
        )
    }

    pub(crate) fn get_srtp_handler(&mut self) -> SrtpHandler<'_> {
        SrtpHandler::new(&mut self.pipeline_context.srtp_handler_context,
            self.pipeline_context.dtls_handler_context.security.clone())
    }

    pub(crate) fn get_interceptor_handler(&mut self) -> InterceptorHandler<'_, I> {
        InterceptorHandler::new(
            &mut self.pipeline_context.interceptor_handler_context,
            &mut self.interceptor,
            &mut self.pipeline_context.stats,
        )
    }

    pub(crate) fn get_endpoint_handler(&mut self) -> EndpointHandler<'_, I> {
        EndpointHandler::new(
            &mut self.pipeline_context.endpoint_handler_context,
            &mut self.rtp_transceivers,
            &self.media_engine,
            &mut self.interceptor,
            &mut self.pipeline_context.stats,
        )
    }
}

impl<I> sansio::Protocol<TaggedBytesMut, RTCMessage, RTCEvent> for RTCPeerConnection<I>
where
    I: Interceptor,
{
    type Rout = RTCMessage;
    type Wout = TaggedBytesMut;
    type Eout = RTCPeerConnectionEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedBytesMut) -> Result<(), Self::Error> {
        self.enforce_peer_epoch()?;
        if self.pipeline_context.dtls_handler_context.remote_closed { return Ok(()); }
        // Deliver old association close events before a fresh handshake can
        // admit a new channel using the same stream identifier.
        if !self.pending_data_channel_closes.is_empty() { return Ok(()); }
        let mut intermediate_routs = VecDeque::new();
        intermediate_routs.push_back(TaggedRTCMessageInternal {
            now: msg.now,
            transport: msg.transport,
            message: RTCMessageInternal::Raw(msg.message),
        });

        for_each_handler!(forward: process_handler!(self, handler, {
            while let Some(msg) = intermediate_routs.pop_front() {
                if let Err(err) = handler.handle_read(msg) {
                    warn!("{}.handle_read got error: {}", handler.name(), err);
                }
            }
            while let Some(msg) = handler.poll_read() {
                intermediate_routs.push_back(msg);
            }
        }));

        // Finally, put intermediate_routs into RTCPeerConnection's routs
        while let Some(msg) = intermediate_routs.pop_front() {
            let rtc_message = match msg.message {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(application_message)) => {
                    if let DataChannelEvent::Message(data_channel_message) =
                        application_message.data_channel_event
                    {
                        Some(RTCMessage::DataChannelMessage(
                            application_message.data_channel_id,
                            data_channel_message,
                        ))
                    } else {
                        None
                    }
                }
                RTCMessageInternal::Rtp(RTPMessage::TrackPacket(track_packet)) => {
                    match track_packet.packet {
                        Packet::Rtp(packet) => {
                            Some(RTCMessage::RtpPacket(track_packet.track_id, packet))
                        }
                        Packet::Rtcp(packet) => {
                            Some(RTCMessage::RtcpPacket(track_packet.track_id, packet))
                        }
                    }
                }
                _ => None,
            };

            if let Some(rtc_message) = rtc_message {
                self.pipeline_context.read_outs.push_back(rtc_message);
            }
        }

        self.enforce_peer_epoch()
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        if self.enforce_peer_epoch().is_err() || self.pipeline_context.dtls_handler_context.security.check().is_err() {
            self.pipeline_context.read_outs.clear(); return None;
        }
        self.pipeline_context.read_outs.pop_front()
    }

    fn handle_write(&mut self, msg: RTCMessage) -> Result<(), Self::Error> {
        self.enforce_peer_epoch()?;
        if self.pipeline_context.dtls_handler_context.remote_closed { return Err(Error::ErrConnectionClosed); }
        self.pipeline_context.dtls_handler_context.security.check()?;
        let rtc_message_internal = match msg {
            RTCMessage::DataChannelMessage(data_channel_id, data_channel_message) => {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(ApplicationMessage {
                    data_channel_id,
                    data_channel_event: DataChannelEvent::Message(data_channel_message),
                }))
            }
            RTCMessage::RtpPacket(_track_id, rtp_packet) => {
                RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(rtp_packet)))
            }
            RTCMessage::RtcpPacket(_track_id, rtcp_packet) => {
                RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtcp(rtcp_packet)))
            }
        };

        // Only endpoint can handle user write message
        let mut endpoint_handler = self.get_endpoint_handler();
        endpoint_handler.handle_write(TaggedRTCMessageInternal {
            now: Instant::now(),
            transport: Default::default(),
            message: rtc_message_internal,
        })
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        if self.enforce_peer_epoch().is_err() { return None; }
        if !self.pending_data_channel_closes.is_empty() { return None; }
        if self.pipeline_context.dtls_handler_context.remote_closed {
            self.pipeline_context.write_outs.clear(); return None;
        }
        let application_allowed = !self.pipeline_context.dtls_handler_context.remote_closed
            && self.pipeline_context.dtls_handler_context.security.check().is_ok();
        let mut intermediate_wouts = VecDeque::new();

        for_each_handler!(reverse: process_handler!(self, handler, {
            if application_allowed || matches!(handler.name(), "DtlsHandler" | "IceHandler" | "DemuxerHandler") {
            while let Some(msg) = intermediate_wouts.pop_front() {
                if let Err(err) = handler.handle_write(msg) {
                    warn!("{}.handle_write got error: {}", handler.name(), err);
                }
            }
            while let Some(msg) = handler.poll_write() {
                intermediate_wouts.push_back(msg);
            }
            }
        }));

        // Final poll write out to pipeline's write out
        while let Some(msg) = intermediate_wouts.pop_front() {
            if let RTCMessageInternal::Raw(message) = msg.message {
                self.pipeline_context.write_outs.push_back(TaggedBytesMut {
                    now: msg.now,
                    transport: msg.transport,
                    message,
                });
            }
        }

        if self.enforce_peer_epoch().is_err() { self.pipeline_context.write_outs.clear(); return None; }
        self.pipeline_context.write_outs.pop_front()
    }

    fn handle_event(&mut self, evt: RTCEvent) -> Result<(), Self::Error> {
        if self.terminal_stopped || self.pipeline_context.dtls_handler_context.remote_closed { return Err(Error::ErrConnectionClosed); }
        // Only endpoint can handle user event
        let mut endpoint_handler = self.get_endpoint_handler();
        endpoint_handler.handle_event(RTCEventInternal::RTCEvent(evt))
    }

    fn poll_event(&mut self) -> Option<Self::Eout> {
        let _ = self.enforce_peer_epoch();
        let mut intermediate_eouts = VecDeque::new();

        for_each_handler!(forward: process_handler!(self, handler, {
            while let Some(evt) = intermediate_eouts.pop_front() {
                if let Err(err) = handler.handle_event(evt) {
                    warn!("{}.handle_event got error: {}", handler.name(), err);
                }
            }
            while let Some(msg) = handler.poll_event() {
                intermediate_eouts.push_back(msg);
            }
        }));

        // Finally, put intermediate_eouts into RTCPeerConnection's eouts
        while let Some(evt_internal) = intermediate_eouts.pop_front() {
            match &evt_internal {
                RTCEventInternal::RTCPeerConnectionEvent(
                    RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(_),
                )
                | RTCEventInternal::DTLSHandshakeComplete(_, _) => {
                    self.update_connection_state(false);
                }
                _ => {}
            };

            if let RTCEventInternal::RTCPeerConnectionEvent(evt) = evt_internal {
                self.pipeline_context.event_outs.push_back(evt);
            }
        }

        let event = self.pipeline_context.event_outs.pop_front();
        if let Some(RTCPeerConnectionEvent::OnDataChannel(crate::peer_connection::event::RTCDataChannelEvent::OnClose(id))) = &event {
            if !self.pending_data_channel_closes.remove(id) { self.used_data_channel_ids.insert(*id); }
            self.data_channels.remove(id);
        }
        event
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), Self::Error> {
        self.enforce_peer_epoch()?;
        if self.pipeline_context.dtls_handler_context.remote_closed {
            return self.pipeline_context.dtls_handler_context.security.check();
        }
        let application_allowed = self.pipeline_context.dtls_handler_context.security.check().is_ok();
        for_each_handler!(forward: process_handler!(self, handler, {
            if application_allowed || matches!(handler.name(), "DtlsHandler" | "IceHandler" | "DemuxerHandler") {
            handler.handle_timeout(now)?;
            }
        }));
        self.enforce_peer_epoch()
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        if self.enforce_peer_epoch().is_err() { return None; }
        if self.pipeline_context.dtls_handler_context.remote_closed {
            return Some(Instant::now() + Duration::from_millis(250));
        }
        let application_allowed = self.pipeline_context.dtls_handler_context.security.check().is_ok();
        let mut eto: Option<Instant> = None;
        for_each_handler!(forward: process_handler!(self, handler, {
            if application_allowed || matches!(handler.name(), "DtlsHandler" | "IceHandler" | "DemuxerHandler") {
            if let Some(next) = handler.poll_timeout() {
                eto = Some(eto.map_or(next, |curr| std::cmp::min(curr, next)));
            }
            }
        }));
        eto
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #1)
        if self.terminal_stopped {
            return Ok(());
        }
        self.terminal_stopped = true;
        self.pipeline_context.dtls_handler_context.security.stop();
        let retirement_error = self.retire_peer_epoch().err();

        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #3)
        self.signaling_state = RTCSignalingState::Closed;

        // Try closing everything and collect the errors
        // Shutdown strategy:
        // 1. All Conn close by closing their underlying Conn.
        // 2. A Mux stops this chain. It won't close the underlying
        //    Conn if one of the endpoints is closed down. To
        //    continue the chain the Mux has to be closed.
        let mut close_errs: Vec<Error> = retirement_error.into_iter().collect();
        for_each_handler!(forward: process_handler!(self, handler, {
            if let Err(error) = handler.close() { close_errs.push(error); }
        }));

        /* TODO:
        if let Err(err) = self.interceptor.close().await {
            close_errs.push(Error::new(format!("interceptor: {err}")));
        }

        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #4)
        {
            let mut rtp_transceivers = self.internal.rtp_transceivers.lock().await;
            for t in &*rtp_transceivers {
                if let Err(err) = t.stop().await {
                    close_errs.push(Error::new(format!("rtp_transceivers: {err}")));
                }
            }
            rtp_transceivers.clear();
        }

        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #5)
        {
            let mut data_channels = self.internal.sctp_transport.data_channels.lock().await;
            for d in &*data_channels {
                if let Err(err) = d.close().await {
                    close_errs.push(Error::new(format!("data_channels: {err}")));
                }
            }
            data_channels.clear();
        }

        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #6)
        if let Err(err) = self.internal.sctp_transport.stop().await {
            close_errs.push(Error::new(format!("sctp_transport: {err}")));
        }

        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #7)
        if let Err(err) = self.internal.dtls_transport.stop().await {
            close_errs.push(Error::new(format!("dtls_transport: {err}")));
        }

        // https://www.w3.org/TR/webrtc/#dom-rtcpeerconnection-close (step #8, #9, #10)
        if let Err(err) = self.internal.ice_transport.stop().await {
            close_errs.push(Error::new(format!("ice_transport: {err}")));
        }
         */

        self.update_connection_state(true);

        flatten_errs(close_errs)
    }
}

