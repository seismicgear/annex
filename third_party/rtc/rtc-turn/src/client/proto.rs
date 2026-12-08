use crate::client::relay::Relay;
use crate::client::{Client, Event};
use shared::TaggedBytesMut;
use shared::error::Error;
use std::net::SocketAddr;
use std::time::Instant;
use zeroize::Zeroize;

impl sansio::Protocol<TaggedBytesMut, TaggedBytesMut, ()> for Client {
    type Rout = ();
    type Wout = TaggedBytesMut;
    type Eout = Event;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedBytesMut) -> Result<(), Self::Error> {
        self.check_transport()?;
        if msg.transport.transport_protocol != self.transport_protocol ||
            self.tls_admission.as_ref().is_some_and(|admission| !admission.matches(msg.transport.local_addr, msg.transport.peer_addr)) {
            return Err(Error::Other("TURN transport channel mismatch".to_owned()));
        }
        self.handle_inbound(&msg.message[..], msg.transport.peer_addr)
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        None
    }

    fn handle_write(&mut self, _msg: TaggedBytesMut) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        if self.check_transport().is_err() {
            self.tr_map.delete_all();
            self.transmits.clear();
            return None;
        }
        self.transmits.pop_front().or_else(|| self.tr_map.poll_transmit())
    }

    fn poll_event(&mut self) -> Option<Self::Eout> {
        if self.check_transport().is_err() {
            self.events.clear();
            return None;
        }
        self.events.pop_front().or_else(|| self.tr_map.poll_event())
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), Self::Error> {
        self.check_transport()?;
        self.tr_map.handle_timeout(now);

        #[allow(clippy::map_clone)]
        let relayed_addrs: Vec<SocketAddr> = self.relays.keys().map(|key| *key).collect();
        for relayed_addr in relayed_addrs {
            let mut relay = Relay {
                relayed_addr,
                client: self,
            };
            relay.handle_timeout(now);
        }

        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        if self.check_transport().is_err() { return None; }
        let mut eto = None;
        if let Some(to) = self.tr_map.poll_timout()
            && (eto.is_none() || to < *eto.as_ref().unwrap())
        {
            eto = Some(to);
        }

        #[allow(clippy::map_clone)]
        let relayed_addrs: Vec<SocketAddr> = self.relays.keys().map(|key| *key).collect();
        for relayed_addr in relayed_addrs {
            let relay = Relay {
                relayed_addr,
                client: self,
            };
            if let Some(to) = relay.poll_timeout()
                && (eto.is_none() || to < *eto.as_ref().unwrap())
            {
                eto = Some(to);
            }
        }

        eto
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        self.closed = true;
        self.password.zeroize();
        self.integrity.0.zeroize();
        if let Some(admission) = &self.tls_admission { admission.revoke(); }
        self.tr_map.delete_all();
        self.transmits.clear();
        self.events.clear();
        self.relays.clear();
        Ok(())
    }
}

