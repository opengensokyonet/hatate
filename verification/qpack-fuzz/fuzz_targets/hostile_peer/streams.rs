//! What the peer does with other streams, and its datagrams.
use super::*;

impl Peer {
    /// Asks the endpoint to stop sending on a stream.
    pub(super) fn stop(&mut self, input: &mut Input<'_>) {
        let choice = input.byte();
        if choice >= 0xf0 {
            let count = self.taken.len();
            if let Some(taken) = self
                .taken
                .get_mut(usize::from(choice & 0x0f) % count.max(1))
            {
                if taken.kind.is_none() || taken.is_critical() {
                    self.expected.allow_h3(ErrorCode::H3_CLOSED_CRITICAL_STREAM);
                    self.stopped = true;
                }
                taken.stream.stop_sending(GIVEN_UP);
            }
        } else if let Some(stream) = self.pick(input)
            && let Some(receive) = &mut stream.receive
        {
            receive.stop_sending(GIVEN_UP);
        }
    }

    /// The identifier of a session, of this one, another one or none.
    pub(super) fn session_id(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let choice = input.byte();
        let session = match choice & 0x0f {
            0..=9 => self.session,
            10..=14 => u64::from(choice >> 4) * 4,
            _ => {
                let id = u64::from(choice >> 4);
                if !id.is_multiple_of(4) {
                    self.expected.fail_h3(ErrorCode::H3_ID_ERROR);
                }
                id
            }
        };
        var_int(session)
    }

    pub(super) fn unidirectional(&mut self, input: &mut Input<'_>) {
        let choice = input.byte();
        match choice % 16 {
            0 => {
                self.expected.fail_h3(if self.role == Role::Server {
                    ErrorCode::H3_STREAM_CREATION_ERROR
                } else {
                    ErrorCode::H3_ID_ERROR
                });
                self.open_unidirectional(Purpose::Data, &[1, 0]);
            }
            1..=4 => {
                let mut header = var_int(0x21 + 0x1f * u64::from(choice >> 4));
                header.extend(input.bytes(4));
                self.open_unidirectional(Purpose::Data, &header);
            }
            // The header is not whole.
            5 => self.open_unidirectional(Purpose::Data, &[0x40]),
            6 => self.open_unidirectional(Purpose::Sessionless, &var_int(WT_STREAM)),
            _ => {
                let header = [var_int(WT_STREAM), self.session_id(input)].concat();
                self.open_unidirectional(Purpose::Data, &header);
            }
        }
    }

    pub(super) fn bidirectional(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        input: &mut Input<'_>,
    ) {
        let choice = input.byte();
        if self.role == Role::Client && !self.web_transport {
            self.expected.fail_h3(ErrorCode::H3_STREAM_CREATION_ERROR);
        }
        let octets = match choice {
            0..=7 if self.role == Role::Client => {
                self.expected.fail_h3(ErrorCode::H3_STREAM_CREATION_ERROR);
                frame(HEADERS, &[])
            }
            8..=15 => {
                self.open_bidirectional(Purpose::Silent);
                return;
            }
            _ => [var_int(WT_SIGNAL), self.session_id(input)].concat(),
        };
        let send = self.open_bidirectional(Purpose::Data);
        self.write(endpoint, &send, &octets, input);
    }

    pub(super) fn datagram(&mut self, input: &mut Input<'_>) {
        let choice = input.byte();
        let quarter = match choice & 7 {
            0..=2 => self.session / 4,
            3 | 4 => self.pick(input).map_or(0, |stream| stream.id / 4),
            // Often a stream to come.
            5 => u64::from(input.byte()),
            6 => (1 << 60) - 1 - u64::from(choice >> 3),
            _ => {
                self.expected.allow(H3_DATAGRAM_ERROR);
                let broken = [vec![], vec![0x40], var_int(1 << 60), vec![0xff; 8]];
                let datagram = broken[usize::from(choice >> 3 & 3)].clone();
                if self.send_datagram(&datagram) {
                    self.expected.fail(H3_DATAGRAM_ERROR);
                }
                return;
            }
        };
        self.early_datagrams = true;
        let mut datagram = var_int(quarter);
        datagram.resize(datagram.len() + usize::from(input.byte()) * 4, b'd');
        self.send_datagram(&datagram);
    }

    /// Whether the layer takes it: otherwise it is lost. The endpoint holds
    /// the octets from here on.
    pub(super) fn send_datagram(&mut self, datagram: &[u8]) -> bool {
        let datagram = memory::running(|| Bytes::copy_from_slice(datagram));
        self.layer.send_datagram(datagram).is_ok()
    }
}
