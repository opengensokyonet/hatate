//! What the peer writes on request streams.
use super::*;

/// What a section of octets that nothing is known about can wait for.
const ANY: u64 = u64::MAX;

impl Peer {
    /// Sends a request, or has the application send one.
    pub(super) fn request(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        input: &mut Input<'_>,
    ) {
        if self.role == Role::Client {
            let kind = [Kind::Get, Kind::Tunnel, Kind::Session][usize::from(input.byte() % 3)];
            let task = application::request(self.handle.clone(), kind, self.common.clone());
            endpoint.spawn(task);
            return;
        }
        self.open_bidirectional(Purpose::Request);
        self.head(endpoint, input, 0);
    }

    /// The place, from the newest, of a request stream that takes a frame.
    pub(super) fn on_request(&mut self, input: &mut Input<'_>) -> Option<usize> {
        let back = usize::from(input.byte()) % self.streams.len().max(1);
        let stream = self.streams.iter().rev().nth(back)?;
        let writes = stream.send.is_some() && !stream.midway;
        (stream.purpose == Purpose::Request && writes).then_some(back)
    }

    /// Writes a HEADERS frame.
    pub(super) fn head(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        input: &mut Input<'_>,
        back: usize,
    ) {
        self.told += 1;
        let choice = input.byte();
        let place = self.streams.len() - 1 - back;
        let before = self.streams[place].state;
        let (id, server) = (self.streams[place].id, self.role == Role::Server);
        let target = [(":scheme", "https"), (":authority", "a"), (":path", "/")];
        let extended = |protocol| {
            let first = [(":method", "CONNECT"), (":protocol", protocol)];
            [&first[..], &target].concat()
        };
        let (mut lines, mut state) = match (server, choice % 8) {
            (true, 2) => (extended("websocket"), State::Other),
            (true, 3) => {
                self.session = id;
                (extended("webtransport-h3"), State::Other)
            }
            (true, 4) => (
                vec![(":method", "CONNECT"), (":authority", "a:1")],
                State::Other,
            ),
            (true, 5) => (vec![(":method", "GET")], State::Other),
            (true, kind) => {
                let state = if kind < 2 { State::Head } else { State::Other };
                ([&[(":method", "GET")][..], &target].concat(), state)
            }
            (false, 2) => (vec![(":status", "103")], State::Fresh),
            (false, 3) => (vec![(":status", "404")], State::Other),
            (false, 4) => (vec![(":status", "204")], State::Other),
            (false, 5) => (vec![(":status", "20")], State::Other),
            (false, _) => (vec![(":status", "200")], State::Other),
        };
        match before {
            State::Fresh => {}
            State::Head => {
                // Trailers, which can have no pseudo-header.
                if choice & 0x80 == 0 {
                    lines.clear();
                }
                state = State::Trailers;
            }
            State::Trailers | State::Other => {
                self.expected.allow_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                state = State::Other;
            }
        }
        let long;
        let mut required = 0;
        match choice % 8 {
            1 => {
                required = self.table.inserts + u64::from(input.byte() % 8);
                self.references |= required != 0;
            }
            6 => {
                long = "x".repeat(usize::from(input.byte()) * 80);
                lines.push(("x-long", &long));
            }
            _ => {}
        }
        let mut section = Table::required(required);
        section.push(0);
        section.extend(field_lines(lines));
        if required != 0 {
            section.push(0x80);
        }
        if choice % 8 == 7 {
            section = input.bytes(8).to_vec();
            self.expected.allow(QPACK_DECOMPRESSION_FAILED);
            if section.first().is_some_and(|first| *first != 0) {
                required = ANY;
            }
        }
        let stream = &mut self.streams[place];
        stream.state = state;
        // A section that is blocked holds up the next one.
        stream.required = stream.required.max(required);
        if self.blocked() > BLOCKED_STREAMS {
            self.expected.allow(QPACK_DECOMPRESSION_FAILED);
        }
        let send = self.streams[place].send.clone().unwrap();
        self.write(endpoint, &send, &frame(HEADERS, &section), input);
    }

    /// Writes content, in a DATA frame on a request stream.
    pub(super) fn data(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        input: &mut Input<'_>,
    ) {
        let role = self.role;
        let Some(stream) = self.pick(input) else {
            return;
        };
        let Some(send) = stream.send.clone().filter(|_| !stream.midway) else {
            return;
        };
        let (purpose, state) = (stream.purpose, stream.state);
        let content = vec![b'c'; usize::from(input.byte()) * 8];
        let some = !content.is_empty();
        let octets = match purpose {
            Purpose::Data => content,
            Purpose::Sessionless => {
                if some {
                    // The content starts with an identifier of two octets,
                    // which is not one of a request stream.
                    self.expected.fail_h3(ErrorCode::H3_ID_ERROR);
                }
                content
            }
            Purpose::Silent => {
                if some && role == Role::Client {
                    // It is not the signal of WebTransport.
                    self.expected.fail_h3(ErrorCode::H3_STREAM_CREATION_ERROR);
                } else if some {
                    // The start of a long frame of an unknown type.
                    stream.purpose = Purpose::Request;
                    stream.midway = true;
                }
                content
            }
            Purpose::Request => {
                if state != State::Head {
                    self.expected.allow_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                }
                frame(DATA, &content)
            }
        };
        self.write(endpoint, &send, &octets, input);
    }

    /// Writes a capsule in a DATA frame, or a part of one.
    pub(super) fn capsule(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        input: &mut Input<'_>,
    ) {
        let Some(back) = self.on_request(input) else {
            return;
        };
        let stream = self.streams.iter().rev().nth(back).unwrap();
        if stream.state != State::Head {
            self.expected.allow_h3(ErrorCode::H3_FRAME_UNEXPECTED);
        }
        let send = stream.send.clone().unwrap();
        let choice = input.byte();
        let length = usize::from(input.byte());
        // DATAGRAM, WT_CLOSE_SESSION, WT_DRAIN_SESSION, flow control, and
        // types that are unknown.
        let types = [
            0x00,
            0x2843,
            0x78ae,
            0x190b_4d3d,
            0x190b_4d3e,
            0x190b_4d3f,
            0x190b_4d41,
            0x190b_4d43,
            0x4242,
            0x17,
        ];
        let length = if types[usize::from(choice) % types.len()] == 0x78ae && length < 0xf0 {
            0
        } else {
            length
        };
        let mut capsule = var_int(types[usize::from(choice) % types.len()]);
        if choice & 0x80 == 0 {
            capsule.extend(var_int(length as u64));
        } else {
            // It says that much more follows.
            capsule.extend(var_int(input.var_int().get()));
        }
        capsule.extend(vec![b'a'; length]);
        self.write(endpoint, &send, &frame(DATA, &capsule), input);
    }

    /// Writes a frame that is neither HEADERS nor DATA.
    pub(super) fn other_frame(&mut self, input: &mut Input<'_>) {
        let Some(back) = self.on_request(input) else {
            return;
        };
        let choice = input.byte();
        let octets = match choice % 4 {
            0 => frame(0x21 + 0x1f * u64::from(choice), input.bytes(4)),
            1 => frame(0x4242, &vec![0; usize::from(input.byte()) * 16]),
            2 => {
                self.expected.allow_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                // A push that was not allowed.
                self.expected.allow_h3(ErrorCode::H3_ID_ERROR);
                let types = [
                    PUSH_PROMISE,
                    SETTINGS,
                    GOAWAY,
                    CANCEL_PUSH,
                    MAX_PUSH_ID,
                    2,
                    6,
                    8,
                    9,
                ];
                frame(types[usize::from(choice >> 2) % types.len()], &[0, 0])
            }
            _ => {
                // Only the first frame of a stream can be the signal.
                self.expected.allow_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                self.expected.allow_h3(ErrorCode::H3_ID_ERROR);
                [var_int(WT_SIGNAL), var_int(u64::from(choice >> 2))].concat()
            }
        };
        let place = self.streams.len() - 1 - back;
        let stream = &mut self.streams[place];
        if choice % 4 == 3 {
            stream.state = State::Other;
        }
        stream.send.as_ref().unwrap().write(&octets);
    }

    /// Writes a part of a frame, after which the stream only ends.
    pub(super) fn cut_frame(&mut self, input: &mut Input<'_>) {
        let Some(back) = self.on_request(input) else {
            return;
        };
        let choice = input.byte();
        let place = self.streams.len() - 1 - back;
        let stream = &mut self.streams[place];
        stream.midway = true;
        let mut octets = var_int([DATA, HEADERS, 0x4242, 0x21][usize::from(choice % 4)]);
        octets.extend(var_int(if choice & 0x40 == 0 {
            200
        } else {
            // Longer than what follows of it here.
            input.var_int().get().max(16)
        }));
        octets.extend(input.bytes(8));
        octets.truncate(usize::from(choice >> 2 & 0x0f) + 1);
        // It can be the start of a section.
        stream.required = ANY;
        // The octets can be a section that is broken, or one that is too
        // long to be read.
        for code in [
            codes::value(ErrorCode::H3_FRAME_UNEXPECTED),
            codes::value(ErrorCode::H3_FRAME_ERROR),
            QPACK_DECOMPRESSION_FAILED,
        ] {
            self.expected.allow(code);
        }
        stream.send.as_ref().unwrap().write(&octets);
    }
}
