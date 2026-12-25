//! What the peer writes on its control stream and those of QPACK.
use hatate_wire::{Role, error_code::ErrorCode};

use super::*;

impl Peer {
    /// Opens a critical stream, or a second one of its kind.
    pub fn open_critical(&mut self, stream_type: u8) {
        let kept = match stream_type {
            0 => &mut self.control,
            2 => &mut self.encoder,
            _ => &mut self.decoder,
        };
        let stream = self.layer.open_unidirectional();
        stream.write(&[stream_type]);
        if kept.is_some() {
            self.expected.fail_h3(ErrorCode::H3_STREAM_CREATION_ERROR);
        } else {
            *kept = Some(stream);
        }
    }

    /// SETTINGS that allow all that the endpoint can do.
    pub fn send_settings(&mut self) {
        self.open_critical(0);
        self.settings = true;
        self.web_transport = true;
        let mut settings = vec![(0x01, 4096), (0x07, 16), (H3_DATAGRAM, 1), (WT_ENABLED, 1)];
        if self.role == Role::Client {
            settings.push((ENABLE_CONNECT_PROTOCOL, 1));
        }
        let octets = settings_frame(&settings);
        self.control.as_ref().unwrap().write(&octets);
    }

    pub(super) fn control_frame(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let kind = input.byte() % 12;
        let id = input.var_int().get();
        let broken = matches!(kind, 4..=6) && input.byte() % 8 == 0;
        let identifier = |frame_type| {
            let mut payload = var_int(id);
            if broken {
                payload.push(0);
            }
            frame(frame_type, &payload)
        };
        if !self.settings && kind > 3 {
            // One of the two rules that a frame can break when it comes first
            // (RFC 9114 §6.2.1, §7.2).
            self.expected.allow_h3(ErrorCode::H3_FRAME_UNEXPECTED);
            self.expected.fail_h3(ErrorCode::H3_MISSING_SETTINGS);
        }
        match kind {
            0..=3 => {
                if self.settings {
                    self.expected.fail_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                }
                self.settings = true;
                let mut settings: Vec<(u64, u64)> = Vec::new();
                for _ in 0..input.byte() % 6 {
                    let known = [
                        0x01,
                        0x06,
                        0x07,
                        H3_DATAGRAM,
                        ENABLE_CONNECT_PROTOCOL,
                        WT_ENABLED,
                        0x21,
                        0x04,
                        // The initial limits of WebTransport flow control.
                        0x2b61,
                        0x2b64,
                        0x2b65,
                    ];
                    let setting = known[usize::from(input.byte() % 24) % known.len()];
                    let value = input.var_int().get();
                    let flag =
                        matches!(setting, H3_DATAGRAM | ENABLE_CONNECT_PROTOCOL | WT_ENABLED);
                    let repeated = settings.iter().any(|(other, _)| *other == setting);
                    if setting == 0x04 || setting == H3_DATAGRAM && value > 1 {
                        self.expected.fail_h3(ErrorCode::H3_SETTINGS_ERROR);
                    } else if repeated || flag && value > 1 {
                        self.expected.allow_h3(ErrorCode::H3_SETTINGS_ERROR);
                    }
                    settings.push((setting, value));
                }
                self.web_transport = settings.contains(&(WT_ENABLED, 1));
                settings_frame(&settings)
            }
            4 => {
                let increased = self.goaway.is_some_and(|previous| id > previous);
                if broken {
                    self.expected.fail_h3(ErrorCode::H3_FRAME_ERROR);
                } else if increased || self.role == Role::Client && !id.is_multiple_of(4) {
                    self.expected.fail_h3(ErrorCode::H3_ID_ERROR);
                }
                self.goaway = Some(id);
                self.answers &= self.role == Role::Server;
                identifier(GOAWAY)
            }
            5 => {
                let decreased = self.max_push_id.is_some_and(|previous| id < previous);
                if self.role == Role::Client {
                    self.expected.fail_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                } else if broken {
                    self.expected.fail_h3(ErrorCode::H3_FRAME_ERROR);
                } else if decreased {
                    self.expected.fail_h3(ErrorCode::H3_ID_ERROR);
                }
                self.max_push_id = Some(id);
                identifier(MAX_PUSH_ID)
            }
            6 => {
                self.expected.fail_h3(if broken {
                    ErrorCode::H3_FRAME_ERROR
                } else {
                    ErrorCode::H3_ID_ERROR
                });
                identifier(CANCEL_PUSH)
            }
            7 => {
                self.expected.fail_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                let types = [DATA, HEADERS, PUSH_PROMISE, 0x02, 0x06, 0x08, 0x09];
                frame(types[(id % 7) as usize], &[0; 2])
            }
            8 | 9 => frame(0x21 + 0x1f * (id % 1000), input.bytes(3)),
            _ => frame(0x4242, &vec![0; usize::from(input.byte()) * 16]),
        }
    }

    pub(super) fn decoder_instruction(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let choice = input.byte();
        let number = match self.pick(input) {
            Some(stream) if choice & 0x80 == 0 => stream.id,
            _ => input.var_int().get(),
        };
        match choice % 3 {
            // There can be nothing to acknowledge.
            0 => {
                self.expected.allow(QPACK_DECODER_STREAM_ERROR);
                prefixed(0x80, 7, number)
            }
            1 => prefixed(0x40, 6, number),
            _ => {
                self.expected.allow(QPACK_DECODER_STREAM_ERROR);
                prefixed(0, 6, number % 4)
            }
        }
    }
}

fn settings_frame(settings: &[(u64, u64)]) -> Vec<u8> {
    let payload: Vec<u8> = settings
        .iter()
        .flat_map(|(setting, value)| [var_int(*setting), var_int(*value)].concat())
        .collect();
    frame(SETTINGS, &payload)
}
