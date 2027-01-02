//! Fixed path changes and seeded workloads.
use std::{net::SocketAddr, num::NonZeroU32, num::NonZeroU64, sync::LazyLock, time::Duration};

use bytes::Bytes;
use hatate_connection_extended_connect::Headers;
use iku_semantics::field::{FieldLine, FieldName, FieldValue};
use sakuya_test_support::network::{
    DirectionImpairments, Impairments, Probability, RandomLoss, Reorder, SplitMix64,
};

use super::wire::Bottleneck;
use crate::{connect_with, endpoints::Limits, get};

/// What a request does. The lengths are those of the content, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// A paced POST with request trailers.
    Post,
    /// The client sends `up` bytes and reads `down`.
    Exchange { up: usize, down: usize },
    /// The server stops a request of `up` bytes after `read` with H3_NO_ERROR,
    /// and answers with `down` bytes.
    UploadStopped { up: usize, read: usize, down: usize },
    /// The client stops an answer of `down` bytes after `read`.
    DownloadStopped { down: usize, read: usize },
    /// The client resets its request after `up` bytes, and wants no answer.
    UploadReset { up: usize },
    /// The server resets its answer after `down` bytes.
    DownloadReset { down: usize },
    /// The client drops the receiving end after `read` bytes of an answer of `down`.
    Abandoned { down: usize, read: usize },
    /// The client sends `count` HTTP datagrams of `length` bytes, one each
    /// `every`, which the server sends back.
    Datagrams {
        count: u32,
        length: usize,
        every: Duration,
    },
    /// A WebTransport session, in which the client sends `length` bytes on
    /// each of `unidirectional` streams, of which it resets some and the
    /// server stops some, and gets them back on each of `bidirectional` ones;
    /// then the server sends one unidirectional stream more than the client.
    Session(SessionLoad),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLoad {
    pub unidirectional: u8,
    pub bidirectional: u8,
    pub length: usize,
}

/// A request of the client.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// When it starts, after the connection is there.
    pub after: Duration,
    pub action: Action,
}

/// A fixed path change after the connection has exchanged HTTP/3 settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    Shrink,
    BlackholeAndRebind,
    WebTransport,
}

/// A run.
#[derive(Clone, Debug)]
pub struct Plan {
    pub scenario: Option<Scenario>,
    pub seed: u64,
    pub impairments: Impairments,
    pub bottleneck: Bottleneck,
    /// The addresses the client gets, and how long after the one before.
    pub moves: Vec<(Duration, SocketAddr)>,
    pub client: Limits,
    pub server: Limits,
    /// What the QPACK encoder of the client uses of the table, and that of the
    /// server.
    pub encoder_tables: [u32; 2],
    /// When the server sends GOAWAY, if it does before the client is done.
    pub goaway: Option<Duration>,
    /// Whether the server closes the connection in the end, not the client.
    pub server_closes: bool,
    pub requests: Vec<Request>,
}

struct Dice {
    random: SplitMix64,
    /// The most bytes of a content.
    longest: u64,
}

impl Dice {
    fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.random.below(high - low + 1)
    }

    fn small(&mut self, low: u32, high: u32) -> u32 {
        u32::try_from(self.between(low.into(), high.into())).unwrap()
    }

    fn millis(&mut self, low: u64, high: u64) -> Duration {
        Duration::from_millis(self.between(low, high))
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.random.below(count) == 0
    }

    fn of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[usize::try_from(self.random.below(choices.len() as u64)).unwrap()]
    }

    /// The length of a content: often none or short, sometimes long.
    fn length(&mut self) -> usize {
        let longest = self.of(&[0, 1, 100, self.longest]);
        usize::try_from(self.between(0, longest)).unwrap()
    }

    fn part_of(&mut self, length: usize) -> usize {
        usize::try_from(self.between(0, length as u64)).unwrap()
    }

    fn impairments(&mut self) -> DirectionImpairments {
        let delay = self.millis(1, 120);
        DirectionImpairments {
            delay,
            loss: (!self.one_in(3)).then(|| RandomLoss {
                rate: Probability::per_mille(self.small(1, 100)),
                burst: self.small(1, 4),
            }),
            duplicate: Probability::per_mille(self.of(&[0, 5, 50])),
            reorder: (!self.one_in(3)).then(|| Reorder {
                rate: Probability::per_mille(self.small(1, 100)),
                delay: self.millis(1, 100),
            }),
            ..Default::default()
        }
    }

    fn limits(&mut self) -> Limits {
        let stream_data = self.of(&[2_000, 8_000, 30_000]);
        Limits {
            reset_stream_at: true,
            // sometimes one stream can use up most of what the connection has
            data: stream_data * self.of(&[1, 2, 4]) + 4_000,
            stream_data,
            // one is for the request that goes on to the end, and one may be
            // for a WebTransport session
            bidirectional: self.small(3, 10),
            // three are the control stream and those of QPACK
            unidirectional: self.small(4, 10),
            connection_ids: self.of(&[2, 8]),
            key_update_after: self
                .of(&[None, Some(20), Some(200)])
                .map(|packets| NonZeroU64::new(packets).unwrap()),
        }
    }

    fn action(&mut self) -> Action {
        let [up, down] = [self.length(), self.length()];
        match self.random.below(12) {
            0 => Action::UploadStopped {
                up,
                read: self.part_of(up),
                down,
            },
            1 => Action::DownloadStopped {
                down,
                read: self.part_of(down),
            },
            2 => Action::UploadReset { up },
            3 => Action::DownloadReset { down },
            4 => Action::Abandoned {
                down,
                read: self.part_of(down),
            },
            5 | 6 => Action::Datagrams {
                count: self.small(1, 40),
                length: usize::try_from(self.small(8, 1000)).unwrap(),
                every: self.millis(0, 50),
            },
            _ => Action::Exchange { up, down },
        }
    }
}

impl Plan {
    pub fn fixed(scenario: Scenario) -> Self {
        let limits = Limits {
            data: 32_768,
            stream_data: 16_384,
            connection_ids: 8,
            ..Limits::default()
        };
        let actions = match scenario {
            Scenario::WebTransport => vec![Action::Session(SessionLoad {
                unidirectional: 3,
                bidirectional: 2,
                length: 48_000,
            })],
            _ => vec![
                Action::Post,
                Action::Exchange {
                    up: 0,
                    down: 48_000,
                },
            ],
        };
        Self {
            scenario: Some(scenario),
            seed: 0,
            impairments: Impairments::both(DirectionImpairments {
                delay: Duration::from_millis(10),
                ..Default::default()
            }),
            bottleneck: Bottleneck {
                rate: None,
                queue: Duration::ZERO,
                jitter: Duration::ZERO,
                corrupt: 0,
            },
            moves: Vec::new(),
            client: limits,
            server: limits,
            encoder_tables: [4096; 2],
            goaway: None,
            server_closes: false,
            requests: actions
                .into_iter()
                .map(|action| Request {
                    after: Duration::ZERO,
                    action,
                })
                .collect(),
        }
    }

    pub fn web_transport(&self) -> hatate_connection_web_transport::Config {
        use hatate_wire_web_transport::{
            WtInitialMaxData, WtInitialMaxStreamsBidi, WtInitialMaxStreamsUni,
        };
        use sakuya_var_int::VarInt;
        let mut config = hatate_connection_web_transport::Config::enabled();
        if self.scenario == Some(Scenario::WebTransport) {
            // Each direction must return stream and byte credit over CONNECT.
            config.settings.initial_max_streams_uni =
                Some(WtInitialMaxStreamsUni::new(VarInt::from_u32(2)).unwrap());
            config.settings.initial_max_streams_bidi =
                Some(WtInitialMaxStreamsBidi::new(VarInt::from_u32(1)).unwrap());
            config.settings.initial_max_data = Some(WtInitialMaxData::new(VarInt::from_u32(8192)));
        }
        config
    }

    pub fn new(seed: u64) -> Self {
        let mut dice = Dice {
            random: SplitMix64::new(seed),
            longest: 0,
        };
        // most runs are short
        dice.longest = dice.of(&[5_000, 5_000, 20_000, 90_000]);
        let most_requests = dice.of(&[4, 8, 8, 24]);
        let impairments = Impairments {
            to_server: dice.impairments(),
            to_client: dice.impairments(),
        };
        let bottleneck = Bottleneck {
            rate: NonZeroU32::new(dice.of(&[0, 30_000, 100_000, 1_000_000])),
            queue: dice.millis(20, 300),
            jitter: dice.millis(0, 30),
            corrupt: dice.of(&[0, 0, 1, 10]),
        };
        let [client, server] = [dice.limits(), dice.limits()];
        let moves = (0..dice.of(&[0, 0, 1, 5]))
            .map(|number: u8| {
                // another port, or another address
                let host = if dice.one_in(2) { 2 } else { 3 + number };
                let port = 50_001 + u16::from(number);
                let to = SocketAddr::from(([10, 0, 0, host], port));
                (dice.millis(100, 8_000), to)
            })
            .collect();
        let mut requests: Vec<_> = (0..dice.between(1, most_requests))
            .map(|_| Request {
                after: dice.millis(0, 4_000),
                action: dice.action(),
            })
            .collect();
        // a connection has one session at a time
        if dice.one_in(2) {
            let position = dice.part_of(requests.len());
            let request = Request {
                after: dice.millis(0, 4_000),
                action: Action::Session(SessionLoad {
                    unidirectional: u8::try_from(dice.between(0, 6)).unwrap(),
                    bidirectional: u8::try_from(dice.between(0, 6)).unwrap(),
                    length: dice.length(),
                }),
            };
            requests.insert(position, request);
        }
        Self {
            scenario: None,
            seed,
            impairments,
            bottleneck,
            moves,
            client,
            server,
            encoder_tables: [(); 2].map(|()| dice.of(&[0, 300, 400, 4096])),
            goaway: dice.one_in(3).then(|| dice.millis(0, 5_000)),
            server_closes: dice.one_in(3),
            requests,
        }
    }

    /// The headers of the request `index`; the server finds the request by
    /// them.
    pub fn head(&self, index: usize) -> Headers {
        let mut head = match self.requests[index].action {
            Action::Datagrams { .. } => connect_with("connect-udp"),
            Action::Session(_) => connect_with("webtransport-h3"),
            Action::Post => crate::standard_request(iku_semantics::method::Method::POST),
            _ => get(),
        };
        // names that the encoder puts into its table, with values that some
        // of the requests share, and one of each request: a small table has
        // no room for all of them, nor for any of the longest
        let value = |length: usize| "v".repeat(length + index % 5);
        for (name, value) in [
            ("user-agent", value(20)),
            ("accept-language", value(20)),
            ("cache-control", value(200)),
            ("x-request", index.to_string()),
        ] {
            head.fields.append(FieldLine::with_default_indexing(
                FieldName::from_static(name).unwrap(),
                FieldValue::new(Bytes::from(value)).unwrap(),
            ));
        }
        head
    }
}

/// The headers of the request that goes on to the end of the load.
pub fn heartbeat() -> Headers {
    let mut head = connect_with("connect-udp");
    head.fields.append(FieldLine::with_default_indexing(
        FieldName::from_static("x-request").unwrap(),
        FieldValue::new(Bytes::from_static(b"heartbeat")).unwrap(),
    ));
    head
}

const LONGEST: usize = 1 << 20;

static NOISE: LazyLock<Bytes> = LazyLock::new(|| {
    let mut random = SplitMix64::new(0);
    (0..(LONGEST + (1 << 16)) / 8)
        .flat_map(|_| random.next_u64().to_le_bytes())
        .collect()
});

/// `length` bytes that differ for different `number`s.
pub fn content(number: usize, length: usize) -> Bytes {
    assert!(length <= LONGEST);
    let start = number * 7 % (1 << 16);
    NOISE.slice(start..start + length)
}

pub const POST_LENGTH: usize = 64_800;

pub fn trailers() -> Headers {
    let mut fields = iku_semantics::field::FieldSection::new();
    fields.append(FieldLine::with_default_indexing(
        FieldName::from_static("x-upload").unwrap(),
        FieldValue::new(Bytes::from_static(b"complete")).unwrap(),
    ));
    Headers {
        pseudo: hatate_connection::PseudoHeaders::Trailers,
        fields,
    }
}
