//! A path between a client and a server that loses, repeats, corrupts and
//! delays datagrams, with a bottleneck of its own: a rate, and a queue that
//! drops what it has no room for.
//!
//! The network in memory of sakuya has the losses and the client's addresses,
//! but no rate. So there are two of them, one at each side, and a relay at the
//! server's address on the client's network forwards every datagram through the
//! bottleneck to the server's network, where it comes from the address that the
//! client had.
use std::{cell::RefCell, net::SocketAddr, num::NonZeroU32, rc::Rc, time::Duration};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding as _, ConnectingLinkBinding as _, EcnMarking, Link as _, OutgoingDatagram,
};
use sakuya_test_support::network::{
    DatagramFate, Direction, Impairments, MemoryBinding, MemoryLink, MemoryNetwork, SplitMix64,
};
use tokio::{
    task::spawn_local,
    time::{Instant, sleep_until},
};

/// Where the server is.
pub fn server_address() -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 443))
}

/// Where the client is at first.
pub fn client_address() -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 2], 50_000))
}

/// What each direction of the path has room for.
#[derive(Clone, Copy, Debug)]
pub struct Bottleneck {
    /// The bytes it carries in a second; `None` carries any number.
    pub rate: Option<NonZeroU32>,
    /// How long a datagram may wait for those before it; one that would wait
    /// longer is dropped.
    pub queue: Duration,
    /// The most time that a datagram takes on top of the others: later ones
    /// overtake it.
    pub jitter: Duration,
    /// Of a thousand datagrams, those that arrive with another byte.
    pub corrupt: u64,
}

/// One direction of the bottleneck.
struct Shaper {
    bottleneck: Bottleneck,
    random: SplitMix64,
    /// When the last datagram has gone through.
    free: Instant,
    /// The datagrams that the queue had no room for.
    dropped: usize,
    /// The datagrams that it changed.
    corrupted: usize,
}

impl Shaper {
    fn new(bottleneck: Bottleneck, seed: u64) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            bottleneck,
            random: SplitMix64::new(seed),
            free: Instant::now(),
            dropped: 0,
            corrupted: 0,
        }))
    }

    /// When a datagram of `length` bytes that arrives now leaves, unless it is
    /// dropped.
    fn pass(&mut self, length: usize) -> Option<Instant> {
        let now = Instant::now();
        let draw = self.random.next_u64();
        let start = self.free.max(now);
        if start - now > self.bottleneck.queue {
            self.dropped += 1;
            return None;
        }
        self.free = start
            + self.bottleneck.rate.map_or(Duration::ZERO, |rate| {
                Duration::from_secs(1) * u32::try_from(length).unwrap() / rate.get()
            });
        let jitter = u64::try_from(self.bottleneck.jitter.as_micros()).unwrap();
        Some(self.free + Duration::from_micros(draw % (jitter + 1)))
    }

    /// Changes a byte of some of the payloads, wherever it is: the network in
    /// memory changes only those near the start.
    fn corrupt(&mut self, payload: &mut [u8]) {
        if !payload.is_empty() && self.random.below(1000) < self.bottleneck.corrupt {
            let offset = self.random.below(payload.len() as u64);
            payload[usize::try_from(offset).unwrap()] ^= 1 << self.random.below(8);
            self.corrupted += 1;
        }
    }
}

/// Forwards what arrives on `from` to `to`.
async fn forward(
    from: MemoryLink<TokioClock>,
    to: MemoryLink<TokioClock>,
    shaper: Rc<RefCell<Shaper>>,
) {
    while let Ok(datagram) = from.recv().await {
        let mut payload = datagram.payload().to_vec();
        let Some(leaves) = shaper.borrow_mut().pass(payload.len()) else {
            continue;
        };
        shaper.borrow_mut().corrupt(&mut payload);
        let to = to.clone();
        spawn_local(async move {
            sleep_until(leaves).await;
            let datagram = OutgoingDatagram {
                payload: &payload,
                ecn: EcnMarking::NotEct,
            };
            // both sides take datagrams up to the same size
            to.send(&[datagram]).await.unwrap();
        });
    }
}

/// The path. Its tasks end with the `LocalSet` they were spawned on.
pub struct Wire {
    near: MemoryNetwork<TokioClock>,
    far: MemoryNetwork<TokioClock>,
    /// To the server and to the client.
    shapers: [Rc<RefCell<Shaper>>; 2],
}

impl Wire {
    /// A path whose datagrams meet fates that follow from `seed`.
    pub fn new(seed: u64, impairments: Impairments, bottleneck: Bottleneck) -> Self {
        let near = MemoryNetwork::new(TokioClock, seed, server_address(), impairments);
        let far = MemoryNetwork::new(TokioClock, seed, server_address(), Impairments::default());
        let relay = near.bind(server_address());
        let shapers = [1, 2].map(|direction| Shaper::new(bottleneck, seed ^ direction));
        let [up, down] = shapers.clone();
        let server_side = far.clone();
        spawn_local(async move {
            while let Ok(near) = relay.accept().await {
                let client = server_side.bind(near.id().peer);
                let far = client.connect(server_address()).await.unwrap();
                spawn_local(forward(near.clone(), far.clone(), up.clone()));
                spawn_local(forward(far, near, down.clone()));
            }
        });
        Self { near, far, shapers }
    }

    /// The client's end.
    pub fn client(&self) -> MemoryBinding<TokioClock> {
        self.near.bind(client_address())
    }

    /// The server's end.
    pub fn server(&self) -> MemoryBinding<TokioClock> {
        self.far.bind(server_address())
    }

    /// The datagrams of the client come from `to` from now on, as after a NAT
    /// rebinding.
    pub fn move_client(&self, to: SocketAddr) {
        self.near.rebind(client_address(), to);
    }

    /// The datagrams to the server and to the client that the bottleneck had no
    /// room for.
    pub fn dropped_from_queue(&self) -> [usize; 2] {
        self.shapers
            .each_ref()
            .map(|shaper| shaper.borrow().dropped)
    }

    /// The datagrams to the server and to the client that arrived with another
    /// byte.
    pub fn corrupted(&self) -> [usize; 2] {
        self.shapers
            .each_ref()
            .map(|shaper| shaper.borrow().corrupted)
    }

    /// What happened to the datagrams of a direction before the bottleneck.
    pub fn fates(&self, direction: Direction) -> Vec<DatagramFate> {
        self.near.fates(direction)
    }
}
