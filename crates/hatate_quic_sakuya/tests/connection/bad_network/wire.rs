//! A path between a client and a server that loses, repeats, corrupts and
//! delays datagrams, with a bottleneck of its own: a rate, and a queue that
//! drops what it has no room for.
//!
//! The network in memory of sakuya has the losses and the client's addresses,
//! but no rate. So there are two of them, one at each side, and a relay at the
//! server's address on the client's network forwards every datagram through the
//! bottleneck to the server's network, where it comes from the address that the
//! client had.
use std::{
    cell::{Cell, RefCell},
    net::SocketAddr,
    num::NonZeroU32,
    rc::Rc,
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding as _, ConnectingLinkBinding as _, EcnMarking, Link as _, OutgoingDatagram,
};
use sakuya_test_support::network::{
    DatagramFate, Direction, DropCause, Impairments, MemoryBinding, MemoryLink, MemoryNetwork,
    SplitMix64,
};
use tokio::{
    task::spawn_local,
    time::{Instant, sleep_until},
};

use super::{
    Progress,
    plan::{Plan, Scenario},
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

const SMALL: usize = 1250;

fn rebound() -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 42], 50_042))
}

/// The first four datagrams from the new address are lost, corrupted,
/// overtaken and duplicated, respectively. Send the last pair in reverse
/// order in one batch so scheduler timing cannot undo the inversion.
async fn disrupt(from: &MemoryLink<TokioClock>, to: &MemoryLink<TokioClock>) {
    let _lost = from.recv().await.unwrap();
    let mut changed = from.recv().await.unwrap().payload().to_vec();
    *changed.last_mut().unwrap() ^= 1;
    fn packet(payload: &[u8]) -> OutgoingDatagram<'_> {
        OutgoingDatagram {
            payload,
            ecn: EcnMarking::NotEct,
        }
    }
    to.send(&[packet(&changed)]).await.unwrap();
    let held = from.recv().await.unwrap();
    let since = Instant::now();
    let next = from.recv().await.unwrap();
    let delay = Duration::from_millis(20);
    sleep_until(since + delay).await;
    assert!(since.elapsed() >= delay);
    let batch = [
        packet(next.payload()),
        packet(next.payload()),
        packet(held.payload()),
    ];
    assert_eq!(to.send(&batch).await.unwrap().count.get(), batch.len());
}

/// The path. Its tasks end with the `LocalSet` they were spawned on.
pub struct Wire {
    disrupted: Rc<Cell<bool>>,
    near: MemoryNetwork<TokioClock>,
    far: MemoryNetwork<TokioClock>,
    /// To the server and to the client.
    shapers: [Rc<RefCell<Shaper>>; 2],
}

impl Wire {
    /// A path with the impairments of this run.
    pub fn new(plan: &Plan) -> Self {
        let seed = plan.seed;
        let disrupt_rebinding = matches!(
            plan.scenario,
            Some(Scenario::BlackholeAndRebind | Scenario::WebTransport)
        );
        let near = MemoryNetwork::new(TokioClock, seed, server_address(), plan.impairments.clone());
        let far = MemoryNetwork::new(TokioClock, seed, server_address(), Impairments::default());
        let relay = near.bind(server_address());
        let shapers = [1, 2].map(|direction| Shaper::new(plan.bottleneck, seed ^ direction));
        let [up, down] = shapers.clone();
        let server_side = far.clone();
        let disrupted = Rc::new(Cell::new(false));
        let done = disrupted.clone();
        spawn_local(async move {
            while let Ok(near) = relay.accept().await {
                let client = server_side.bind(near.id().peer);
                let far = client.connect(server_address()).await.unwrap();
                let (source, target, up, done) =
                    (near.clone(), far.clone(), up.clone(), done.clone());
                spawn_local(async move {
                    if disrupt_rebinding && source.id().peer == rebound() {
                        disrupt(&source, &target).await;
                        done.set(true);
                    }
                    forward(source, target, up).await;
                });
                spawn_local(forward(far, near, down.clone()));
            }
        });
        Self {
            near,
            far,
            shapers,
            disrupted,
        }
    }

    /// Observe the client's actual QUIC link, not the relay's receiving link.
    pub async fn confirmed_path(binding: &MemoryBinding<TokioClock>) -> MemoryLink<TokioClock> {
        let link = binding.connect(server_address()).await.unwrap();
        wait_for_size(&link, |size| size > SMALL).await;
        link
    }

    pub(super) async fn change(
        &self,
        scenario: Scenario,
        link: &MemoryLink<TokioClock>,
        progress: &Progress,
    ) {
        if scenario == Scenario::WebTransport {
            progress.established.notified().await;
        }
        let limit = if scenario == Scenario::BlackholeAndRebind {
            0
        } else {
            SMALL
        };
        assert!(link.datagram_size_conclusion() > SMALL);
        let start = self.fates(Direction::ToServer).len();
        self.near.set_path_mtu(Direction::ToServer, Some(limit));
        if scenario == Scenario::WebTransport {
            self.move_client(rebound());
            progress.changed.notify_one();
        }
        match scenario {
            Scenario::Shrink => {
                // No notification to QUIC. It must detect the silent losses
                // and then confirm a smaller size on the very same link.
                wait_for_size(link, |size| size == 1200).await;
                wait_for_size(link, |size| (1201..=SMALL).contains(&size)).await;
            }
            Scenario::BlackholeAndRebind => {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Scenario::WebTransport => {
                // Keep the smaller path until it actually drops a packet.
                tokio::time::timeout(super::SHORTLY, async {
                    while !self.fates(Direction::ToServer)[start..]
                        .iter()
                        .any(|f| f.dropped == Some(DropCause::PathMtu))
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("an oversized datagram on the new path");
            }
        }
        let fates = self.fates(Direction::ToServer);
        let after = &fates[start..];
        assert!(
            after.iter().any(|f| f.dropped == Some(DropCause::PathMtu)),
            "{after:?}"
        );
        assert!(
            after
                .iter()
                .filter(|f| f.len > limit)
                .all(|f| f.dropped == Some(DropCause::PathMtu))
        );
        if scenario == Scenario::Shrink {
            assert!(
                after
                    .iter()
                    .any(|f| (1201..=SMALL).contains(&f.len) && f.dropped.is_none())
            );
        } else {
            self.near.set_path_mtu(Direction::ToServer, None);
        }
        if scenario == Scenario::BlackholeAndRebind {
            self.move_client(rebound());
        }
    }

    pub fn check(&self, scenario: Scenario) {
        if scenario != Scenario::Shrink {
            assert!(
                self.disrupted.get(),
                "the relay never sent the reordered pair"
            );
            assert!(
                self.far
                    .fates(Direction::ToServer)
                    .iter()
                    .all(|f| f.dropped.is_none())
            );
            assert!(
                self.far
                    .sent_to(rebound())
                    .iter()
                    .any(|packet| packet.len() >= 1000),
                "no full-sized reply to the new address"
            );
        }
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

async fn wait_for_size(link: &MemoryLink<TokioClock>, ready: impl Fn(usize) -> bool) {
    let wait = async {
        while !ready(link.datagram_size_conclusion()) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    assert!(
        tokio::time::timeout(super::SHORTLY, wait).await.is_ok(),
        "last confirmed size: {}",
        link.datagram_size_conclusion()
    );
}
