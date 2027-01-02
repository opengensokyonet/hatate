//! Session credit, in stream bodies and cumulative stream counts (draft §5).
use crate::streams::given_up::GivenUp;
use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    sync::atomic::{AtomicU8, Ordering},
    task::{Context, Poll, Waker},
};
use hatate_connection::{
    driver_declarations::Wakes,
    quic::{
        LargestReceivedOffset, LocalFinalSize, PeerFinalSize, PeerTermination, SharedRead,
        SharedWrite, StreamDirection, StreamId, WtLayer,
    },
};
use iku_web_transport::WebTransportCapsuleType as Kind;
use sakuya_var_int::VarInt;
mod receive;
pub(crate) use receive::Accounts;

const STREAMS: u64 = 1 << 60;
const DATA: u64 = (1 << 62) - 1;
const BYTES: usize = 2;
const MAX: [Kind; 3] = [
    Kind::MaxStreamsUnidirectional,
    Kind::MaxStreamsBidirectional,
    Kind::MaxData,
];
const BLOCKED: [Kind; 3] = [
    Kind::StreamsBlockedUnidirectional,
    Kind::StreamsBlockedBidirectional,
    Kind::DataBlocked,
];
pub(crate) fn index(direction: StreamDirection) -> usize {
    match direction {
        StreamDirection::Unidirectional => 0,
        StreamDirection::Bidirectional => 1,
    }
}

/// A peer violation that aborts CONNECT with WT_FLOW_CONTROL_ERROR.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, snafu::Snafu)]
#[snafu(module)]
#[repr(u8)]
pub enum FlowControlError {
    /// More streams of one direction than advertised.
    #[snafu(display("peer exceeded the session stream limit"))]
    StreamLimitExceeded = 1,
    /// Stream bodies together exceed the advertised data limit.
    #[snafu(display("peer exceeded the session data limit"))]
    DataLimitExceeded,
    /// A limit capsule repeated or reduced a previous limit.
    #[snafu(display("peer did not increase the session limit"))]
    LimitNotIncreased,
    /// A stream limit or a blocked stream count exceeded 2^60.
    #[snafu(display("peer sent a stream count above 2^60"))]
    StreamCountTooLarge,
}

// A retained handshake or session can outlive the connection's slot.
#[derive(Clone, Default)]
pub(crate) struct Signal(Option<Arc<AtomicU8>>);
impl Signal {
    pub(crate) fn enabled(&self) -> bool {
        self.0.is_some()
    }
    pub(crate) fn enable(&mut self) -> Self {
        self.0 = Some(Arc::default());
        self.clone()
    }
    pub(crate) fn error(&self) -> Option<FlowControlError> {
        use FlowControlError::*;
        let code = self.0.as_ref()?.load(Ordering::Acquire);
        [
            StreamLimitExceeded,
            DataLimitExceeded,
            LimitNotIncreased,
            StreamCountTooLarge,
        ]
        .into_iter()
        .find(|e| *e as u8 == code)
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits(pub(crate) [u64; 3]);
impl Limits {
    pub(crate) fn peer<L: hatate_wire::settings::set::SettingList>(
        settings: &hatate_wire::settings::set::Settings<L>,
    ) -> Self {
        Self::settings(&crate::Settings {
            wt_enabled: None,
            initial_max_streams_uni: settings.find(),
            initial_max_streams_bidi: settings.find(),
            initial_max_data: settings.find(),
        })
    }

    pub(crate) fn settings(s: &crate::Settings) -> Self {
        Self([
            s.initial_max_streams_uni
                .map_or(0, |n| n.value().get().get().min(STREAMS)),
            s.initial_max_streams_bidi
                .map_or(0, |n| n.value().get().get().min(STREAMS)),
            s.initial_max_data.map_or(0, |n| n.value().get().get()),
        ])
    }
    pub(crate) fn negotiated_with(self, peer: Self) -> bool {
        self.enabled() && peer.enabled()
    }

    pub(crate) fn enabled(self) -> bool {
        self.0 != [0; 3]
    }
}

pub(crate) struct Update {
    pub(crate) kind: Kind,
    pub(crate) value: VarInt,
}

struct Credit {
    window: [u64; 3],
    advertised: [u64; 3],
    peer: [u64; 3],
    used: [u64; 3],
    blocked: [Option<u64>; 3],
    reported: [bool; 3],
    expedite: bool,
}
impl Credit {
    fn new(local: Limits, peer: Limits) -> Self {
        Self {
            window: local.0,
            advertised: local.0,
            peer: peer.0,
            used: [0; 3],
            blocked: [None; 3],
            reported: [false; 3],
            expedite: false,
        }
    }
    fn reserve(&mut self, i: usize, n: u64) -> u64 {
        let count = n.min(self.peer[i] - self.used[i]);
        if count == 0 && n > 0 && !self.reported[i] {
            self.reported[i] = true;
            self.blocked[i] = Some(self.peer[i]);
        }
        self.used[i] += count;
        count
    }
    fn receive(&mut self, u: Update) -> Result<bool, FlowControlError> {
        let n = u.value.get();
        let limit = MAX.iter().position(|&k| k == u.kind);
        let i = limit
            .or_else(|| BLOCKED.iter().position(|&k| k == u.kind))
            .expect("session flow control");
        if i != BYTES && n > STREAMS {
            return Err(FlowControlError::StreamCountTooLarge);
        }
        if limit.is_some() {
            if n <= self.peer[i] {
                return Err(FlowControlError::LimitNotIncreased);
            }
            self.peer[i] = n;
            self.reported[i] = false;
            self.blocked[i] = None;
            return Ok(true);
        }
        if i == BYTES && n == self.advertised[i] {
            self.expedite = true;
        }
        Ok(false)
    }
    // Derive a single pending maximum per resource from the latest total.
    // Committing it before the encoder starts lets a fast peer use it at once.
    fn target(&self, i: usize, consumed: u64) -> Option<u64> {
        let goal =
            self.window[i]
                .saturating_add(consumed)
                .min(if i == BYTES { DATA } else { STREAMS });
        let threshold = if i == BYTES && !self.expedite && goal != DATA {
            (self.window[i] / 2).max(1)
        } else {
            1
        };
        (goal.saturating_sub(self.advertised[i]) >= threshold).then_some(goal)
    }
}

pub(crate) struct Flow<Y: WtLayer<R>, R> {
    credit: Credit,
    pub(crate) accounts: Accounts<Y, R>,
    pub(crate) signal: Signal,
    pub(crate) resident: Option<Waker>,
}
impl<Y: WtLayer<R>, R> Flow<Y, R> {
    pub(crate) fn new(
        local: Limits,
        peer: Limits,
        signal: Signal,
        accounts: Accounts<Y, R>,
    ) -> Self {
        accounts.claimed();
        Self {
            credit: Credit::new(local, peer),
            signal,
            accounts,
            resident: None,
        }
    }
    pub(crate) fn notify(&mut self, w: &mut Wakes) {
        if let Some(task) = self.resident.take() {
            w.wake(task);
        }
    }
    pub(crate) fn fail(&mut self, error: FlowControlError, w: &mut Wakes) {
        self.signal
            .0
            .as_ref()
            .expect("negotiated session")
            .store(error as u8, Ordering::Release);
        self.notify(w);
    }
    pub(crate) fn can_open(&self, i: usize) -> bool {
        self.credit.used[i] < self.credit.peer[i]
    }
    pub(crate) fn reserve(&mut self, i: usize, n: u64, w: &mut Wakes) -> u64 {
        let count = self.credit.reserve(i, n);
        if self.credit.blocked[i].is_some() {
            self.notify(w)
        }
        count
    }
    pub(crate) fn refund(&mut self, i: usize) {
        self.credit.used[i] -= 1;
    }
    pub(crate) fn take_bytes(&mut self, id: StreamId, wanted: usize, w: &mut Wakes) -> usize {
        if !self.accounts.send.contains_key(&id) {
            return wanted;
        }
        let n = self.reserve(BYTES, wanted as u64, w);
        self.accounts.send.get_mut(&id).unwrap().charged += n;
        n as usize
    }
    pub(crate) fn refund_bytes(&mut self, id: StreamId, n: usize) -> bool {
        if let Some(tx) = self.accounts.send.get_mut(&id) {
            tx.charged -= n as u64;
            self.credit.used[BYTES] -= n as u64;
            return n > 0;
        }
        false
    }
    pub(crate) fn receive(&mut self, u: Update) -> Result<bool, FlowControlError> {
        self.credit.receive(u)
    }
    fn target(&self, i: usize) -> Option<u64> {
        self.credit.target(i, self.accounts.consumed[i])
    }
    pub(crate) fn pending(&self) -> bool {
        (0..3).any(|i| self.target(i).is_some() || self.credit.blocked[i].is_some())
    }
    pub(crate) fn next(&mut self) -> Result<Option<Update>, FlowControlError> {
        for (i, kind) in MAX.into_iter().enumerate() {
            if let Some(n) = self.target(i) {
                if i == BYTES {
                    if !self.accounts.scan(self.credit.advertised[i])? {
                        return Ok(None);
                    }
                    self.credit.expedite = false;
                }
                self.credit.advertised[i] = n;
                return Ok(Some(Update {
                    kind,
                    value: VarInt::try_from(n).unwrap(),
                }));
            }
        }
        for (i, kind) in BLOCKED.into_iter().enumerate() {
            if let Some(n) = self.credit.blocked[i].take() {
                return Ok(Some(Update {
                    kind,
                    value: VarInt::try_from(n).unwrap(),
                }));
            }
        }
        Ok(None)
    }
    pub(crate) fn check(&mut self, scan: bool) -> Result<(), FlowControlError> {
        for i in 0..2 {
            if self.accounts.opened[i] > self.credit.advertised[i] {
                return Err(FlowControlError::StreamLimitExceeded);
            }
        }
        if scan {
            self.accounts.scan(self.credit.advertised[BYTES])?;
        }
        Ok(())
    }
    pub(crate) fn drive(
        &mut self,
        outer: &Arc<Waker>,
        later: &mut GivenUp<Y, R>,
        wake: impl FnMut(StreamId),
    ) -> Result<(), FlowControlError> {
        self.accounts
            .drive(outer, later, Some(&mut self.credit), wake)
    }
}

#[test]
fn local_initial_counts_are_checked_and_wire_counts_capped() {
    use hatate_wire::settings::KeyedSetting as _;
    use hatate_wire_web_transport::{WtInitialMaxStreamsBidi, WtInitialMaxStreamsUni};
    use sakuya_var_int::VarIntField;
    let limit = VarInt::try_from(STREAMS).unwrap();
    let above = VarInt::try_from(STREAMS + 1).unwrap();
    assert!(WtInitialMaxStreamsUni::new(limit).is_ok());
    assert!(WtInitialMaxStreamsBidi::new(limit).is_ok());
    assert_eq!(
        WtInitialMaxStreamsUni::new(above).unwrap_err().value(),
        above
    );
    assert_eq!(
        WtInitialMaxStreamsBidi::new(above).unwrap_err().value(),
        above
    );
    let field = VarIntField::shortest(above);
    let peer = crate::Settings {
        initial_max_streams_uni: Some(WtInitialMaxStreamsUni::from_value(field).unwrap()),
        initial_max_streams_bidi: Some(WtInitialMaxStreamsBidi::from_value(field).unwrap()),
        ..Default::default()
    };
    assert_eq!(Limits::settings(&peer), Limits([STREAMS, STREAMS, 0]));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn data(n: u32) -> Update {
        Update {
            kind: Kind::DataBlocked,
            value: VarInt::from_u32(n),
        }
    }
    #[test]
    fn updates_are_bounded_and_increase() {
        let mut c = Credit::new(Limits([1, 2, 100]), Limits([1, 0, 3]));
        assert_eq!(c.target(2, 49), None);
        assert_eq!(c.target(2, 50), Some(150));
        c.receive(data(99)).unwrap();
        assert_eq!(c.target(2, 1), None);
        c.receive(data(100)).unwrap();
        assert_eq!(c.target(2, 0), None);
        assert_eq!(c.target(2, 1), Some(101));
        assert_eq!(c.reserve(0, 1), 1);
        assert_eq!(c.reserve(0, 1), 0);
        assert_eq!(c.blocked[0].take(), Some(1));
        assert_eq!(c.reserve(0, 1), 0);
        assert_eq!(c.blocked[0], None);
        assert!(
            c.receive(Update {
                kind: MAX[0],
                value: VarInt::from_u32(2)
            })
            .unwrap()
        );
        assert_eq!(c.reserve(0, 1), 1);
        assert_eq!(c.reserve(0, 1), 0);
        assert_eq!(c.blocked[0], Some(2));
        let c = Credit::new(Limits([STREAMS, 0, DATA - 1]), Limits([0; 3]));
        assert_eq!(c.target(0, 1), None);
        assert_eq!(c.target(2, 1), Some(DATA));
    }
}
