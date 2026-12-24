//! The reserved values that this endpoint sends: settings and error codes
//! without meaning, which a peer has to ignore ([`ReservedValuePolicy`]).
use core::sync::atomic::{AtomicU32, Ordering};

use hatate_wire::registry::ReservedValue;
use nitori_driver::id::Numbered;
use sakuya_var_int::VarInt;

/// Chooses the reserved values that an endpoint sends, which exercise that
/// its peer ignores what it does not know ([RFC 9114 §7.2.4.1],
/// [RFC 9114 §8.1]).
///
/// Both methods can only give a [`ReservedValue`], so that no policy sends a
/// setting or an error code that has a meaning. The policy of a connection
/// is chosen by [`ConnectionChoices`](crate::ConnectionChoices) and given in
/// [`ConnectionConfig`](crate::ConnectionConfig). The default is
/// [`OneReservedSetting`]; `()` sends no reserved value.
///
/// [RFC 9114 §7.2.4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.1
/// [RFC 9114 §8.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1
pub trait ReservedValuePolicy {
    /// The reserved settings of the SETTINGS frame, each an identifier and a
    /// value, which follow the other settings; none to leave them out.
    ///
    /// It is asked once, when the connection is created. The iterator must
    /// end: it is read to its end, however long it is. An identifier may
    /// occur once in the frame ([RFC 9114 §7.2.4]), so where one repeats the
    /// first is sent and the others are left out.
    ///
    /// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
    fn settings(&mut self) -> impl IntoIterator<Item = (ReservedValue, VarInt)>;

    /// The error code to send where this endpoint would send H3_NO_ERROR of
    /// its own accord, or `None`, the default, to send H3_NO_ERROR.
    ///
    /// That is where a server lets go of a request that it did not read to
    /// its end. It is asked once for each bidirectional stream that the client
    /// opens, before it is known whether the stream carries a request, and
    /// what it gives is sent only if that happens. A code that the
    /// application gives is sent as it is, H3_NO_ERROR included.
    ///
    /// It is asked while the connection is borrowed, so it must not use a
    /// handle of the same connection.
    fn no_error_code(&mut self) -> Option<ReservedValue> {
        None
    }
}

/// No reserved value.
impl ReservedValuePolicy for () {
    fn settings(&mut self) -> impl IntoIterator<Item = (ReservedValue, VarInt)> {
        []
    }
}

/// The default [`ReservedValuePolicy`]: one reserved setting, and H3_NO_ERROR
/// as it is.
///
/// The identifier differs from connection to connection of a process, so
/// that no peer comes to rely on one. It follows from the number of
/// connections before and can be foreseen, which does no harm: the setting
/// has no meaning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OneReservedSetting;

impl ReservedValuePolicy for OneReservedSetting {
    fn settings(&mut self) -> impl IntoIterator<Item = (ReservedValue, VarInt)> {
        static ASKED: AtomicU32 = AtomicU32::new(0);
        let count = ASKED.fetch_add(1, Ordering::Relaxed);
        [(ReservedValue::nth(scattered(count)), VarInt::ZERO)]
    }
}

/// Spreads consecutive counts over 25 bits, with which the reserved value
/// takes no more than four bytes.
const fn scattered(count: u32) -> u32 {
    // 2^32 divided by the golden ratio (Fibonacci hashing).
    count.wrapping_mul(0x9e37_79b9) >> 7
}

/// The settings of `policy`, without those that repeat an identifier.
pub(crate) fn distinct_settings(
    policy: &mut impl ReservedValuePolicy,
) -> alloc::vec::Vec<(ReservedValue, VarInt)> {
    let mut seen = alloc::collections::BTreeSet::new();
    policy
        .settings()
        .into_iter()
        .filter(|(identifier, _)| seen.insert(*identifier))
        .collect()
}

#[derive(Numbered)]
pub struct ReservedValuesTag;

/// The policy `P`, which the connection keeps to ask it.
pub struct ReservedValues<P>(P);

impl<P> Numbered for ReservedValues<P> {
    type Number = <ReservedValuesTag as Numbered>::Number;
}

impl<P: ReservedValuePolicy> ReservedValues<P> {
    pub(crate) const fn new(policy: P) -> Self {
        Self(policy)
    }

    pub(crate) fn no_error_code(&mut self) -> Option<ReservedValue> {
        self.0.no_error_code()
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;

    use super::*;

    #[test]
    fn the_first_setting_of_a_repeated_identifier_is_kept() {
        struct Repeating([(ReservedValue, VarInt); 4]);
        impl ReservedValuePolicy for Repeating {
            fn settings(&mut self) -> impl IntoIterator<Item = (ReservedValue, VarInt)> {
                self.0.iter().copied()
            }
        }
        let [a, b, c] = [0, 1, 2].map(ReservedValue::nth);
        let [one, two] = [1, 2].map(VarInt::from_u32);
        let mut policy = Repeating([(b, one), (a, one), (b, two), (c, two)]);
        assert_eq!(
            distinct_settings(&mut policy),
            [(b, one), (a, one), (c, two)]
        );
        assert_eq!(distinct_settings(&mut ()), []);
    }

    #[test]
    fn the_default_identifier_differs_and_takes_four_bytes_at_most() {
        let identifiers: BTreeSet<_> = (0..1000)
            .flat_map(|_| distinct_settings(&mut OneReservedSetting))
            .map(|(identifier, _)| identifier)
            .collect();
        // Not all need to differ, as the count is cut to 25 bits.
        assert!(identifiers.len() > 990, "{}", identifiers.len());
        assert!(
            identifiers
                .iter()
                .all(|value| value.value().get() < 1 << 30)
        );
        assert!(ReservedValue::nth(scattered(u32::MAX)).value().get() < 1 << 30);
        assert_eq!(OneReservedSetting.no_error_code(), None);
    }
}
