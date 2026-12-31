//! QPACK dynamic table policies ([RFC 9204 §2.1.1], [RFC 9204 §3.2]).
//!
//! An encoder decides which fields are worth inserting into its dynamic table,
//! and which entries of it a field section refers to, using a
//! [`DynamicTablePolicy`]. It asks about an insertion only for fields whose
//! indexing allows one (`FieldIndexing::Allow`), never for fields marked
//! `NoInsert` or `Never`. It asks about a reference for a field of any
//! indexing that an entry matches and the static table does not serve.
//!
//! [RFC 9204 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.1
//! [RFC 9204 §3.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU64;

use crate::qpack_table::wire_eq;
use bytes::{Buf, Bytes, buf::IntoIter};
use nitori_bytes::AsBuf;
use sakuya_var_int::VarInt;

/// Default maximum entry size divisor: an entry is inserted only if its
/// QPACK size (`name.len() + value.len() + 32`) is at most `table_capacity / 4`.
const DEFAULT_MAX_ENTRY_DIVISOR: NonZeroU64 = NonZeroU64::new(4).unwrap();

/// Default list of field names eligible for dynamic table insertion.
///
/// Contains 11 common names that frequently repeat across requests and
/// responses (excluding `:path`, which commonly carries unique per-request
/// targets). All entries are lowercase ASCII.
const DEFAULT_NAMES: [&[u8]; 11] = [
    b":authority",
    b"user-agent",
    b"accept",
    b"accept-encoding",
    b"accept-language",
    b"origin",
    b"server",
    b"content-type",
    b"cache-control",
    b"vary",
    b"access-control-allow-origin",
];

/// A read-only view of a candidate field offered to a [`DynamicTablePolicy`].
/// The name and value can each lend a fresh read cursor over their wire bytes
/// through [`AsBuf::as_buf`].
pub struct InsertCandidate<'a, N: AsBuf + ?Sized = [u8], V: AsBuf + ?Sized = [u8]> {
    name: &'a N,
    value: &'a V,
    entry_size: VarInt,
    table_capacity: VarInt,
    table_used: VarInt,
}

impl<'a, N: AsBuf + ?Sized, V: AsBuf + ?Sized> InsertCandidate<'a, N, V> {
    /// Creates a candidate view from validated table measurements.
    pub(crate) const fn new(
        name: &'a N,
        value: &'a V,
        entry_size: VarInt,
        table_capacity: VarInt,
        table_used: VarInt,
    ) -> Self {
        Self {
            name,
            value,
            entry_size,
            table_capacity,
            table_used,
        }
    }

    /// The field name in wire bytes (lowercase ASCII, including pseudo-headers
    /// such as `:authority`).
    pub const fn name(&self) -> &'a N {
        self.name
    }

    /// The field value in wire bytes.
    pub const fn value(&self) -> &'a V {
        self.value
    }

    /// The QPACK dynamic table entry size (`name.len() + value.len() + 32`,
    /// [RFC 9204 §3.2.1]).
    ///
    /// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
    pub const fn entry_size(&self) -> VarInt {
        self.entry_size
    }

    /// The active capacity of the encoder's dynamic table in octets.
    pub const fn table_capacity(&self) -> VarInt {
        self.table_capacity
    }

    /// The octets currently occupied in the encoder's dynamic table before
    /// inserting this candidate.
    pub const fn table_used(&self) -> VarInt {
        self.table_used
    }
}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> Copy for InsertCandidate<'_, N, V> {}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> Clone for InsertCandidate<'_, N, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, 'b, N: AsBuf + ?Sized, V: AsBuf + ?Sized, M: AsBuf + ?Sized, W: AsBuf + ?Sized>
    PartialEq<InsertCandidate<'b, M, W>> for InsertCandidate<'a, N, V>
{
    fn eq(&self, other: &InsertCandidate<'b, M, W>) -> bool {
        self.entry_size == other.entry_size
            && self.table_capacity == other.table_capacity
            && self.table_used == other.table_used
            && octets_eq(self.name.as_buf(), other.name.as_buf())
            && octets_eq(self.value.as_buf(), other.value.as_buf())
    }
}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> Eq for InsertCandidate<'_, N, V> {}

fn octets_eq(left: impl Buf, right: impl Buf) -> bool {
    left.remaining() == right.remaining() && IntoIter::new(left).eq(IntoIter::new(right))
}

struct Octets<'a, D: ?Sized>(&'a D);

impl<D: AsBuf + ?Sized> fmt::Debug for Octets<'_, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(IntoIter::new(self.0.as_buf()))
            .finish()
    }
}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> fmt::Debug for InsertCandidate<'_, N, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InsertCandidate")
            .field("name", &Octets(self.name))
            .field("value", &Octets(self.value))
            .field("entry_size", &self.entry_size)
            .field("table_capacity", &self.table_capacity)
            .field("table_used", &self.table_used)
            .finish()
    }
}

/// What a field line takes from the dynamic table entry it refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceKind {
    /// The name and the value: an indexed field line ([RFC 9204 §4.5.2]).
    ///
    /// [RFC 9204 §4.5.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.2
    Entry,
    /// The name alone, with the value as a literal: a literal field line with
    /// name reference ([RFC 9204 §4.5.4]).
    ///
    /// [RFC 9204 §4.5.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.4
    Name,
}

/// A read-only view of a reference to a dynamic table entry that a field
/// section could make, offered to a [`DynamicTablePolicy`].
pub struct ReferenceCandidate<'a, N: AsBuf + ?Sized = [u8], V: AsBuf + ?Sized = [u8]> {
    pub(crate) name: &'a N,
    pub(crate) value: &'a V,
    pub(crate) kind: ReferenceKind,
    pub(crate) bytes_until_eviction: VarInt,
    pub(crate) outstanding_sections: usize,
    pub(crate) outstanding_limit: usize,
    pub(crate) section_has_references: bool,
}

impl<'a, N: AsBuf + ?Sized, V: AsBuf + ?Sized> ReferenceCandidate<'a, N, V> {
    /// The name of the field to write, in wire bytes. The entry has the same
    /// name.
    pub const fn name(&self) -> &'a N {
        self.name
    }

    /// The value of the field to write, in wire bytes. The entry has the same
    /// value for [`ReferenceKind::Entry`], and can have another for
    /// [`ReferenceKind::Name`].
    ///
    /// The value of a field marked `Never`, which can be a secret, is given
    /// too, and the candidate does not say that the field is one: do not log or
    /// keep the value, and do not let the answer depend on it.
    pub const fn value(&self) -> &'a V {
        self.value
    }

    /// What the field line would take from the entry.
    pub const fn kind(&self) -> ReferenceKind {
        self.kind
    }

    /// The most octets of entries, sized as in [RFC 9204 §3.2.1], that can
    /// still be inserted before this entry has to be evicted.
    ///
    /// While a section that refers to the entry is outstanding the entry
    /// cannot be evicted, and nothing can be inserted that needs its room. An
    /// encoder that keeps referring to entries close to eviction stops its own
    /// insertions ([RFC 9204 §2.1.1.1]).
    ///
    /// [RFC 9204 §2.1.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.1.1
    /// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
    pub const fn bytes_until_eviction(&self) -> VarInt {
        self.bytes_until_eviction
    }

    /// The field sections of the connection that refer to the dynamic table
    /// and that the peer has not acknowledged, without the section being
    /// encoded.
    pub const fn outstanding_sections(&self) -> usize {
        self.outstanding_sections
    }

    /// The most [`outstanding_sections`](Self::outstanding_sections) the
    /// encoder allows. At this number it makes no reference and does not ask
    /// the policy.
    pub const fn outstanding_limit(&self) -> usize {
        self.outstanding_limit
    }

    /// Whether the section being encoded already refers to the dynamic table.
    /// If it does, one more reference does not add to the outstanding
    /// sections.
    pub const fn section_has_references(&self) -> bool {
        self.section_has_references
    }
}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> Copy for ReferenceCandidate<'_, N, V> {}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> Clone for ReferenceCandidate<'_, N, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<N: AsBuf + ?Sized, V: AsBuf + ?Sized> fmt::Debug for ReferenceCandidate<'_, N, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReferenceCandidate")
            .field("name", &Octets(self.name))
            .field("value", &Octets(self.value))
            .field("kind", &self.kind)
            .field("bytes_until_eviction", &self.bytes_until_eviction)
            .field("outstanding_sections", &self.outstanding_sections)
            .field("outstanding_limit", &self.outstanding_limit)
            .field("section_has_references", &self.section_has_references)
            .finish()
    }
}

/// Policy deciding which eligible fields the QPACK encoder inserts into its
/// dynamic table, and which entries of the table its field sections refer to.
///
/// The encoder consults [`should_insert`](Self::should_insert) only for fields
/// whose indexing permits dynamic table insertion (`FieldIndexing::Allow`),
/// and only when the dynamic table and its storage have room for the entry
/// once the entries to evict are gone. Approval does not guarantee the
/// insertion: it does not happen if the instruction does not fit the encoder
/// stream limits, or if the storage fails to take the entry. It is not consulted
/// for fields marked `NoInsert` or `Never`.
///
/// It consults [`should_reference`](Self::should_reference) for fields of any
/// indexing, `Never` included, when the peer is known to have an entry that
/// matches. It is then given the value of a `Never` field as well, which it must
/// not log or keep ([`ReferenceCandidate::value`]). The policy can only decline a
/// reference. It cannot obtain one that the encoder does not offer, so it does
/// not raise the bound on outstanding sections.
///
/// The callbacks run while the encoder borrows the shared connection and must
/// not reenter that connection.
pub trait DynamicTablePolicy {
    /// Returns `true` if `candidate` should be inserted into the dynamic table.
    ///
    /// Called only when the dynamic table and its storage have room for an
    /// immediate insertion. After the policy agrees, the insertion can still
    /// not happen: the instruction may not fit the encoder stream limits, or the
    /// storage may fail to take the entry.
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: InsertCandidate<'_, N, V>,
    ) -> bool;

    /// Returns `true` if the field section being encoded should make the
    /// reference `candidate`. The default always does.
    ///
    /// For a field that an entry matches whole, the encoder asks about that
    /// entry first ([`ReferenceKind::Entry`]), unless the field's indexing is
    /// `Never`. If it makes no such reference, and the static table does not
    /// have the name either, it asks about the newest entry with the name that
    /// the peer is known to have ([`ReferenceKind::Name`]), which can be the
    /// entry just declined. If the policy declines that too, the field is
    /// written without the dynamic table. A field is not inserted while the table has it, so declining its
    /// entry does not make a newer copy.
    ///
    /// Not called when the static table has the whole field, when the
    /// outstanding sections are at the
    /// [limit](ReferenceCandidate::outstanding_limit), or on a stream that
    /// the encoder remembers as cancelled by the peer's decoder: no reference
    /// is made then.
    fn should_reference<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: ReferenceCandidate<'_, N, V>,
    ) -> bool {
        let _ = candidate;
        true
    }
}

/// The default [`DynamicTablePolicy`] used by connections unless configured
/// otherwise.
pub type DefaultDynamicTablePolicy = NameListPolicy;

#[derive(Clone, Debug, PartialEq, Eq)]
enum AllowedNames {
    Default,
    Custom(Vec<Bytes>),
}

/// A [`DynamicTablePolicy`] that inserts entries whose field name is in an
/// allowed lowercase ASCII list and whose entry size does not exceed
/// `table_capacity / divisor` (default divisor `4`, i.e. 25% of capacity).
///
/// [`NameListPolicy::default`] performs no heap allocation and allows the 11
/// common cross-request names `:authority`, `user-agent`, `accept`,
/// `accept-encoding`, `accept-language`, `origin`, `server`, `content-type`,
/// `cache-control`, `vary`, and `access-control-allow-origin` (excluding
/// `:path`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameListPolicy {
    names: AllowedNames,
    max_entry_divisor: NonZeroU64,
}

impl Default for NameListPolicy {
    fn default() -> Self {
        Self {
            names: AllowedNames::Default,
            max_entry_divisor: DEFAULT_MAX_ENTRY_DIVISOR,
        }
    }
}

impl NameListPolicy {
    /// Creates a policy allowing only the given `names` and using the default
    /// maximum entry size divisor (`4`).
    ///
    /// ASCII uppercase bytes in `names` are folded to lowercase to match HTTP/3
    /// lowercase field names ([RFC 9114 §4.2]); already-lowercase `Bytes`
    /// values are kept without copying.
    ///
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    pub fn new(names: impl IntoIterator<Item = Bytes>) -> Self {
        let normalized = names
            .into_iter()
            .map(|name| {
                if name.iter().any(u8::is_ascii_uppercase) {
                    let mut lower = name.to_vec();
                    lower.make_ascii_lowercase();
                    Bytes::from(lower)
                } else {
                    name
                }
            })
            .collect();
        Self {
            names: AllowedNames::Custom(normalized),
            max_entry_divisor: DEFAULT_MAX_ENTRY_DIVISOR,
        }
    }

    /// Sets the divisor applied to `table_capacity` when checking the maximum
    /// allowed `entry_size` (`entry_size <= table_capacity / divisor`).
    #[must_use = "use the returned value to retain this change"]
    pub const fn with_max_entry_divisor(mut self, divisor: NonZeroU64) -> Self {
        self.max_entry_divisor = divisor;
        self
    }

    fn contains_name(&self, name: &(impl AsBuf + ?Sized)) -> bool {
        match &self.names {
            AllowedNames::Default => DEFAULT_NAMES.iter().any(|allowed| wire_eq(name, allowed)),
            AllowedNames::Custom(names) => names.iter().any(|allowed| wire_eq(name, allowed)),
        }
    }
}

impl DynamicTablePolicy for NameListPolicy {
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        let max_entry_size = candidate.table_capacity().get() / self.max_entry_divisor;
        if candidate.entry_size().get() > max_entry_size {
            return false;
        }
        self.contains_name(candidate.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::buf::Chain;

    fn candidate<'a, N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        name: &'a N,
        value: &'a V,
        capacity: u64,
        used: u64,
    ) -> InsertCandidate<'a, N, V> {
        let entry_size = (name.as_buf().remaining() + value.as_buf().remaining() + 32) as u64;
        InsertCandidate::new(
            name,
            value,
            VarInt::try_from(entry_size).unwrap(),
            VarInt::try_from(capacity).unwrap(),
            VarInt::try_from(used).unwrap(),
        )
    }

    #[test]
    fn default_policy_allows_eleven_names_and_rejects_path() {
        let mut policy = NameListPolicy::default();
        for name in DEFAULT_NAMES {
            assert!(
                policy.should_insert(candidate(name, b"v", 4096, 0)),
                "expected default name {name:?} to be allowed"
            );
        }
        assert!(!policy.should_insert(candidate(b":path", b"/index.html", 4096, 0)));
        assert!(!policy.should_insert(candidate(b"x-custom", b"v", 4096, 0)));
    }

    #[test]
    fn default_policy_enforces_quarter_capacity_limit() {
        let mut policy = NameListPolicy::default();
        // capacity = 4096 -> max entry_size = 1024.
        // name ":authority" (10) + 32 = 42 -> value of 982 gives entry_size = 1024.
        let fit = alloc::vec![b'a'; 982];
        assert!(policy.should_insert(candidate(b":authority", &fit, 4096, 0)));

        let too_big = alloc::vec![b'a'; 983];
        assert!(!policy.should_insert(candidate(b":authority", &too_big, 4096, 0)));

        // Capacity < 32 can never accept any entry (minimum entry size is 32).
        assert!(!policy.should_insert(candidate(b"origin", b"", 31, 0)));
    }

    #[test]
    fn custom_name_list_and_divisor() {
        let mut policy = NameListPolicy::new([
            Bytes::from_static(b"X-Custom"),
            Bytes::from_static(b"x-other"),
        ])
        .with_max_entry_divisor(NonZeroU64::new(2).unwrap());

        assert!(policy.should_insert(candidate(b"x-custom", b"value", 128, 0)));
        assert!(!policy.should_insert(candidate(b":authority", b"example.com", 128, 0)));

        // capacity = 128, divisor = 2 -> max entry_size = 64.
        // "x-other" (7) + 32 = 39 -> 25 bytes value -> 64 (allowed), 26 bytes -> 65 (rejected).
        let fit = alloc::vec![b'x'; 25];
        assert!(policy.should_insert(candidate(b"x-other", &fit, 128, 0)));
        let over = alloc::vec![b'x'; 26];
        assert!(!policy.should_insert(candidate(b"x-other", &over, 128, 0)));
    }

    struct Segmented<'a>(&'a [u8], &'a [u8]);

    impl AsBuf for Segmented<'_> {
        type Buf<'a>
            = Chain<&'a [u8], &'a [u8]>
        where
            Self: 'a;

        fn as_buf(&self) -> Self::Buf<'_> {
            self.0.chain(self.1)
        }
    }

    #[test]
    fn both_name_lists_match_across_every_split_and_compare_exact_wire_bytes() {
        let mut default = NameListPolicy::default();
        let mut custom = NameListPolicy::new([Bytes::from_static(b"USER-AGENT")]);
        let name = *b"user-agent";
        let wrong_case = *b"User-agent";
        for split in 0..=name.len() {
            let allowed = Segmented(&name[..split], &name[split..]);
            let rejected = Segmented(&wrong_case[..split], &wrong_case[split..]);
            let allowed = candidate(&allowed, b"example", 4096, 0);
            let rejected = candidate(&rejected, b"example", 4096, 0);
            assert!(default.should_insert(allowed));
            assert!(custom.should_insert(allowed));
            assert!(!default.should_insert(rejected));
            assert!(!custom.should_insert(rejected));
            assert_ne!(allowed, rejected);
        }
    }

    #[test]
    fn segmented_candidate_retains_both_wire_values_after_a_policy_rejects_it() {
        let name = *b"user-agenc";
        let value = *b"abc\x80def";
        let segmented_name = Segmented(&name[..3], &name[3..]);
        let segmented_value = Segmented(&value[..4], &value[4..]);
        let segmented = candidate(&segmented_name, &segmented_value, 4096, 17);
        let contiguous: InsertCandidate<'_> = candidate(&name[..], &value[..], 4096, 17);
        assert!(!NameListPolicy::default().should_insert(segmented));
        assert_eq!(segmented, contiguous);
        assert!(IntoIter::new(segmented.name().as_buf()).eq(name));
        assert!(IntoIter::new(segmented.value().as_buf()).eq(value));
        assert_ne!(segmented, candidate(&name[..], b"abc\x81def", 4096, 17));
    }
}
