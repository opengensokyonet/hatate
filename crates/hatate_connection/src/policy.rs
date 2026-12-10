//! QPACK dynamic table insertion policies ([RFC 9204 §3.2]).
//!
//! An encoder decides which fields are worth inserting into its dynamic table
//! using a [`DynamicTablePolicy`]. The connection calls the policy only for
//! fields whose indexing allows dynamic table insertion (`FieldIndexing::Allow`
//! and pseudo-headers); fields marked `NoInsert` or `Never` never consult it.
//!
//! [RFC 9204 §3.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2
use alloc::vec::Vec;
use core::num::NonZeroU64;

use bytes::Bytes;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InsertCandidate<'a> {
    name: &'a [u8],
    value: &'a [u8],
    entry_size: VarInt,
    table_capacity: VarInt,
    table_used: VarInt,
}

impl<'a> InsertCandidate<'a> {
    /// Creates a candidate view from validated table measurements.
    pub(crate) const fn new(
        name: &'a [u8],
        value: &'a [u8],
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
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The field value in wire bytes.
    pub const fn value(&self) -> &'a [u8] {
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

/// Policy deciding which eligible fields the QPACK encoder inserts into its
/// dynamic table.
///
/// The encoder consults [`should_insert`](Self::should_insert) only for fields
/// whose indexing permits dynamic table insertion (`FieldIndexing::Allow` and
/// pseudo-headers), and only when the dynamic table and encoder stream
/// currently have room for an immediate insertion. Fields marked `NoInsert` or
/// `Never` never call the policy.
pub trait DynamicTablePolicy {
    /// Returns `true` if `candidate` should be inserted into the dynamic table.
    ///
    /// Called only when the dynamic table and encoder stream currently have
    /// capacity for an immediate insertion.
    fn should_insert(&mut self, candidate: InsertCandidate<'_>) -> bool;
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
    pub const fn with_max_entry_divisor(mut self, divisor: NonZeroU64) -> Self {
        self.max_entry_divisor = divisor;
        self
    }

    fn contains_name(&self, name: &[u8]) -> bool {
        match &self.names {
            AllowedNames::Default => DEFAULT_NAMES.contains(&name),
            AllowedNames::Custom(names) => names.iter().any(|allowed| allowed.as_ref() == name),
        }
    }
}

impl DynamicTablePolicy for NameListPolicy {
    fn should_insert(&mut self, candidate: InsertCandidate<'_>) -> bool {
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

    fn candidate<'a>(
        name: &'a [u8],
        value: &'a [u8],
        capacity: u64,
        used: u64,
    ) -> InsertCandidate<'a> {
        let entry_size = (name.len() + value.len() + 32) as u64;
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
}
