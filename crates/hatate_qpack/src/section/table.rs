//! What a section reads from the decoder's dynamic table (RFC 9204 §3.2).
//!
//! The table's contents belong to whoever keeps the decoder's state. Reading
//! a section needs only three things from it, which [`DynamicTable`] names.

use super::{AbsoluteIndex, InsertCount};
use bytes::Bytes;
use sakuya_var_int::VarInt;

/// The name and the value of one dynamic table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicEntry<B> {
    /// The field name.
    pub name: B,
    /// The field value.
    pub value: B,
}

/// The decoder's dynamic table as a section reads it: how large it may grow,
/// how many entries it has received, and the entries that are still in it.
///
/// Entries are addressed by absolute index (RFC 9204 §3.2.4): the first
/// entry inserted has index 0, and the index of each next insertion is one
/// larger, whether or not earlier entries have since been evicted.
pub trait DynamicTable {
    /// The octets of a name or a value, shared with the table or copied from
    /// it. A field read from the section holds a clone for as long as the
    /// application keeps the field.
    type Bytes: Clone + AsRef<[u8]>;

    /// The maximum capacity of the table in octets that this endpoint allows
    /// the peer's encoder (SETTINGS_QPACK_MAX_TABLE_CAPACITY, RFC 9204
    /// §3.2.3, §5), the capacity from which a section's Required Insert
    /// Count is encoded (§4.5.1.1). It is not the table's current capacity.
    fn max_capacity(&self) -> VarInt;

    /// The total number of insertions the table has received, evicted
    /// entries included (TotalNumberOfInserts, RFC 9204 §4.5.1.1; the
    /// Insert Count, §3.2.4). A section whose Required Insert Count is
    /// larger than this is blocked (§2.1.2).
    fn total_inserts(&self) -> InsertCount;

    /// The entry with this absolute index, or `None` if the table has
    /// evicted it or has not received it.
    fn entry(&self, absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Self::Bytes>>;
}

/// A table that can never hold an entry: its maximum capacity is zero (the
/// value of SETTINGS_QPACK_MAX_TABLE_CAPACITY until it is changed, RFC 9204
/// §5) and nothing has been inserted. A section read against it has only
/// static references and a Required Insert Count of zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EmptyTable;

impl DynamicTable for EmptyTable {
    type Bytes = Bytes;

    fn max_capacity(&self) -> VarInt {
        VarInt::ZERO
    }

    fn total_inserts(&self) -> InsertCount {
        InsertCount::ZERO
    }

    fn entry(&self, _absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Bytes>> {
        None
    }
}
