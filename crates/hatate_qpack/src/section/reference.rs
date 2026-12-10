//! Dynamic table references in a field line (RFC 9204 §3.2.4–§3.2.6).

use super::count::{AbsoluteIndex, InsertCount};
use super::table::{DynamicEntry, DynamicTable};
use crate::integer::PrefixedInt;
use snafu::Snafu;

/// A field line refers to a dynamic table entry that the section cannot use.
#[derive(Debug, PartialEq, Eq, Snafu)]
pub enum ReferenceError {
    /// A relative index is not below Base, so it would stand for an
    /// absolute index below zero (RFC 9204 §3.2.5).
    #[snafu(display("relative index {index} is not below base {base}"))]
    RelativeIndexOutOfRange {
        /// The relative index as read.
        index: PrefixedInt,
        /// The Base of the section.
        base: InsertCount,
    },
    /// A post-Base index added to Base overflows `u64`.
    #[snafu(display("post-base index {index} with base {base} overflows u64"))]
    PostBaseOverflow {
        /// The post-Base index as read.
        index: PrefixedInt,
        /// The Base of the section.
        base: InsertCount,
    },
    /// The entry's absolute index is not below the section's Required Insert
    /// Count, so the section did not declare that it needs the entry
    /// (RFC 9204 §2.2.3).
    #[snafu(display(
        "absolute index {absolute_index} is not below required insert count {required_insert_count}"
    ))]
    NotRequired {
        /// The absolute index of the entry.
        absolute_index: AbsoluteIndex,
        /// The Required Insert Count of the section.
        required_insert_count: InsertCount,
    },
    /// The table has evicted the entry (RFC 9204 §2.2.3).
    #[snafu(display("dynamic table entry {absolute_index} has been evicted"))]
    Evicted {
        /// The absolute index of the entry.
        absolute_index: AbsoluteIndex,
    },
}

/// The table and the numbers of a section that its references resolve
/// against.
pub(super) struct References<'t, T> {
    pub(super) table: &'t T,
    pub(super) required_insert_count: InsertCount,
    pub(super) base: InsertCount,
}

impl<T: DynamicTable> References<'_, T> {
    /// The entry that a relative index refers to: absolute index
    /// Base − 1 − `index` (RFC 9204 §3.2.5).
    pub(super) fn relative(
        &self,
        index: PrefixedInt,
    ) -> Result<DynamicEntry<T::Bytes>, ReferenceError> {
        let absolute = self
            .base
            .get()
            .checked_sub(index.get())
            .and_then(|above_zero| above_zero.checked_sub(1))
            .map(AbsoluteIndex::new)
            .ok_or(ReferenceError::RelativeIndexOutOfRange {
                index,
                base: self.base,
            })?;
        self.absolute(absolute)
    }

    /// The entry that a post-Base index refers to: absolute index
    /// Base + `index` (RFC 9204 §3.2.6).
    pub(super) fn post_base(
        &self,
        index: PrefixedInt,
    ) -> Result<DynamicEntry<T::Bytes>, ReferenceError> {
        let absolute = self
            .base
            .get()
            .checked_add(index.get())
            .map(AbsoluteIndex::new)
            .ok_or(ReferenceError::PostBaseOverflow {
                index,
                base: self.base,
            })?;
        self.absolute(absolute)
    }

    fn absolute(
        &self,
        absolute_index: AbsoluteIndex,
    ) -> Result<DynamicEntry<T::Bytes>, ReferenceError> {
        if !absolute_index.is_before(self.required_insert_count) {
            return Err(ReferenceError::NotRequired {
                absolute_index,
                required_insert_count: self.required_insert_count,
            });
        }
        self.table
            .entry(absolute_index)
            .ok_or(ReferenceError::Evicted { absolute_index })
    }
}
