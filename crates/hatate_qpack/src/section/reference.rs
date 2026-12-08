//! Dynamic table references in a field line (RFC 9204 §3.2.4–§3.2.6).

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
        base: u64,
    },
    /// The entry's absolute index is not below the section's Required Insert
    /// Count, so the section did not declare that it needs the entry
    /// (RFC 9204 §2.2.3). It can be beyond a `u64` for a post-Base index.
    #[snafu(display(
        "absolute index {absolute_index} is not below required insert count {required_insert_count}"
    ))]
    NotRequired {
        /// The absolute index of the entry.
        absolute_index: u128,
        /// The Required Insert Count of the section.
        required_insert_count: u64,
    },
    /// The table has evicted the entry (RFC 9204 §2.2.3).
    #[snafu(display("dynamic table entry {absolute_index} has been evicted"))]
    Evicted {
        /// The absolute index of the entry.
        absolute_index: u64,
    },
}

/// The table and the numbers of a section that its references resolve
/// against.
pub(super) struct References<'t, T> {
    pub(super) table: &'t T,
    pub(super) required_insert_count: u64,
    pub(super) base: u64,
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
            .checked_sub(index.get())
            .and_then(|above_zero| above_zero.checked_sub(1))
            .ok_or(ReferenceError::RelativeIndexOutOfRange {
                index,
                base: self.base,
            })?;
        self.absolute(u128::from(absolute))
    }

    /// The entry that a post-Base index refers to: absolute index
    /// Base + `index` (RFC 9204 §3.2.6).
    pub(super) fn post_base(
        &self,
        index: PrefixedInt,
    ) -> Result<DynamicEntry<T::Bytes>, ReferenceError> {
        self.absolute(u128::from(self.base) + u128::from(index.get()))
    }

    fn absolute(&self, absolute_index: u128) -> Result<DynamicEntry<T::Bytes>, ReferenceError> {
        // A value below the Required Insert Count fits a `u64`.
        let absolute = u64::try_from(absolute_index)
            .ok()
            .filter(|&absolute| absolute < self.required_insert_count)
            .ok_or(ReferenceError::NotRequired {
                absolute_index,
                required_insert_count: self.required_insert_count,
            })?;
        self.table.entry(absolute).ok_or(ReferenceError::Evicted {
            absolute_index: absolute,
        })
    }
}
