//! Dynamic table insertion counts and entry indices (RFC 9204 §3.2.4, §4.5.1).

use core::fmt;

/// A count of dynamic table insertions: either a table's total insertions
/// (TotalNumberOfInserts, RFC 9204 §4.5.1.1), a section's Required Insert
/// Count (§2.1.2), or its Base (§4.5.1.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InsertCount(u64);

impl InsertCount {
    /// Zero insertions.
    pub const ZERO: Self = Self(0);

    /// Wraps a raw insertion count.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the numeric insertion count.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns whether the insertion count is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Adds `rhs`, returning `None` on `u64` overflow.
    pub const fn checked_add(self, rhs: u64) -> Option<Self> {
        match self.0.checked_add(rhs) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Subtracts `rhs`, returning `None` on underflow.
    pub const fn checked_sub(self, rhs: u64) -> Option<Self> {
        match self.0.checked_sub(rhs) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Returns the count after one more insertion, or `None` on `u64` overflow.
    pub const fn next(self) -> Option<Self> {
        self.checked_add(1)
    }

    /// Returns the Required Insert Count needed to cover `index`
    /// (`index + 1`), or `None` if `index` is `u64::MAX`.
    pub const fn after(index: AbsoluteIndex) -> Option<Self> {
        match index.get().checked_add(1) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

impl fmt::Display for InsertCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The zero-based absolute index of an entry inserted into the dynamic table
/// (RFC 9204 §3.2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbsoluteIndex(u64);

impl AbsoluteIndex {
    /// The first entry inserted into the dynamic table.
    pub const ZERO: Self = Self(0);

    /// Wraps a raw absolute entry index.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the numeric absolute index.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Adds `rhs`, returning `None` on `u64` overflow.
    pub const fn checked_add(self, rhs: u64) -> Option<Self> {
        match self.0.checked_add(rhs) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Subtracts `rhs`, returning `None` on underflow.
    pub const fn checked_sub(self, rhs: u64) -> Option<Self> {
        match self.0.checked_sub(rhs) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Returns whether this entry was inserted before `count` was reached
    /// (`self < count`).
    pub const fn is_before(self, count: InsertCount) -> bool {
        self.0 < count.0
    }
}

impl fmt::Display for AbsoluteIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_count_and_absolute_index_boundaries() {
        assert!(InsertCount::ZERO.is_zero());
        assert_eq!(InsertCount::ZERO.get(), 0);
        assert_eq!(InsertCount::ZERO.next(), Some(InsertCount::new(1)));
        assert_eq!(InsertCount::ZERO.checked_sub(1), None);
        assert_eq!(InsertCount::ZERO.checked_add(0), Some(InsertCount::ZERO));

        let max_count = InsertCount::new(u64::MAX);
        assert!(!max_count.is_zero());
        assert_eq!(max_count.get(), u64::MAX);
        assert_eq!(max_count.next(), None);
        assert_eq!(max_count.checked_add(1), None);
        assert_eq!(max_count.checked_sub(u64::MAX), Some(InsertCount::ZERO));

        assert_eq!(
            InsertCount::after(AbsoluteIndex::ZERO),
            Some(InsertCount::new(1))
        );
        assert_eq!(
            InsertCount::after(AbsoluteIndex::new(u64::MAX - 1)),
            Some(max_count)
        );
        assert_eq!(InsertCount::after(AbsoluteIndex::new(u64::MAX)), None);

        let max_index = AbsoluteIndex::new(u64::MAX);
        assert_eq!(AbsoluteIndex::ZERO.checked_sub(1), None);
        assert_eq!(max_index.checked_add(1), None);
        assert_eq!(max_index.checked_sub(u64::MAX), Some(AbsoluteIndex::ZERO));

        assert!(!AbsoluteIndex::ZERO.is_before(InsertCount::ZERO));
        assert!(AbsoluteIndex::ZERO.is_before(InsertCount::new(1)));
        assert!(AbsoluteIndex::new(u64::MAX - 1).is_before(max_count));
        assert!(!max_index.is_before(max_count));
    }
}
