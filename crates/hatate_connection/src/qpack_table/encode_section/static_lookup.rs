//! Where a field line is in the static table.
//!
//! A search compares the name with the names of its length only, once each,
//! and the value with the values of that name. The table is fixed, so the
//! compiler sorts its names.
use bytes::Buf as _;
use hatate_qpack::static_table::ENTRIES;
use nitori_bytes::AsBuf;

use crate::qpack_table::wire_eq;

#[cfg(test)]
mod tests;

/// The length of the longest name.
const LONGEST: usize = longest();

static NAMES: Names = Names::sorted();

/// The names of the table, each by the position of its first entry.
struct Names {
    /// The first entries: those of shorter names first, and those of names of
    /// one length in the order of the table. The rest of it is not used.
    first: [u8; ENTRIES.len()],
    /// The names of `length` octets are in `first` from `begin[length]` to
    /// `begin[length + 1]`.
    begin: [u8; LONGEST + 2],
    /// For each entry, the next one of the same name.
    next: [Option<u8>; ENTRIES.len()],
}

impl Names {
    const fn sorted() -> Self {
        let mut names = Self {
            first: [0; ENTRIES.len()],
            begin: [0; LONGEST + 2],
            next: [None; ENTRIES.len()],
        };
        let mut found = 0;
        let mut length = 0;
        while length <= LONGEST {
            names.begin[length] = found as u8;
            let mut position = 0;
            while position < ENTRIES.len() {
                if ENTRIES[position].0.len() == length {
                    match previous(position) {
                        Some(previous) => names.next[previous] = Some(position as u8),
                        None => {
                            names.first[found] = position as u8;
                            found += 1;
                        }
                    }
                }
                position += 1;
            }
            length += 1;
        }
        names.begin[LONGEST + 1] = found as u8;
        names
    }

    /// The first entries of the names of `length` octets.
    fn of_length(&self, length: usize) -> &[u8] {
        if length > LONGEST {
            return &[];
        }
        &self.first[usize::from(self.begin[length])..usize::from(self.begin[length + 1])]
    }
}

const fn longest() -> usize {
    let mut longest = 0;
    let mut position = 0;
    while position < ENTRIES.len() {
        if ENTRIES[position].0.len() > longest {
            longest = ENTRIES[position].0.len();
        }
        position += 1;
    }
    longest
}

/// The last entry before `position` with the same name.
const fn previous(position: usize) -> Option<usize> {
    let mut before = position;
    while before > 0 {
        before -= 1;
        if same(ENTRIES[before].0, ENTRIES[position].0) {
            return Some(before);
        }
    }
    None
}

const fn same(one: &[u8], other: &[u8]) -> bool {
    if one.len() != other.len() {
        return false;
    }
    let mut octet = 0;
    while octet < one.len() {
        if one[octet] != other[octet] {
            return false;
        }
        octet += 1;
    }
    true
}

/// The position of the entry with `name` and `value`, and that of the first
/// entry with `name`.
pub(super) fn lookup_static(
    name: &(impl AsBuf + ?Sized),
    value: &(impl AsBuf + ?Sized),
) -> (Option<usize>, Option<usize>) {
    let named = NAMES
        .of_length(name.as_buf().remaining())
        .iter()
        .map(|&first| usize::from(first))
        .find(|&first| wire_eq(name, ENTRIES[first].0));
    let mut entry = named;
    while let Some(position) = entry {
        if wire_eq(value, ENTRIES[position].1) {
            return (Some(position), named);
        }
        entry = NAMES.next[position].map(usize::from);
    }
    (None, named)
}
