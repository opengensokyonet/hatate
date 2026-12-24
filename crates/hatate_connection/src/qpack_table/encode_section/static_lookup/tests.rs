//! The sorted names give what a comparison with every entry gives.
use alloc::{vec, vec::Vec};

use bytes::Buf as _;
use hatate_qpack::static_table::ENTRIES;

use super::lookup_static;

/// Compares the line with each entry in turn.
fn by_each_entry(name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
    (
        ENTRIES.iter().position(|entry| *entry == (name, value)),
        ENTRIES.iter().position(|entry| entry.0 == name),
    )
}

fn found(name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
    let found = lookup_static(name, value);
    assert_eq!(
        found,
        by_each_entry(name, value),
        "{}: {}",
        name.escape_ascii(),
        value.escape_ascii()
    );
    found
}

#[test]
fn every_entry_is_found_at_its_own_position() {
    for (position, (name, value)) in ENTRIES.into_iter().enumerate() {
        assert_eq!(found(name, value).0, Some(position));
    }
}

#[test]
fn every_entry_is_found_at_every_split() {
    for (position, (name, value)) in ENTRIES.into_iter().enumerate() {
        let expected = by_each_entry(name, value);
        assert_eq!(expected.0, Some(position));
        for split in 0..=name.len() {
            let (first, last) = name.split_at(split);
            assert_eq!(lookup_static(&first.chain(last), value), expected);
        }
        for split in 0..=value.len() {
            let (first, last) = value.split_at(split);
            assert_eq!(lookup_static(name, &first.chain(last)), expected);
        }
    }
}

#[test]
fn a_name_with_any_value_is_found_as_by_each_entry() {
    let mut only_named = 0;
    for (name, _) in ENTRIES {
        // The values of every entry, of this name and of others.
        for (_, value) in ENTRIES {
            let (exact, named) = found(name, value);
            assert!(named.is_some());
            only_named += usize::from(exact.is_none());
        }
        for value in [&b"no entry has this"[..], b"get ", b"Get", b"\0"] {
            assert_eq!(found(name, value).0, None);
        }
    }
    assert_ne!(only_named, 0);
}

#[test]
fn a_name_that_is_not_in_the_table_is_not_found() {
    let mut names: Vec<Vec<u8>> = (0..64).map(|length| vec![b'a'; length]).collect();
    for (name, _) in ENTRIES {
        // Of the same length, one octet shorter, and one longer.
        names.push(name.to_ascii_uppercase());
        names.push(name[1..].to_vec());
        names.push(name[..name.len() - 1].to_vec());
        names.push([name, b"s"].concat());
        let mut last = name.to_vec();
        *last.last_mut().unwrap() ^= 1;
        names.push(last);
    }
    for name in names {
        for value in [&b""[..], b"GET", b"200"] {
            assert_eq!(found(&name, value), (None, None));
        }
    }
}
