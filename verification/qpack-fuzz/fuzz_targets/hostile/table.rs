//! A model of the dynamic table of the endpoint's decoder: which instructions
//! it takes, and how many entries there are.
use std::collections::VecDeque;

use super::{Input, prefixed};

/// SETTINGS_QPACK_MAX_TABLE_CAPACITY, which the endpoint advertises
/// (`hatate_connection` has it as a constant).
pub const TABLE_CAPACITY: u64 = 4096;

/// Names of the static table, by index, and their lengths.
const STATIC_NAMES: [(u64, usize); 3] = [(0, 10), (31, 15), (95, 10)];

/// The sizes of the entries, the oldest first (RFC 9204 §3.2).
#[derive(Default)]
pub struct Table {
    capacity: u64,
    pub entries: VecDeque<u64>,
    names: VecDeque<usize>,
    pub inserts: u64,
}

impl Table {
    fn shrink_to(&mut self, limit: u64) {
        while self.entries.iter().sum::<u64>() > limit {
            self.entries.pop_front();
            self.names.pop_front();
        }
    }

    /// Whether the entry fits.
    fn insert(&mut self, name: usize, value: usize) -> bool {
        let size = (name + value) as u64 + 32;
        if size > self.capacity {
            return false;
        }
        self.shrink_to(self.capacity - size);
        self.entries.push_back(size);
        self.names.push_back(name);
        self.inserts += 1;
        true
    }

    /// The place of the entry with the relative index `index`, 0 the newest.
    fn relative(&self, index: u64) -> Option<usize> {
        (self.entries.len() as u64)
            .checked_sub(index.checked_add(1)?)
            .map(|place| place as usize)
    }

    /// The instruction for the encoder stream that `input` describes, and
    /// whether the endpoint takes it.
    pub fn instruction(&mut self, input: &mut Input<'_>) -> (Vec<u8>, bool) {
        let kind = input.byte() % 6;
        let index = u64::from(input.byte());
        let length = usize::from(input.byte());
        let mut value = prefixed(0, 7, length as u64);
        value.resize(value.len() + length, b'v');
        let (fits, mut octets) = match kind {
            0 => {
                let capacity = index * 24;
                let fits = capacity <= TABLE_CAPACITY;
                if fits {
                    self.capacity = capacity;
                    self.shrink_to(capacity);
                }
                return (prefixed(0x20, 5, capacity), fits);
            }
            1 => {
                let place = self.relative(index % 8);
                let entry = place.map(|place| (self.entries[place], self.names[place]));
                let fits =
                    entry.is_some_and(|(size, name)| self.insert(name, size as usize - 32 - name));
                return (prefixed(0, 5, index % 8), fits);
            }
            2 => {
                let (index, name) = STATIC_NAMES[(index % 3) as usize];
                (self.insert(name, length), prefixed(0xc0, 6, index))
            }
            3 => {
                let name = self.relative(index % 8).map(|place| self.names[place]);
                let fits = name.is_some_and(|name| self.insert(name, length));
                (fits, prefixed(0x80, 6, index % 8))
            }
            _ => {
                let name = index as usize % 40 + 1;
                let mut octets = prefixed(0x40, 5, name as u64);
                octets.resize(octets.len() + name, b'n');
                (self.insert(name, length), octets)
            }
        };
        octets.extend(value);
        (octets, fits)
    }

    /// The Required Insert Count `required` in the prefix of a field section
    /// (RFC 9204 §4.5.1.1).
    pub fn required(required: u64) -> Vec<u8> {
        match required {
            0 => vec![0],
            required => prefixed(0, 8, required % (2 * (TABLE_CAPACITY / 32)) + 1),
        }
    }
}
