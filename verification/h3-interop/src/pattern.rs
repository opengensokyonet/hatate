//! Content whose every octet follows from its offset, so that either side can
//! make any length of it and check what it receives without keeping it.

use bytes::Bytes;

/// The octet at offset `n` is `n` modulo this. It is prime, so a shift by a
/// round number of octets shows.
const PERIOD: u8 = 251;
/// The octets given at once: a whole number of periods.
const BLOCK: usize = PERIOD as usize * 256;

/// The content of one length, in chunks.
pub(crate) struct Pattern {
    block: Bytes,
    left: u64,
}

impl Pattern {
    /// The first `length` octets.
    pub(crate) fn new(length: u64) -> Self {
        Self {
            block: (0..PERIOD).cycle().take(BLOCK).collect(),
            left: length,
        }
    }
}

impl Iterator for Pattern {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        let count = usize::try_from(self.left).map_or(BLOCK, |left| left.min(BLOCK));
        // no more than what is left
        self.left -= count as u64;
        (count > 0).then(|| self.block.slice(..count))
    }
}

/// The offset of the first octet of `chunk`, which starts at `offset`, that is
/// not the content's.
pub(crate) fn first_difference(offset: u64, chunk: &[u8]) -> Option<u64> {
    (offset..)
        .zip(chunk)
        .find(|(at, octet)| at % u64::from(PERIOD) != u64::from(**octet))
        .map(|(at, _)| at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chunks_make_up_the_content() {
        for length in [0, 1, BLOCK as u64, BLOCK as u64 + 1, 3 * BLOCK as u64 - 7] {
            let mut offset = 0;
            for chunk in Pattern::new(length) {
                assert_eq!(first_difference(offset, &chunk), None);
                offset += chunk.len() as u64;
            }
            assert_eq!(offset, length);
        }
    }

    #[test]
    fn a_wrong_octet_is_found() {
        assert_eq!(first_difference(250, &[250, 0, 1]), None);
        assert_eq!(first_difference(250, &[250, 0, 2]), Some(252));
    }
}
