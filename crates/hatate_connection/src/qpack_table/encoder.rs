//! What this endpoint's encoder keeps of its dynamic table, which the
//! instructions of the peer's decoder refer to ([RFC 9204 §4.4]).
//!
//! [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
use hatate_qpack::decoder_instruction::DecoderInstruction;
use snafu::Snafu;

/// An instruction of the peer's decoder cannot be applied to what this
/// endpoint's encoder has sent ([RFC 9204 §4.4]).
///
/// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum DecoderInstructionError {
    /// A Section Acknowledgment for a stream with no field section
    /// outstanding that refers to the dynamic table ([RFC 9204 §4.4.1]).
    ///
    /// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
    #[snafu(display(
        "a section acknowledgment for no outstanding section that refers to the table"
    ))]
    NothingToAcknowledge,
    /// An Insert Count Increment that raises the Known Received Count above
    /// the number of entries this endpoint inserted ([RFC 9204 §4.4.3]).
    ///
    /// [RFC 9204 §4.4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.3
    #[snafu(display("an insert count increment beyond the {inserted} entries inserted"))]
    IncrementBeyondInserted {
        /// How many entries were inserted.
        inserted: u64,
    },
}

/// The state of this endpoint's encoder that the peer's decoder instructions
/// refer to: how many entries it inserted, and how many of them the peer's
/// decoder has acknowledged to hold.
#[derive(Debug, Default)]
pub(crate) struct EncoderTable {
    inserted: u64,
    known_received: u64,
}

impl EncoderTable {
    /// A table to which this endpoint has inserted nothing.
    pub(crate) const fn new() -> Self {
        Self {
            inserted: 0,
            known_received: 0,
        }
    }

    /// The number of entries this endpoint inserted.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by this endpoint's encoder once it refers to the dynamic table, which comes later"
        )
    )]
    pub(crate) const fn inserted(&self) -> u64 {
        self.inserted
    }

    /// The Known Received Count ([RFC 9204 §2.1.4]).
    ///
    /// [RFC 9204 §2.1.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.4
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by this endpoint's encoder once it refers to the dynamic table, which comes later"
        )
    )]
    pub(crate) const fn known_received(&self) -> u64 {
        self.known_received
    }

    /// Applies an instruction the peer's decoder sent.
    ///
    /// A field section of this endpoint never refers to the table, so no
    /// section is outstanding for an acknowledgment to name; a stream
    /// cancellation needs none ([RFC 9204 §4.4.2]).
    ///
    /// # Errors
    ///
    /// [`DecoderInstructionError`] when the instruction refers to more than
    /// was sent.
    ///
    /// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
    pub(crate) fn apply<M>(
        &mut self,
        instruction: &DecoderInstruction<M>,
    ) -> Result<(), DecoderInstructionError> {
        match instruction {
            DecoderInstruction::SectionAcknowledgment(_) => {
                Err(DecoderInstructionError::NothingToAcknowledge)
            }
            DecoderInstruction::StreamCancellation(_) => Ok(()),
            DecoderInstruction::InsertCountIncrement(increment) => {
                let increment = increment.increment.value.value().get().get();
                match self.known_received.checked_add(increment) {
                    Some(known) if known <= self.inserted => {
                        self.known_received = known;
                        Ok(())
                    }
                    _ => Err(DecoderInstructionError::IncrementBeyondInserted {
                        inserted: self.inserted,
                    }),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_encoder_has_inserted_nothing_to_be_known_received() {
        assert_eq!(EncoderTable::new().inserted(), 0);
        assert_eq!(EncoderTable::new().known_received(), 0);
    }
}
