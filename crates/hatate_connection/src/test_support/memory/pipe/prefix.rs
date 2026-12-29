//! A prefix that the resets the transport chooses keep, once it is written.
use super::{End, MemorySendStream, Pipe, lock, waiting::Copied, waiting::slot};
use crate::quic::RequirePrefix;
use core::task::Waker;
use hatate_wire::error_code::ErrorCode;
use sakuya_var_int::VarInt;
use snafu::Snafu;

/// Why the memory layer does not keep a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryPrefixError {
    /// The layer already ended.
    Closed,
    /// This direction was finished or reset, or the peer stopped it.
    Ended,
}

#[derive(Clone, Copy, Default)]
pub(super) enum Prefix {
    #[default]
    None,
    // Simulated STOP on prefixed bidirectional streams only. A normal
    // request on the same layer must still open and write normally.
    StopOnRequire(ErrorCode),
    Required(VarInt),
}

impl Pipe {
    pub(in crate::test_support::memory) fn stop_on_prefix(&mut self, code: ErrorCode) {
        self.prefix = Prefix::StopOnRequire(code);
    }

    pub(super) fn required_prefix(&self) -> Option<VarInt> {
        match self.prefix {
            Prefix::Required(end) => Some(end),
            Prefix::None | Prefix::StopOnRequire(_) => None,
        }
    }

    /// Whether an open direction lacks a part of its required prefix, so
    /// that a stop waits for the write that completes it.
    pub(super) fn lacks_prefix(&self) -> bool {
        self.end == End::Open
            && self
                .required_prefix()
                .is_some_and(|end| self.submitted().is_some_and(|written| written < end))
    }

    /// Resets the direction as the peer's stop asks, unless it still lacks
    /// its prefix.
    pub(super) fn answer_stop(&mut self) {
        let Some(code) = self.stopped else { return };
        if self.acknowledged || self.lacks_prefix() {
            return;
        }
        if !matches!(self.end, End::Open | End::Finished) {
            return;
        }
        let reliable = match self.required_prefix() {
            Some(end) => end,
            None if self.reset_reply_on_stop => VarInt::ZERO,
            None => return,
        };
        if self.submitted().is_some_and(|written| written < reliable) {
            // It was finished before its prefix was written.
            self.end = End::Reset(code);
            self.wake_reader();
            self.wake_writers();
        } else {
            let _ = self.reset_at(code, reliable);
        }
    }

    /// How much of `wanted` a write takes now. Both ordinary and lent writes
    /// leave the caller's bytes alone while there is no room.
    pub(super) fn write_allowance(
        &mut self,
        copy: &mut Copied,
        task: &mut Waker,
        wanted: usize,
    ) -> Option<usize> {
        let Some(budget) = &mut self.budget else {
            return Some(wanted);
        };
        if budget.left == 0 {
            core::mem::swap(slot(&mut budget.waiting, copy), task);
            return None;
        }
        Some(wanted.min(budget.left))
    }
}

impl RequirePrefix for MemorySendStream {
    type PrefixOptions = ();
    type PrefixError = MemoryPrefixError;

    fn require_prefix(&mut self, end: VarInt) -> Result<(), MemoryPrefixError> {
        let mut pipe = lock(&self.pipe);
        if pipe.write_layer_ended() {
            return Err(MemoryPrefixError::Closed);
        }
        if pipe.writable().is_err() {
            return Err(MemoryPrefixError::Ended);
        }
        let before = pipe.prefix;
        pipe.prefix = Prefix::Required(match before {
            Prefix::Required(earlier) => earlier.max(end),
            Prefix::None | Prefix::StopOnRequire(_) => end,
        });
        if let Prefix::StopOnRequire(code) = before {
            pipe.stop(code);
        }
        Ok(())
    }
}
