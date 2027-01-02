//! The ends of streams that a session gives up, for when nothing borrows the
//! connection.
use alloc::vec::Vec;

use hatate_connection::{
    driver_declarations::Steps,
    quic::{AbortReading, PrefixOptions, SharedRead, SharedWrite, WtLayer},
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use sakuya_var_int::VarInt;

use super::{
    ActiveStreams, Sending, StreamResets,
    confirmed::Observer,
    heading::{Ending, Heading},
};
use crate::arrivals::Arrived;

/// The streams to stop, finish and reset, which dropping it does. The QUIC layer may
/// wake the tasks that wait on a stream from the very call that ends it, and
/// their handles borrow the connection. Not stable.
pub struct GivenUp<Y: WtLayer<R>, R>(Vec<Stream<Y, R>>);

enum Stream<Y: WtLayer<R>, R> {
    /// The session of the receiving end ended.
    Read(SharedRead<Y, R>),
    ReleaseRead {
        _io: SharedRead<Y, R>,
    },
    ReleaseWrite {
        _io: SharedWrite<Y, R>,
    },
    Waker {
        _waker: core::task::Waker,
    },
    Refuse {
        read: SharedRead<Y, R>,
        send: Option<SharedWrite<Y, R>>,
        code: ErrorCode,
        resets: StreamResets,
    },
    Header {
        _header: hatate_wire_web_transport::StreamHeader<hatate_connection::quic::Metadata<Y>>,
    },
    /// The session of the sending end ended. Keep the prefix if negotiated.
    Write {
        end: SharedWrite<Y, R>,
        prefix: Option<VarInt>,
    },
    /// The driver is done with the header. The options of the header can run
    /// code of the QUIC layer when they are dropped.
    Headed(Heading<SharedWrite<Y, R>, PrefixOptions<Y>>),
    /// The transport is done with the direction. The handle can be the last of
    /// it, whose drop can run code of the QUIC layer.
    Confirmed(Observer<SharedWrite<Y, R>>),
    /// The application did not take it, and does not get it any more.
    Arrived {
        stream: Option<Arrived<Y>>,
        code: ErrorCode,
        resets: StreamResets,
    },
}

impl<Y: WtLayer<R>, R> Default for GivenUp<Y, R> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

/// Each by itself: a task that one wakes may panic, and the others end all the
/// same.
impl<Y: WtLayer<R>, R> Drop for GivenUp<Y, R> {
    fn drop(&mut self) {
        let mut steps = Steps::new();
        for stream in self.0.drain(..) {
            steps.run(|| drop(stream));
        }
        steps.finish();
    }
}

impl<Y: WtLayer<R>, R> GivenUp<Y, R> {
    pub(crate) fn release_read(&mut self, io: SharedRead<Y, R>) {
        self.0.push(Stream::ReleaseRead { _io: io })
    }
    pub(crate) fn release_write(&mut self, io: SharedWrite<Y, R>) {
        self.0.push(Stream::ReleaseWrite { _io: io })
    }
    pub(crate) fn release_waker(&mut self, waker: core::task::Waker) {
        self.0.push(Stream::Waker { _waker: waker })
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn header(
        &mut self,
        h: hatate_wire_web_transport::StreamHeader<hatate_connection::quic::Metadata<Y>>,
    ) {
        self.0.push(Stream::Header { _header: h })
    }
    pub(crate) fn refuse(
        &mut self,
        read: SharedRead<Y, R>,
        send: Option<SharedWrite<Y, R>>,
        code: ErrorCode,
        resets: StreamResets,
    ) {
        self.0.push(Stream::Refuse {
            read,
            send,
            code,
            resets,
        })
    }
    fn read(&mut self, end: SharedRead<Y, R>) {
        self.0.push(Stream::Read(end));
    }

    /// Resets `end`, whose session ended.
    fn write(&mut self, end: SharedWrite<Y, R>, prefix: Option<VarInt>) {
        self.0.push(Stream::Write { end, prefix });
    }

    /// Ends the stream of `heading` as asked for.
    pub(super) fn headed(&mut self, heading: Heading<SharedWrite<Y, R>, PrefixOptions<Y>>) {
        self.0.push(Stream::Headed(heading));
    }

    /// Drops the handle of a direction that the transport is done with.
    pub(super) fn confirmed(&mut self, observer: Observer<SharedWrite<Y, R>>) {
        self.0.push(Stream::Confirmed(observer));
    }

    fn arrived(&mut self, stream: Arrived<Y>, code: ErrorCode, resets: StreamResets) {
        let stream = Some(stream);
        self.0.push(Stream::Arrived {
            stream,
            code,
            resets,
        });
    }
}

impl<Y: WtLayer<R>, R> Drop for Stream<Y, R> {
    fn drop(&mut self) {
        match self {
            Self::Read(end) => end.abort_reading(WT_SESSION_GONE),
            Self::Write { end, prefix } => {
                Ending::Reset(WT_SESSION_GONE, *prefix).end(end);
            }
            Self::Headed(heading) => heading.end(),
            Self::Confirmed(_)
            | Self::ReleaseRead { .. }
            | Self::ReleaseWrite { .. }
            | Self::Waker { .. }
            | Self::Header { .. } => {}
            Self::Refuse {
                read,
                send,
                code,
                resets,
            } => {
                let mut steps = Steps::new();
                steps.run(|| read.abort_reading(*code));
                if let Some(send) = send {
                    steps.run(|| Ending::Reset(*code, resets.prefix(VarInt::ZERO)).end(send));
                }
                steps.finish();
            }
            Self::Arrived {
                stream,
                code,
                resets,
            } => {
                if let Some(stream) = stream.take() {
                    stream.reject_with(*code, *resets);
                }
            }
        }
    }
}

impl<Y: WtLayer<R>, R> ActiveStreams<Y, R> {
    /// Moves the streams that this gave up into `later`, and leaves no room for
    /// them behind: a session can end with many.
    pub(crate) fn give_up_to(&mut self, later: &mut GivenUp<Y, R>) {
        let mut given_up = core::mem::take(&mut self.given_up);
        if later.0.is_empty() {
            core::mem::swap(&mut later.0, &mut given_up.0);
        } else {
            later.0.append(&mut given_up.0);
        }
    }

    /// The connection must finish reliable prefixes even after the session
    /// disappears. Keep only that work and effects awaiting the outer loan.
    pub(crate) fn retire_into(&mut self, background: &mut Self) {
        if let Some(driver) = self.driver.take() {
            background.wakes.discard(driver);
        }
        if let Some(id) = self.shared_send.take() {
            background.shared_unidirectional(id);
        }
        if self.headings.transfer_to(&mut background.headings) {
            background.wake_driver();
        }
        self.give_up_to(&mut background.given_up);
    }

    /// Rejects a stream that the application did not take.
    pub(crate) fn reject(&mut self, stream: Arrived<Y>, code: ErrorCode) {
        self.reject_with(stream, code, StreamResets::Reliable);
    }

    pub(crate) fn reject_with(
        &mut self,
        stream: Arrived<Y>,
        code: ErrorCode,
        resets: StreamResets,
    ) {
        self.given_up.arrived(stream, code, resets);
        self.wakes.note_later();
    }

    /// Ends every stream of the session, and wakes the tasks that wait on one.
    pub(crate) fn end(&mut self) {
        for (writer, head) in self.detached.end() {
            self.given_up.write(writer, head);
        }
        for mut end in core::mem::take(&mut self.reads).into_values().flatten() {
            end.wake(&mut self.wakes);
            self.given_up.read(end.quic);
        }
        // A reset before the header is whole could not name the session. The
        // driver does it after the header.
        for heading in self.headings.parked_mut() {
            heading.reset(WT_SESSION_GONE);
        }
        for (id, sending) in core::mem::take(&mut self.writes) {
            let Some(Sending {
                mut end,
                prefix: head,
                refused,
                ..
            }) = sending
            else {
                continue;
            };
            end.wake(&mut self.wakes);
            if !refused && self.headings.get_mut(id).is_none() {
                self.given_up.write(end.quic, head);
            } else {
                self.given_up.release_write(end.quic);
            }
        }
        if let Some(mut flow) = self.flow.take() {
            flow.notify(&mut self.wakes);
            flow.accounts.release(&mut self.given_up);
        }
        self.credit.wake();
        self.until_end.wake();
        self.wakes.note_later();
    }
}

#[cfg(test)]
mod tests;
