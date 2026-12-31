//! Borrow the session direction only across a synchronous call.
//! Do not keep a connection loan during application buffer callbacks.
use super::*;
use nitori_io::{Filled, LentBuffer, WriteLent, WriteLentResult};

type ReadPoll<S, T> = Poll<Result<Option<T>, StreamError<quic::ReceiveError<Layer<S>>>>>;

struct Reading<'a, S: WebTransportConnection> {
    session: &'a SessionAddress<S>,
    stream: StreamId,
    end: Option<End<Reader<S>>>,
}

impl<S: WebTransportConnection> Reading<'_, S> {
    fn put_back(&mut self) -> bool {
        if self.end.is_none() {
            return true;
        }
        let _ = self.session.on(|b| {
            if let Some(slot) = b.live.reads.get_mut(&self.stream) {
                debug_assert!(slot.is_none());
                *slot = self.end.take();
            }
        });
        if let Some(mut end) = self.end.take() {
            end.quic.abort_reading(WT_SESSION_GONE);
            false
        } else {
            true
        }
    }

    fn completed(&mut self) {
        let _ = self.session.on(|b| b.live.remove_read(self.stream));
        self.end = None;
    }
}

impl<S: WebTransportConnection> Drop for Reading<'_, S> {
    fn drop(&mut self) {
        self.put_back();
    }
}

impl<S: WebTransportConnection> Receive<S> {
    pub(super) fn with_read<T>(
        &mut self,
        cx: &mut Context<'_>,
        empty: bool,
        count: impl FnOnce(&T) -> usize,
        operation: impl FnOnce(
            &mut Reader<S>,
            &mut Context<'_>,
        ) -> Poll<Result<Option<T>, quic::ReceiveError<Layer<S>>>>,
    ) -> ReadPoll<S, T> {
        match self.phase {
            ReadPhase::End => return Poll::Ready(Ok(None)),
            ReadPhase::Failed => {
                return operation(&mut self.io, cx)
                    .map_err(|e| StreamError::classify(e, Reader::<S>::reset_code));
            }
            ReadPhase::Open => {}
        }
        let stream = self.id();
        let held = self.streams.with_state(|book, established| {
            let Some(slot) = book.live.reads.get_mut(&stream) else {
                return Poll::Ready(None);
            };
            if !established && let Some(end) = slot {
                return end.observe(cx, Poll::Pending, &mut book.live.wakes);
            }
            Poll::Ready(slot.take())
        });
        let held = match held {
            Ok(Poll::Ready(Some(end))) => end,
            Ok(Poll::Pending) => return Poll::Pending,
            _ => {
                return Poll::Ready(Err(StreamError::Ended {
                    source: StreamsEndedError,
                }));
            }
        };
        let mut reading = Reading {
            session: &self.streams,
            stream,
            end: Some(held),
        };
        let result = operation(&mut self.io, cx);
        let result = match &mut reading.end {
            // Outside the connection: a waker can be dropped at once.
            Some(item) => item.observe(cx, result, &mut Wakes::default()),
            None => result,
        };
        if let Poll::Ready(Ok(Some(value))) = &result {
            let n = count(value);
            if n > 0 {
                let _ = self.streams.on(|b| b.live.consumed(stream, n, false));
            }
        }
        match &result {
            Poll::Ready(Ok(None)) if !empty => {
                self.phase = ReadPhase::End;
                reading.completed();
            }
            Poll::Ready(Err(_)) => {
                self.phase = ReadPhase::Failed;
                reading.completed();
            }
            _ => {
                if !reading.put_back() && result.is_pending() {
                    return Poll::Ready(Err(StreamError::Ended {
                        source: StreamsEndedError,
                    }));
                }
            }
        }
        result.map_err(|source| StreamError::classify(source, Reader::<S>::reset_code))
    }
}

/// A caller may synchronously use another stream of this connection. Move
/// the session's copy of this sending direction to the stack until the
/// grant has been committed or returned. The application holds its own
/// copy exclusively for this poll. The map keeps the same slot throughout.
struct Writing<'a, S: WebTransportConnection> {
    session: &'a SessionAddress<S>,
    stream: StreamId,
    end: Option<Sending<Writer<S>>>,
}
impl<S: WebTransportConnection> Writing<'_, S> {
    fn put_back(&mut self) -> bool {
        if self.end.is_none() {
            return true;
        }
        let _ = self.session.on(|b| {
            if let Some(slot) = b.live.writes.get_mut(&self.stream) {
                debug_assert!(slot.is_none());
                *slot = self.end.take();
            }
        });
        if let Some(Sending {
            mut end,
            prefix: head,
            refused,
            ..
        }) = self.end.take()
        {
            // The session ended while this direction was lent. QUIC has
            // decided what the fill kept and released the writable region.
            if !refused {
                Ending::Reset(WT_SESSION_GONE, head).end(&mut end.quic);
            }
            false
        } else {
            true
        }
    }
}
impl<S: WebTransportConnection> Drop for Writing<'_, S> {
    fn drop(&mut self) {
        self.put_back();
    }
}

impl<S: WebTransportConnection> Send<S> {
    pub(super) fn with_write<R, E>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: usize,
        empty: bool,
        count: impl FnOnce(&R) -> usize,
        operation: impl FnOnce(&mut Writer<S>, &mut Context<'_>, usize) -> Poll<Result<R, E>>,
    ) -> Poll<Result<R, StreamError<E>>>
    where
        Writer<S>: PeerStopCode<E>,
    {
        let stream = self.id();
        let mut grant = wanted;
        let held = self.streams.on(|b| {
            let header = b.live.header_state(stream);
            let Some(slot) = b.live.writes.get_mut(&stream) else {
                return Poll::Ready((header, None));
            };
            // Nothing is written before the header. An empty write writes
            // nothing, so it goes on at once, and without the copy of the
            // session: if the session ends meanwhile, that copy must not be
            // reset before the header is whole.
            if header == HeaderState::Waits {
                if empty {
                    return Poll::Ready((header, None));
                }
                if let Some(Sending { end, .. }) = slot {
                    return end.observe(cx, Poll::Pending, &mut b.live.wakes);
                }
            }
            if let Some(sending) = slot {
                sending.waiting_credit = false;
            }
            if wanted != 0
                && let Some(flow) = &mut b.live.flow
            {
                grant = flow.take_bytes(stream, wanted, &mut b.live.wakes);
                if grant == 0
                    && let Some(sending) = slot
                {
                    sending.waiting_credit = true;
                    return sending.end.observe(cx, Poll::Pending, &mut b.live.wakes);
                }
            }
            Poll::Ready((header, slot.take()))
        });
        let (header, held) = match held {
            Ok(Poll::Ready(held)) => held,
            Ok(Poll::Pending) => return Poll::Pending,
            Err(source) => return Poll::Ready(Err(StreamError::Ended { source })),
        };
        let mut lent = Writing {
            session: &self.streams,
            stream,
            end: held,
        };
        // Outside the connection: the layer can wake a task at once.
        catch_up(header, &mut self.asked, &mut self.io);
        // On unwind the transport may have accepted the whole grant.
        // Its final size will settle the pessimistic charge.
        let result = operation(&mut self.io, cx, grant);
        let used = match &result {
            Poll::Ready(Ok(r)) => count(r),
            _ => 0,
        };
        if grant > used {
            let _ = self.streams.on(|b| {
                if let Some(flow) = &mut b.live.flow
                    && flow.refund_bytes(stream, grant - used)
                {
                    b.live.credit_changed()
                }
            });
        }
        let result = match &mut lent.end {
            Some(Sending { end, .. }) => end.observe(cx, result, &mut Wakes::default()),
            None => result,
        };
        // Even if termination interleaved, a Ready value belongs to the
        // caller and a completed prefix cannot be consumed twice.
        if !lent.put_back() && result.is_pending() {
            return Poll::Ready(Err(StreamError::Ended {
                source: StreamsEndedError,
            }));
        }
        result.map_err(|source| {
            StreamError::classify(source, <Writer<S> as PeerStopCode<E>>::stop_code)
        })
    }
}

impl<S: WebTransportConnection, O> WriteLent<O> for Send<S>
where
    WriteFamily<S>: WriteLent<O>,
    Writer<S>: PeerStopCode<WriteFailure<S, O>>,
{
    type Buffer<'l> = <WriteFamily<S> as WriteLent<O>>::Buffer<'l>;
    fn poll_write_lent<'v, T, A, F>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: F,
    ) -> Poll<WriteLentResult<Self, O, T, A>>
    where
        Self: 'v,
        F: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, O>, A>,
    {
        host.get_pin_mut().get_mut().with_write(
            cx,
            wanted.get(),
            false,
            |result| match result {
                Some(nitori_io::LentOutcome::Kept(s)) => s.count.get(),
                _ => 0,
            },
            |io, cx, grant| {
                let wanted = NonZeroUsize::new(grant).unwrap();
                let view = Pin::new(io).view();
                <WriteFamily<S> as WriteLent<O>>::poll_write_lent(
                    core::pin::pin!(view),
                    cx,
                    wanted,
                    fill,
                )
            },
        )
    }
}
