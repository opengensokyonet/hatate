//! The stream header while the transport has yet to take all of it. The
//! stream is open for the application then; what the application asks for
//! waits here, and the connection driver goes on with the header.
use super::{confirmed::Duty, *};

/// The encoded header of a data stream: two QUIC variable-length integers,
/// which take at most sixteen bytes.
pub(super) struct Header {
    bytes: [u8; 16],
    length: u8,
}

use hatate_wire_web_transport::StreamStart;
use nitori_codec::host::EncodeHostExt as _;
use nitori_io::KnownLen as _;

pub(super) type EncodingError = hatate_wire_web_transport::WriteStreamHeaderError<
    <nitori_call::Direct<&'static mut [u8]> as Write<()>>::Error,
>;

impl Header {
    pub(super) fn new(start: StreamStart, stream: StreamId) -> Result<Self, EncodingError> {
        // Only a checked CONNECT stream can own a session.
        let session =
            SessionId::try_from(stream.get()).expect("a CONNECT stream identifies its session");
        let header = StreamHeader::new(start, session);
        let length = header.known_len();
        let mut bytes = [0; 16];
        (&mut bytes[..length]).sync_encode_unpin(header)?;
        Ok(Self {
            bytes,
            length: u8::try_from(length)
                .expect("two variable-length integers fit in sixteen bytes"),
        })
    }

    /// The size of the header.
    pub(super) fn size(&self) -> VarInt {
        VarInt::from_u32(u32::from(self.length))
    }
}

/// How a sending direction ends, when nothing borrows the connection: the QUIC
/// layer may wake a task from the very call that ends it, also one that waits
/// on another stream.
#[derive(Clone, Copy)]
pub(super) enum Ending {
    Finish,
    /// A reset with this code and an optional reliable prefix.
    Reset(ErrorCode, Option<VarInt>),
    /// The transport took no more of the header.
    Abandon,
}

impl Ending {
    /// The transport refuses the first two if the peer has acknowledged an end,
    /// or if a STOP_SENDING came before the header was whole, and it has reset
    /// the stream itself. Once more does nothing.
    pub(super) fn end<W: SendStream + ResetStreamAt>(self, writer: &mut W) {
        match self {
            Self::Finish => drop(writer.finish()),
            Self::Reset(code, None) => writer.reset(code),
            Self::Reset(code, Some(header)) => drop(writer.reset_stream_at(code, header)),
            // The rest never goes out, and nothing may go out in its place. The
            // reset does nothing if the direction is over, which is the usual
            // reason.
            Self::Abandon => writer.reset(ErrorCode::H3_INTERNAL_ERROR),
        }
    }
}

/// What follows the header.
#[derive(Clone, Copy)]
enum Next {
    /// What the application writes.
    Data,
    /// FIN. The driver observes it if the application let go of the writer.
    Fin { let_go: bool },
    /// A reset with this code, which keeps the header.
    Reset(ErrorCode),
    /// The transport took no more of the header.
    Abandon,
}

/// Why a header is followed by a reset.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResetKind {
    /// The application or the end of the session asked for it.
    Asked,
    /// The transport took no more of the header.
    Refused,
}

/// A header that the transport did not take whole at once.
pub(super) struct Heading<W, O> {
    writer: W,
    options: O,
    header: Header,
    /// How many bytes of the header the transport took.
    written: u8,
    resets: StreamResets,
    next: Next,
}

impl<W, O> Heading<W, O> {
    pub(super) fn new(writer: W, header: Header, options: O, resets: StreamResets) -> Self {
        Self {
            writer,
            options,
            header,
            written: 0,
            resets,
            next: Next::Data,
        }
    }

    /// The application ends the stream. A reset it asked for stays.
    pub(super) fn finish(&mut self) {
        if let Next::Data = self.next {
            self.next = Next::Fin { let_go: false };
        }
    }

    /// The header is followed by a reset, whatever was asked for before.
    pub(super) fn reset(&mut self, code: ErrorCode) {
        self.next = Next::Reset(code);
    }

    /// Whether the header is followed by a reset, and by which.
    pub(super) fn reset_kind(&self) -> Option<ResetKind> {
        match self.next {
            Next::Data | Next::Fin { .. } => None,
            Next::Reset(_) => Some(ResetKind::Asked),
            Next::Abandon => Some(ResetKind::Refused),
        }
    }

    /// The application no longer holds the writer.
    pub(super) fn let_go(&mut self) {
        match &mut self.next {
            Next::Data => self.reset(StreamErrorCode::new(0).http_code()),
            Next::Fin { let_go } => *let_go = true,
            Next::Reset(_) | Next::Abandon => {}
        }
    }
}

impl<W: SendStream + ResetStreamAt, O> Heading<W, O> {
    /// Ends the stream as asked for, once the header is done.
    pub(super) fn end(&mut self) {
        let ending = match self.next {
            Next::Data => return,
            Next::Fin { .. } => Ending::Finish,
            Next::Reset(code) => Ending::Reset(code, self.resets.prefix(self.header.size())),
            Next::Abandon => Ending::Abandon,
        };
        ending.end(&mut self.writer);
    }
}

impl<W: Committed + ResetStreamAt + Clone, O> Heading<W, O> {
    /// The observer of the FIN, for a finished heading whose writer the
    /// application let go of.
    pub(super) fn observer(&self) -> Option<confirmed::Observer<W>> {
        matches!(self.next, Next::Fin { let_go: true }).then(|| {
            confirmed::Observer::new(self.writer.clone(), self.resets.prefix(self.header.size()))
        })
    }
}

impl<W, O> Duty for Heading<W, O>
where
    W: SendStream<Family: Write<O>>,
{
    /// Writes the rest of the header. What follows it is the caller's to do
    /// ([`end`](Self::end)). If the transport takes no more, that is a
    /// reset: the operations of the application then find out why from the
    /// transport.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        while self.written < self.header.length {
            let mut rest = &self.header.bytes[self.written.into()..self.header.length.into()];
            let view = Pin::new(&mut self.writer).view();
            let polled = <W::Family as Write<O>>::poll_write(
                core::pin::pin!(view),
                cx,
                &mut rest,
                &self.options,
            );
            let left = u8::try_from(rest.len()).expect("a part of the header");
            match polled {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(_))) => self.written = self.header.length - left,
                Poll::Ready(Ok(None) | Err(_)) => {
                    self.next = Next::Abandon;
                    return Poll::Ready(());
                }
            }
        }
        Poll::Ready(())
    }
}
