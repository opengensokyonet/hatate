//! Observing the peer's STOP_SENDING before submitting a local end.
use super::*;
use crate::relay::Relay;
use hatate_connection::{error::ConnectionEnd, quic::LocalFinalSize};

/// Why an open writer did not yield a WebTransport application code.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StoppedError<W, C, F> {
    /// The application has already requested FIN or a reset.
    #[snafu(display("the application already ended this direction"))]
    LocallyEnded,
    /// The transport confirmed an end without reporting a peer stop.
    #[snafu(display("the transport confirmed {observed:?}"))]
    Committed {
        /// The confirmed QUIC end, including any reset code.
        observed: quic::CommittedEnd,
    },
    /// The session ended or the stream failed. An unmapped STOP_SENDING
    /// retains its full HTTP/3 code in [`StreamError::Peer`].
    #[snafu(transparent)]
    Stream {
        /// The write-side failure.
        source: StreamError<W>,
    },
    /// The connection driver already observed the end of the QUIC layer.
    #[snafu(display("the QUIC layer ended ({end:?})"))]
    LayerEnded {
        /// The layer's close or rejection of early data.
        end: quic::LayerEnd,
    },
    /// The transport could not confirm the end.
    #[snafu(display("the transport failed while observing the stream end"))]
    Confirmation {
        /// The failure returned by [`Committed`].
        source: C,
    },
    /// The layer ended before the sending direction had a final size.
    #[snafu(display("the transport could not report the final size"))]
    FinalSize {
        /// The failure returned by [`LocalFinalSize`].
        source: F,
    },
}

type Failure<S> = StoppedError<
    quic::SendError<Layer<S>>,
    <Writer<S> as Committed>::Error,
    <Writer<S> as LocalFinalSize>::Error,
>;

struct StopWait<'a, S: WebTransportConnection> {
    send: &'a mut Send<S>,
    relay: Relay,
}

impl<S: WebTransportConnection> Drop for StopWait<'_, S> {
    fn drop(&mut self) {
        let id = self.send.id();
        let _ = self.send.streams.on(|b| b.live.waits_no_more(id));
        // QUIC has only a weak relay. It cannot retain the task, even when
        // the layer keeps an observer until another operation replaces it.
    }
}

impl<S: WebTransportConnection> Send<S> {
    /// Wait for the peer to stop this open direction, after the complete
    /// stream header. No application bytes or FIN are submitted. Cancelling
    /// the wait leaves the writer available for more data.
    ///
    /// # Waker contract
    ///
    /// As with [`quic::Committed`] and [`quic::LocalFinalSize`], QUIC may wake the
    /// task while it still holds stream or connection state. The executor
    /// must not synchronously re-enter this stream or its connection when
    /// waking or dropping the [`Waker`]. Schedule the task for a later poll.
    ///
    /// # Errors
    ///
    /// [`StoppedError`] distinguishes a local end, transport confirmation,
    /// an unmapped peer code, session termination and layer failure.
    pub async fn stopped(&mut self) -> Result<StreamErrorCode, Failure<S>> {
        if self.phase != SendPhase::Open {
            return Err(StoppedError::LocallyEnded);
        }
        let mut wait = StopWait {
            send: self,
            relay: Relay::default(),
        };
        poll_fn(|cx| {
            let StopWait { send, relay } = &mut wait;
            let polled = relay.poll(cx, |cx| {
                send.with_write(cx, false, |io, cx| {
                    let committed = io.poll_committed(cx);
                    // A reliable reset can answer STOP_SENDING before its prefix
                    // is acknowledged. Final size wakes us at that earlier point.
                    let size = io.poll_final_size(cx);
                    if matches!(size, Poll::Ready(Ok(_))) || matches!(committed, Poll::Ready(Ok(_)))
                    {
                        // The direction is already over. FinishSending preserves
                        // that end and reports the original STOP code, which can
                        // differ from the transport's reset code.
                        io.finish()?;
                    }
                    let error = match (committed, size) {
                        (Poll::Ready(Ok(observed)), _) => StoppedError::Committed { observed },
                        (Poll::Ready(Err(source)), _) => StoppedError::Confirmation { source },
                        (_, Poll::Ready(Err(source))) => StoppedError::FinalSize { source },
                        (_, Poll::Ready(Ok(_))) => StoppedError::LocallyEnded,
                        _ => return Poll::Pending,
                    };
                    Poll::Ready(Ok(error))
                })
            });
            match polled {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(error)) => Poll::Ready(Err(error)),
                Poll::Ready(Err(source)) => {
                    if let Some(code) = source.application_code() {
                        return Poll::Ready(Ok(code));
                    }
                    if matches!(source, StreamError::Ended { .. })
                        && let Some(ConnectionEnd::LayerEnded { end }) =
                            send.streams.connection.end()
                    {
                        return Poll::Ready(Err(StoppedError::LayerEnded { end }));
                    }
                    Poll::Ready(Err(StoppedError::Stream { source }))
                }
            }
        })
        .await
    }
}
