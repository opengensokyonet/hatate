//! PUSH_PROMISE frames ([RFC 9114 §7.2.5]): a Push ID and an encoded field
//! section, on a request stream.
//!
//! [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
use super::{Frame, PushId, PushPromiseFrameType, payload::PayloadError};
use crate::error_code::{ErrorCode, ErrorCodeOf};
use core::{
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, ready},
};
use nitori_call::{
    AccessPlan, Lent, ProvideAccess, ReceiverAccess, ReceiverFamily, ViewLoan, ViewProjection,
    project_access,
};
use nitori_codec::{
    DecodeFrom, DecodeOn, EncodeInto, EncodeOn, Whole, Widen,
    staged::{KeepsIo, MapIo},
};
use nitori_io::{AtEnd, Combine, ExactLen, KnownLen, Read, Value, Write};
use sakuya_var_int::{
    VarInt, VarIntField,
    stream::{ReadVarIntError, WriteVarIntError},
};
use snafu::{ResultExt, Snafu};

/// A PUSH_PROMISE frame: the frame type PUSH_PROMISE with a
/// [`PushPromisePayload`].
pub type PushPromiseFrame<P, M = ()> = Frame<PushPromiseFrameType, PushPromisePayload<P, M>, M>;

/// The payload of a PUSH_PROMISE frame ([RFC 9114 §7.2.5]): the Push ID,
/// with the metadata `M` of its bytes, and the encoded field section `P`,
/// which takes the rest of the payload.
///
/// Decoded from a [`FramePayload`](super::payload::FramePayload), it reads
/// the Push ID as a `Whole` value and keeps the rest of the payload as the
/// section. Written, it is a value that encodes the section, such as a
/// `nitori_codec::payload::Chunks` of a source of its bytes.
///
/// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, MapIo)]
#[map_io(P)]
pub struct PushPromisePayload<P, M = ()> {
    /// The Push ID.
    pub push_id: Value<VarIntField<PushId>, M>,
    /// The encoded field section.
    pub section: P,
}

/// Reads the Push ID and gives the rest of the frame payload as the section.
impl<'x, S, F, M> DecodeOn<&'x mut S> for PushPromisePayload<S, M>
where
    S: ReceiverAccess<Family = nitori_codec::payload::PayloadSource<F, VarInt>>,
    F: Read<Metadata = M>,
    M: Combine,
{
    type Error = DecodePushPromisePayloadError<ReadVarIntError<PayloadError<F::Error, VarInt>>>;
    type Decoded = KeepsIo<Self>;

    type DecodingOn = impl Future<Output = Result<Self::Decoded, Self::Error>>;
    fn decode_on(source: &'x mut S) -> Self::DecodingOn {
        async move {
            // A Push ID read midway leaves the rest of the payload out of line.
            let Whole(push_id) = Whole::<Value<VarIntField<PushId>, M>>::decode_from(source)
                .await
                .context(DecodePushPromisePayloadSnafu)?;
            Ok(KeepsIo::new(|section| PushPromisePayload {
                push_id,
                section,
            }))
        }
    }
}

/// A [`PushPromisePayload`] could not be decoded, failing with `E`: the
/// payload ended before its Push ID, or the stream failed.
#[derive(Debug, Snafu)]
#[snafu(display("could not decode the PUSH_PROMISE payload"))]
pub struct DecodePushPromisePayloadError<E> {
    source: E,
}

impl<E> DecodePushPromisePayloadError<E> {
    /// The failure of reading the integer.
    pub const fn read_error(&self) -> &E {
        &self.source
    }
}

/// The code of the failure of reading the integer: H3_FRAME_ERROR when the
/// payload is shorter than the Push ID ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for DecodePushPromisePayloadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        self.source.error_code()
    }
}

/// The length of the Push ID and of the section.
impl<P: KnownLen<Length: Widen<u64>>, M> KnownLen for PushPromisePayload<P, M> {
    type Length = u64;
    fn known_len(&self) -> u64 {
        Widen::<u64>::widen(self.push_id.known_len())
            .saturating_add(self.section.known_len().widen())
    }
}

/// The access to the length of the payload: the length of the section's
/// access with the length of the Push ID added ([`PrefixedMeasurable`]),
/// which [`Frame::new_async`] asks for a section that is a source, such as a
/// `nitori_codec::payload::Chunks` of its bytes. It reads nothing,
/// so the payload is not a source.
impl<P: ReceiverAccess, M> ProvideAccess for PushPromisePayload<P, M> {
    type AccessFamily = PrefixedMeasurable<P::Family>;
    type Lentness = <P as ProvideAccess>::Lentness;
    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, PushIdPrefix<M>>(&mut self.section, &mut self.push_id)
    }
}

/// The family of the access a [`PushPromisePayload`] provides: the views of
/// the section's family `G`, which tell the section's end ([`AtEnd`]) and
/// exact remaining length ([`ExactLen`]) after the length of a prefix that is
/// written before the section, the Push ID. It has no capability to read.
pub struct PrefixedMeasurable<G>(PhantomData<fn(G) -> G>);

/// The view of [`PrefixedMeasurable`]: a loan of the section's view and the
/// length of the prefix written before it.
#[derive(Debug)]
pub struct PrefixedMeasurableView<'v, G: ReceiverFamily> {
    prefix: u64,
    section: ViewLoan<'v, G>,
}

impl<G: ReceiverFamily> ReceiverFamily for PrefixedMeasurable<G> {
    type ReceiverView<'v>
        = PrefixedMeasurableView<'v, G>
    where
        Self: 'v;
}

/// The end: the prefix is empty and the section has ended.
impl<G: AtEnd> AtEnd for PrefixedMeasurable<G> {
    type RemainderError = G::RemainderError;
    fn poll_at_end<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, G::RemainderError>>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        if view.prefix != 0 {
            return Poll::Ready(Ok(false));
        }
        <Lent<G> as AtEnd>::poll_at_end(Pin::new(&mut view.section), cx)
    }
}

/// The remaining length of the prefix and of the section, in `u64`. A sum
/// past `u64::MAX` is past 2^62 - 1 too, which building the frame reports.
impl<G: ExactLen<Length: Widen<u64>>> ExactLen for PrefixedMeasurable<G> {
    type Length = u64;
    fn poll_remaining_len<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<u64, G::RemainderError>>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        let section = ready!(<Lent<G> as ExactLen>::poll_remaining_len(
            Pin::new(&mut view.section),
            cx
        ))?;
        Poll::Ready(Ok(view.prefix.saturating_add(section.widen())))
    }
}

/// The view of the section's family, with the length of the Push ID.
struct PushIdPrefix<M>(PhantomData<fn() -> M>);

impl<G: ReceiverFamily, M> ViewProjection<Lent<G>> for PushIdPrefix<M> {
    /// The Push ID, which the view takes the length of.
    type State = Value<VarIntField<PushId>, M>;
    type Family = PrefixedMeasurable<G>;
    fn project<'v>(
        view: ViewLoan<'v, G>,
        push_id: &'v mut Self::State,
    ) -> PrefixedMeasurableView<'v, G>
    where
        Lent<G>: 'v,
        Self::Family: 'v,
    {
        PrefixedMeasurableView {
            prefix: Widen::<u64>::widen(push_id.known_len()),
            section: view,
        }
    }
}

/// Writes the Push ID and then the section.
impl<'x, S, P, M, O, E> EncodeOn<&'x mut S> for PushPromisePayload<P, M>
where
    S: ReceiverAccess<Family: Write<M, Report: Combine>>,
    P: for<'a> EncodeInto<&'a mut S, Output = O, Error = E>,
{
    type Output = PushPromiseOutput<<S::Family as Write<M>>::Report, O>;
    type Error = EncodePushPromiseError<<S::Family as Write<M>>::Error, E>;

    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, sink: &'x mut S) -> Self::EncodingOn {
        async move {
            let push_id = self
                .push_id
                .encode_into(&mut *sink)
                .await
                .context(encode_push_promise_error::PushIdSnafu)?;
            let section = self
                .section
                .encode_into(sink)
                .await
                .context(encode_push_promise_error::SectionSnafu)?;
            Ok(PushPromiseOutput { push_id, section })
        }
    }
}

/// What writing a [`PushPromisePayload`] produced: the report `R` of writing
/// the Push ID and the output `O` of the section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PushPromiseOutput<R, O> {
    /// The report of writing the Push ID.
    pub push_id: R,
    /// What encoding the section produced.
    pub section: O,
}

/// Failures of writing a [`PushPromisePayload`] into a sink whose failures
/// are `W`, with a section whose failures are `P`.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum EncodePushPromiseError<W, P> {
    /// The Push ID could not be written.
    #[snafu(display("could not write push ID"))]
    PushId {
        /// The failure of writing the integer.
        source: WriteVarIntError<W>,
    },
    /// The field section could not be written.
    #[snafu(display("could not write PUSH_PROMISE field section"))]
    Section {
        /// The section's failure.
        source: P,
    },
}
