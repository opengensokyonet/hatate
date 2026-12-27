use super::{Head, ReadFirstFrameError, StreamKind};
use crate::{
    Role,
    frame::{
        FrameHeader,
        codec::{
            ReadFrameError, ReadFrameHeadError, UnexpectedFrameTypeError, check_frame_type,
            read_length, read_type,
        },
        set::{FrameSet, FrameSetOn, is_stream_signal},
    },
};
use core::marker::PhantomData;
use nitori_call::ReceiverAccess;
use nitori_codec::PoisonableError;
use nitori_codec::{DecodeFrom, DecodeOn, Poison, Whole};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

/// Reads the Length of the frame whose Type `r#type` was read, after
/// checking the type, or `None` at the end of the stream.
pub(super) async fn read_after_type<
    L: FrameSetOn<K>,
    K: StreamKind,
    I: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine,
>(
    io: &mut I,
    role: Role,
    r#type: Value<VarIntField<VarInt>, M>,
) -> Result<Head<L, K, M>, ReadFrameHeadError<<I::Family as Read>::Error>> {
    let frame_type = check_frame_type::<L, K>(r#type.value.get(), role)
        .map_err(|source| ReadFrameHeadError::Unexpected { source })?;
    let length = read_length(&mut *io)
        .await
        .map_err(|source| ReadFrameHeadError::Frame { source })?;
    // invariant: the frame type is the value that was read at this width.
    let value =
        VarIntField::new(frame_type, r#type.value.width()).expect("the width held the value");
    Ok(FrameHeader::from_parts(
        Value {
            value,
            metadata: r#type.metadata,
        },
        length,
    ))
}

/// The bytes to read as a `Whole`. The list selects the syntax. A
/// stream signal is complete at the end of its Type. The position and
/// role checks follow the complete read, so a rejection leaves the
/// poison state clean.
enum NextHeadBytes<L, M> {
    End,
    Signal(VarInt, PhantomData<fn() -> L>),
    Frame {
        r#type: Value<VarIntField<VarInt>, M>,
        length: Value<VarIntField<VarInt>, M>,
    },
}

impl<'x, S, L: FrameSet, M> DecodeOn<&'x mut S> for NextHeadBytes<L, M>
where
    S: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine,
{
    type Error = ReadFrameError<<S::Family as Read>::Error>;

    type DecodingOn = impl Future<Output = Result<Self, Self::Error>>;
    fn decode_on(io: &'x mut S) -> Self::DecodingOn {
        async move {
            let Some(r#type) = read_type(&mut *io).await? else {
                return Ok(Self::End);
            };
            let value = r#type.value.get();
            if is_stream_signal::<L>(value) {
                return Ok(Self::Signal(value, PhantomData));
            }
            let length = read_length(&mut *io).await?;
            Ok(Self::Frame { r#type, length })
        }
    }
}

/// Reads the head of the next frame as a `Whole` value on the poisonable IO
/// that `io` reaches, and checks its type, or `None` at the end of the stream
/// before the first byte.
///
/// A call dropped before the first byte leaves `io` as it was; one dropped or
/// failing after it leaves the poison state refusing every read.
///
/// The family of `io` is that of a poisonable IO, or one that reaches such
/// an IO and its poison state (`lent`): its reads fail as the poisonable's
/// do (`PoisonableError`).
pub(super) async fn read_head<L, K, A, E, M>(
    io: &mut A,
    role: Role,
) -> Result<Option<Head<L, K, M>>, ReadFirstFrameError<E>>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family: Read<Error = PoisonableError<E>, Metadata = M> + Poison>,
    M: Combine,
{
    let Whole(bytes) = match Whole::<NextHeadBytes<L, M>>::decode_from(&mut *io).await {
        Ok(whole) => whole,
        Err(source) => {
            return Err(match source.into_host() {
                Ok(source) => ReadFirstFrameError::Head {
                    source: ReadFrameHeadError::Frame { source },
                },
                Err(source) => ReadFirstFrameError::Refused { source },
            });
        }
    };
    let unexpected = |source| ReadFirstFrameError::Head {
        source: ReadFrameHeadError::Unexpected { source },
    };
    let (r#type, length) = match bytes {
        NextHeadBytes::End => return Ok(None),
        NextHeadBytes::Signal(frame_type, _) => {
            return Err(unexpected(UnexpectedFrameTypeError::NotAllowedOnStream {
                frame_type,
            }));
        }
        NextHeadBytes::Frame { r#type, length } => (r#type, length),
    };
    let frame_type = check_frame_type::<L, K>(r#type.value.get(), role).map_err(unexpected)?;
    // invariant: the frame type is the value that was read at this width.
    let value =
        VarIntField::new(frame_type, r#type.value.width()).expect("the width held the value");
    Ok(Some(FrameHeader::from_parts(
        Value {
            value,
            metadata: r#type.metadata,
        },
        length,
    )))
}
