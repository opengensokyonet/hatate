//! The QPACK streams of the peer ([RFC 9204 §4.2]).
//!
//! [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
use alloc::vec::Vec;

use hatate_wire_qpack::{
    QpackMaxTableCapacity,
    stream::{QpackDecoderStream, QpackEncoderStream},
};
use nitori_call::{LentAccess, OnReceiver};
use nitori_driver::{
    call::{CallFamily, Composition, LoanNeeds},
    nitori_hetero::list_pat,
};
use sakuya_var_int::VarIntField;

use super::{PeerStream, code_or_closed};
use crate::{
    codeless::CodelessReceiveStream,
    config::ConnectionChoices,
    error::ConnectionError,
    qpack_table::EntryBytes,
    quic::QuicLayer,
    structure::{PeerUnidirectional, WakePriority},
};

/// Reads the instructions of the peer's encoder, which build this
/// endpoint's decoder's dynamic table ([RFC 9204 §4.3]), within the capacity
/// the table allows, the one SETTINGS told the peer.
///
/// [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
pub(super) async fn read_encoder<T, W>(
    host: &mut impl LentAccess<Family = W>,
    mut stream: QpackEncoderStream<CodelessReceiveStream<<T::Layer as QuicLayer>::ReceiveStream>>,
) -> Result<(), ConnectionError>
where
    T: ConnectionChoices,
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
{
    let maximum = host.with(|mut view| {
        let list_pat![_, _, tables, _, _] = view.needs();
        tables.decoder.maximum_capacity()
    });
    stream.set_max_table_capacity(QpackMaxTableCapacity::new(VarIntField::shortest(maximum)));
    loop {
        let instruction = stream
            .next_instruction::<EntryBytes, Vec<u8>, (), OnReceiver>()
            .await
            .map_err(|error| ConnectionError::QpackEncoderStream {
                code: code_or_closed(&error),
            })?;
        host.with(|mut view| {
            let list_pat![_, _, tables, _, _] = view.needs();
            tables.apply_encoder_instruction(instruction)
        })
        .map_err(|source| ConnectionError::QpackEncoderInstruction { source })?;
    }
}

/// Reads the instructions of the peer's decoder, which tell this
/// endpoint's encoder what the decoder has received ([RFC 9204 §4.4]).
///
/// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
pub(super) async fn read_decoder<T, W>(
    host: &mut impl LentAccess<Family = W>,
    mut stream: QpackDecoderStream<CodelessReceiveStream<<T::Layer as QuicLayer>::ReceiveStream>>,
) -> Result<(), ConnectionError>
where
    T: ConnectionChoices,
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
{
    loop {
        let instruction = stream
            .next_instruction::<(), OnReceiver>()
            .await
            .map_err(|error| ConnectionError::QpackDecoderStream {
                code: code_or_closed(&error),
            })?;
        host.with(|mut view| {
            let list_pat![_, _, tables, _, _] = view.needs();
            tables.encoder.apply(&instruction)
        })
        .map_err(|source| ConnectionError::QpackDecoderInstruction { source })?;
    }
}
