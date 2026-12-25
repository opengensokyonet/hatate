//! Code of an application that knows the ends, the builder, the headers and
//! the payload by their traits only, and spawns it: the futures are `Send`.
use alloc::{sync::Arc, vec::Vec};
use core::{
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::Mutex;

use bytes::{Buf as _, Bytes};
use hatate_wire::Role;
use nitori_call::{DirectAccess, ProvideAccess};
use nitori_codec::EncodeInto as _;
use nitori_driver::nitori_hetero::list::{List0, List2};
use nitori_io::{ReadChunk, ReadChunkExt as _, calls::WriteAllExt as _};

use super::{
    super::{
        receive::{ConnectionOf, RoleOf},
        send::{SendConnectionOf, SendErrorOf},
        *,
    },
    most,
};
use crate::{
    BuildHeaders, ConnectionDriver, Headers, LayerChoices, LayerOf, ReceiveEnd, SendEnd, Server,
    SharedConnection, SharedConnectionDriver,
    frame::IntoHeaders,
    message::SendFamily,
    protocol::{Selected, SendRequest},
    quic::{ReceiveError, StreamIdentity as _},
    request_reader::tests::{data_frame, get, trailers},
    request_record::RequestRecord,
    request_writer::tests::response,
    test_support::{MemoryLayer, memory_layers},
};

type Shared = Arc<Mutex<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
type HttpOf<E> = <RequestStreamReader<E> as ProvideAccess>::AccessFamily;
type ContentOf<E> = ContentSource<ConnectionOf<E>, RoleOf<E>>;
type CompositionOf<W> = <SendConnectionOf<W> as SharedConnection>::Composition;

type ReceiveErrorOf<E> = ReceiveError<LayerOf<<ConnectionOf<E> as SharedConnection>::Choices>>;
type ReportOf<W> = <SendFamily<SendConnectionOf<W>> as nitori_io::Write<()>>::Report;

#[derive(Debug)]
struct Failed;

/// A message that was read.
struct Message<B: BuildHeaders> {
    heads: Vec<Result<B::Output, B::Error>>,
    content: Vec<u8>,
}

/// Reads the head, the content as one stream, and what is left by frames.
async fn read_message<E, B>(end: E) -> Result<Message<B>, Failed>
where
    E: HttpReceiveEnd,
    B: CollectHeaders<ConnectionOf<E>>,
{
    let mut message = Message {
        heads: Vec::new(),
        content: Vec::new(),
    };
    let mut reader = RequestStreamReader::new(end);
    match reader.next_frame::<B>().await.map_err(|_| Failed)? {
        Some(RequestStreamFrame::Headers(received)) => message.heads.push(received.headers),
        _ => return Err(Failed),
    }
    let mut stream = core::pin::pin!(DataStreamReader::new(reader));
    while let Some(segment) = nitori_io::ReadChunkHostExt::read_chunk(stream.as_mut(), most())
        .await
        .map_err(|_| Failed)?
    {
        message.content.extend_from_slice(segment.chunk.chunk());
    }
    while let Some(frame) = stream
        .as_mut()
        .next_frame::<B>()
        .await
        .map_err(|_| Failed)?
    {
        match frame {
            RequestStreamFrame::Headers(received) => message.heads.push(received.headers),
            RequestStreamFrame::Data(mut payload) => {
                while let Some(segment) = payload.read_chunk(most()).await.map_err(|_| Failed)? {
                    message.content.extend_from_slice(segment.chunk.chunk());
                }
            }
        }
    }
    Ok(message)
}

/// Writes a head, a whole DATA frame, and one written head first.
async fn write_message<W, H, P>(end: W, headers: H, whole: P, rest: Bytes) -> Result<(), Failed>
where
    W: HttpSendEnd,
    H: IntoHeaders,
    Selected<CompositionOf<W>>: SendRequest<H::Request>,
    Data<P>: for<'x> nitori_codec::EncodeOn<&'x mut RequestStreamWriter<W>>,
{
    let mut writer = RequestStreamWriter::new(end);
    HeadersFrame(headers)
        .encode_into(&mut writer)
        .await
        .map_err(|_| Failed)?;
    nitori_codec::EncodeOn::encode_on(Data(whole), &mut writer)
        .await
        .map(drop)
        .map_err(|_| Failed)?;
    let len = rest.len() as u64;
    let mut sink = DataFrameHead { len }
        .encode_into(&mut writer)
        .await
        .map_err(|_| Failed)?;
    sink.write_all(rest, ()).await.map_err(|_| Failed)?;
    sink.finish().map_err(|_| Failed)?;
    writer.finish().map_err(|_| Failed)
}

/// The future of [`read_message`] is `Send` for every end.
fn sends_read<E, B>(end: E) -> impl Future<Output = Result<Message<B>, Failed>> + Send
where
    E: HttpReceiveEnd + Send,
    ConnectionOf<E>: Send,
    <HttpOf<E> as HttpFamily>::Metadata: Send + Sync,
    ReceiveErrorOf<E>: Send,
    <HttpOf<E> as HttpFamily>::SectionReads: Send,
    <ContentOf<E> as ReadChunk>::Chunk: Send,
    B: CollectHeaders<ConnectionOf<E>> + BuildHeaders<Output: Send, Error: Send>,
{
    read_message::<E, B>(end)
}

/// The future of [`write_message`] is `Send` for every end.
fn sends_write<W, H, P>(
    end: W,
    headers: H,
    whole: P,
    rest: Bytes,
) -> impl Future<Output = Result<(), Failed>> + Send
where
    W: HttpSendEnd + Send,
    SendConnectionOf<W>: Send,
    SendErrorOf<SendConnectionOf<W>>: Send,
    ReportOf<W>: Send,
    H: IntoHeaders + Send,
    P: Send,
    Selected<CompositionOf<W>>: SendRequest<H::Request>,
    Data<P>: for<'x> nitori_codec::EncodeOn<
            &'x mut RequestStreamWriter<W>,
            EncodingOn: Send,
            Encoded: Send,
            Error: Send,
        >,
{
    write_message(end, headers, whole, rest)
}

/// Polls `future` and the connection in turn until the future completes.
fn run<T>(
    driver: &mut SharedConnectionDriver<Shared>,
    future: impl Future<Output = T> + Send,
) -> T {
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..20 {
        assert!(Pin::new(&mut *driver).poll(&mut cx).is_pending());
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
    panic!("the future is stuck");
}

#[test]
fn generic_code_exchanges_a_message_through_composed_ends() {
    let (peer, own) = memory_layers();
    let shared: Shared = Arc::new(Mutex::new(ConnectionDriver::new(own.clone(), Role::Server)));
    let mut driver = SharedConnectionDriver::new(shared.clone());
    let stream = peer.open_bidirectional();
    stream.send.write(
        &[
            get(),
            data_frame(b"ab"),
            data_frame(b"cd"),
            trailers(&[("x-t", "v")]),
        ]
        .concat(),
    );
    stream.send.end();
    let accepted = own.accept_bidirectional().expect("the stream is opened");
    let id = accepted.receive.stream_id();
    let request = RequestRecord::new();
    let receive = ReceiveEnd::<_, Server, _>::from_parts(List2(
        HttpReceive::<_, Server>::unread(shared.clone(), id, accepted.receive, request.clone()),
        (),
        List0,
    ));
    let send = SendEnd::<_, Server, _>::from_parts(List2(
        HttpSend::<_, Server>::new(shared, accepted.send, request),
        (),
        List0,
    ));

    let message = run(&mut driver, sends_read::<_, Headers>(receive)).unwrap();
    assert_eq!(message.heads.len(), 2);
    assert!(message.heads.iter().all(Result::is_ok));
    assert_eq!(message.content, b"abcd");

    let whole = DirectAccess(Bytes::from_static(b"abc"));
    let rest = Bytes::from_static(b"defg");
    run(
        &mut driver,
        sends_write(send, response(200, &[]), whole, rest),
    )
    .unwrap();
    let written = stream.receive.read_available();
    assert_eq!(written[0], 0x01);
    let content = [data_frame(b"abc"), data_frame(b"defg")].concat();
    assert!(written.ends_with(&content));
    assert!(stream.receive.finished());
}
