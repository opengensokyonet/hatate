//! One request, and its answer in a file.

use core::{cell::Cell, num::NonZeroUsize};
use std::{
    fs::{self, File},
    io::{self, Write as _},
    path::Path,
};

use bytes::{Buf as _, Bytes};
use futures_util::future::try_join;
use hatate_connection::{
    Client, Data, Headers, HeadersFrame, OpenRequestError, PseudoHeaders, RequestPseudoHeaders,
    RequestStreamFrame, quic::BidirectionalStream,
};
use iku_semantics::{
    field::{FieldName, FieldSection},
    method::Method,
    status::{StatusClass, StatusCode},
};
use iku_uri::Scheme;
use nitori_codec::EncodeInto as _;
use nitori_io::ReadChunkExt as _;
use snafu::{ResultExt as _, Snafu, ensure};

use super::Layer;
use crate::{
    environment::RequestMethod,
    http3::{
        Connection, FinishError, ReadError, Reader, WriteContentError, WriteError, Writer, allow,
        field,
    },
    pattern::{Pattern, first_difference},
    url::Url,
};

/// How much of an answer is taken at once.
const CHUNK: NonZeroUsize = NonZeroUsize::new(64 * 1024).unwrap();

/// Why there is no answer, or not the right one.
#[derive(Debug, Snafu)]
pub(super) enum FetchError {
    /// The connection opens no stream.
    #[snafu(display("cannot open a request stream"))]
    Open { source: OpenRequestError },
    /// The request cannot be written.
    #[snafu(display("cannot write the request"))]
    Write { source: WriteError<Layer> },
    /// The content of the request cannot be written.
    #[snafu(display("cannot write the content of the request"))]
    WriteContent { source: WriteContentError<Layer> },
    /// The request cannot be ended.
    #[snafu(display("cannot end the request"))]
    Finish { source: FinishError<Layer> },
    /// The answer cannot be read.
    #[snafu(display("cannot read the answer"))]
    Read { source: ReadError<Layer> },
    /// The content of the answer cannot be read.
    #[snafu(display("cannot read the content of the answer"))]
    ReadContent { source: ReadError<Layer> },
    /// The answer has another status than 200.
    #[snafu(display("the answer has the status {}", status.get()))]
    Status { status: StatusCode },
    /// The file for the answer cannot be written.
    #[snafu(display("cannot write the file of the answer"))]
    Save { source: io::Error },
    /// The answer to a `POST` is not what was sent.
    #[snafu(display("the answer differs from what was sent at offset {offset}"))]
    Different { offset: u64 },
    /// The answer to a `POST` has another length than what was sent.
    #[snafu(display("the answer has {received} bytes, and {sent} were sent"))]
    Length { received: u64, sent: u64 },
}

impl FetchError {
    pub(super) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::Status { .. }
            | Self::Save { .. }
            | Self::Different { .. }
            | Self::Length { .. } => crate::LogLayer::App,
            _ => crate::LogLayer::H3,
        }
    }
}

/// How far a request is.
#[derive(Clone, Copy, Debug)]
pub(super) enum Progress {
    /// There is no answer yet.
    Unanswered,
    /// The answer has the status 200, and content arrives.
    Receiving {
        /// How much of it did.
        received: u64,
    },
    /// The request is done, or failed.
    Ended,
}

/// Asks for `url` with `method`, saves the answer below `downloads`, and gives
/// the length of its content. `progress` is kept up to the end of the answer.
pub(super) async fn fetch(
    http: &Connection<Layer>,
    url: &Url,
    method: RequestMethod,
    downloads: &Path,
    progress: &Cell<Progress>,
) -> Result<u64, FetchError> {
    let BidirectionalStream { receive, send } = http.open_request().await.context(OpenSnafu)?;
    let ((), received) = try_join(
        write(send.into_only(), url, method),
        read(
            receive.into_only(),
            method,
            &downloads.join(&url.file),
            progress,
        ),
    )
    .await?;
    if let RequestMethod::Post { length: sent } = method {
        ensure!(received == sent, LengthSnafu { received, sent });
    }
    Ok(received)
}

async fn write(
    mut send: Writer<Layer, Client>,
    url: &Url,
    method: RequestMethod,
) -> Result<(), FetchError> {
    let mut fields = FieldSection::new();
    // invariant: the name has only characters of a field name
    let user_agent = FieldName::from_static("user-agent").expect("a field name");
    fields.append(field(user_agent, "hatate-interop"));
    let (method, length) = match method {
        RequestMethod::Get => (Method::GET, 0),
        RequestMethod::Head => (Method::HEAD, 0),
        RequestMethod::Post { length } => {
            fields.append(field(FieldName::CONTENT_LENGTH, length.to_string()));
            (Method::POST, length)
        }
    };
    let head: Headers = Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: allow(method),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(url.authority.clone())),
            path: allow(url.path.clone()),
        }),
        fields,
    };
    HeadersFrame(head)
        .encode_into(&mut send)
        .await
        .context(WriteSnafu)?;
    for chunk in Pattern::new(length) {
        Data(chunk)
            .encode_into(&mut send)
            .await
            .context(WriteContentSnafu)?;
    }
    send.finish().context(FinishSnafu)
}

async fn read(
    mut receive: Reader<Layer, Client>,
    method: RequestMethod,
    path: &Path,
    progress: &Cell<Progress>,
) -> Result<u64, FetchError> {
    let mut saved = None;
    let mut received = 0;
    while let Some(frame) = receive.next_frame::<Headers>().await.context(ReadSnafu)? {
        match frame {
            RequestStreamFrame::Headers(head) => {
                let Ok(head) = head;
                match head.pseudo {
                    PseudoHeaders::Response(status) => {
                        let status = status.value;
                        if status.class() == StatusClass::Informational {
                            continue;
                        }
                        ensure!(status.get() == 200, StatusSnafu { status });
                        progress.set(Progress::Receiving { received });
                        if method != RequestMethod::Head {
                            saved = Some(create(path).context(SaveSnafu)?);
                        }
                    }
                    _ => eprintln!(
                        "client: the answer has {} fields in its trailers",
                        head.fields.len()
                    ),
                }
            }
            RequestStreamFrame::Data(mut payload) => {
                while let Some(segment) =
                    payload.read_chunk(CHUNK).await.context(ReadContentSnafu)?
                {
                    let mut chunk = segment.chunk;
                    let chunk: Bytes = chunk.copy_to_bytes(chunk.remaining());
                    if matches!(method, RequestMethod::Post { .. })
                        && let Some(offset) = first_difference(received, &chunk)
                    {
                        return DifferentSnafu { offset }.fail();
                    }
                    if let Some(file) = &mut saved {
                        file.write_all(&chunk).context(SaveSnafu)?;
                    }
                    received += chunk.len() as u64;
                    progress.set(Progress::Receiving { received });
                }
            }
        }
    }
    Ok(received)
}

/// The file at `path`, with the directories above it.
fn create(path: &Path) -> io::Result<File> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    File::create(path)
}
