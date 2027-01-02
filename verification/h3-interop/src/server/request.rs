//! One request and its answer.

use core::num::NonZeroUsize;
use std::{
    fmt::Write as _,
    fs::File,
    io::{self, Read as _},
    path::Path,
};

use bytes::{Buf as _, Bytes};
use hatate_connection::{
    Data, Headers, HeadersFrame, PseudoHeaders, RequestPseudoHeaders, RequestStreamFrame, Server,
    quic::BidirectionalStream,
};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use iku_semantics::{
    content_length::ContentLength,
    field::{FieldName, FieldSection},
    method::Method,
    status::StatusCode,
};
use nitori_codec::EncodeInto as _;
use nitori_io::ReadChunkExt as _;
use snafu::{ResultExt as _, Snafu};

use super::Layer;
use crate::{
    http3::{self, FinishError, ReadError, WriteContentError, WriteError, allow, field},
    paths,
    pattern::Pattern,
};

type Reader = http3::Reader<Layer, Server>;
type Writer = http3::Writer<Layer, Server>;

/// How much of a file or of a request is taken at once.
const CHUNK: NonZeroUsize = NonZeroUsize::new(64 * 1024).unwrap();

/// Why a request is not answered to its end.
#[derive(Debug, Snafu)]
pub(super) enum AnswerError {
    /// The request cannot be read.
    #[snafu(display("cannot read the request"))]
    Read { source: ReadError<Layer> },
    /// The content of the request cannot be read.
    #[snafu(display("cannot read the content of the request"))]
    ReadContent { source: ReadError<Layer> },
    /// The answer cannot be written.
    #[snafu(display("cannot write the answer"))]
    Write { source: WriteError<Layer> },
    /// The content of the answer cannot be written.
    #[snafu(display("cannot write the content of the answer"))]
    WriteContent { source: WriteContentError<Layer> },
    /// The answer cannot be ended.
    #[snafu(display("cannot end the answer"))]
    Finish { source: FinishError<Layer> },
    /// The file cannot be read.
    #[snafu(display("cannot read the file"))]
    ReadFile { source: io::Error },
    /// The file got shorter since its length was told.
    #[snafu(display("the file ended {missing} bytes early"))]
    FileEnded { missing: u64 },
}

impl AnswerError {
    pub(super) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::ReadFile { .. } | Self::FileEnded { .. } => crate::LogLayer::App,
            _ => crate::LogLayer::H3,
        }
    }

    /// The code to abandon the stream with.
    fn code(&self) -> ErrorCode {
        match self {
            Self::Read { source } => source.error_code(),
            Self::ReadContent { source } => source.error_code(),
            Self::ReadFile { .. } | Self::FileEnded { .. } => Some(ErrorCode::H3_INTERNAL_ERROR),
            Self::Write { .. } | Self::WriteContent { .. } | Self::Finish { .. } => None,
        }
        .unwrap_or(ErrorCode::H3_REQUEST_CANCELLED)
    }
}

/// Answers the request on `stream`, with the files below `www`.
pub(super) async fn answer(
    stream: BidirectionalStream<
        hatate_connection::ReceiveEnd<http3::Shared<Layer>, Server>,
        hatate_connection::SendEnd<http3::Shared<Layer>, Server>,
    >,
    www: &Path,
) -> Result<(), AnswerError> {
    let BidirectionalStream { receive, send } = stream;
    let (mut receive, mut send) = (receive.into_only(), send.into_only());
    if let Err(error) = exchange(&mut receive, &mut send, www).await {
        send.reset(error.code());
        receive.stop_sending(error.code());
        return Err(error);
    }
    send.finish().context(FinishSnafu)?;
    // what is left of the request, which is not for the answer: letting go of
    // the reader before would ask the client to stop
    while receive
        .next_frame::<Headers>()
        .await
        .context(ReadSnafu)?
        .is_some()
    {}
    Ok(())
}

/// Reads the head of the request, and writes the answer up to its end.
async fn exchange(receive: &mut Reader, send: &mut Writer, www: &Path) -> Result<(), AnswerError> {
    let head = match receive.next_frame::<Headers>().await.context(ReadSnafu)? {
        Some(RequestStreamFrame::Headers(head)) => head,
        // invariant: the reader gives the head first, or an error
        other => unreachable!("a request starts with its head, not {other:?}"),
    };
    let Ok(head) = head;
    let Answer {
        status,
        fields,
        content,
        trailers,
    } = Answer::to(&head, www);
    let head: Headers = Headers {
        pseudo: PseudoHeaders::Response(allow(status)),
        fields,
    };
    HeadersFrame(head)
        .encode_into(&mut *send)
        .await
        .context(WriteSnafu)?;
    match content {
        Content::None => {}
        Content::Text(text) => Data(text)
            .encode_into(&mut *send)
            .await
            .context(WriteContentSnafu)?,
        Content::Pattern(length) => {
            for chunk in Pattern::new(length) {
                Data(chunk)
                    .encode_into(&mut *send)
                    .await
                    .context(WriteContentSnafu)?;
            }
        }
        Content::File { file, length } => write_file(send, file, length).await?,
        Content::Echo => echo(receive, send).await?,
    }
    if let Some(fields) = trailers {
        let trailers: Headers = Headers {
            pseudo: PseudoHeaders::Trailers,
            fields,
        };
        HeadersFrame(trailers)
            .encode_into(&mut *send)
            .await
            .context(WriteSnafu)?;
    }
    Ok(())
}

/// Writes the first `left` bytes of `file`. The reads block the thread, each
/// for one chunk.
async fn write_file(send: &mut Writer, file: File, mut left: u64) -> Result<(), AnswerError> {
    while left > 0 {
        let mut chunk = Vec::with_capacity(CHUNK.get());
        (&file)
            .take(left.min(CHUNK.get() as u64))
            .read_to_end(&mut chunk)
            .context(ReadFileSnafu)?;
        if chunk.is_empty() {
            return FileEndedSnafu { missing: left }.fail();
        }
        left -= chunk.len() as u64;
        Data(chunk)
            .encode_into(&mut *send)
            .await
            .context(WriteContentSnafu)?;
    }
    Ok(())
}

/// Writes the content of the request as it arrives. Its trailers are left out.
async fn echo(receive: &mut Reader, send: &mut Writer) -> Result<(), AnswerError> {
    while let Some(frame) = receive.next_frame::<Headers>().await.context(ReadSnafu)? {
        let RequestStreamFrame::Data(mut payload) = frame else {
            continue;
        };
        while let Some(segment) = payload.read_chunk(CHUNK).await.context(ReadContentSnafu)? {
            let mut chunk = segment.chunk;
            let chunk = chunk.copy_to_bytes(chunk.remaining());
            Data(chunk)
                .encode_into(&mut *send)
                .await
                .context(WriteContentSnafu)?;
        }
    }
    Ok(())
}

/// What the server answers.
struct Answer {
    status: StatusCode,
    fields: FieldSection,
    content: Content,
    trailers: Option<FieldSection>,
}

/// The content of an answer.
enum Content {
    None,
    Text(Bytes),
    Pattern(u64),
    File {
        file: File,
        length: u64,
    },
    /// The content of the request.
    Echo,
}

impl Answer {
    /// The answer to the request with `head`.
    fn to(head: &Headers, www: &Path) -> Self {
        let PseudoHeaders::Request(RequestPseudoHeaders::Standard { method, path, .. }) =
            &head.pseudo
        else {
            // CONNECT, or OPTIONS for the whole server
            return Self::text(status(501), "not implemented\n");
        };
        let (method, path) = (&method.value, path.value.path());
        if *method != Method::HEAD {
            return Self::with_content(method, head, path, www);
        }
        // whatever a GET gets, without its content (RFC 9110 §9.3.2)
        Self {
            content: Content::None,
            trailers: None,
            ..Self::with_content(&Method::GET, head, path, www)
        }
    }

    /// The answer to the request with `head` for `path`, as one with `method`,
    /// which is not `HEAD`.
    fn with_content(method: &Method, head: &Headers, path: &[u8], www: &Path) -> Self {
        if path == b"/echo" {
            if *method == Method::POST {
                Self::echo(&head.fields)
            } else {
                Self::not_allowed("POST")
            }
        } else if *method == Method::GET {
            Self::resource(head, path, www)
        } else {
            Self::not_allowed("GET, HEAD")
        }
    }

    /// The answer to a `GET` of `path`.
    fn resource(head: &Headers, path: &[u8], www: &Path) -> Self {
        match path {
            b"/headers" => return Self::text(status(200), list(&Method::GET, head)),
            b"/trailers" => {
                let mut answer = Self::text(status(200), "trailers follow\n");
                answer
                    .fields
                    .append(field(name("trailer"), "x-interop-trailer"));
                let mut trailers = FieldSection::new();
                trailers.append(field(name("x-interop-trailer"), "after the content"));
                answer.trailers = Some(trailers);
                return answer;
            }
            _ => {}
        }
        if let Some(length) = path.strip_prefix(b"/bytes/").and_then(decimal) {
            return Self::binary(length, Content::Pattern(length));
        }
        let Some(path) = paths::relative(path) else {
            return Self::not_found();
        };
        let path = www.join(path);
        match File::open(&path).and_then(|file| Ok((file.metadata()?, file))) {
            Ok((metadata, file)) if metadata.is_file() => {
                let length = metadata.len();
                Self::binary(length, Content::File { file, length })
            }
            Ok(_) => Self::not_found(),
            // also a path through a file, and a name no file can have
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::InvalidFilename
                ) =>
            {
                Self::not_found()
            }
            Err(error) => {
                eprintln!("server: layer=app cannot open {}: {error}", path.display());
                Self::text(status(500), "the file cannot be opened\n")
            }
        }
    }

    fn text(status: StatusCode, text: impl Into<Bytes>) -> Self {
        let text = text.into();
        Self {
            status,
            fields: described("text/plain", Some(text.len() as u64)),
            content: Content::Text(text),
            trailers: None,
        }
    }

    fn binary(length: u64, content: Content) -> Self {
        Self {
            status: status(200),
            fields: described("application/octet-stream", Some(length)),
            content,
            trailers: None,
        }
    }

    fn echo(request: &FieldSection) -> Self {
        // the reader refuses a request whose field is not valid
        let length = ContentLength::from_fields(request).ok().flatten();
        Self {
            status: status(200),
            fields: described("application/octet-stream", length.map(ContentLength::get)),
            content: Content::Echo,
            trailers: None,
        }
    }

    fn not_found() -> Self {
        Self::text(status(404), "not found\n")
    }

    fn not_allowed(allowed: &'static str) -> Self {
        let mut answer = Self::text(status(405), "the method is not allowed\n");
        answer.fields.append(field(name("allow"), allowed));
        answer
    }
}

fn status(code: u16) -> StatusCode {
    StatusCode::new(code).expect("a status code")
}

fn name(name: &'static str) -> FieldName {
    FieldName::from_static(name).expect("a field name")
}

/// The fields that describe content.
fn described(media_type: &'static str, length: Option<u64>) -> FieldSection {
    let mut fields = FieldSection::new();
    fields.append(field(name("content-type"), media_type));
    if let Some(length) = length {
        fields.append(field(FieldName::CONTENT_LENGTH, length.to_string()));
    }
    fields
}

/// The number that `digits` alone write.
fn decimal(digits: &[u8]) -> Option<u64> {
    let digits = core::str::from_utf8(digits).ok()?;
    digits
        .bytes()
        .all(|digit| digit.is_ascii_digit())
        .then(|| digits.parse().ok())
        .flatten()
}

/// The fields of a request in order, a line for each, after its pseudo-header
/// fields, of which `method` stands for its own.
fn list(method: &Method, head: &Headers) -> String {
    let mut lines = String::new();
    let mut line = |name: &str, value: &[u8]| {
        // invariant: writing to a String does not fail
        writeln!(lines, "{name}: {}", value.escape_ascii()).expect("a string takes the line");
    };
    if let PseudoHeaders::Request(RequestPseudoHeaders::Standard {
        scheme,
        authority,
        path,
        ..
    }) = &head.pseudo
    {
        line(":method", method.as_bytes());
        line(":scheme", scheme.value.as_bytes());
        if let Some(authority) = authority {
            line(":authority", &authority.value.to_bytes());
        }
        line(":path", path.value.as_bytes());
    }
    for field in head.fields.iter() {
        line(
            &String::from_utf8_lossy(field.name.as_bytes()),
            field.value.as_bytes(),
        );
    }
    lines
}

#[cfg(test)]
mod tests {
    use iku_uri::{Authority, PathAndQuery, Scheme};

    use super::*;

    fn to(method: Method, path: &'static str) -> Answer {
        let head = Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
                method: allow(method),
                scheme: allow(Scheme::HTTPS),
                authority: Some(allow(Authority::new(b"example.com").unwrap())),
                path: allow(PathAndQuery::from_static(path).unwrap()),
            }),
            fields: FieldSection::new(),
        };
        Answer::to(&head, Path::new(env!("CARGO_MANIFEST_DIR")))
    }

    fn length(answer: &Answer) -> Option<u64> {
        ContentLength::from_fields(&answer.fields)
            .unwrap()
            .map(ContentLength::get)
    }

    #[test]
    fn a_file_is_given_with_its_length() {
        let answer = to(Method::GET, "/src/bin/server.rs?query");
        assert_eq!(answer.status, status(200));
        let expected = include_bytes!("../bin/server.rs").len() as u64;
        assert_eq!(length(&answer), Some(expected));
        assert!(matches!(answer.content, Content::File { length, .. } if length == expected));
    }

    #[test]
    fn what_is_no_file_below_the_directory_is_not_found() {
        let long_name = concat!(
            "/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        for path in [
            "/",
            "/none",
            "/src",
            "/src/lib.rs/none",
            long_name,
            "/../h3-interop/Cargo.toml",
            "/bytes/+1",
        ] {
            assert_eq!(to(Method::GET, path).status, status(404), "{path}");
        }
    }

    #[test]
    fn head_has_the_fields_of_get_and_no_content() {
        for (path, code) in [
            ("/bytes/70000", 200),
            ("/src/lib.rs", 200),
            ("/headers", 200),
            ("/trailers", 200),
            ("/none", 404),
            ("/echo", 405),
        ] {
            let (get, head) = (to(Method::GET, path), to(Method::HEAD, path));
            assert_eq!(head.status, status(code), "{path}");
            assert_eq!(head.status, get.status, "{path}");
            assert_eq!(head.fields, get.fields, "{path}");
            assert!(length(&head).is_some(), "{path}");
            assert!(matches!(head.content, Content::None), "{path}");
            assert!(head.trailers.is_none(), "{path}");
        }
    }

    #[test]
    fn a_method_is_allowed_where_it_means_something() {
        assert_eq!(to(Method::POST, "/echo").status, status(200));
        assert_eq!(to(Method::GET, "/echo").status, status(405));
        assert_eq!(to(Method::PUT, "/headers").status, status(405));
    }

    #[test]
    fn the_fields_of_a_request_are_listed() {
        let Content::Text(text) = to(Method::GET, "/headers").content else {
            panic!("the list is a text");
        };
        assert_eq!(
            text,
            ":method: GET\n:scheme: https\n:authority: example.com\n:path: /headers\n"
        );
    }
}
