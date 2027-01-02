//! Exercise the same listener and request handlers as the browser console.
use super::{
    LogLayer, Result, draft02,
    http::{Handle, HttpClient, Shared, allow},
    quic::{ClientComposition, Established},
};
use bytes::{Buf, Bytes};
use hatate_connection::{
    ConnectionDriver, ConnectionHandle, Data, HeadersFrame, Http, PseudoHeaders,
    RequestPseudoHeaders, RequestStreamFrame,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    Handshake, Receive, ResponseHeaders, Session, SessionEnd, SessionEvent, SharedSession,
};
use hatate_wire_web_transport::StreamErrorCode;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection},
    method::Method,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::EncodeInto;
use nitori_hetero::sum::Sum2;
use nitori_io::{
    ReadChunkExt, ReadChunkHostExt, ReceiveItemHostExt,
    calls::{SendHostExt, WriteAllHostExt},
};
use std::{net::SocketAddr, num::NonZeroUsize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Draft17,
    /// Exercise all streams using the strict client API against the browser server.
    Browser,
    /// Send only the browser handshake over HTTP/3, without a reliable reset offer.
    BrowserWithoutReset,
}
type Client = Shared<HttpClient>;
const BODY: &[u8] = b"hatate\x00\xff";

pub async fn check(
    layer: Established<ClientComposition>,
    address: SocketAddr,
    dialect: Dialect,
) -> Result<()> {
    let config = match dialect {
        Dialect::BrowserWithoutReset => hatate_connection_web_transport::Config::default(),
        _ => hatate_connection_web_transport::Config::enabled(),
    };
    let shared = HttpClient::start(layer, config)?;
    let driver = ConnectionDriver::new(shared.clone())?;
    let http = ConnectionHandle::new(shared)?;
    let test = async {
        let authority = Authority::new(format!("localhost:{}", address.port()).as_bytes())?;
        for path in ["/", "/health", "/echo"] {
            ordinary(&http, authority.clone(), path).await?;
        }
        session(&http, authority, dialect)
            .await
            .map_err(super::at(LogLayer::Wt))?;
        println!("[self-test] PASS HTTP/3 + WebTransport {dialect:?}");
        Ok(())
    };
    tokio::select! {
        end = driver => Err(super::at(LogLayer::http_end(&end))(format!("HTTP/3 ended early: {end:?}"))),
        result=test=>result
    }
}

async fn ordinary(
    http: &Handle<HttpClient>,
    authority: Authority,
    path: &'static str,
) -> Result<()> {
    let post = path == "/echo";
    let headers = Headers {
        pseudo: PseudoHeaders::Request(Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(if post { Method::POST } else { Method::GET }),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(authority)),
            path: allow(PathAndQuery::from_static(path)?),
        })),
        fields: FieldSection::new(),
    };
    let mut stream = http.open_request().await?;
    HeadersFrame(headers)
        .encode_into(stream.send.part_mut::<Http>())
        .await?;
    if post {
        Data(Bytes::from_static(BODY))
            .encode_into(stream.send.part_mut::<Http>())
            .await?;
    }
    stream.send.take::<Http>().value.finish()?;
    let rx = stream.receive.part_mut::<Http>();
    {
        let Some(RequestStreamFrame::Headers(head)) = rx.next_frame::<Headers>().await? else {
            return Err("missing response".into());
        };
        if !matches!(head?.pseudo,PseudoHeaders::Response(s) if s.value.get()==200) {
            return Err("expected HTTP 200".into());
        }
    }
    let mut body = Vec::new();
    while let Some(frame) = rx.next_frame::<Headers>().await? {
        let RequestStreamFrame::Data(mut payload) = frame else {
            return Err("expected DATA".into());
        };
        while let Some(segment) = payload.read_chunk(NonZeroUsize::new(4096).unwrap()).await? {
            let mut chunk = segment.chunk;
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
    }
    if !(if post {
        body == BODY
    } else {
        body.starts_with(b"hatate OK")
    }) {
        return Err(super::at(LogLayer::App)(format!("wrong body on {path}")));
    }
    Ok(())
}

async fn session(http: &Handle<HttpClient>, authority: Authority, dialect: Dialect) -> Result<()> {
    let advertised = http
        .peer_settings(|settings| {
            settings.find::<draft02::EnableWebTransport>()
                == Some(draft02::EnableWebTransport::one())
                && settings.find::<draft02::MaxSessions>() == Some(draft02::MaxSessions::one())
        })
        .await?;
    if !advertised {
        return Err("server did not advertise browser SETTINGS".into());
    }
    let protocol = match dialect {
        Dialect::Browser | Dialect::BrowserWithoutReset => "webtransport",
        Dialect::Draft17 => "webtransport-h3",
    };
    let mut request = http.open_request().await?;
    let mut head = Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Token::from_static(protocol)?),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(authority)),
            path: allow(PathAndQuery::from_static("/wt")?),
        })),
        fields: FieldSection::new(),
    };
    if dialect != Dialect::Draft17 {
        super::http::header(&mut head, "sec-webtransport-http3-draft02", "1")?;
    }
    HeadersFrame(head)
        .encode_into(request.send.part_mut::<Http>())
        .await?;
    // A browser with no reset_stream_at cannot declare a draft-17 client
    // session. Verify its handshake directly, without relaxing the client API.
    if dialect == Dialect::BrowserWithoutReset {
        let Some(RequestStreamFrame::Headers(head)) = request
            .receive
            .part_mut::<Http>()
            .next_frame::<ResponseHeaders>()
            .await?
        else {
            return Err("missing browser response".into());
        };
        let head = head?;
        check_response(head.status().get(), &head.fields, dialect)?;
        request.send.take::<Http>().value.finish()?;
        return Ok(());
    }
    let declared = Session::declare(request)?;
    let response = declared.read_response::<ResponseHeaders>().await?;
    let headers = response.headers?;
    check_response(headers.status().get(), &headers.fields, dialect)?;
    let Handshake::Established(core) = response.handshake else {
        return Err("session not established".into());
    };
    let mut running = core.run_local();
    let work = async {
        streams(&running.session).await?;
        let SessionEvent::Closed(close) = running.reader.next_event().await? else {
            return Err("expected close capsule".into());
        };
        if close.application_error_code() != 0x42
            || close.application_error_message() != "server-requested-close"
        {
            return Err(super::at(LogLayer::App)(format!(
                "unexpected close {close:?}"
            )));
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let ((), end) = tokio::try_join!(work, async { Ok(running.driver.await) })?;
    if end != SessionEnd::PeerClosed {
        return Err(format!("unexpected session end {end:?}").into());
    }
    Ok(())
}

fn check_response(status: u16, fields: &FieldSection, dialect: Dialect) -> Result<()> {
    let echoed = fields.iter().any(|f| {
        f.name.as_bytes() == b"sec-webtransport-http3-draft" && f.value.as_bytes() == b"draft02"
    });
    if echoed != (dialect != Dialect::Draft17) {
        return Err("unexpected draft02 negotiation".into());
    }
    if status != 200 {
        return Err("expected CONNECT 200".into());
    }
    Ok(())
}

async fn expect(mut stream: Receive<Client>, data: &[u8]) -> Result<()> {
    let mut body = Vec::new();
    while let Some(segment) = stream
        .read_chunk_unpin(NonZeroUsize::new(4096).unwrap())
        .await?
    {
        let mut chunk = segment.chunk;
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    if body != data {
        return Err(super::at(LogLayer::App)("stream payload mismatch"));
    }
    Ok(())
}

async fn streams(session: &SharedSession<Client>) -> Result<()> {
    let mut bidi = session.open_bidirectional().await?;
    bidi.send.write_all_unpin(BODY, ()).await?;
    bidi.send.finish()?;
    expect(bidi.receive, BODY).await?;

    let mut uni = session.open_unidirectional().await?;
    uni.write_all_unpin(BODY, ()).await?;
    uni.finish()?;
    expect(
        session.accept_unidirectional().await?,
        &[&b"uni-echo:"[..], BODY].concat(),
    )
    .await?;

    let mut reset = session.open_bidirectional().await?;
    reset.send.write_all_unpin(&b"RESET:probe"[..], ()).await?;
    reset.send.finish()?;
    let Err(error) = reset
        .receive
        .read_chunk_unpin(NonZeroUsize::new(64).unwrap())
        .await
    else {
        return Err("expected RESET".into());
    };
    if error.application_code() != Some(StreamErrorCode::new(0x17)) {
        return Err("wrong reset code".into());
    }

    let mut tx = session.datagram_sender().clone();
    let mut rx = session.datagram_receiver().clone();
    for payload in [
        Bytes::from_static(BODY),
        Bytes::from(vec![0x81; 1024]),
        Bytes::from_static(b"open-bidi"),
    ] {
        tx.sync_send_unpin(payload.clone(), ())?;
        let reply = rx.receive_item_unpin().await?.ok_or("missing datagram")?;
        if reply.value != [&b"echo:"[..], &payload[..]].concat() {
            return Err(super::at(LogLayer::App)("wrong echo datagram"));
        }
    }
    let mut server = session.accept_bidirectional().await?;
    server
        .send
        .write_all_unpin(super::wt::BIDI_REPLY, ())
        .await?;
    server.send.finish()?;
    // A FIN on the greeting confirms that the server read our entire reply.
    expect(server.receive, b"server-bidi-hello").await?;
    tx.sync_send_unpin(Bytes::from_static(b"close-me"), ())?;
    Ok(())
}
