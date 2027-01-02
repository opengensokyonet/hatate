use super::{
    LogLayer, Result, at, draft02,
    quic::{ClientComposition, Established, ServerComposition},
    wt,
};
use bytes::{Buf, Bytes};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, Data, HeadersFrame, Http,
    LayerChoices, PseudoHeaders, ReceiveEnd, RequestPseudoHeaders, RequestStreamFrame, SendEnd,
    Server, quic::BidirectionalStream,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Handshake, Session};
use hatate_quic_sakuya::{DatagramHandles, LayerAdapter};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldIndexing, FieldLine, FieldName, FieldSection, FieldValue, WithIndexing},
    status::StatusCode,
};
use nitori_codec::EncodeInto;
use nitori_hetero::sum::Sum2;
use nitori_io::ReadChunkExt;
use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, task::JoinSet, time::timeout};

type Layer<C> = LayerAdapter<Established<C>, DatagramHandles<Established<C>>>;
pub type Shared<C> = Arc<Mutex<ConnectionCore<C>>>;
pub type Handle<C> = ConnectionHandle<Shared<C>>;
type Request = BidirectionalStream<
    ReceiveEnd<Shared<HttpServer>, Server>,
    SendEnd<Shared<HttpServer>, Server>,
>;

macro_rules! http3 {
    ($http:ident, $role:expr, $quic:ty) => {
        pub struct $http;
        hatate_connection::composition!(
            impl for $http: LayerChoices<Layer<$quic>>, [
                Http,
                hatate_connection_extended_connect::Part,
                hatate_connection_datagram::Part,
                hatate_connection_web_transport::Part,
                draft02::Part,
            ]
        );

        impl $http {
            pub fn start(
                layer: Established<$quic>,
                web_transport: hatate_connection_web_transport::Config,
            ) -> Result<Shared<Self>> {
                Ok(Arc::new(Mutex::new(ConnectionCore::<Self>::with_settings(
                    LayerAdapter::try_with_datagrams(layer).map_err(at(LogLayer::H3))?,
                    $role,
                    ConnectionConfig::default(),
                    hatate_connection::protocol::PartLocals(nitori_hetero::list![
                        (),
                        hatate_connection_extended_connect::Settings::enabled(),
                        hatate_connection_datagram::Config::enabled(),
                        web_transport,
                        (),
                    ]),
                )?)))
            }
        }
    };
}
http3!(HttpServer, Role::Server, ServerComposition);
http3!(HttpClient, Role::Client, ClientComposition);

pub async fn serve(
    layer: Established<ServerComposition>,
    mut stop: watch::Receiver<bool>,
    port: u16,
) -> Result<()> {
    let shared = HttpServer::start(layer, hatate_connection_web_transport::Config::enabled())?;
    let driver = ConnectionDriver::new(shared.clone())?;
    let http = ConnectionHandle::new(shared)?;
    let mut tasks = JoinSet::new();

    tokio::pin!(driver);
    loop {
        tokio::select! {
            end = &mut driver => {
                println!("[h3] {} end={end:?}", LogLayer::http_end(&end));
                break;
            }
            _ = stop.changed() => {
                http.close(ErrorCode::H3_NO_ERROR)?;
                let _ = timeout(Duration::from_secs(1), driver).await;
                break;
            }
            Some(result) = tasks.join_next() => super::report("request", LogLayer::H3, result),
            next = http.accept_request(), if tasks.len() < 16 => {
                tasks.spawn_local(request(http.clone(), next?, port));
            }
        }
    }
    Ok(())
}

pub fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn response(code: u16) -> Result<Headers> {
    Ok(Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(code)?)),
        fields: FieldSection::new(),
    })
}

pub fn header(head: &mut Headers, name: &'static str, value: &'static str) -> Result<()> {
    head.fields.append(FieldLine::with_default_indexing(
        FieldName::from_static(name)?,
        FieldValue::from_static(value)?,
    ));
    Ok(())
}

fn local_origin(head: &Headers, port: u16) -> bool {
    let mut origins = head
        .fields
        .iter()
        .filter(|f| f.name.as_bytes() == b"origin");
    let Some(origin) = origins.next() else {
        return true;
    }; // non-browser client
    origins.next().is_none()
        && ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
            let value = if port == 80 {
                format!("http://{host}")
            } else {
                format!("http://{host}:{port}")
            };
            origin.value.as_bytes() == value.as_bytes()
        })
}

async fn request(http: Handle<HttpServer>, mut stream: Request, port: u16) -> Result<()> {
    let head = {
        let frame = stream
            .receive
            .part_mut::<Http>()
            .next_frame::<Headers>()
            .await?;
        let Some(RequestStreamFrame::Headers(head)) = frame else {
            return Err("missing request headers".into());
        };
        head?
    };
    let mut status = 404;
    let mut body = Bytes::from_static(b"not found\n");
    let mut media = "text/plain; charset=utf-8";
    match &head.pseudo {
        PseudoHeaders::Request(Sum2::V0(RequestPseudoHeaders::Standard {
            method, path, ..
        })) => {
            println!(
                "[h3] {} {}",
                method.value.as_bytes().escape_ascii(),
                path.value.path().escape_ascii()
            );
            match (method.value.as_bytes(), path.value.path()) {
                (b"GET", b"/" | b"/health") => {
                    status = 200;
                    body = format!("hatate OK · {}\n", super::PROTOCOL).into();
                }
                (b"POST", b"/echo") => {
                    let mut data = Vec::new();
                    let room = NonZeroUsize::new(8192).unwrap();
                    status = 200;
                    'body: while let Some(frame) = stream
                        .receive
                        .part_mut::<Http>()
                        .next_frame::<Headers>()
                        .await?
                    {
                        if let RequestStreamFrame::Data(mut payload) = frame {
                            while let Some(segment) = payload.read_chunk(room).await? {
                                let mut chunk = segment.chunk;
                                if chunk.remaining() > wt::LIMIT - data.len() {
                                    status = 413;
                                    break 'body;
                                }
                                data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                            }
                        }
                    }
                    if status == 200 {
                        media = "application/octet-stream";
                        body = data.into()
                    } else {
                        body = Bytes::from_static(b"body too large\n")
                    }
                }
                _ => (),
            }
        }
        PseudoHeaders::Request(Sum2::V1(connect)) => {
            let protocol = connect.protocol.value.as_bytes();
            let path = connect.path.value.path();
            println!(
                "[h3] CONNECT {} :protocol={}",
                path.escape_ascii(),
                protocol.escape_ascii()
            );
            if !local_origin(&head, port) {
                status = 403;
                body = Bytes::from_static(b"origin rejected\n");
            } else if path == b"/wt" && matches!(protocol, b"webtransport" | b"webtransport-h3") {
                http.peer_settings(|_| ()).await?;
                let mut ok = response(200)?;
                let mut draft02_header = false;
                let (session, dialect) = if protocol == b"webtransport" {
                    if head.fields.iter().any(|f| {
                        f.name.as_bytes() == b"sec-webtransport-http3-draft02"
                            && f.value.as_bytes() == b"1"
                    }) {
                        header(&mut ok, "sec-webtransport-http3-draft", "draft02")?;
                        draft02_header = true;
                    }
                    (
                        Session::declare_draft02(stream).map_err(at(LogLayer::Wt))?,
                        "draft-02/07",
                    )
                } else {
                    (
                        Session::declare(stream).map_err(at(LogLayer::Wt))?,
                        "draft-ietf-webtrans-http3-17",
                    )
                };
                let Handshake::Established(running) =
                    session.write_response(ok).await.map_err(at(LogLayer::Wt))?
                else {
                    return Err(at(LogLayer::Wt)("CONNECT rejected"));
                };
                println!(
                    "[wt] selected={dialect} :protocol={} draft02_response={draft02_header}",
                    protocol.escape_ascii()
                );
                return wt::run(running.run_local()).await.map_err(at(LogLayer::Wt));
            }
        }
        _ => (),
    }
    let mut head = response(status)?;
    header(&mut head, "content-type", media)?;
    println!("[h3] layer=app status={status} bytes={}", body.len());
    HeadersFrame(head)
        .encode_into(stream.send.part_mut::<Http>())
        .await?;
    if !body.is_empty() {
        Data(body)
            .encode_into(stream.send.part_mut::<Http>())
            .await?;
    }
    stream.send.take::<Http>().value.finish()?;
    Ok(())
}
