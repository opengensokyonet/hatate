//! One CONNECT driver and reader per session, independent stream tasks.
use super::{
    LogLayer, Result,
    http::{HttpServer, Shared},
};
use bytes::{Buf, Bytes};
use hatate_connection::{Server, quic::BidirectionalStream};
use hatate_connection_web_transport::{Receive, RunningSession, Send, SessionEvent, SharedSession};
use hatate_wire_web_transport::StreamErrorCode;
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_io::{
    ReadChunkHostExt, ReceiveItemHostExt,
    calls::{SendHostExt, WriteAllHostExt},
};

use sakuya_var_int::VarInt;
use std::{num::NonZeroUsize, time::Duration};
use tokio::{task::JoinSet, time::timeout};

// Reject oversized uploads and abandon stalled streams. At most eight stream
// tasks are resident per session, inclusive of server-initiated replies.
pub const LIMIT: usize = 4 << 20;
type Running = RunningSession<
    Shared<HttpServer>,
    Server,
    hatate_connection_web_transport::LocalSession<Shared<HttpServer>, Server>,
>;
type Business = SharedSession<Shared<HttpServer>>;
type Incoming = Receive<Shared<HttpServer>>;
const RESET: u32 = 0x17;
pub(super) const BIDI_REPLY: &[u8] = b"browser-bidi-reply";

async fn collect(mut stream: Incoming, reset: bool) -> Result<Bytes> {
    let mut data = Vec::new();
    while let Some(segment) = stream
        .read_chunk_unpin(NonZeroUsize::new(8192).unwrap())
        .await?
    {
        let mut chunk = segment.chunk;
        if chunk.remaining() > LIMIT - data.len() {
            stream.stop_sending(StreamErrorCode::new(0x18))?;
            return Err(super::at(LogLayer::App)("stream exceeds 4 MiB"));
        }
        data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        if reset && data.starts_with(b"RESET:") {
            break;
        }
    }
    Ok(data.into())
}

async fn server_bidi(session: Business) -> Result<()> {
    let mut stream = session.open_bidirectional().await?;
    let id = stream.send.id();
    stream
        .send
        .write_all_unpin(&b"server-bidi-hello"[..], ())
        .await?;
    println!("[wt] server-bidi id={id:?} tx=server-bidi-hello");
    let reply = collect(stream.receive, false).await?;
    // Only acknowledge the reply with FIN after checking the reverse direction.
    if reply.as_ref() != BIDI_REPLY {
        return Err(super::at(LogLayer::App)(
            "wrong reply on server-initiated stream",
        ));
    }
    stream.send.finish()?;
    println!("[wt] server-bidi id={id:?} rx={} fin", reply.len());
    Ok(())
}

async fn limited(task: impl Future<Output = Result<()>>) -> Result<()> {
    timeout(Duration::from_secs(30), task).await?
}

async fn echo_bidi(
    mut stream: BidirectionalStream<Incoming, Send<Shared<HttpServer>>>,
) -> Result<()> {
    let id = stream.send.id();
    let data = collect(stream.receive, true).await?;
    if data.starts_with(b"RESET:") {
        stream
            .send
            .reset_at(StreamErrorCode::new(RESET), VarInt::ZERO)?;
        println!("[wt] bidi id={id:?} reset={RESET:#x}");
    } else {
        stream.send.write_all_unpin(&data[..], ()).await?;
        stream.send.finish()?;
        println!("[wt] bidi id={id:?} rx=tx={} fin", data.len());
    }
    Ok(())
}

async fn echo_uni(session: Business, stream: Incoming) -> Result<()> {
    let id = stream.id();
    let data = collect(stream, false).await?;
    let mut out = session.open_unidirectional().await?;
    out.write_all_unpin(&b"uni-echo:"[..], ()).await?;
    out.write_all_unpin(&data[..], ()).await?;
    out.finish()?;
    println!(
        "[wt] uni id={id:?} rx={} server-uni id={:?} tx={} fin",
        data.len(),
        out.id(),
        data.len() + 9
    );
    Ok(())
}

async fn exchange(session: Business) -> Result<()> {
    let mut tasks = JoinSet::new();
    let mut rx = session.datagram_receiver().clone();
    let mut tx = session.datagram_sender().clone();
    loop {
        let space = tasks.len() < 8;
        tokio::select! {
            Some(end) = tasks.join_next() => super::report("stream", LogLayer::Wt, end),
            stream = session.accept_bidirectional(), if space => {
                tasks.spawn_local(limited(echo_bidi(stream?)));
            }
            stream = session.accept_unidirectional(), if space => {
                tasks.spawn_local(limited(echo_uni(session.clone(), stream?)));
            }
            datagram = rx.receive_item_unpin() => {
                // CONNECT owns the reason for the end. Let its reader observe it.
                let Some(item) = datagram? else { return std::future::pending().await };
                let data = item.value;
                let echo = Bytes::from([&b"echo:"[..], &data[..]].concat());
                let size = echo.len();
                let prefix = data[..data.len().min(20)].escape_ascii();
                match tx.sync_send_unpin(echo, ()) {
                    Ok(_) => println!("[wt] datagram rx={} tx={size} prefix={prefix}", data.len()),
                    Err(error) => super::failure("datagram dropped", LogLayer::Wt, error.into()),
                }
                match &data[..] {
                    b"open-bidi" if space => {
                        tasks.spawn_local(limited(server_bidi(session.clone())));
                    }
                    b"open-bidi" => eprintln!("[wt] layer=app open-bidi busy"),
                    b"close-me" => return Ok(()),
                    _ => ()
                }
            }
        }
    }
}

pub async fn run(running: Running) -> Result<()> {
    let RunningSession {
        session,
        driver,
        mut reader,
        mut writer,
    } = running;
    println!("[wt] established id={:?}", session.id());
    let incoming = async {
        loop {
            match reader.next_event().await? {
                SessionEvent::Closed(close) => {
                    println!(
                        "[wt] peer-close code={:#x} reason={:?}",
                        close.application_error_code(),
                        close.application_error_message()
                    );
                    return Ok::<_, Box<dyn std::error::Error>>(());
                }
                SessionEvent::DrainRequested(_) => println!("[wt] peer drain"),
                SessionEvent::UninterpretedCapsuleReceived(capsule) => drop(capsule),
            }
        }
    };
    tokio::pin!(driver);
    let application = async {
        tokio::select! {
            biased;
            event = incoming => event,
            result = exchange(session) => {
                result?;
                let reason = ApplicationErrorMessage::new("server-requested-close".to_owned())?;
                let close = CloseSession::new(0x42, reason);
                writer.close(&close).await?;
                println!("[wt] close code=0x42 reason=server-requested-close");
                Ok(())
            }
        }
    };
    tokio::pin!(application);
    let end = tokio::select! {
        result = &mut application => {
            result?;
            timeout(Duration::from_secs(3), driver).await?
        }
        end = &mut driver => {
            let _ = timeout(Duration::from_secs(1), application).await;
            end
        }
    };
    println!("[wt] layer=wt end={end:?}");
    Ok(())
}
