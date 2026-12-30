//! Local HTTP/3 and WebTransport interop server. Run with --help for usage.
#![recursion_limit = "512"]
#![forbid(unsafe_code)]

#[path = "browser_interop/certificate.rs"]
mod certificate;
#[path = "browser_interop/draft02.rs"]
mod draft02;
#[path = "browser_interop/http.rs"]
mod http;
#[path = "browser_interop/quic.rs"]
mod quic;
#[path = "browser_interop/self_test.rs"]
mod self_test;
#[path = "browser_interop/wt.rs"]
mod wt;

use certificate::Identity;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    time::Duration,
};
use tokio::task::LocalSet;

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;
const HELP: &str = "hatate • local HTTP/3 + WebTransport (OpenSSL 3 required)
cargo run --locked --offline -p hatate_quic_sakuya --example browser_interop -- [options]
  --quic-listen IP:PORT   UDP endpoint [127.0.0.1:4433]
  --http-listen IP:PORT   HTTP console [127.0.0.1:8080]
  --cert FILE --key FILE  Localhost leaf DER and unencrypted P-256 PKCS#8 DER
                          (default: ephemeral self-signed certificate)
  --self-test             Run the hatate client over loopback UDP and exit
  --self-test-memory      Same checks on an in-memory QUIC network
  -h, --help              Show this help

Use loopback addresses only. Open the printed HTTP URL and run all six checks.
GET /health, POST /echo and CONNECT /wt use the QUIC port. Ctrl-C stops the server on Unix.
Uploads are limited to 4 MiB each. Send RESET: on a bidi stream for code 0x17.";
const PROTOCOL: &str = "HTTP/3 (h3) · draft-ietf-webtrans-http3-17 · CONNECT /wt :protocol=webtransport-h3 · SETTINGS_ENABLE_CONNECT_PROTOCOL 0x08=1 · H3_DATAGRAM 0x33=1 · WT_ENABLED 0x20b8933b=1 · max_datagram_frame_size=65535 · reset_stream_at 0x1d · 1 session, no WT flow control";
const COMPAT: &str = "Browser compatibility · :protocol=webtransport · draft-02 ENABLE_WEBTRANSPORT 0x2b603742=1 · draft-07 MAX_SESSIONS 0xc671706a=1 · draft02 response header · plain RESET_STREAM";
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Serve,
    Udp,
    Memory,
}
struct Options {
    mode: Mode,
    quic: SocketAddr,
    http: SocketAddr,
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut opts = Options {
        mode: Mode::Serve,
        quic: "127.0.0.1:4433".parse()?,
        http: "127.0.0.1:8080".parse()?,
    };
    let (mut cert, mut key) = (None, None);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("missing value for {arg:?}"))
        };
        match arg.to_str() {
            Some("-h" | "--help") => {
                println!("{HELP}\n{PROTOCOL}\n{COMPAT}");
                return Ok(());
            }
            Some("--quic-listen") => {
                opts.quic = value()?.to_str().ok_or("expected IP:PORT")?.parse()?
            }
            Some("--http-listen") => {
                opts.http = value()?.to_str().ok_or("expected IP:PORT")?.parse()?
            }
            Some("--cert") => cert = Some(PathBuf::from(value()?)),
            Some("--key") => key = Some(PathBuf::from(value()?)),
            Some("--self-test") if opts.mode == Mode::Serve => opts.mode = Mode::Udp,
            Some("--self-test-memory") if opts.mode == Mode::Serve => opts.mode = Mode::Memory,
            _ => return Err(format!("unknown or conflicting option {arg:?}, see --help").into()),
        }
    }
    if !opts.http.ip().is_loopback() || !opts.quic.ip().is_loopback() {
        return Err("use loopback addresses for this local test".into());
    }
    let identity = Identity::load(match (cert.as_deref(), key.as_deref()) {
        (None, None) => None,
        (Some(c), Some(k)) => Some((c, k)),
        _ => return Err("use --cert and --key together".into()),
    })?;
    println!(
        "[cert] DER SHA-256 hex={}\n[cert] DER SHA-256 base64={}\n[cert] SPKI SHA-256 base64={}\n{PROTOCOL}\n{COMPAT}",
        identity.hex, identity.pin, identity.spki
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    LocalSet::new().block_on(&runtime, quic::run(opts, identity))
}

fn report(scope: &str, end: std::result::Result<Result<()>, tokio::task::JoinError>) {
    match end {
        Ok(Ok(())) => (),
        Ok(Err(error)) => println!("[{scope}] error={error:?}"),
        Err(error) => println!("[{scope}] task={error}"),
    }
}

#[cfg(unix)]
async fn interrupt() -> Result<()> {
    use nix::sys::signal::{SigSet, Signal};
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGINT);
    signals.thread_block()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    // Install before spawning any HTTP workers. The waiter exits on SIGINT.
    let waiter = std::thread::Builder::new().spawn(move || {
        let _ = tx.send(signals.wait());
    })?;
    rx.await??;
    waiter.join().map_err(|_| "interrupt waiter failed")?;
    Ok(())
}

#[cfg(not(unix))]
async fn interrupt() -> Result<()> {
    std::future::pending().await
}

async fn console(listener: TcpListener, addr: SocketAddr, identity: &Identity) -> Result<()> {
    let http = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let url = format!("https://{addr}/wt");
    let page = include_str!("browser_interop/index.html")
        .replace("@URL@", &url)
        .replace("@HASH@", &identity.pin)
        .replace("@PROTOCOL@", PROTOCOL)
        .replace("@COMPAT@", COMPAT);
    println!(
        "[quic] {url}\n[http] http://{http}/  http://localhost:{}/\n[chrome] google-chrome --user-data-dir=\"$(mktemp -d)\" --origin-to-force-quic-on={addr} --ignore-certificate-errors-spki-list={} https://{addr}/health",
        http.port(),
        identity.spki
    );
    let signal = interrupt();
    tokio::pin!(signal);
    let page = std::sync::Arc::new(page);
    let mut workers = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result = &mut signal => {
                result?;
                println!("[exit] Ctrl-C");
                break;
            }
            Some(result) = workers.join_next() => {
                if let Err(err) = result? {
                    println!("[http] {err}");
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(25)), if workers.len() < 4 => {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let page = page.clone();
                        workers.spawn_blocking(move || respond(socket, &page));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    workers.shutdown().await;
    Ok(())
}

fn respond(mut socket: TcpStream, page: &str) -> std::io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut buf = [0; 8192];
    let mut used = 0;
    let start = std::time::Instant::now();
    while used < buf.len() && start.elapsed() < Duration::from_secs(2) {
        let n = socket.read(&mut buf[used..])?;
        if n == 0 {
            return Ok(());
        }
        used += n;
        if buf[..used].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    let (status, body) = if buf[..used].starts_with(b"GET / HTTP/") {
        ("200 OK", page)
    } else {
        ("404 Not Found", "")
    };
    write!(
        socket,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}
