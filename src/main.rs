//! Measure QUIC and Linux Multipath TCP transfers.
#[cfg(target_os = "linux")]
mod mptcp;
use std::{
    error::Error,
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use clap::{Parser, Subcommand};
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream, ServerConfig};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_BYTES: u64 = 1 << 34;
const BLOCK: [u8; 16384] = [0x5a; 16384];

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Overall deadline in seconds, including waiting for the peer.
    #[arg(long, default_value_t=30, value_parser=clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Receive one Linux Multipath TCP transfer.
    #[cfg(target_os = "linux")]
    MptcpServer {
        #[arg(long)]
        listen: SocketAddr,
    },
    /// Upload over Linux Multipath TCP and report negotiated subflows.
    #[cfg(target_os = "linux")]
    MptcpClient {
        #[arg(long)]
        connect: SocketAddr,
        #[arg(long)]
        bind: Option<SocketAddr>,
        #[arg(long,default_value_t=1048576, value_parser=clap::value_parser!(u64).range(2..=MAX_BYTES))]
        bytes: u64,
    },
    /// Accept one transfer and report the observed client address change.
    Server {
        #[arg(long, default_value = "127.0.0.1:4433")]
        listen: SocketAddr,
        /// PEM certificate chain, leaf first.
        #[arg(long)]
        cert: PathBuf,
        /// PEM private key for the leaf certificate.
        #[arg(long)]
        key: PathBuf,
    },
    /// Upload a fixed payload and wait for confirmation.
    Client {
        #[arg(long)]
        connect: SocketAddr,
        /// Trusted PEM certificate.
        #[arg(long)]
        ca: PathBuf,
        /// Certificate identity to verify.
        #[arg(long, default_value = "localhost")]
        name: String,
        #[arg(long,default_value_t=1048576, value_parser=clap::value_parser!(u64).range(2..=MAX_BYTES))]
        bytes: u64,
        /// Initial local IP and UDP port.
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// New local IP and UDP port after confirmation of the first half.
        #[arg(long)]
        rebind: Option<SocketAddr>,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Cli::parse();
    tokio::time::timeout(Duration::from_secs(args.timeout), run(args.role)).await?
}

async fn run(role: Role) -> Result<()> {
    match role {
        #[cfg(target_os = "linux")]
        Role::MptcpServer { listen } => mptcp::receive(listen).await,
        #[cfg(target_os = "linux")]
        Role::MptcpClient {
            connect,
            bind,
            bytes,
        } => mptcp::send(connect, bind, bytes).await,
        Role::Server { listen, cert, key } => {
            let chain =
                CertificateDer::pem_file_iter(cert)?.collect::<std::result::Result<Vec<_>, _>>()?;
            let config = ServerConfig::with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?;
            let endpoint = Endpoint::server(config, listen)?;
            println!("{}", json!({"listening":endpoint.local_addr()?}));
            receive(&endpoint).await
        }
        Role::Client {
            connect,
            ca,
            name,
            bytes,
            bind,
            rebind,
        } => {
            let mut trust = RootCertStore::empty();
            trust.add(CertificateDer::from_pem_file(ca)?)?;
            let local = bind.unwrap_or_else(|| {
                if connect.is_ipv4() {
                    SocketAddr::from(([0; 4], 0))
                } else {
                    SocketAddr::from(([0; 16], 0))
                }
            });
            let mut endpoint = Endpoint::client(local)?;
            endpoint
                .set_default_client_config(ClientConfig::with_root_certificates(Arc::new(trust))?);
            send(&endpoint, connect, &name, bytes, rebind).await
        }
    }
}

async fn receive(endpoint: &Endpoint) -> Result<()> {
    let conn = endpoint.accept().await.ok_or("listener stopped")?.await?;
    let original = conn.remote_address();
    let (mut tx, mut rx) = conn.accept_bi().await?;
    let bytes = read_count(&mut rx).await?;
    if !(2..=MAX_BYTES).contains(&bytes) {
        return Err("invalid transfer size".into());
    }
    let half = bytes / 2;
    receive_part(&mut rx, half).await?;
    tx.write_all(&half.to_be_bytes()).await?;
    receive_part(&mut rx, bytes - half).await?;
    if rx.read(&mut [0]).await?.is_some() {
        return Err("unexpected extra data".into());
    }
    let changed = original != conn.remote_address();
    tx.write_all(&bytes.to_be_bytes()).await?;
    tx.write_all(&[u8::from(changed)]).await?;
    tx.finish()?;
    // The client closes only after receiving the complete acknowledgement.
    match conn.closed().await {
        quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 0u32.into() => {}
        other => return Err(other.into()),
    }
    println!("{}", json!({"bytes":bytes,"peer_changed":changed}));
    Ok(())
}

async fn read_count(rx: &mut RecvStream) -> Result<u64> {
    let mut buf = [0; 8];
    rx.read_exact(&mut buf).await?;
    Ok(u64::from_be_bytes(buf))
}

async fn receive_part(rx: &mut RecvStream, mut left: u64) -> Result<()> {
    let mut buf = [0; BLOCK.len()];
    while left > 0 {
        let n = left.min(BLOCK.len() as u64) as usize;
        rx.read_exact(&mut buf[..n]).await?;
        if buf[..n] != BLOCK[..n] {
            return Err("payload mismatch".into());
        }
        left -= n as u64;
    }
    Ok(())
}

async fn send_part(tx: &mut SendStream, mut left: u64) -> Result<()> {
    while left > 0 {
        let n = left.min(BLOCK.len() as u64) as usize;
        tx.write_all(&BLOCK[..n]).await?;
        left -= n as u64;
    }
    Ok(())
}

async fn send(
    endpoint: &Endpoint,
    peer: SocketAddr,
    name: &str,
    bytes: u64,
    rebind: Option<SocketAddr>,
) -> Result<()> {
    let start = Instant::now();
    let conn = endpoint.connect(peer, name)?.await?;
    let handshake = start.elapsed();
    let (mut tx, mut rx) = conn.open_bi().await?;
    let start = Instant::now();
    tx.write_all(&bytes.to_be_bytes()).await?;
    let half = bytes / 2;
    send_part(&mut tx, half).await?;
    if read_count(&mut rx).await? != half {
        return Err("wrong midpoint count".into());
    }
    if let Some(addr) = rebind {
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        endpoint.rebind(socket)?;
    }
    send_part(&mut tx, bytes - half).await?;
    tx.finish()?;
    if read_count(&mut rx).await? != bytes {
        return Err("wrong final count".into());
    }
    let flag = rx.read_to_end(1).await?;
    let elapsed = start.elapsed();
    let changed = match flag.as_slice() {
        [0] => false,
        [1] => true,
        _ => return Err("invalid peer report".into()),
    };
    let path = conn.stats().path;
    conn.close(0u32.into(), b"complete");
    endpoint.wait_idle().await;
    println!(
        "{}",
        json!({
            "protocol":"quic","bytes":bytes,"handshake_us":handshake.as_micros(),
            "elapsed_us":elapsed.as_micros(),"goodput_bps":8.0*bytes as f64/elapsed.as_secs_f64(),
            "rtt_us":path.rtt.as_micros(),"lost_packets":path.lost_packets,
            "rebind_requested":rebind.is_some(),"peer_changed":changed
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_lengths_before_connecting() {
        for n in ["0", "1", "17179869185"] {
            assert!(
                Cli::try_parse_from([
                    "transport-rust",
                    "client",
                    "--ca",
                    "ca.pem",
                    "--connect",
                    "127.0.0.1:1",
                    "--bytes",
                    n
                ])
                .is_err()
            );
        }
    }
}
