//! Native Linux MPTCP sockets with connection-specific iproute2 observations.
use super::{BLOCK, MAX_BYTES, Result};
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::SocketAddr, time::Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    process::Command,
};

fn socket(addr: SocketAddr) -> Result<Socket> {
    let s = Socket::new(
        Domain::for_address(addr),
        Type::STREAM,
        Some(Protocol::MPTCP),
    )?;
    s.set_nonblocking(true)?;
    Ok(s)
}

fn additional_flows(text: &str) -> Result<u32> {
    let mut lines = text.lines().filter(|s| !s.trim().is_empty());
    let line = lines.next().ok_or("missing MPTCP socket")?;
    if lines.next().is_some()
        || !line.split_whitespace().any(|w| w == "remote_key")
        || line.split_whitespace().any(|w| w == "fallback")
    {
        return Err("could not confirm MPTCP negotiation".into());
    }
    // iproute2 omits zero counters. subflows_max is the limit, not a reading.
    Ok(line
        .split_whitespace()
        .find_map(|s| s.strip_prefix("subflows:"))
        .unwrap_or("0")
        .parse()?)
}

async fn sample(s: &TcpStream) -> Result<u32> {
    let output = Command::new("ss")
        .kill_on_drop(true)
        .args([
            "-MHiOn",
            "src",
            &s.local_addr()?.to_string(),
            "dst",
            &s.peer_addr()?.to_string(),
        ])
        .output()
        .await?;
    if !output.status.success() {
        return Err("ss could not inspect MPTCP socket".into());
    }
    additional_flows(std::str::from_utf8(&output.stdout)?)
}

pub(super) async fn receive(addr: SocketAddr) -> Result<()> {
    let listener = socket(addr)?;
    listener.set_reuse_address(true)?;
    listener.bind(&addr.into())?;
    listener.listen(1)?;
    let listener = TcpListener::from_std(listener.into())?;
    println!("{}", json!({"listening":listener.local_addr()?}));
    let (mut stream, _) = listener.accept().await?;
    let bytes = stream.read_u64().await?;
    if !(2..=MAX_BYTES).contains(&bytes) {
        return Err("invalid transfer size".into());
    }
    stream.write_u8(1).await?;
    let mut buf = [0; BLOCK.len()];
    let mut remaining = bytes;
    while remaining > 0 {
        let n = remaining.min(BLOCK.len() as u64) as usize;
        stream.read_exact(&mut buf[..n]).await?;
        if buf[..n] != BLOCK[..n] {
            return Err("payload mismatch".into());
        }
        remaining -= n as u64;
    }
    stream.write_u64(bytes).await?;
    // Keep the socket established for the final client sample.
    if stream.read_u8().await? != 1 {
        return Err("missing client confirmation".into());
    }
    println!("{}", json!({"protocol":"mptcp","bytes":bytes}));
    Ok(())
}

pub(super) async fn send(addr: SocketAddr, bind: Option<SocketAddr>, bytes: u64) -> Result<()> {
    let s = socket(addr)?;
    if let Some(local) = bind {
        s.bind(&local.into())?;
    }
    let mut stream = TcpSocket::from_std_stream(s.into()).connect(addr).await?;
    stream.write_u64(bytes).await?;
    if stream.read_u8().await? != 1 {
        return Err("receiver not ready".into());
    }
    let before = sample(&stream).await?;
    let start = Instant::now();
    let mut remaining = bytes;
    while remaining > 0 {
        let n = remaining.min(BLOCK.len() as u64) as usize;
        stream.write_all(&BLOCK[..n]).await?;
        remaining -= n as u64;
    }
    if stream.read_u64().await? != bytes {
        return Err("incorrect received count".into());
    }
    let elapsed = start.elapsed();
    let after = sample(&stream).await?;
    stream.write_u8(1).await?;
    println!(
        "{}",
        json!({"protocol":"mptcp","bytes":bytes,"elapsed_us":elapsed.as_micros(),
        "goodput_bps":8.0*bytes as f64/elapsed.as_secs_f64(),
        "additional_subflows_start":before,"additional_subflows_end":after})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_negotiation_and_subflow_limits() -> Result<()> {
        assert_eq!(additional_flows("ESTAB remote_key subflows_max:2")?, 0);
        assert_eq!(additional_flows("ESTAB subflows:2 remote_key")?, 2);
        for bad in [
            "",
            "ESTAB fallback",
            "ESTAB remote_key fallback",
            "remote_key subflows:x",
            "remote_key\nremote_key",
        ] {
            assert!(additional_flows(bad).is_err());
        }
        Ok(())
    }
}
