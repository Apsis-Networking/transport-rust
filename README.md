# transport-rust

Measure a QUIC upload across a client UDP socket change. The server verifies
the payload and reports whether the client's address or port changed on the
same connection. The client uses Quinn and rustls with an explicit trust
anchor and server name.

## Run the loopback checks

Use Rust 1.92, Python 3 and the OpenSSL command-line tools. No root privileges
or external services are required for the tests.

```sh
cargo test --locked
cargo build --locked
python3 tests/loopback.py
```

The test creates a temporary certificate and checks an odd-length upload,
a larger upload with a port change, and rejection of the wrong server name.

## Try a transfer

Run the following together in a shell from the project root after building.

```sh
(
  set -eu
  umask 077
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/key.pem" "$tmp/cert.pem" && rmdir "$tmp"' EXIT
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
    -addext 'basicConstraints=critical,CA:FALSE' \
    -keyout "$tmp/key.pem" -out "$tmp/cert.pem"
  target/debug/transport-rust server --listen 127.0.0.1:4433 \
    --cert "$tmp/cert.pem" --key "$tmp/key.pem" &
  server=$!
  sleep 0.2
  target/debug/transport-rust client --connect 127.0.0.1:4433 \
    --name localhost --ca "$tmp/cert.pem" --bytes 1048576 --rebind 127.0.0.1:0
  wait "$server"
)
```

Omit `--rebind` for a baseline. Each server accepts one connection. For
automation, bind the server to port 0 and read the first JSON line for the
assigned address, as in [the test](tests/loopback.py).

The client reports `goodput_bps` from the first application write through
receiver confirmation, including the midpoint acknowledgement and any socket
change. It reports `handshake_us` separately. Use `peer_changed` to check the
server's observation and `rebind_requested` to check the client configuration.

A loopback port change
exercises rebinding. Measuring a handover between links requires a test
network with distinct paths.

## Linux Multipath TCP

Use Linux with MPTCP enabled and iproute2 with MPTCP support. Start these
commands in separate terminals within the default 30-second deadline.

```sh
target/debug/transport-rust mptcp-server --listen 127.0.0.1:5001
target/debug/transport-rust mptcp-client --connect 127.0.0.1:5001 --bytes 1048576
```

The client opens a native MPTCP socket and checks negotiation with
`ss -M` on its exact endpoint pair. Missing evidence or TCP fallback
fails the run. The two samples report additional subflows at the start
and end, excluding the initial path. These snapshots can miss short-lived
paths. Goodput excludes the sampling time. Use `--bind IP:PORT` to choose
the initial source. The [Linux path manager](https://docs.kernel.org/networking/mptcp.html)
controls further paths. The tool leaves its settings alone.

MPTCP mode sends a fixed test payload in cleartext. Use an isolated lab.
