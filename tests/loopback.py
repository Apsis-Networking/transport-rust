"""One real QUIC connection for each trial, with a temporary trust anchor."""
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile

exe = Path(os.getenv("CARGO_TARGET_DIR", "target")) / "debug/transport-rust"


def run(directory, size, rebind, name="localhost"):
    cert = str(directory / "cert.pem")
    key = str(directory / "key.pem")
    with sp.Popen([exe, "--timeout", "5", "server", "--listen", "127.0.0.1:0",
                   "--cert", cert, "--key", key], stdout=sp.PIPE, text=True) as server:
        try:
            address = json.loads(server.stdout.readline())["listening"]
            args = [exe, "--timeout", "4", "client", "--connect", address,
                    "--ca", cert, "--name", name, "--bytes", str(size)]
            if rebind:
                args.extend(["--rebind", "127.0.0.1:0"])
            client = sp.run(args, capture_output=True, timeout=7, text=True)
            if name != "localhost":
                assert client.returncode != 0 and not client.stdout
                return
            assert client.returncode == 0, client.stderr
            result = json.loads(client.stdout)
            received = json.loads(server.communicate(timeout=6)[0])
            assert server.returncode == 0
            assert received["bytes"] == result["bytes"] == size
            assert received["peer_changed"] == result["peer_changed"] == rebind
            assert result["goodput_bps"] > 0 and result["elapsed_us"] > 0
        finally:
            if server.poll() is None:
                server.kill()


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    sp.run(["openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-keyout", path / "key.pem", "-out", path / "cert.pem"], check=True)
    run(path, 3, False)
    run(path, 262145, True)
    run(path, 10, False, "wrong.invalid")
print("QUIC transfer, rebinding and identity checks passed")


def mptcp():
    with sp.Popen([exe, "--timeout", "6", "mptcp-server", "--listen", "127.0.0.1:0"],
                  stdout=sp.PIPE, text=True) as server:
        try:
            address = json.loads(server.stdout.readline())["listening"]
            client = sp.run([exe, "--timeout", "5", "mptcp-client", "--connect",
                             address, "--bytes", "65537"], text=True, timeout=7,
                            capture_output=True, check=True)
            result = json.loads(client.stdout)
            received = json.loads(server.communicate(timeout=5)[0])
            assert server.returncode == 0
            assert result["protocol"] == "mptcp"
            assert result["bytes"] == received["bytes"] == 65537
            assert result["goodput_bps"] > 0
            assert result["additional_subflows_start"] >= 0
            assert result["additional_subflows_end"] >= 0
        finally:
            if server.poll() is None:
                server.kill()


if __name__ == "__main__":
    mptcp()
    print("MPTCP confirmed transfer and subflow samples passed")
