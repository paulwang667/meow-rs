"""Black-box receipt checks. Only a temporary Unix socket and synthetic digests."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1]).resolve(strict=True)
zero = bytes(32)


def exchange(endpoint, seq, head, digest=None):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(4)
        client.connect(str(endpoint))
        client.sendall(bytes([int(digest is not None)]) + seq.to_bytes(8, "big")
                       + head + (digest or zero))
        return client.makefile("rb").read(32)


def run(root):
    private = root / "private"
    private.mkdir(mode=0o700)

    def command(op, ok=True):
        result = subprocess.run([binary, op, private], capture_output=True,
                                timeout=10, check=False)
        assert (result.returncode == 0) == ok, (op, result.returncode)
        return result.stdout.decode()

    command("init")
    command("init", False)
    head = zero
    for seq in range(2):
        endpoint = root / f"w{seq}"
        process = subprocess.Popen([binary, "serve", private, endpoint])
        try:
            for _ in range(500):
                if endpoint.exists():
                    break
                assert process.poll() is None
                time.sleep(0.01)
            assert exchange(endpoint, seq, head) == head
            command("verify", False)  # exclusive writer
            digest = sha256(f"fixture-{seq}".encode()).digest()
            with ThreadPoolExecutor(max_workers=8) as workers:
                replies = list(workers.map(
                    lambda _: exchange(endpoint, seq, head, digest), range(8)))
            head = sha256(b"geo-review-chain-v1" + head + digest).digest()
            assert replies.count(head) == 1 and replies.count(b"") == 7
            assert exchange(endpoint, seq + 1, head) == head
        finally:
            process.terminate()
            process.wait(timeout=5)
        assert command("verify").strip() == f"seq={seq + 1} head={head.hex()}"

    log = private / "receipts"
    data = log.read_bytes()
    assert len(data) == 208
    for broken in (data[:-104], data[:-1], bytes([data[0] ^ 1]) + data[1:]):
        log.write_bytes(broken)
        command("verify", False)
    print("PASS: independent witness, single writer, concurrent CAS, restart, truncation and tamper")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="p3-") as directory:
        run(Path(directory))
