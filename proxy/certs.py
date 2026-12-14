"""Self-signed certificate for the tunnel TLS listener.

The relay presents this cert. The client verifies it against the same file
(the cert is its own trust anchor). That is enough to stop a casual observer
on the tunnel port from reading bytes. It is not a public CA setup.

The cert includes DNS:localhost and IP:127.0.0.1. If the relay moves to
another machine, regenerate with that name in the subjectAltName and point
both sides at the new files.
"""

from __future__ import annotations

import fcntl
import subprocess
from pathlib import Path


def ensure_certs(directory: Path) -> tuple[Path, Path]:
    """Return ``(cert_path, key_path)``, creating them with openssl if needed.

    The relay and the client both call this at startup. A lock keeps them
    from each writing a different key pair, which shows up later as
    ``CERTIFICATE_VERIFY_FAILED`` even though both files look present.
    """

    directory.mkdir(parents=True, exist_ok=True)
    cert = directory / "relay.crt"
    key = directory / "relay.key"
    lock_path = directory / ".gen.lock"
    with lock_path.open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if cert.exists() and key.exists():
            return cert, key
        _generate(cert, key)
    return cert, key


def _generate(cert: Path, key: Path) -> None:
    # Write beside the final names, then replace. A reader never sees a cert
    # whose key has not landed yet.
    tmp_cert = cert.with_suffix(".crt.tmp")
    tmp_key = key.with_suffix(".key.tmp")
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        str(tmp_key),
        "-out",
        str(tmp_cert),
        "-days",
        "365",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    try:
        subprocess.run(cmd, check=True, capture_output=True)
    except FileNotFoundError as exc:
        raise RuntimeError("openssl is required to generate the tunnel certificate") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or b"").decode(errors="replace")
        raise RuntimeError(f"openssl failed to create the tunnel certificate: {detail}") from exc
    tmp_key.chmod(0o600)
    tmp_key.replace(key)
    tmp_cert.replace(cert)
    key.chmod(0o600)
