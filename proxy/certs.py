"""Self-signed certificate for the tunnel TLS listener.

The relay presents this cert. The client verifies it against the same file
(the cert is its own trust anchor). That is enough to stop a casual observer
on the tunnel port from reading bytes. It is not a public CA setup.

The cert includes DNS:localhost and IP:127.0.0.1. If the relay moves to
another machine, regenerate with that name in the subjectAltName and point
both sides at the new files.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def _lock_exclusive(handle) -> None:
    """Block until this process holds an exclusive lock on the open file.

    ``fcntl`` exists only on Unix (Linux, macOS). Windows has ``msvcrt``.
    Importing either lazily keeps ``proxy.certs`` importable everywhere.
    """

    if sys.platform == "win32":
        import msvcrt

        handle.seek(0)
        # LK_LOCK retries for about 10 seconds, then raises OSError.
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)


def ensure_certs(
    directory: Path,
    extra_sans: list[str] | None = None,
    force: bool = False,
) -> tuple[Path, Path]:
    """Return ``(cert_path, key_path)``, creating them with openssl if needed.

    The relay and the client both call this at startup. A lock keeps them
    from each writing a different key pair, which shows up later as
    ``CERTIFICATE_VERIFY_FAILED`` even though both files look present.

    ``extra_sans`` entries look like ``IP:10.0.0.8`` or ``DNS:relay.lab``.
    Pass ``force=True`` to replace a cert that is already on disk.
    """

    directory.mkdir(parents=True, exist_ok=True)
    cert = directory / "relay.crt"
    key = directory / "relay.key"
    sans = [_check_san(item) for item in (extra_sans or [])]
    lock_path = directory / ".gen.lock"
    with lock_path.open("a") as lock:
        _lock_exclusive(lock)
        if cert.exists() and key.exists() and not force:
            if sans:
                raise RuntimeError("certs/ already exists. Re-run with --force to add a SAN.")
            return cert, key
        _generate(cert, key, sans)
    return cert, key


def _check_san(item: str) -> str:
    if not (item.startswith("DNS:") or item.startswith("IP:")):
        raise ValueError(f"SAN must look like DNS:name or IP:address, not {item!r}")
    if any(ch in item for ch in " \n\t,"):
        raise ValueError(f"SAN contains whitespace or a comma: {item!r}")
    return item


def _generate(cert: Path, key: Path, extra_sans: list[str] | None = None) -> None:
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
        "subjectAltName=" + ",".join(["DNS:localhost", "IP:127.0.0.1", *(extra_sans or [])]),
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
