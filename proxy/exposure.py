"""Warn when the browser proxy is reachable from outside this machine.

The proxy on port 9050 speaks SOCKS5 with no authentication and plain HTTP
CONNECT. Anyone who can reach it can relay traffic through this machine, so
the default bind is 127.0.0.1. Binding it to a LAN address or 0.0.0.0 is an
explicit opt-in for the two-laptop demo (see docs/TWO_LAPTOP_DEMO.md).
"""

from __future__ import annotations

import ipaddress
import os
import sys


def is_loopback(host: str) -> bool:
    """True for 127.0.0.0/8, ::1, and the name localhost."""

    name = host.strip().strip("[]").lower()
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def exposure_warning(host: str, port: int) -> str | None:
    """The warning text when ``host`` is reachable beyond loopback, else None."""

    if is_loopback(host):
        return None
    bar = "!" * 72
    return "\n".join(
        [
            bar,
            f"WARNING: the browser proxy is listening on {host}:{port}, not only 127.0.0.1.",
            "It has NO authentication. Anyone who can reach this port can use this",
            "machine as an OPEN PROXY to browse or relay traffic.",
            "Only do this on a private link with just the two demo laptops",
            "(phone hotspot or direct Ethernet cable). NEVER on venue or expo Wi-Fi.",
            "Turn it off again when the demo ends.",
            bar,
        ]
    )


def warn_if_exposed(host: str, port: int) -> bool:
    """Print the warning to stderr. Returns True when a warning was printed."""

    text = exposure_warning(host, port)
    if text is None:
        return False
    if os.environ.get("CIPHERPEEK_SUPPRESS_EXPOSE_WARNING") == "1":
        # Set only by scripts/docker_entrypoint.sh: inside the container the
        # 0.0.0.0 bind is internal, and the host publish address (127.0.0.1 by
        # default) decides who can connect.
        print(
            f"proxy listening on {host}:{port} inside the container; "
            "the host publish address in docker-compose.yml decides who can reach it "
            "(127.0.0.1 by default).",
            file=sys.stderr,
            flush=True,
        )
        return False
    print(text, file=sys.stderr, flush=True)
    return True
