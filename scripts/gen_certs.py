"""Create certs/relay.crt and certs/relay.key if they are missing.

The relay and the client call the same helper on startup, so you only
need this script when you want to inspect the files first.
"""

from pathlib import Path

from proxy.certs import ensure_certs


def main() -> None:
    cert, key = ensure_certs(Path("certs"))
    print(f"cert {cert}")
    print(f"key  {key}")


if __name__ == "__main__":
    main()
