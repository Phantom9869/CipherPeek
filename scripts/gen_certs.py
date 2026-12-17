"""Create certs/relay.crt and certs/relay.key if they are missing.

The relay and the client call the same helper on startup, so you only
need this script when you want to inspect the files, or when the relay
is reached at an address other than localhost / 127.0.0.1.

    python scripts/gen_certs.py --force --san IP:10.0.0.8
"""

import argparse
from pathlib import Path

from proxy.certs import ensure_certs


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the tunnel certificate")
    parser.add_argument("--cert-dir", default="certs")
    parser.add_argument("--san", action="append", default=[], help="extra SAN, e.g. IP:10.0.0.8")
    parser.add_argument("--force", action="store_true", help="replace an existing key pair")
    args = parser.parse_args()
    cert, key = ensure_certs(Path(args.cert_dir), extra_sans=args.san, force=args.force)
    print(f"cert {cert}")
    print(f"key  {key}")


if __name__ == "__main__":
    main()
