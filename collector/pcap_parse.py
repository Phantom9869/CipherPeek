"""Read a pcap or pcapng into per-packet endpoints and the on-wire length.

tshark is preferred. It understands both file formats, including the
pcapng that Windows dumpcap/Npcap writes for a Mobile Hotspot adapter,
and it reports ``frame.len`` (the original length) rather than the
bytes kept after a short snaplen.

The fallback walks the file itself. dpkt's readers yield only the
captured bytes, so a snaplen of 96 would look like every packet was 96
bytes long. The on-wire length lives in the pcap header (``orig_len``)
and in the pcapng enhanced-packet block. This module reads that field,
then uses dpkt to decode Ethernet / Linux cooked headers when it is
installed, and a small struct decoder otherwise.

Supported link layers: Ethernet (including one VLAN tag), Linux cooked
capture (SLL and SLL2), and raw IP. A hotspot interface presents
Ethernet frames. Cooked capture is what ``tcpdump -i any`` writes.
"""

from __future__ import annotations

import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path


class CaptureParseError(ValueError):
    """The file is not a pcap/pcapng this reader understands."""


@dataclass(frozen=True)
class Packet:
    """One frame. ``length`` is the on-wire size, headers included."""

    ts: float
    length: int
    src_ip: str | None
    dst_ip: str | None
    src_mac: str | None
    dst_mac: str | None


_TSHARK_FIELDS = (
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "eth.src",
    "eth.dst",
    "sll.src.eth",
)


def load_capture(
    path: Path | str,
    backend: str = "auto",
    decoder: str = "auto",
) -> tuple[list[Packet], str]:
    """Return ``(packets, backend)``.

    ``backend`` is ``auto`` (tshark, then builtin), ``tshark``, or ``builtin``.
    ``decoder`` is used only by the builtin reader: ``auto`` (dpkt, then
    struct), ``dpkt``, or ``struct``. tshark does its own decoding.
    """

    path = Path(path)
    if backend not in {"auto", "tshark", "builtin"}:
        raise ValueError("backend must be auto, tshark, or builtin")
    if not path.is_file():
        raise CaptureParseError(f"no such capture: {path}")
    if backend in {"auto", "tshark"} and shutil.which("tshark"):
        try:
            return _load_tshark(path), "tshark"
        except CaptureParseError:
            if backend == "tshark":
                raise
    if backend == "tshark":
        raise CaptureParseError("tshark is not installed")
    return _load_builtin(path, decoder), "builtin"


def _load_tshark(path: Path) -> list[Packet]:
    cmd = ["tshark", "-r", str(path), "-n", "-T", "fields"]
    for field in _TSHARK_FIELDS:
        cmd.extend(["-e", field])
    cmd.extend(["-E", "separator=\t", "-E", "occurrence=f", "-E", "quote=n"])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 and not proc.stdout.strip():
        detail = proc.stderr.strip() or f"tshark exited {proc.returncode}"
        raise CaptureParseError(detail)
    packets: list[Packet] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[0].strip():
            continue
        try:
            ts = float(parts[0])
            length = int(float(parts[1]))
        except ValueError:
            continue
        ip_src = _field(parts, 2) or _field(parts, 4)
        ip_dst = _field(parts, 3) or _field(parts, 5)
        mac_src = _field(parts, 6) or _field(parts, 8)
        mac_dst = _field(parts, 7)
        packets.append(
            Packet(
                ts,
                length,
                _canon_ip(ip_src),
                _canon_ip(ip_dst),
                _canon_mac(mac_src, strict=False),
                _canon_mac(mac_dst, strict=False),
            )
        )
    return packets


def _field(parts: list[str], index: int) -> str | None:
    if index >= len(parts):
        return None
    text = parts[index].strip()
    return text or None


def _load_builtin(path: Path, decoder: str = "auto") -> list[Packet]:
    blob = path.read_bytes()
    if len(blob) >= 4 and blob[:4] == b"\x0a\x0d\x0d\x0a":
        frames = _parse_pcapng(blob)
    else:
        frames = _parse_classic(blob)
    packets: list[Packet] = []
    for ts, length, link, data in frames:
        src_mac, dst_mac, src_ip, dst_ip = _decode(link, data, decoder)
        packets.append(
            Packet(ts, int(length), _canon_ip(src_ip), _canon_ip(dst_ip), src_mac, dst_mac)
        )
    return packets


def _decode(link: int, data: bytes, decoder: str) -> tuple[str | None, str | None, str | None, str | None]:
    if decoder == "struct":
        return _decode_struct(link, data)
    if decoder == "dpkt":
        return _decode_dpkt(link, data)
    try:
        return _decode_dpkt(link, data)
    except Exception:
        return _decode_struct(link, data)


def _decode_dpkt(link: int, data: bytes) -> tuple[str | None, str | None, str | None, str | None]:
    import dpkt

    if link == 1:
        eth = dpkt.ethernet.Ethernet(data)
        src_ip, dst_ip = _dpkt_l3(eth.data)
        return _mac_bytes(eth.src), _mac_bytes(eth.dst), src_ip, dst_ip
    if link == 113:
        sll = dpkt.sll.SLL(data)
        src = _mac_bytes(sll.hdr) if sll.hlen >= 6 else None
        src_ip, dst_ip = _dpkt_l3(sll.data)
        return src, None, src_ip, dst_ip
    return _decode_struct(link, data)


def _dpkt_l3(payload: object) -> tuple[str | None, str | None]:
    import dpkt

    if isinstance(payload, dpkt.ip.IP):
        return socket.inet_ntoa(payload.src), socket.inet_ntoa(payload.dst)
    if isinstance(payload, dpkt.ip6.IP6):
        return socket.inet_ntop(socket.AF_INET6, payload.src), socket.inet_ntop(socket.AF_INET6, payload.dst)
    return None, None


def _decode_struct(link: int, data: bytes) -> tuple[str | None, str | None, str | None, str | None]:
    if link == 1:
        return _decode_ethernet(data)
    if link == 113:
        return _decode_sll(data)
    if link == 276:
        return _decode_sll2(data)
    if link in {0, 12, 101, 228, 229}:
        return _decode_raw(link, data)
    return None, None, None, None


def _decode_ethernet(data: bytes) -> tuple[str | None, str | None, str | None, str | None]:
    if len(data) < 14:
        return None, None, None, None
    dst = _mac_bytes(data[0:6])
    src = _mac_bytes(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    payload = data[14:]
    if ethertype in {0x8100, 0x88A8, 0x9100} and len(payload) >= 4:
        ethertype = struct.unpack("!H", payload[2:4])[0]
        payload = payload[4:]
    src_ip, dst_ip = _decode_l3(ethertype, payload)
    return src, dst, src_ip, dst_ip


def _decode_sll(data: bytes) -> tuple[str | None, str | None, str | None, str | None]:
    if len(data) < 16:
        return None, None, None, None
    halen = struct.unpack("!H", data[4:6])[0]
    ethertype = struct.unpack("!H", data[14:16])[0]
    src = _mac_bytes(data[6:14]) if halen >= 6 else None
    src_ip, dst_ip = _decode_l3(ethertype, data[16:])
    return src, None, src_ip, dst_ip


def _decode_sll2(data: bytes) -> tuple[str | None, str | None, str | None, str | None]:
    if len(data) < 20:
        return None, None, None, None
    ethertype = struct.unpack("!H", data[0:2])[0]
    halen = data[11]
    src = _mac_bytes(data[12:20]) if halen >= 6 else None
    src_ip, dst_ip = _decode_l3(ethertype, data[20:])
    return src, None, src_ip, dst_ip


def _decode_raw(link: int, data: bytes) -> tuple[str | None, str | None, str | None, str | None]:
    payload = data[4:] if link == 0 and len(data) >= 4 else data
    if not payload:
        return None, None, None, None
    version = payload[0] >> 4
    if version == 4:
        src_ip, dst_ip = _decode_ipv4(payload)
        return None, None, src_ip, dst_ip
    if version == 6:
        src_ip, dst_ip = _decode_ipv6(payload)
        return None, None, src_ip, dst_ip
    return None, None, None, None


def _decode_l3(ethertype: int, payload: bytes) -> tuple[str | None, str | None]:
    if ethertype == 0x0800:
        return _decode_ipv4(payload)
    if ethertype == 0x86DD:
        return _decode_ipv6(payload)
    return None, None


def _decode_ipv4(payload: bytes) -> tuple[str | None, str | None]:
    if len(payload) < 20 or payload[0] >> 4 != 4:
        return None, None
    return socket.inet_ntoa(payload[12:16]), socket.inet_ntoa(payload[16:20])


def _decode_ipv6(payload: bytes) -> tuple[str | None, str | None]:
    if len(payload) < 40 or payload[0] >> 4 != 6:
        return None, None
    src = socket.inet_ntop(socket.AF_INET6, payload[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, payload[24:40])
    return src, dst


def _parse_classic(blob: bytes) -> list[tuple[float, int, int, bytes]]:
    if len(blob) < 24:
        raise CaptureParseError("pcap is shorter than a global header")
    magic = struct.unpack_from("<I", blob, 0)[0]
    kinds = {
        0xA1B2C3D4: ("<", 1e-6),
        0xD4C3B2A1: (">", 1e-6),
        0xA1B23C4D: ("<", 1e-9),
        0x4D3CB2A1: (">", 1e-9),
    }
    if magic not in kinds:
        raise CaptureParseError("not a classic pcap or pcapng file")
    endian, scale = kinds[magic]
    _major, _minor, _zone, _sig, _snap, link = struct.unpack_from(endian + "HHiIII", blob, 4)
    offset = 24
    frames: list[tuple[float, int, int, bytes]] = []
    while offset + 16 <= len(blob):
        ts_sec, ts_frac, incl, orig = struct.unpack_from(endian + "IIII", blob, offset)
        offset += 16
        if incl > len(blob) - offset:
            break
        data = blob[offset : offset + incl]
        offset += incl
        frames.append((ts_sec + ts_frac * scale, int(orig), int(link), data))
    return frames


def _parse_pcapng(blob: bytes) -> list[tuple[float, int, int, bytes]]:
    offset = 0
    endian = "<"
    link_by_id: dict[int, int] = {}
    scale_by_id: dict[int, float] = {}
    next_id = 0
    frames: list[tuple[float, int, int, bytes]] = []
    while offset + 12 <= len(blob):
        block_type = struct.unpack_from(endian + "I", blob, offset)[0]
        if block_type == 0x0A0D0D0A or blob[offset : offset + 4] == b"\x0a\x0d\x0d\x0a":
            bom = struct.unpack_from("<I", blob, offset + 8)[0]
            if bom == 0x1A2B3C4D:
                endian = "<"
            elif struct.unpack_from(">I", blob, offset + 8)[0] == 0x1A2B3C4D:
                endian = ">"
            else:
                raise CaptureParseError("pcapng section header has no byte-order magic")
            block_len = struct.unpack_from(endian + "I", blob, offset + 4)[0]
            link_by_id = {}
            scale_by_id = {}
            next_id = 0
            offset = _advance(blob, offset, block_len)
            continue
        block_len = struct.unpack_from(endian + "I", blob, offset + 4)[0]
        if block_len < 12 or offset + block_len > len(blob):
            break
        if block_type == 1:
            link, _reserved, _snap = struct.unpack_from(endian + "HHI", blob, offset + 8)
            options = blob[offset + 16 : offset + block_len - 4]
            link_by_id[next_id] = int(link)
            scale_by_id[next_id] = _tsresol(options, endian)
            next_id += 1
        elif block_type == 6:
            iface, hi, lo, caplen, orig = struct.unpack_from(endian + "IIIII", blob, offset + 8)
            data = blob[offset + 28 : offset + 28 + caplen]
            scale = scale_by_id.get(int(iface), 1e-6)
            ts = ((hi << 32) | lo) * scale
            frames.append((ts, int(orig), link_by_id.get(int(iface), 1), data))
        elif block_type == 2:
            iface, _drops, hi, lo, caplen, orig = struct.unpack_from(endian + "HHIIII", blob, offset + 8)
            data = blob[offset + 28 : offset + 28 + caplen]
            scale = scale_by_id.get(int(iface), 1e-6)
            ts = ((hi << 32) | lo) * scale
            frames.append((ts, int(orig), link_by_id.get(int(iface), 1), data))
        offset = _advance(blob, offset, block_len)
    return frames


def _advance(blob: bytes, offset: int, block_len: int) -> int:
    if block_len < 12 or offset + block_len > len(blob):
        raise CaptureParseError("truncated pcapng block")
    return offset + block_len


def _tsresol(options: bytes, endian: str) -> float:
    """Interface timestamp resolution. Default is microseconds."""

    scale = 1e-6
    index = 0
    while index + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, index)
        index += 4
        if code == 0:
            break
        value = options[index : index + length]
        index += length + ((4 - (length % 4)) % 4)
        if code == 9 and value:
            unit = value[0]
            if unit & 0x80:
                scale = 2 ** -(unit & 0x7F)
            elif unit:
                scale = 10 ** -unit
    return scale


def write_classic_pcap(path: Path | str, frames: list[tuple[float, int, bytes]], linktype: int = 1) -> None:
    """Write a little-endian microsecond pcap.

    Each frame is ``(timestamp, original_length, captured_bytes)``.
    ``original_length`` may be longer than the captured bytes. That is a
    short snaplen, and readers must keep the original length.
    """

    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts, orig, data in frames:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        if usec == 1_000_000:
            sec += 1
            usec = 0
        out += struct.pack("<IIII", sec, usec, len(data), int(orig)) + data
    Path(path).write_bytes(out)


def write_pcapng(
    path: Path | str,
    frames: list[tuple[float, int, bytes]],
    linktype: int = 1,
    tsresol: int = 6,
    if_name: str | None = None,
    if_desc: str | None = None,
) -> None:
    """Write a little-endian pcapng.

    ``tsresol`` is the if_tsresol exponent: 6 is microseconds, 9 is
    nanoseconds. Npcap/dumpcap on Windows often writes 9, plus an
    interface name such as ``Local Area Connection* 12``.
    """

    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    options = b""
    if if_name:
        options += _pcapng_option(2, if_name.encode("utf-8"))
    if if_desc:
        options += _pcapng_option(3, if_desc.encode("utf-8"))
    options += _pcapng_option(9, bytes([tsresol]))
    options += struct.pack("<HH", 0, 0)
    body = struct.pack("<HHI", linktype, 0, 65535) + options
    idb_len = 12 + len(body)
    idb = struct.pack("<II", 1, idb_len) + body + struct.pack("<I", idb_len)
    chunks = [shb, idb]
    hz = 10 ** tsresol
    for ts, orig, data in frames:
        ticks = int(round(ts * hz))
        hi, lo = (ticks >> 32) & 0xFFFFFFFF, ticks & 0xFFFFFFFF
        padded = data + b"\x00" * ((4 - (len(data) % 4)) % 4)
        total = 32 + len(padded)
        block = struct.pack("<IIIIIII", 6, total, 0, hi, lo, len(data), int(orig))
        chunks.append(block + padded + struct.pack("<I", total))
    Path(path).write_bytes(b"".join(chunks))


def _pcapng_option(code: int, payload: bytes) -> bytes:
    pad = (4 - (len(payload) % 4)) % 4
    return struct.pack("<HH", code, len(payload)) + payload + (b"\x00" * pad)


def _mac_bytes(raw: bytes) -> str | None:
    if len(raw) < 6:
        return None
    return ":".join(f"{byte:02x}" for byte in raw[:6])


def _canon_ip(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        import ipaddress

        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _canon_mac(value: str | None, strict: bool) -> str | None:
    if value is None:
        return None
    hexdigits = "".join(ch for ch in value if ch in "0123456789abcdefABCDEF")
    if len(hexdigits) != 12:
        if strict:
            raise ValueError(f"not a MAC address: {value}")
        return None
    hexdigits = hexdigits.lower()
    return ":".join(hexdigits[i : i + 2] for i in range(0, 12, 2))
