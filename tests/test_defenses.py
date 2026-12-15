"""Padding, the radix trie, morphing, and split-frame reassembly."""

import random

from proxy.candidates import Template
from proxy.defenses import ChameleonMorphing, NaivePadding, bucket_size
from proxy.framing import F_CONTROL, F_DATA, F_DUMMY, Frame, control_body, make_data, parse_data
from proxy.radix_trie import RadixTrie


def test_bucket_rounds_up():
    assert bucket_size(10, 1400) == 1400
    assert bucket_size(1400, 1400) == 1400
    assert bucket_size(1401, 1400) == 2800


def test_naive_padding_keeps_bytes_and_hits_the_bucket():
    defense = NaivePadding(bucket=64, dummy_interval=0)
    frame = make_data(3, b"hello")
    out = defense.transform(frame)
    assert len(out) == 1
    assert out[0].ftype == F_DATA
    assert len(out[0].body) == 64
    assert parse_data(out[0]) == b"hello"
    control = Frame(F_CONTROL, 0, control_body("MODE", "1"))
    assert defense.transform(control) == [control]


def test_naive_padding_splits_a_payload_bigger_than_one_bucket():
    defense = NaivePadding(bucket=32, dummy_interval=0)
    payload = b"x" * 100
    parts = defense.transform(make_data(1, payload))
    assert len(parts) > 1
    assert b"".join(parse_data(part) for part in parts) == payload
    assert all(len(part.body) == 32 for part in parts)


def test_radix_trie_shared_prefixes_and_duplicates():
    trie = RadixTrie()
    trie.insert([1, -1, 1], "a")
    trie.insert([1, -1, -1], "b")
    trie.insert([-1, 1], "c")
    trie.insert([1, -1, 1], "a")
    assert trie.match([1, -1]) == ["a", "b"]
    assert trie.match([1, -1, 1]) == ["a"]
    assert trie.match([1, 1]) == []
    assert trie.match([]) == ["a", "b", "c"]


def test_radix_trie_compressed_edge_still_matches_a_short_prefix():
    trie = RadixTrie()
    trie.insert([1, 1, 1, -1], "long")
    assert trie.match([1, 1]) == ["long"]
    assert trie.match([1, -1]) == []


def test_chameleon_reassembles_and_picks_a_shared_template():
    shared = (1, -1, 1, -1)
    templates = [
        Template("t-a", shared + (1, -1), (80, 200, 80, 200, 80, 200), "one.example"),
        Template("t-b", shared + (-1, 1), (80, 200, 80, 200, 90, 90), "two.example"),
    ]
    client = ChameleonMorphing(
        templates=templates,
        rng=random.Random(0),
        role="client",
        bucket=64,
        max_candidates=10,
    )
    relay = ChameleonMorphing(
        templates=templates,
        rng=random.Random(1),
        role="relay",
        bucket=64,
        max_candidates=10,
    )
    payload = b"M" * 500
    produced = client.transform(make_data(4, payload))
    # The prefix is one packet, so the client has not chosen yet.
    assert client.target_id is None
    assert b"".join(parse_data(frame) for frame in produced if frame.ftype == F_DATA) == payload
    client.observe(-1)
    produced = client.transform(make_data(4, payload))
    assert client.target_id in {"t-a", "t-b"}
    notices = [frame for frame in produced if frame.ftype == F_CONTROL]
    assert notices
    for frame in notices:
        verb, args = parse_control(frame.body)
        assert verb == "TARGET" and args
        relay.set_target(args[0])
    assert relay.target_id == client.target_id
    assert client.target_id in {"t-a", "t-b"}
    back = relay.transform(make_data(4, payload))
    assert b"".join(parse_data(frame) for frame in back if frame.ftype == F_DATA) == payload
    assert any(frame.ftype == F_DUMMY for frame in produced + back) or len(produced) > 2


def test_simulated_padding_adds_bytes():
    import numpy as np

    from eval.defense_aware import simulate_visit

    ts = np.array([0.0, 0.2, 0.4])
    direction = np.array([1, -1, 1])
    length = np.array([100, 80, 90])
    _out_ts, _out_dir, out_len = simulate_visit(ts, direction, length, 1, seed=0)
    assert int(out_len.sum()) > int(length.sum())


def parse_control(body: bytes):
    from proxy.framing import parse_control as _parse

    return _parse(body)
