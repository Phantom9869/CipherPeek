"""Direction on a veth capture comes from the client IP."""

from collector.veth_rounds import parse_fields


def test_direction_follows_the_client_ip():
    text = "\n".join(
        [
            "10.0,10.88.0.1,10.88.0.2,1514",
            "10.1,10.88.0.2,10.88.0.1,80",
            "10.2,1.2.3.4,10.88.0.2,100",
        ]
    )
    rows = parse_fields(text, "10.88.0.1")
    assert rows == [(10.0, 1, 1514), (10.1, -1, 80)]
