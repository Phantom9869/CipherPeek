"""Radix trie over packet-direction prefixes. Stub: docstrings and signatures only.

You implement this for Mode 2 (Chameleon morphing). Nothing in the running
proxy imports these methods, so the tunnel works before you start.

Reference: Chameleon, many-to-many traffic morphing with a radix trie
(arXiv:2608.20160). Use the paper for the algorithm. The game-plan PDF
summarizes it; treat the percentages in that PDF as hypotheses, not as
numbers this trie is supposed to hit.

Suggested shape, which you may change if the paper's structure fits better:

- The alphabet is the direction of a packet: +1 (client to relay) and
  -1 (relay to client). Those are the same values stored in a trace CSV.
- ``insert(directions, template_id)`` walks ``directions`` and remembers
  that ``template_id`` sits at that leaf. Templates are ids you choose
  (for example a path to a Mode 0 trace), not the site label. Several
  templates may share a long prefix; that sharing is what makes the
  morphing many-to-many.
- ``match(prefix)`` returns every template whose direction sequence
  starts with ``prefix``. An empty prefix matches every template.
  An unseen prefix matches nothing.
- A full radix trie compresses chains of single-child edges. A plain
  binary trie (one direction per edge, no compression) is acceptable
  for a few dozen templates and is easier to debug. Say which one you
  built in the docstring you replace this with.

Why a trie at all: after the first few packets, most templates are
already impossible. Walking the prefix is proportional to the prefix
length, not to the number of templates. That matters only once the
template pool is large; do not spend your first hour on compression.

Acceptance check (put it in ``tests/`` once it passes):

- Insert ``[+1, -1, +1]`` as ``"a"``, ``[+1, -1, -1]`` as ``"b"``,
  and ``[-1, +1]`` as ``"c"``.
- ``match([+1, -1])`` returns ``a`` and ``b``, not ``c``.
- ``match([+1, -1, +1])`` returns only ``a``.
- ``match([+1, +1])`` returns an empty list.
- Inserting the same template id twice does not duplicate it in the result.
"""

from __future__ import annotations


class RadixTrie:
    """Direction-prefix index. See the module docstring for the contract."""

    def insert(self, directions: list[int], template_id: str) -> None:
        """Index ``template_id`` under the full direction sequence."""

        raise NotImplementedError(
            "RadixTrie.insert is yours. Read the module docstring in "
            "proxy/radix_trie.py and arXiv:2608.20160."
        )

    def match(self, prefix: list[int]) -> list[str]:
        """Return template ids whose direction sequence starts with ``prefix``."""

        raise NotImplementedError(
            "RadixTrie.match is yours. Read the module docstring in "
            "proxy/radix_trie.py and arXiv:2608.20160."
        )
