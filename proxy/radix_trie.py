"""Compressed radix trie over packet-direction prefixes.

Chameleon (Cui et al., arXiv:2608.20160, Section IV-B) indexes a pool of
morphing traces by the sequence of packet directions, +1 or -1. A node
stands for the traces that share the prefix from the root to that node.
Lookup is proportional to the prefix length, not to the size of the pool.

This is a real radix trie: an edge label is a run of directions, and a
partial match splits the edge. The paper's Figure 5 draws one direction
per edge, which is the same tree before compression. Compression does
not change which templates ``match`` returns.

What this file does not do, and why:

- It does not store the paper's z-score / L2 embeddings (Appendix C).
  Those break ties when a short prefix matches many traces. The caller
  shortens the prefix until ``match`` hits, which is the fallback
  described in the study guide.
- Template ids are strings we choose (a trace path). They are not site
  labels. Several sites are supposed to share ids under one prefix.
"""

from __future__ import annotations


class _Node:
    def __init__(self) -> None:
        # First symbol of the edge -> (full edge label, child).
        self.edges: dict[int, tuple[tuple[int, ...], _Node]] = {}
        self.ids: set[str] = set()


class RadixTrie:
    """Direction-prefix index. ``match([])`` returns every inserted id."""

    def __init__(self) -> None:
        self.root = _Node()

    def insert(self, directions: list[int], template_id: str) -> None:
        """Index ``template_id`` under the full direction sequence.

        Inserting the same id twice does not duplicate it in ``match``.
        An empty sequence sits on the root only.
        """

        key = tuple(_norm(d) for d in directions)
        self.root.ids.add(template_id)
        if key:
            self._insert(self.root, key, template_id)

    def match(self, prefix: list[int]) -> list[str]:
        """Return sorted template ids whose sequence starts with ``prefix``.

        An empty prefix matches every template. A prefix that no template
        starts with matches nothing. A prefix that ends in the middle of
        an edge still matches every template that continues down that edge.
        """

        key = tuple(_norm(d) for d in prefix)
        if not key:
            return sorted(self.root.ids)
        node = self.root
        while key:
            edge = node.edges.get(key[0])
            if edge is None:
                return []
            label, child = edge
            if key[: len(label)] == label:
                node = child
                key = key[len(label) :]
                continue
            if label[: len(key)] == key:
                return sorted(child.ids)
            return []
        return sorted(node.ids)

    def _insert(self, node: _Node, key: tuple[int, ...], template_id: str) -> None:
        node.ids.add(template_id)
        if not key:
            return
        edge = node.edges.get(key[0])
        if edge is None:
            child = _Node()
            child.ids.add(template_id)
            node.edges[key[0]] = (key, child)
            return
        label, child = edge
        common = 0
        while common < len(label) and common < len(key) and label[common] == key[common]:
            common += 1
        if common == len(label):
            self._insert(child, key[common:], template_id)
            return
        # Split the edge so the new template and the old one share `common` steps.
        middle = _Node()
        middle.ids.update(child.ids)
        middle.ids.add(template_id)
        node.edges[key[0]] = (label[:common], middle)
        middle.edges[label[common]] = (label[common:], child)
        rest = key[common:]
        if rest:
            born = _Node()
            born.ids.add(template_id)
            middle.edges[rest[0]] = (rest, born)
        else:
            middle.ids.add(template_id)


def _norm(direction: int) -> int:
    if direction > 0:
        return 1
    if direction < 0:
        return -1
    raise ValueError("direction must be +1 or -1, not 0")
