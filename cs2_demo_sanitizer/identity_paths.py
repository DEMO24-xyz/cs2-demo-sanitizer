"""Source 2 field-path Huffman decoding.

Adapted from demoinfocs-golang, https://github.com/markus-wa/demoinfocs-golang.

MIT License

Copyright (c) 2017-2026 Markus Walther

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

import heapq


_WEIGHTS = (
    36271,
    10334,
    1375,
    646,
    4128,
    35,
    3,
    521,
    2942,
    560,
    471,
    10530,
    251,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    310,
    2,
    0,
    1837,
    149,
    300,
    634,
    0,
    0,
    1,
    76,
    271,
    99,
    25474,
)


def _make_tree():
    # Go's heap prefers the larger node value when weights are equal.
    heap = [(max(weight, 1), -i, i) for i, weight in enumerate(_WEIGHTS)]
    heapq.heapify(heap)
    next_id = len(_WEIGHTS)
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        heapq.heappush(heap, (a[0] + b[0], -next_id, (a[2], b[2])))
        next_id += 1
    return heap[0][2]


_TREE = _make_tree()


def paths(reader):
    """Read field paths through the finish opcode from an EntityBits reader."""
    return reader.paths()
