#!/usr/bin/env python3
"""Writes crates/ls-hooks/src/words.txt: how much more often one character follows another in the words of source code
than in a random key. `smith scan` uses it to tell a key from a name (random.rs).

    scripts/gen-scan-model.py ~/.cargo/registry/src node_modules ... > crates/ls-hooks/src/words.txt

Reads up to 12,000 source files, chosen the same way each time, from the folders given. Only counts of character pairs
leave them. One line per first character and one letter per second, in the order a-z, A-Z, a digit, anything else: the
base 2 logarithm of the ratio, in sixths, added to 64.
"""
import math
import os
import re
import sys
import zlib

KINDS = {".rs", ".py", ".js", ".ts", ".tsx", ".json", ".toml", ".yaml", ".yml", ".md", ".go", ".java", ".c", ".h", ".sh",
         ".html", ".xml", ".txt", ".css", ".cfg", ".ini"}
WORD = re.compile(r"[A-Za-z][A-Za-z0-9_+/=.-]{7,63}")
N = 54
# How many of the 66 characters a key is made of each class holds.
SIZE = [1] * 52 + [10, 4]


def kind(c):
    if "a" <= c <= "z":
        return ord(c) - 97
    if "A" <= c <= "Z":
        return ord(c) - 65 + 26
    return 52 if "0" <= c <= "9" else 53


def keylike(w):
    return len(w) >= 16 and len(set(w)) > 13 and sum(c.isdigit() for c in w) >= 4


def main():
    files = [os.path.join(d, f) for root in sys.argv[1:] for d, _, names in os.walk(root) for f in names
             if os.path.splitext(f)[1] in KINDS and "lock" not in f and ".min." not in f]
    count = [[0] * N for _ in range(N)]
    for path in sorted(files, key=lambda p: zlib.crc32(p.encode()))[:12000]:
        try:
            with open(path, errors="ignore") as f:
                text = f.read(60000)
        except OSError:
            continue
        for w in WORD.findall(text):
            if not keylike(w):
                for a, b in zip(w, w[1:]):
                    count[kind(a)][kind(b)] += 1
    for row in count:
        total = sum(row) + N
        print("".join(chr(min(126, max(33, 64 + round(6 * math.log2((n + 1) / total / (size / 66))))))
                      for n, size in zip(row, SIZE)))


if __name__ == "__main__":
    main()
