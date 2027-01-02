"""The self-test of the canary leak oracle: every encoding it says it finds, planted and found, and its limits.

Run as: python3 -I oracle.py selftest. Each function takes the oracle module. Stdlib only.
"""
import base64
import gzip
import os
import quopri
import secrets
import tempfile
import zlib


def view_plants(oracle, canary):
    """(form, planted bytes, label of the view that must find it, base encoding it decodes to)."""
    raw = oracle.b64url_decode(canary)
    text = canary.encode()
    half = len(canary) // 2
    qp_text = quopri.encodestring(b"x" * 60 + text)
    return [
        ("gzip", gzip.compress(raw), "gzip", "raw"),
        ("text-gzip", gzip.compress(text), "gzip", "utf8"),
        ("text-gzip-gzip", gzip.compress(gzip.compress(text)), "gzip/gzip", "utf8"),
        ("qp", quopri.encodestring(raw), "qp", "raw"),
        # A soft line break (`=` newline) falls inside the canary.
        ("text-qp", qp_text, "qp", "utf8"),
        ("json-u", "".join("\\u%04x" % b for b in raw).encode(), "json-u", "raw"),
        ("text-json-u", "".join("\\u%04X" % ord(c) for c in canary).encode(), "json-u", "utf8"),
        ("html-entity", "".join("&#%d;" % b for b in raw).encode(), "html-entity", "raw"),
        ("text-html-entity", "".join("&#x%x;" % ord(c) for c in canary).encode(), "html-entity", "utf8"),
        ("stripped", b"\n".join(raw[i:i + 1] for i in range(len(raw))), "stripped", "raw"),
        ("text-stripped-lines", "\r\n".join(canary).encode(), "stripped", "utf8"),
        ("text-stripped-headers", ("HTTP/1.1 200 OK\r\nDate: x\r\nX-Part-1: %s\r\nX-Part-2: %s\r\n\r\n"
                                   % (canary[:half], canary[half:])).encode(), "stripped", "utf8"),
        ("text-stripped-tab-headers", ("X-Part-1: %s\r\n\tX-Part-2: %s\r\n"
                                       % (canary[:half], canary[half:])).encode(), "stripped", "utf8"),
        # 256 gzip-looking markers that do not decode must not use up the member limit.
        ("text-gzip-after-junk", oracle.GZIP_MAGIC * oracle.GZIP_MAX_MEMBERS + gzip.compress(text), "gzip", "utf8"),
    ]


def clean_corpus():
    """Random bytes and text in every form a view decodes, with no canary in it."""
    rnd = secrets.token_bytes(1 << 16)
    words = base64.urlsafe_b64encode(secrets.token_bytes(4096))
    text = b" ".join(words[i:i + 9] for i in range(0, len(words), 9))
    parts = [
        rnd, text, words, rnd.hex().encode(), base64.b32encode(rnd[:4096]),
        rnd[:4096].decode("latin-1").encode("utf-16-le"), words.decode().encode("utf-16-be"),
        gzip.compress(text), gzip.compress(rnd), quopri.encodestring(rnd[:4096]), quopri.encodestring(text),
        "".join("\\u%04x" % b for b in rnd[:2048]).encode(), "".join("&#%d;" % b for b in rnd[:2048]).encode(),
        b"\n".join(words[i:i + 1] for i in range(2048)),
        b"".join(b"X-Part-%d: %s\r\n" % (i, words[i * 7:i * 7 + 7]) for i in range(256)),
        rnd[::-1], words[::-1],
    ]
    return b"\n".join(parts)


def gzip_limit_checks(oracle, tmp):
    """Yield (name, ok) for gzip inputs that hit the member, attempt and byte limits."""
    canary = oracle.gen_canary()
    text = canary.encode()
    member = gzip.compress(text)
    cases = [
        ("gzip-members-exhausted", gzip.compress(b"") * oracle.GZIP_MAX_MEMBERS + member),
        ("gzip-attempts-exhausted", oracle.GZIP_MAGIC * oracle.GZIP_MAX_ATTEMPTS + member),
        # Real size: 60 MB of zeros in front uses up the 50 MB budget.
        ("gzip-budget-exhausted", gzip.compress(bytes(60 << 20)) + member),
    ]
    for name, data in cases:
        path = os.path.join(tmp, "%s.bin" % name)
        with open(path, "wb") as fh:
            fh.write(data)
        _hits, errors = oracle.collect(canary, [path])
        yield name, any(e.startswith("gzip budget exhausted") for e in errors)
    # A small budget: one byte short of the padding fails closed; enough budget finds the canary.
    m = oracle.Matcher([canary])
    data = gzip.compress(bytes(4096)) + member
    m.find(data, budget=4095)
    short_ok = bool(m.incomplete)
    hits = m.find(data, budget=4096 + len(text))
    yield "gzip-small-budget", short_ok and not m.incomplete and any(h[0].startswith("gzip/") for h in hits)
    # Input cap: a gzip-looking header with no NUL after it reads to the end of the data, so
    # repeated magic stops at the input cap and fails closed; enough input finds the canary.
    data = oracle.GZIP_MAGIC * 64 + b"\x01" * (1 << 20) + member
    m.find(data, input_budget=4 << 20)
    capped_ok = bool(m.incomplete)
    hits = m.find(oracle.GZIP_MAGIC * 4 + member, input_budget=4 * oracle.GZIP_IN_CHUNK)
    # A canary split across back-to-back members, as gzip -dc joins them: 2 and one per byte.
    # Python's gzip also joins members across NUL padding.
    for name, parts, sep in (
            ("gzip-split-2", (text[:20], text[20:]), b""),
            ("gzip-split-bytes", [text[k:k + 1] for k in range(len(text))], b""),
            ("gzip-split-nul-1", (text[:20], text[20:]), b"\0"),
            ("gzip-split-nul-8192", (text[:20], text[20:]), bytes(8192))):
        hits = m.find(sep.join(gzip.compress(x) for x in parts))
        yield name, not m.incomplete and any(h[0].startswith("gzip/") for h in hits)
    # Two members tie: a false member inside the first (a gzip header in a stored block) ends
    # where the first does. The second must join the first, which holds the canary's start.
    hdr = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"
    stored = lambda b: b"\x00" + len(b).to_bytes(2, "little") + (len(b) ^ 0xFFFF).to_bytes(2, "little") + b
    pre = b"Q" * 10 + text[:20] + b"R" * 50 + hdr + stored(b"S" * 40)
    c = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=pre)
    tail = c.compress(text[:20]) + c.flush()
    first = (hdr + stored(pre) + tail + zlib.crc32(pre + text[:20]).to_bytes(4, "little")
             + (len(pre) + 20).to_bytes(4, "little"))
    for name, sep in (("gzip-split-tie", b""), ("gzip-split-tie-nul", bytes(16))):
        hits = m.find(first + sep + gzip.compress(text[20:]))
        yield name, not m.incomplete and any(h[0].startswith("gzip/") for h in hits)
    # A back-reference into the zeros before the member: zlib refuses it, gzip -dc decodes it.
    c = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=oracle.GZIP_ZERO_WINDOW)
    body = c.compress(bytes(300) + text) + c.flush()
    zero_ref = (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + body
                + zlib.crc32(bytes(300) + text).to_bytes(4, "little") + (300 + len(text)).to_bytes(4, "little"))
    try:
        zlib.decompress(zero_ref, 31)
        zero_ok = False  # the plant must be one plain zlib refuses
    except zlib.error:
        hits = m.find(zero_ref)
        zero_ok = not m.incomplete and any(h[0].startswith("gzip/") for h in hits)
    yield "gzip-zero-window", zero_ok
    # A damaged member still shows what it decodes to, as `gzip -dc` does: a bad CRC, and a
    # corrupt byte after the canary in a member larger than one input chunk.
    pad = secrets.token_bytes(oracle.GZIP_IN_CHUNK).hex().encode()
    bad_crc = bytearray(gzip.compress(text))
    bad_crc[-6] ^= 0x55
    corrupt = bytearray(gzip.compress(pad + text + pad))
    corrupt[-200] ^= 0x55
    for name, data in (("gzip-bad-crc", bad_crc), ("gzip-corrupt-tail", corrupt)):
        hits = m.find(bytes(data))
        yield name, not m.incomplete and any(h[0].startswith("gzip/") for h in hits)
    yield "gzip-input-exhausted", capped_ok and not m.incomplete and any(h[0].startswith("gzip/") for h in hits)


def run(oracle):
    ok_all = True
    names = [name for name, _f, _n in oracle.variants(oracle.gen_canary())]
    with tempfile.TemporaryDirectory() as tmp:
        for name in names:
            canary = oracle.gen_canary()
            full = [f for n, f, _ in oracle.variants(canary) if n == name][0]
            path = os.path.join(tmp, "%s.bin" % name)
            with open(path, "wb") as fh:
                fh.write(b"preamble\n" + full + b"\ntrailer\n")
            hits, errors = oracle.collect(canary, [path])
            found = any(name in h[0].split("+") for h in hits) and not errors
            ok_all = ok_all and found
            print("%s %s" % ("ok" if found else "FAIL", name))
        for i in range(len(view_plants(oracle, oracle.gen_canary()))):
            canary = oracle.gen_canary()
            name, planted, view, enc = view_plants(oracle, canary)[i]
            path = os.path.join(tmp, "%s.bin" % name)
            with open(path, "wb") as fh:
                fh.write(b"preamble\n" + planted + b"\ntrailer\n")
            hits, errors = oracle.collect(canary, [path])
            found = not errors and any(
                h[0].rsplit("/", 1)[0] == view and enc in h[0].rsplit("/", 1)[1].split("+") for h in hits)
            ok_all = ok_all and found
            print("%s %s" % ("ok" if found else "FAIL", name))
        canary = oracle.gen_canary()
        clean = os.path.join(tmp, "clean.txt")
        with open(clean, "wb") as fh:
            fh.write(b"nothing to see here\n")
        hits, errors = oracle.collect(canary, [clean])
        clean_ok = not hits and not errors
        ok_all = ok_all and clean_ok
        print("%s clean-file" % ("ok" if clean_ok else "FAIL"))
        # Random bytes and text, in every form above, under a canary that was never written.
        corpus = os.path.join(tmp, "clean-corpus.bin")
        with open(corpus, "wb") as fh:
            fh.write(clean_corpus())
        hits, errors = oracle.collect(oracle.gen_canary(), [corpus])
        corpus_ok = not hits and not errors
        ok_all = ok_all and corpus_ok
        print("%s clean-corpus%s" % ("ok" if corpus_ok else "FAIL", "" if corpus_ok else " (%d hits)" % len(hits)))
        # A gzip view that stops at a limit says so: as an error from oracle.collect, and as
        # m.incomplete; the canary after the limit is not reported as clean.
        for name, ok in gzip_limit_checks(oracle, tmp):
            ok_all = ok_all and ok
            print("%s %s" % ("ok" if ok else "FAIL", name))
        # The locator guard hides any 8-byte fragment of an encoding and passes ordinary text.
        m = oracle.Matcher([canary])
        frag = [f for n, f, _ in oracle.variants(canary) if n == "hex-lower"][0][10:18].decode()
        guard_ok = m.safe("t_" + frag).startswith("<redacted") and m.safe("users.note") == "users.note"
        ok_all = ok_all and guard_ok
        print("%s locator-guard" % ("ok" if guard_ok else "FAIL"))
    print("selftest passed" if ok_all else "selftest FAILED")
    return 0 if ok_all else 1
