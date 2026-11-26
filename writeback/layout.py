"""Block coordinates and byte assembly for a fixed, zero-filled volume."""
from .store import get, integer, require


def configured(db):
    result = get(db, "SELECT * FROM volume WHERE id=1")
    require(result is not None, "volume_missing")
    return result


def interval(volume, start, end):
    limit = volume["blocks"] * volume["block_size"]
    start = integer(start, 0, limit - 1)
    return start, integer(end, start + 1, limit)


def parts(start, end, size):
    for index in range(start // size, (end - 1) // size + 1):
        base = index * size
        yield index, max(start - base, 0), min(end - base, size)


def head(db, block, size):
    row = get(db, "SELECT generation,data FROM heads WHERE block=?", block)
    return tuple(row) if row else (0, bytes(size))


def durable(db, block, size):
    row = get(db, "SELECT generation,data FROM durable_versions WHERE block=? ORDER BY generation DESC LIMIT 1", block)
    return tuple(row) if row else (0, bytes(size))


def read_range(db, volume, start, end, selector):
    body, revisions = bytearray(), []
    size = volume["block_size"]
    for block, lo, hi in parts(start, end, size):
        generation, data = selector(db, block, size)
        body.extend(data[lo:hi])
        revisions.append([block, generation])
    return bytes(body), revisions
