"""JSON and file plumbing shared by every reader (section 2.3.1 and 2.4 of DESIGN.md).

* `loads` is orjson's when the `[fast]` extra is installed (and WEBPRINT_NO_ORJSON != "1"),
  falling back to the standard library on the inputs orjson refuses (integers beyond 64 bits,
  lone surrogates), so both give the same Python objects.
* `dump_pretty` / `write_pretty` stream ``json.dumps(indent=1, sort_keys=True)`` to a file
  with the same bytes and no whole-document string (reports).
* `dumps_compact` is always the standard library, so every file a user or a test compares is
  byte-identical whether or not orjson is installed.
* `split_ranges` / `iter_lines` cut plain JSONL files into byte ranges at line boundaries, so
  one big hourly file can be parsed by several workers and every line is read exactly once.
* `iter_array` streams the elements of a top-level JSON array (the user's sample shape) without
  loading the whole file.

Imports nothing from the package.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Sequence

try:  # optional [fast] extra
    if os.environ.get("WEBPRINT_NO_ORJSON") == "1":
        raise ImportError
    import orjson as _orjson
    ORJSON = True
except ImportError:  # pragma: no cover - depends on the install
    _orjson = None
    ORJSON = False

_BUF = 1 << 20


# orjson reads an integer outside [-2**63, 2**64) as a float where json gives an int: any float
# at or beyond these bounds sends the body to json (a genuine float there costs a second parse).
_LO, _HI = -9223372036854775808.0, 18446744073709551616.0


def _maybe_bigint(o) -> bool:
    """True when a parsed value holds a float that may be an integer orjson widened."""
    t = type(o)
    if t is dict:
        o = o.values()
    elif t is not list:
        return t is float and not _LO < o < _HI
    for v in o:
        tv = type(v)
        if tv is float:
            if not _LO < v < _HI:
                return True
        elif (tv is dict or tv is list) and _maybe_bigint(v):
            return True
    return False


def loads(b: bytes | bytearray | memoryview | str) -> Any:
    """Parse one JSON value. Raises ValueError (json.JSONDecodeError) on bad input, including a
    value nested too deeply for the parser (RecursionError is turned into ValueError, so one
    hostile body is counted as bad JSON instead of aborting a run). A leading UTF-8 byte-order
    mark (Windows tools, some forwarders) is ignored."""
    if _orjson is not None:
        try:
            o = _orjson.loads(b)
        except _orjson.JSONDecodeError:
            pass  # orjson is stricter (NaN, 1e400, lone surrogates, a BOM): let json decide
        else:
            if not _maybe_bigint(o):
                return o
    if isinstance(b, (bytes, bytearray, memoryview)):
        b = bytes(b).decode("utf-8", errors="surrogatepass")
    if b[:1] == "\ufeff":
        b = b[1:]
    try:
        return json.loads(b)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def dumps_compact(obj: Any) -> str:
    """Byte-stable compact JSON on any install."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def dump_pretty(obj: Any, fp, *, indent: int = 1, ensure_ascii: bool = True,
                depth: int = 2) -> None:
    """Write ``json.dumps(obj, indent=indent, sort_keys=True, ensure_ascii=...)`` to the text
    file `fp`, byte for byte, without ever holding the whole text (a 20 000-anomaly report is
    155 MB of JSON; dumps() plus encode() held two copies of it). Dicts and lists down to
    `depth` levels are written item by item; each deeper value is one call to the C encoder,
    re-indented. That is safe because JSON text never holds a raw newline (strings escape it),
    so every newline in an encoded value is an indentation point."""
    enc = json.JSONEncoder(indent=indent, sort_keys=True, ensure_ascii=ensure_ascii)
    _dump_level(obj, fp.write, enc, indent, 0, depth)


def _dump_level(o: Any, w, enc: json.JSONEncoder, ind: int, level: int, depth: int) -> None:
    pad = "\n" + " " * (ind * (level + 1))
    if level < depth and isinstance(o, dict) and o and all(type(k) is str for k in o):
        w("{")
        sep = pad
        for k in sorted(o):
            w(sep)
            w(enc.encode(k))
            w(": ")
            _dump_level(o[k], w, enc, ind, level + 1, depth)
            sep = "," + pad
        w("\n" + " " * (ind * level) + "}")
    elif level < depth and isinstance(o, (list, tuple)) and o:
        w("[")
        sep = pad
        for v in o:
            w(sep)
            _dump_level(v, w, enc, ind, level + 1, depth)
            sep = "," + pad
        w("\n" + " " * (ind * level) + "]")
    else:
        # anything else (and dicts with non-string keys, which json converts and sorts itself)
        s = enc.encode(o)
        w(s.replace("\n", "\n" + " " * (ind * level)) if level and "\n" in s else s)


def write_pretty(path: str | Path, obj: Any, *, ensure_ascii: bool = True,
                 end: str = "\n") -> None:
    """`dump_pretty` to a file, then `end` (the CLI's detect report ends in a newline)."""
    with open(path, "w", encoding="utf-8", buffering=_BUF) as fp:
        dump_pretty(obj, fp, ensure_ascii=ensure_ascii)
        fp.write(end)


def open_any(path: str | Path, mode: str = "rb"):
    """Open a file, transparently gzip when the name ends in .gz; 1 MiB buffered."""
    p = str(path)
    if p.lower().endswith(".gz"):
        if "t" in mode:
            return gzip.open(p, mode, encoding="utf-8")
        return io.BufferedReader(gzip.open(p, mode), _BUF) if "r" in mode else gzip.open(p, mode)
    if "b" in mode:
        return open(p, mode, buffering=_BUF)
    return open(p, mode, buffering=_BUF, encoding="utf-8")


@dataclass(frozen=True)
class Chunk:
    """One MAP task's input: bytes [start, end) of `path`; end = -1 reads to end of file."""
    no: int
    path: str
    start: int
    end: int


BOM = b"\xef\xbb\xbf"
FIRST_LINE_MAX = 8 << 20      # a .json file whose first line is longer is not taken as NDJSON
_WSB = b" \t\r\n\x0b\x0c"


def json_kind(path: str | Path) -> str:
    """How a .json (or .json.gz) file is laid out: 'array' (a top-level JSON array, streamed
    element by element), 'lines' (NDJSON: the first non-blank line is a complete JSON value,
    which is what Azure Monitor's storage archive writes into PT1H.json) or 'whole' (one
    multi-line value, e.g. a pretty-printed {"records": [...]}). A leading BOM is skipped. Reads
    at most the first FIRST_LINE_MAX bytes of the first line."""
    with open_any(path, "rb") as fp:
        first = True
        while True:
            line = fp.readline(FIRST_LINE_MAX + 1)
            if not line:
                return "whole"
            if first:
                first = False
                if line[:3] == BOM:
                    line = line[3:]
            s = line.lstrip(_WSB)
            if not s:
                continue
            if s[:1] == b"[":
                return "array"
            if len(line) > FIRST_LINE_MAX or not line.endswith(b"\n") and fp.read(1):
                return "whole"
            try:
                loads(s)
            except ValueError:
                return "whole"
            return "lines"


def _unsplittable(name: str) -> bool:
    n = name.lower()
    if n.endswith(".gz"):
        return True
    if n.endswith(".json"):
        try:
            return json_kind(name) != "lines"
        except OSError:
            return True
    return False


def split_ranges(paths: Sequence[Path], chunk_bytes: int) -> list[Chunk]:
    """Chunks in path and offset order. Plain line files (and NDJSON written as .json, see
    json_kind) are cut every `chunk_bytes`; .gz files, array/whole .json files and files no
    bigger than one chunk are a single chunk. The numbering depends
    on the input and chunk_bytes only."""
    out: list[Chunk] = []
    step = max(1, int(chunk_bytes))
    for p in paths:
        p = str(p)
        size = os.path.getsize(p) if os.path.exists(p) else 0
        if size <= step or _unsplittable(p):
            out.append(Chunk(len(out), p, 0, -1))
            continue
        for start in range(0, size, step):
            end = min(start + step, size)
            out.append(Chunk(len(out), p, start, -1 if end >= size else end))
    return out


def iter_lines(chunk: Chunk) -> Iterator[bytes]:
    """Lines of a chunk. A range [start, end) skips the partial line at `start` (it belongs to
    the previous range) and reads every line that *starts* before `end`."""
    with open_any(chunk.path, "rb") as fp:
        if chunk.start:
            # Back up one byte: if it is a newline, `start` is itself a line start.
            fp.seek(chunk.start - 1)
            fp.readline()
        if chunk.end == -1:
            yield from fp
            return
        pos = fp.tell()
        while pos < chunk.end:
            line = fp.readline()
            if not line:
                break
            yield line
            pos += len(line)


# Strings (complete), a lone quote (a string cut by the block edge: read more) and structure.
_TOKENS = re.compile(rb'"(?:[^"\\]|\\.)*"|"|[\[\]{},]', re.S)


def iter_array(fp: BinaryIO, block: int = _BUF) -> Iterator[bytes]:
    """Raw bytes of each element of a top-level JSON array. Strings are skipped in one C-level
    regex match; memory is one element plus one block. Malformed input ends the stream with
    whatever elements were complete (the parser counts what does not parse)."""
    buf = b""
    pos = 0          # scan position in buf
    start = -1       # start of the current element (after '[' or ',' at depth 1)
    depth = 0
    eof = False
    while True:
        need_more = False
        for m in _TOKENS.finditer(buf, pos):
            tok = m.group()
            c = tok[:1]
            if c == b'"':
                if len(tok) == 1:
                    need_more = True   # unterminated string: wait for the next block
                    pos = m.start()
                    break
                pos = m.end()
                continue
            if c in b"[{":
                depth += 1
                if depth == 1:
                    start = m.end()
            elif c in b"]}":
                if depth == 1:
                    el = buf[start:m.start()].strip()
                    if el:
                        yield el
                    return
                depth -= 1
            elif c == b"," and depth == 1:
                el = buf[start:m.start()].strip()
                if el:
                    yield el
                start = m.end()
            pos = m.end()
        else:
            pos = len(buf)
        if eof:
            return
        # Drop what is consumed, keeping the current element.
        keep = start if depth >= 1 and start >= 0 else pos
        keep = min(keep, pos)
        if keep > 0:
            buf, pos, start = buf[keep:], pos - keep, (start - keep if start >= 0 else -1)
        more = fp.read(block)
        if not more:
            eof = True
            if not need_more:
                return
            continue
        buf += more
