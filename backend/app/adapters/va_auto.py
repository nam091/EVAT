from __future__ import annotations

import io
from typing import BinaryIO, Iterator

from app.adapters.va_csv import CsvVaIngestor
from app.adapters.va_nessus import NessusVaIngestor
from app.ports.va_ingestor import IVaIngestor, VaRecord

_WHITESPACE = b" \t\r\n\f\v"
_BOM = b"\xef\xbb\xbf"


class _PrefixedStream:
    def __init__(self, prefix: bytes, stream: BinaryIO) -> None:
        self._prefix = prefix
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        if not self._prefix:
            return self._stream.read(size)
        if size is None or size < 0:
            data = self._prefix + self._stream.read()
            self._prefix = b""
            return data
        data = self._prefix[:size]
        self._prefix = self._prefix[size:]
        return data

    def readable(self) -> bool:
        return True


def _first_content_byte(data: bytes) -> bytes:
    probe = data
    if probe.startswith(_BOM):
        probe = probe[len(_BOM):]
    probe = probe.lstrip(_WHITESPACE)
    return probe[:1]


def _probe_stream(stream: BinaryIO) -> tuple[bytes, bytes]:
    prefix = bytearray()
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        prefix.extend(chunk)
        first = _first_content_byte(bytes(prefix))
        if first:
            return bytes(prefix), first
    if not _first_content_byte(bytes(prefix)):
        raise ValueError("VA input is empty or whitespace only")
    return bytes(prefix), _first_content_byte(bytes(prefix))


class AutoVaIngestor(IVaIngestor):
    """Detect Nessus XML by content; otherwise parse as CSV."""

    def __init__(self) -> None:
        self._csv = CsvVaIngestor()
        self._nessus = NessusVaIngestor()

    @property
    def ingestor_name(self) -> str:
        return "auto-va"

    def parse(self, raw: bytes) -> list[VaRecord]:
        if not _first_content_byte(raw):
            raise ValueError("VA input is empty or whitespace only")
        if _first_content_byte(raw) == b"<":
            return self._nessus.parse(raw)
        return self._csv.parse(raw)

    def parse_stream(self, stream: BinaryIO) -> list[VaRecord]:
        return list(self.iter_stream(stream))

    def iter_stream(self, stream: BinaryIO) -> Iterator[VaRecord]:
        prefix, first = _probe_stream(stream)
        if first == b"<":
            yield from self._nessus.iter_stream(_PrefixedStream(prefix, stream))
            return
        yield from self._csv.iter_stream(_PrefixedStream(prefix, stream))
