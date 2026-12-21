import logging
from abc import ABC
from typing import List, Optional

import lz4.block
import lz4.frame

from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner
from credsweeper.file_handler.data_content_provider import DataContentProvider
from credsweeper.logger import TRACE

logger = logging.getLogger(__name__)


class LZ4Scanner(AbstractScanner, ABC):
    """Implements LZ4 data inflate and scan"""

    FRAME_MAGIC = b"\x04\x22\x4D\x18"
    LEGACY_MAGIC = b"\x02\x21\x4C\x18"
    MOZILLA_MAGIC = b"mozLz40\x00"

    LEGACY_BLOCK_SIZE = 8 * 1024 * 1024
    # worst case size of a compressed block (LZ4_COMPRESSBOUND)
    LEGACY_COMPRESS_BOUND = 8 * 1024 * 1024 + 8 * 1024 * 1024 // 255 + 16

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Returns True if data looks like deflated data with lz4"""
        if data.startswith((LZ4Scanner.FRAME_MAGIC, LZ4Scanner.LEGACY_MAGIC, LZ4Scanner.MOZILLA_MAGIC)):
            return True
        return False

    @staticmethod
    def decompress(limit: int, data: bytes) -> bytes:
        """Decompress lz4 compressed data with limit"""
        if data.startswith(LZ4Scanner.FRAME_MAGIC):
            return LZ4Scanner._decompress_frame(limit, data)
        if data.startswith(LZ4Scanner.LEGACY_MAGIC):
            return LZ4Scanner._decompress_legacy(limit, data)
        if data.startswith(LZ4Scanner.MOZILLA_MAGIC):
            return LZ4Scanner._decompress_mozilla(limit, data)
        raise ValueError(f"Unknown magic prefix {repr(data[:16])}")

    @staticmethod
    def _decompress_frame(limit: int, data: bytes) -> bytes:
        """Decompress lz4 compressed data with limit"""
        fd = lz4.frame.LZ4FrameDecompressor()
        out = bytearray()
        budget = limit
        pos = 0
        while not fd.eof:
            if fd.needs_input:
                chunk = data[pos:pos + 65536]
                if not chunk:
                    raise ValueError(f"Incomplete data at 0x{pos:x}")
                pos += len(chunk)
            else:
                chunk = b''

            want = min(65536, budget)
            out += fd.decompress(chunk, max_length=want)
            budget = limit - len(out)
            if budget < 0:
                logger.warning("Decompression limit exceeded %s", limit)
                return b''

        return bytes(out)

    @staticmethod
    def _decompress_legacy(limit: int, data: bytes) -> bytes:
        """Decompress legacy format: magic, then pairs of compressed size (LE) and raw LZ4 block"""
        out = bytearray()
        pos = len(LZ4Scanner.LEGACY_MAGIC)
        # less than 4 trailing bytes cannot be a block header
        while pos + 4 <= len(data):
            header = data[pos:pos + 4]
            pos += 4
            if header == LZ4Scanner.LEGACY_MAGIC:
                # concatenated legacy stream
                continue
            if header == LZ4Scanner.FRAME_MAGIC:
                break
            size = int.from_bytes(header, "little")
            if pos == len(data) and out:
                # trailing word without a block, e.g. the size appended to Linux kernel images
                break
            # worst case size of a compressed block 8388608 + 8388608 // 255 + 16
            if size < 0 or 8421520 < size or pos + size > len(data):
                raise ValueError(f"Wrong block size {size} at 0x{pos - 4:x}")
            # legacy format: every block is at most 8 MiB before compression
            out += lz4.block.decompress(data[pos:pos + size], uncompressed_size=8388608)
            pos += size
            if limit < len(out):
                logger.warning("Decompression limit exceeded %s", limit)
                return b''
        return bytes(out)

    @staticmethod
    def _decompress_mozilla(limit: int, data: bytes) -> bytes:
        """Decompress mozLz4: magic, 4 bytes of decompressed size (LE), single raw LZ4 block"""
        payload = data[len(LZ4Scanner.MOZILLA_MAGIC):]
        if 4 > len(payload):
            raise ValueError("Incomplete mozLz4 header")
        # check the declared size before lz4 allocates the output buffer
        if limit < int.from_bytes(payload[:4], "little"):
            logger.warning("Decompression limit exceeded %s", limit)
            return b''
        # the size prefix has the layout which lz4.block expects by default
        result = lz4.block.decompress(payload)
        if isinstance(result, bytes):
            return bytes(result)
        raise ValueError(f"Unsupported type {type(result)}")

    def data_scan(
            self,  #
            data_provider: DataContentProvider,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[list[Candidate]]:
        """Inflate data from lz4 compressed and launches recursive_scan"""
        try:
            if decompressed := LZ4Scanner.decompress(recursive_limit_size, data_provider.data):
                lz4_content_provider = DataContentProvider(data=decompressed,
                                                           file_path=data_provider.file_path,
                                                           file_type=data_provider.file_type,
                                                           info=f"{data_provider.info}|LZ4:{len(decompressed)}")
                lz4_candidates = self.recursive_scan(lz4_content_provider, depth, recursive_limit_size)
                return lz4_candidates
            return []
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.log(TRACE, "%s:%s:%s", type(exc), exc, data_provider.descriptor)
        return None
