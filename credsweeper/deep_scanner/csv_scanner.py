import csv
import io
import logging
import re
from abc import ABC
from typing import Any

from credsweeper.common.constants import MAX_LINE_LENGTH
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner
from credsweeper.file_handler.data_content_provider import DataContentProvider
from credsweeper.file_handler.struct_content_provider import StructContentProvider
from credsweeper.logger import TRACE

logger = logging.getLogger(__name__)


class CsvScanner(AbstractScanner, ABC):
    """Implements CSV scanning"""

    sniffer = csv.Sniffer()
    # do not use space as separator to avoid hallucinations
    DELIMITERS = ",;\t|\x1F"

    CSV_PATTERN = re.compile(b"[^\r\n]{1,8000}[,;\t|\x1F][^\r\n]{1,8000}")

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Check if data MAY be in CSV format"""
        end_pos = data.find(b'\n', 0, MAX_LINE_LENGTH)
        if 0 > end_pos:
            # classic Mac OS format
            end_pos = data.find(b'\r', 0, MAX_LINE_LENGTH)
        if 0 <= end_pos:
            if CsvScanner.CSV_PATTERN.match(data, pos=0, endpos=end_pos):
                return True
        return False

    @classmethod
    def get_structure(cls, text: str) -> list[dict[str, Any] | None]:
        """Reads a text as CSV standard with guessed dialect"""
        # windows style \r\n
        first_line_end = text.find('\r', 0, MAX_LINE_LENGTH)
        line_terminator = "\r\n"
        if 0 > first_line_end:
            # unix style \n
            first_line_end = text.find('\n', 0, MAX_LINE_LENGTH)
            line_terminator = "\n"
            if 0 > first_line_end:
                logger.log(TRACE, "No suitable line end found in %d symbols", MAX_LINE_LENGTH)
                return None

        first_line = text[:first_line_end]
        dialect = cls.sniffer.sniff(first_line, delimiters=cls.DELIMITERS)
        rows = []
        reader = csv.DictReader(io.StringIO(text),
                                delimiter=dialect.delimiter,
                                lineterminator=line_terminator,
                                strict=True)
        # check the constant columns number for all rows
        fields_number = sum(1 for x in reader.fieldnames if x is not None)
        for row in reader:
            if not isinstance(row, dict):
                logger.log(TRACE, "Wrong row type %s", type(row))
                return None
            if len(row) != fields_number or any(x is None for x in row.values()):
                # None means no separator used
                # NOTE: row content must not be logged - it may contain secrets
                logger.log(TRACE, "Mismatch header fields (%d) with row (%d)", fields_number, len(row))
                return None
            rows.append(row)
        return rows

    def data_scan(
            self,  #
            data_provider: DataContentProvider,  #
            depth: int,  #
            recursive_limit_size: int) -> list[Candidate] | None:
        """Tries to scan each row as structure with column name in key"""
        try:
            if rows := self.get_structure(data_provider.text):
                struct_content_provider = StructContentProvider(struct=rows,
                                                                file_path=data_provider.file_path,
                                                                file_type=data_provider.file_type,
                                                                info=f"{data_provider.info}|CSV")
                new_limit = recursive_limit_size - sum(len(x) for x in rows)
                struct_candidates = self.structure_scan(struct_content_provider, depth, new_limit)
                return struct_candidates
        except csv.Error as csv_exc:
            logger.log(TRACE, "%s %s", csv_exc, data_provider.descriptor)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.warning("%s:%s:%s", type(exc), exc, data_provider.descriptor)
        return None
