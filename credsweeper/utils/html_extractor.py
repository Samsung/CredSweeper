import logging
import warnings
from typing import Callable

from bs4 import XMLParsedAsHTMLWarning

warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

from bs4 import BeautifulSoup, Tag

logger = logging.getLogger(__name__)

# Each column expanded from a declared colspan in _table_representation is charged
# 128 bytes against recursive_limit_size >> 1. With the default
# RECURSIVE_SCAN_LIMITATION (1 << 30) that budget alone permits
# (1 << 29) // 128 == 1 << 22 iterations for a single cell before the budget
# break fires, so the declared span itself must be clamped. 1024 expanded
# columns charge at most 1024 * 128 bytes per cell (1/4096 of the default
# table budget) and cover any table whose span is spelled out by real cells;
# the cell text is still emitted once when a larger span is clamped.
MAX_TABLE_CELL_SPAN = 1024


class HtmlExtractor:
    """Implements HTML convertion to read lines if possible"""

    def __init__(self):
        self.__lines: list[str] = []
        self.__line_numbers: list[int] = []
        # the size is used to limit extra memory consumption during html combination
        self.__html_lines_size = 0

    def _check_multiline_cell(self, cell: Tag) -> tuple[int, str] | None:
        """multiline cell will be analyzed as text or return single line from cell
        returns line number and one line for analysis
        If there are no text or the text will be analyzed as multiline - it returns None"""
        # use not stripped get_text, otherwise all format is cleaned
        cell_text = cell.get_text()
        cell_lines = cell_text.splitlines()
        line_numbers: list[int] = []
        stripped_lines: list[str] = []
        for offset, line in enumerate(cell_lines):
            if stripped_line := line.strip():
                line_numbers.append(cell.sourceline + offset)
                stripped_lines.append(stripped_line)

        if not stripped_lines:
            return None
        if 1 == len(stripped_lines):
            return line_numbers[0], stripped_lines[0]
        # otherwise the cell will be analyzed as multiline text
        self.__line_numbers.extend(line_numbers)
        self.__lines.extend(stripped_lines)
        self.__html_lines_size += sum(len(x) for x in stripped_lines)
        return None

    @staticmethod
    def render(html: BeautifulSoup) -> tuple[list[int], list[str], int]:
        """simple parse as it is displayed to user and appends the lines"""
        line_numbers: list[int] = []
        lines: list[str] = []
        lines_size = 0
        # use dedicated variable to deal with yapf and flake
        tags_to_split = [
            "p", "br", "tr", "li", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "div", "th", "td"
        ]
        for p in html.find_all(tags_to_split):
            p.append('\t')
        html_lines = html.get_text().splitlines()
        for line_number, doc_line in enumerate(html_lines, start=1):
            line = doc_line.strip()
            if line:
                line_numbers.append(line_number)
                lines.append(line)
                lines_size += len(line)
        return line_numbers, lines, lines_size

    @staticmethod
    def _cell_span(cell: Tag, attribute: str) -> int:
        """Effective colspan/rowspan of a cell, clamped to [1, MAX_TABLE_CELL_SPAN].

        A missing attribute defaults to 1. Non-numeric, zero or negative values
        are invalid spans and also default to 1 instead of raising (which would
        abort the whole HTML extraction) or iterating a nonsensical range.
        """
        try:
            span = int(cell.get(attribute, 1))
        except (TypeError, ValueError):
            return 1
        if span < 1:
            return 1
        return min(span, MAX_TABLE_CELL_SPAN)

    @staticmethod
    def _table_depth_reached(table: Tag, depth: int) -> bool:
        """Check recursive depth for tables in HTML"""
        if parent := table.parent:
            if isinstance(parent, BeautifulSoup):
                return False
            if 0 > depth:
                return True
            if "table" == parent.name:
                depth -= 1
            return HtmlExtractor._table_depth_reached(parent, depth)
        return True

    def _table_representation(
            self,  #
            table: Tag,  #
            depth: int,  #
            recursive_limit_size: int,  #
            keywords_required_substrings_check: Callable[[str], bool],  #
    ):
        """
        transform table if table cell is assigned to header cell
        make from cells a chain like next is assigned to previous
        """
        if HtmlExtractor._table_depth_reached(table, depth):
            logger.warning("Recursive depth limit was reached during HTML table combinations")
            return
        table_header: list[str | None] | None = None
        rowspan_columns = []
        for tr in table.find_all("tr"):
            if recursive_limit_size < self.__html_lines_size:
                # weird tables may lead to oversize memory
                break
            record_numbers = []
            record_lines = []
            record_leading = None
            if table_header is None:
                table_header = []
                # first row in table may be a header with <td> and a style, but search <th> too
                for cell in tr.find_all(["th", "td"]):
                    if recursive_limit_size < self.__html_lines_size:
                        # keep the duplicates for early breaks!
                        break
                    colspan_header = HtmlExtractor._cell_span(cell, "colspan")
                    if td_numbered_line := self._check_multiline_cell(cell):
                        td_text = td_numbered_line[1]
                        td_text_has_keywords = keywords_required_substrings_check(td_text.lower())
                        rowspan_header = HtmlExtractor._cell_span(cell, "rowspan")
                        for _ in range(colspan_header):
                            rowspan_columns.append(rowspan_header)
                            if td_text_has_keywords:
                                table_header.append(td_text)
                                self.__html_lines_size += len(td_text)
                            else:
                                table_header.append(None)
                            # approximate size for auxiliary objects (pointer, types, etc.)
                            self.__html_lines_size += 128
                            if recursive_limit_size < self.__html_lines_size:
                                break
                        if record_leading is None:
                            if td_text_has_keywords:
                                record_leading = td_text
                            else:
                                record_leading = ""
                        else:
                            record_numbers.append(td_numbered_line[0])
                            record_lines.append(f"{record_leading} : {td_text}")
                            self.__html_lines_size += 128 + len(td_text)

                        # add single text to lines for analysis
                        self.__line_numbers.append(td_numbered_line[0])
                        self.__lines.append(td_text)
                        self.__html_lines_size += 128 + len(td_text)
                    else:
                        # empty cell or multiline cell
                        # number of columns is defined with header only
                        rowspan_header = HtmlExtractor._cell_span(cell, "rowspan")
                        for _ in range(colspan_header):
                            rowspan_columns.append(rowspan_header)
                            table_header.append(None)
                            self.__html_lines_size += 128
                            if recursive_limit_size < self.__html_lines_size:
                                break
            else:
                header_pos = 0
                # not a first line in table - may be combined with a header
                for cell in tr.find_all("td"):
                    if recursive_limit_size < self.__html_lines_size:
                        # keep the duplicates for early breaks!
                        break
                    while header_pos < len(rowspan_columns) and 1 < rowspan_columns[header_pos]:
                        rowspan_columns[header_pos] -= 1
                        header_pos += 1
                    colspan_cell = HtmlExtractor._cell_span(cell, "colspan")
                    rowspan_cell = HtmlExtractor._cell_span(cell, "rowspan")
                    for i in range(header_pos, header_pos + colspan_cell):
                        if i < len(rowspan_columns):
                            rowspan_columns[i] += rowspan_cell - 1
                    if td_numbered_line := self._check_multiline_cell(cell):
                        td_text = td_numbered_line[1]
                        if record_leading is None:
                            td_text_has_keywords = keywords_required_substrings_check(td_text.lower())
                            if td_text_has_keywords:
                                record_leading = td_text
                            else:
                                record_leading = ""
                        elif record_leading:
                            record_numbers.append(td_numbered_line[0])
                            record_line = f"{record_leading} : {td_text}"
                            record_lines.append(record_line)
                            self.__html_lines_size += 128 + len(record_line)
                            if recursive_limit_size < self.__html_lines_size:
                                break
                        if header_pos < len(table_header):
                            if header_text := table_header[header_pos]:
                                self.__line_numbers.append(td_numbered_line[0])
                                self.__lines.append(f"{header_text} : {td_text}")
                                self.__html_lines_size += 128 + len(td_text)
                    else:
                        # empty cell or multiline cell
                        table_header.append(None)
                        self.__html_lines_size += 64
                    header_pos += colspan_cell
            if record_lines:
                # add combinations with left column
                self.__line_numbers.extend(record_numbers)
                self.__lines.extend(record_lines)
                self.__html_lines_size += sum(len(x) for x in record_lines)

    def _html_tables_representation(
            self,  #
            html: BeautifulSoup,  #
            depth: int,  #
            recursive_limit_size: int,  #
            keywords_required_substrings_check: Callable[[str], bool],  #
    ):
        """Iterates for all tables in HTML to explore cells and their combinations"""
        depth -= 1
        if 0 <= depth:
            for table in html.find_all("table"):
                if recursive_limit_size < self.__html_lines_size:
                    logger.warning("Recursive size limit was reached during HTML table combinations")
                    break
                self._table_representation(table, depth, recursive_limit_size, keywords_required_substrings_check)

    def extract(
            self,  #
            text: str,
            depth: int,  #
            recursive_limit_size: int,  #
            keywords_required_substrings_check: Callable[[str], bool],  #
    ) -> tuple[list[str], list[int], int] | None:
        """Tries to read data as HTML

        Return:
             Tuple with lines, lines numbers and approximated size of objects
             None if the format is not acceptable

        """
        if html := BeautifulSoup(text, features="html.parser"):
            line_numbers, lines, lines_size = self.render(html)
            self.__line_numbers.extend(line_numbers)
            self.__lines.extend(lines)
            self.__html_lines_size += lines_size
            if 0 < depth:
                # apply recursive_limit_size/2 to reduce extra calculation
                # of all accompanying losses per objects allocation
                self._html_tables_representation(html, depth, recursive_limit_size >> 1,
                                                 keywords_required_substrings_check)
            return self.__lines, self.__line_numbers, self.__html_lines_size
        return None
