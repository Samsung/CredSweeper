import pytest

from credsweeper.filters import ValueEncodedEntropyCheck
from tests.filters.conftest import LINE_VALUE_PATTERN, DUMMY_ANALYSIS_TARGET
from tests.test_utils.dummy_line_data import get_line_data


class TestValueEncodedEntropyCheck:

    @pytest.mark.parametrize("line", ["b2d-zabcvbp3msamjq632ctqssd3l1", 'x' * 64, "_XFES7QNTET5DQYC012345",
                                      "WXFES7QNTET5DQYCOI234567HG", "01234567-cafe-babe-face-987654321012",
                                      "01234567cafebabeface987654321012"])
    def test_run_p(self, file_path: pytest.fixture, line: str) -> None:
        line_data = get_line_data(file_path, line=line, pattern=LINE_VALUE_PATTERN)
        assert ValueEncodedEntropyCheck().run(line_data, DUMMY_ANALYSIS_TARGET) is False

    @pytest.mark.parametrize("line", ["ABTQ2SC-A1", "QA2SCBA-C1288", "0123456789abcdef", "XFES7QNTET5DQYC012=="])
    def test_run_n(self, file_path: pytest.fixture, line: str) -> None:
        line_data = get_line_data(file_path, line=line, pattern=LINE_VALUE_PATTERN)
        assert ValueEncodedEntropyCheck().run(line_data, DUMMY_ANALYSIS_TARGET) is True
