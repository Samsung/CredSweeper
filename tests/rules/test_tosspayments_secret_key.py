import io

import pytest

from credsweeper.app import CredSweeper
from credsweeper.file_handler.files_provider import FilesProvider
from credsweeper.file_handler.string_content_provider import StringContentProvider

# Synthetic, never-issued values. The provider documents variable-length alphanumeric bodies:
# https://docs.tosspayments.com/reference/using-api/req-res
BODY = "KeUOtY3ypCYdEtNjy38SFStm8kQiPva9Tol8qF2UmsTNPeDHW3QhgDBTbbJdXmD3"
PREFIXES = ("live_sk_", "test_sk_", "live_gsk_", "test_gsk_")


class TestTossPaymentsSecretKey:

    @pytest.fixture
    def rule_name(self) -> str:
        return "Toss Payments Secret Key"

    @pytest.mark.parametrize("prefix", PREFIXES)
    @pytest.mark.parametrize("length", [16, 32, 64, 129])
    @pytest.mark.parametrize("template", [
        "{}",
        'value = "{}"',
        'new PaymentClient("{}")',
        'curl -u "{}:" https://api.tosspayments.com/v1/payments',
        r'"\n{}\n"',
        "%3D{}%3B",
    ])
    def test_scan_p(self, scanner, prefix: str, length: int, template: str) -> None:
        key = prefix + (BODY * 3)[:length]
        line = template.format(key)
        provider = StringContentProvider([line], file_path="payment.py")
        results = scanner.scan(provider)
        assert len(results) == 1
        line_data = results[0].line_data_list[0]
        assert line_data.value == key
        assert line_data.value_start == line.index(key)
        assert line_data.value_end == line.index(key) + len(key)

    @pytest.mark.parametrize("prefix", ["live_ck_", "test_ck_", "live_gck_", "test_gck_"])
    def test_public_client_key_n(self, scanner, prefix: str) -> None:
        # Client keys are browser-facing identifiers, unlike secret keys:
        # https://docs.tosspayments.com/reference/using-api/api-keys
        provider = StringContentProvider([prefix + BODY], file_path="payment.js")
        assert not scanner.scan(provider)

    @pytest.mark.parametrize("prefix", PREFIXES)
    @pytest.mark.parametrize("template", [
        "prefix_{}",
        "word{}",
        "{}-suffix",
        "{}_suffix",
    ])
    def test_embedded_identifier_n(self, scanner, prefix: str, template: str) -> None:
        provider = StringContentProvider([template.format(prefix + BODY)], file_path="payment.py")
        assert not scanner.scan(provider)

    @pytest.mark.parametrize("line", [
        "live_sk_",
        "test_gsk_short",
        "live_sk_KeUOtY3ypCYdEtN",
        "test_sk_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
        "live_gsk_00000000000000000000000000000000",
        "test_sk_YOUR_SECRET_KEY_HERE",
        "live_sk_${TOSS_SECRET_KEY}",
        "live_gsk_<secret>",
        "LIVE_SK_" + BODY,
        "test_SK_" + BODY,
    ])
    def test_invalid_or_placeholder_n(self, scanner, line: str) -> None:
        provider = StringContentProvider([line], file_path="payment.py")
        assert not scanner.scan(provider)

    @pytest.mark.parametrize("prefix", PREFIXES)
    @pytest.mark.parametrize("options", [{}, {"ml_threshold": 0}, {"doc": True}])
    def test_default_rules_p(self, prefix: str, options: dict) -> None:
        # Exercise all default rules and post-processing, including the default ML setting.
        key = prefix + BODY
        sweeper = CredSweeper(stdout=False, pool_count=1, ml_threads_limit=1, **options)
        provider = FilesProvider([("payment.py", io.BytesIO(f'value = "{key}"'.encode()))])
        sweeper.run(content_provider=provider)
        results = sweeper.credential_manager.get_credentials()
        assert len(results) == 1
        assert results[0].rule_name == "Toss Payments Secret Key"
        assert results[0].line_data_list[0].value == key
