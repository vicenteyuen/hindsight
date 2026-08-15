"""Unit tests for input-validation and authentication hardening."""

import pytest
from pydantic import ValidationError

from hindsight_api.api.http import CreateWebhookRequest, UpdateWebhookRequest
from hindsight_api.engine.memory_engine import _safe_storage_filename
from hindsight_api.extensions.builtin.tenant import ApiKeyTenantExtension
from hindsight_api.extensions.tenant import AuthenticationError
from hindsight_api.models import RequestContext


class TestWebhookUrlValidation:
    @pytest.mark.parametrize(
        "url",
        [
            "file:///etc/passwd",
            "gopher://127.0.0.1:11211/_stats",
            "ftp://example.com/x",
            "/relative/path",
            "https://",
            "http://user:pass@example.com/hook",
        ],
    )
    def test_rejects_non_http_and_credentialed_urls(self, url: str):
        with pytest.raises(ValidationError):
            CreateWebhookRequest(url=url)
        with pytest.raises(ValidationError):
            UpdateWebhookRequest(url=url)

    @pytest.mark.parametrize("url", ["https://example.com/hook", "http://localhost:8080/hook"])
    def test_accepts_http_urls(self, url: str):
        assert CreateWebhookRequest(url=url).url == url

    def test_update_url_stays_optional(self):
        assert UpdateWebhookRequest().url is None


class TestSafeStorageFilename:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("report.pdf", "report.pdf"),
            ("../../etc/passwd", "passwd"),
            ("..\\..\\windows\\system32\\cfg", "cfg"),
            ("nested/dir/name.txt", "name.txt"),
            ("..", "upload"),
            ("", "upload"),
            (None, "upload"),
            ("a b;c$.txt", "a_b_c_.txt"),
        ],
    )
    def test_sanitizes_to_single_segment(self, raw: str | None, expected: str):
        assert _safe_storage_filename(raw) == expected

    def test_truncates_long_names(self):
        assert len(_safe_storage_filename("x" * 500)) == 255


class TestApiKeyTenantExtension:
    @pytest.mark.asyncio
    async def test_accepts_matching_key(self):
        ext = ApiKeyTenantExtension({"api_key": "secret-key"})
        await ext.authenticate(RequestContext(api_key="secret-key"))

    @pytest.mark.asyncio
    @pytest.mark.parametrize("api_key", [None, "", "wrong-key"])
    async def test_rejects_other_keys(self, api_key: str | None):
        ext = ApiKeyTenantExtension({"api_key": "secret-key"})
        with pytest.raises(AuthenticationError):
            await ext.authenticate(RequestContext(api_key=api_key))
