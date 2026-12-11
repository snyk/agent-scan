"""Exercise the native-test fixture's cache and network recovery without a CDN."""

import hashlib
import io
import urllib.error
from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from tests.e2e import test_windows_binary as native


@pytest.fixture
def fixture_download(tmp_path, monkeypatch):
    payload = b"pinned release bytes"
    monkeypatch.setattr(native, "_SHA256", hashlib.sha256(payload).hexdigest())
    request = Mock(return_value=io.BytesIO(payload))
    sleep = Mock()
    monkeypatch.setattr(native.urllib.request, "urlopen", request)
    monkeypatch.setattr(native.time, "sleep", sleep)
    return tmp_path / "cache", payload, request, sleep


def test_valid_cached_fixture_avoids_network(fixture_download):
    directory, payload, request, _ = fixture_download
    path = native._cached_signed_release(directory)
    assert path.read_bytes() == payload
    request.assert_called_once_with(native._URL, timeout=60)
    request.reset_mock()
    assert native._cached_signed_release(directory) == path
    request.assert_not_called()


@pytest.mark.parametrize("failure", ["connect", "midstream"])
def test_transient_fixture_failure_retries_from_empty_file(fixture_download, failure):
    directory, payload, request, sleep = fixture_download

    class InterruptedResponse(io.BytesIO):
        def read(self, size=-1):
            if self.tell():
                raise ConnectionResetError("connection interrupted")
            return super().read(3)

    first = urllib.error.URLError("offline") if failure == "connect" else InterruptedResponse(payload)
    request.side_effect = [first, io.BytesIO(payload)]
    path = native._cached_signed_release(directory)
    assert path.read_bytes() == payload
    assert request.call_count == 2
    sleep.assert_called_once_with(1)
    assert not path.with_suffix(".download").exists()


def test_fixture_retries_are_bounded(fixture_download):
    directory, _, request, sleep = fixture_download
    request.side_effect = urllib.error.URLError("offline")
    with pytest.raises(urllib.error.URLError):
        native._cached_signed_release(directory)
    assert request.call_count == 3
    assert [call.args for call in sleep.call_args_list] == [(1,), (2,)]
    assert list(directory.iterdir()) == []


def test_bad_digest_is_not_retried_or_cached(fixture_download):
    directory, _, request, sleep = fixture_download
    request.return_value = io.BytesIO(b"wrong release")
    with pytest.raises(AssertionError, match="pinned release"):
        native._cached_signed_release(directory)
    request.assert_called_once()
    sleep.assert_not_called()
    assert list(directory.iterdir()) == []


def test_corrupt_cache_is_rejected_without_network(fixture_download):
    directory, _, request, _ = fixture_download
    directory.mkdir()
    (directory / "snyk-win-1.1309.0.exe").write_bytes(b"corrupt cache")
    with pytest.raises(AssertionError, match="pinned release"):
        native._cached_signed_release(directory)
    request.assert_not_called()


def test_oversized_download_is_not_retried_or_cached(fixture_download):
    directory, _, request, sleep = fixture_download

    class OversizedChunk:
        def __len__(self):
            return 256 * 1024 * 1024 + 1

    response = Mock()
    response.read.return_value = OversizedChunk()
    request.return_value = nullcontext(response)
    with pytest.raises(AssertionError, match="download limit"):
        native._cached_signed_release(directory)
    request.assert_called_once()
    sleep.assert_not_called()
    assert list(directory.iterdir()) == []


def test_zipped_fixture_extracts_verifies_caches_and_cleans_archive(tmp_path, monkeypatch):
    import zipfile

    binary_payload = b"MZ-signed-binary-bytes"
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as bundle:
        bundle.writestr("azmcp.exe", binary_payload)
    zip_bytes = zip_buffer.getvalue()
    release = {
        "filename": "azmcp-3.0.1.exe",
        "url": "https://example.invalid/azmcp.zip",
        "archive_sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "member": "azmcp.exe",
        "binary_sha256": hashlib.sha256(binary_payload).hexdigest(),
    }
    request = Mock(return_value=io.BytesIO(zip_bytes))
    monkeypatch.setattr(native.urllib.request, "urlopen", request)

    cache = tmp_path / "cache"
    path = native._cached_zipped_release(cache, release)
    assert path.read_bytes() == binary_payload
    assert list(cache.iterdir()) == [path]
    request.assert_called_once_with(release["url"], timeout=60)

    request.reset_mock()
    assert native._cached_zipped_release(cache, release) == path
    request.assert_not_called()
