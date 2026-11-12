"""Tests for deployment verification."""
import pytest
import hashlib
import urllib.error
from unittest.mock import patch, MagicMock
from contextlib import contextmanager
import scram


def _checksum(content: bytes) -> str:
    """Helper to compute a SHA256 hex digest."""
    return hashlib.sha256(content).hexdigest()


@contextmanager
def _mock_url_response(content: bytes):
    """Context manager that mimics urllib.request.urlopen's response object."""
    mock_resp = MagicMock()
    mock_resp.read.return_value = content
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = lambda s, *args: False
    yield mock_resp


class TestVerifyDeployment:
    """Test the verify_deployment function."""

    def test_empty_checksums_returns_true(self):
        """No local files means nothing to verify."""
        result = scram.verify_deployment(['example.com'], {})
        assert result is True

    def test_all_files_match(self):
        """All remote files match local checksums."""
        content = b'<html><body>Hello</body></html>'
        local_checksums = {'index.html': _checksum(content)}

        mock_resp = MagicMock()
        mock_resp.read.return_value = content
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)

        with patch('urllib.request.urlopen', return_value=mock_resp):
            result = scram.verify_deployment(['example.com'], local_checksums)

        assert result is True

    def test_checksum_mismatch_returns_false(self):
        """Remote content differs from local content."""
        local_content = b'<html>local</html>'
        remote_content = b'<html>remote</html>'
        local_checksums = {'index.html': _checksum(local_content)}

        mock_resp = MagicMock()
        mock_resp.read.return_value = remote_content
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)

        with patch('urllib.request.urlopen', return_value=mock_resp):
            result = scram.verify_deployment(
                ['example.com'], local_checksums, max_retries=1, retry_delay=0
            )

        assert result is False

    def test_http_error_returns_false(self):
        """An HTTP error (e.g. 404) fails verification."""
        local_checksums = {'missing.html': _checksum(b'content')}

        http_error = urllib.error.HTTPError(
            url='https://example.com/missing.html',
            code=404,
            msg='Not Found',
            hdrs=None,
            fp=None
        )

        with patch('urllib.request.urlopen', side_effect=http_error):
            result = scram.verify_deployment(
                ['example.com'], local_checksums, max_retries=1, retry_delay=0
            )

        assert result is False

    def test_network_error_returns_false(self):
        """A network/URL error fails verification."""
        local_checksums = {'index.html': _checksum(b'content')}

        url_error = urllib.error.URLError('connection refused')

        with patch('urllib.request.urlopen', side_effect=url_error):
            result = scram.verify_deployment(
                ['example.com'], local_checksums, max_retries=1, retry_delay=0
            )

        assert result is False

    def test_generic_exception_returns_false(self):
        """An unexpected exception fails verification gracefully."""
        local_checksums = {'index.html': _checksum(b'content')}

        with patch('urllib.request.urlopen', side_effect=ValueError('boom')):
            result = scram.verify_deployment(
                ['example.com'], local_checksums, max_retries=1, retry_delay=0
            )

        assert result is False

    def test_retries_then_succeeds_on_eventual_match(self):
        """A file that is stale at first but then matches should pass after retry."""
        local_content = b'<html>final</html>'
        local_checksums = {'index.html': _checksum(local_content)}

        # First attempt returns stale content, second returns the correct content
        stale = MagicMock()
        stale.read.return_value = b'<html>stale</html>'
        stale.__enter__ = MagicMock(return_value=stale)
        stale.__exit__ = MagicMock(return_value=False)

        fresh = MagicMock()
        fresh.read.return_value = local_content
        fresh.__enter__ = MagicMock(return_value=fresh)
        fresh.__exit__ = MagicMock(return_value=False)

        with patch('urllib.request.urlopen', side_effect=[stale, fresh]):
            result = scram.verify_deployment(
                ['example.com'], local_checksums, max_retries=3, retry_delay=0
            )

        assert result is True

    def test_retries_exhausted_returns_false(self):
        """Persistent mismatch across all retries should fail."""
        local_checksums = {'index.html': _checksum(b'local')}

        stale = MagicMock()
        stale.read.return_value = b'remote-never-matches'
        stale.__enter__ = MagicMock(return_value=stale)
        stale.__exit__ = MagicMock(return_value=False)

        call_count = {'n': 0}

        def always_stale(url, timeout=10):
            call_count['n'] += 1
            return stale

        with patch('urllib.request.urlopen', side_effect=always_stale):
            result = scram.verify_deployment(
                ['example.com'], local_checksums, max_retries=4, retry_delay=0
            )

        assert result is False
        assert call_count['n'] == 4  # tried exactly max_retries times

    def test_files_to_verify_filters_subset(self):
        """Only the specified files should be fetched when files_to_verify is set."""
        content_index = b'<html>index</html>'
        content_style = b'body {}'
        local_checksums = {
            'index.html': _checksum(content_index),
            'style.css': _checksum(content_style),
        }

        fetched_urls = []

        def fake_urlopen(url, timeout=10):
            fetched_urls.append(url)
            mock_resp = MagicMock()
            # Return matching content for index.html only
            mock_resp.read.return_value = content_index
            mock_resp.__enter__ = MagicMock(return_value=mock_resp)
            mock_resp.__exit__ = MagicMock(return_value=False)
            return mock_resp

        with patch('urllib.request.urlopen', side_effect=fake_urlopen):
            result = scram.verify_deployment(
                ['example.com'],
                local_checksums,
                files_to_verify={'index.html'}
            )

        assert result is True
        assert fetched_urls == ['https://example.com/index.html']

    def test_files_to_verify_empty_set_returns_true(self):
        """An empty files_to_verify set means nothing to verify."""
        local_checksums = {'index.html': _checksum(b'content')}

        with patch('urllib.request.urlopen') as mock_open:
            result = scram.verify_deployment(
                ['example.com'],
                local_checksums,
                files_to_verify=set()
            )

        assert result is True
        mock_open.assert_not_called()

    def test_hidden_files_are_skipped(self):
        """Files starting with a dot should not be fetched."""
        local_checksums = {'.hidden': _checksum(b'secret')}

        with patch('urllib.request.urlopen') as mock_open:
            result = scram.verify_deployment(['example.com'], local_checksums)

        assert result is True
        mock_open.assert_not_called()

    def test_uses_first_domain_for_base_url(self):
        """Verification should fetch from the first domain in the list."""
        content = b'data'
        local_checksums = {'index.html': _checksum(content)}
        fetched_urls = []

        def fake_urlopen(url, timeout=10):
            fetched_urls.append(url)
            mock_resp = MagicMock()
            mock_resp.read.return_value = content
            mock_resp.__enter__ = MagicMock(return_value=mock_resp)
            mock_resp.__exit__ = MagicMock(return_value=False)
            return mock_resp

        with patch('urllib.request.urlopen', side_effect=fake_urlopen):
            scram.verify_deployment(
                ['primary.com', 'secondary.com'],
                local_checksums
            )

        assert fetched_urls[0].startswith('https://primary.com/')
