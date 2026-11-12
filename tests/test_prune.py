"""Tests for cache-safe S3 pruning (two-phase, grace-period deferred)."""
import pytest
from moto import mock_aws
import scram


def _put(s3_client, bucket, key, body=b'x'):
    s3_client.put_object(Bucket=bucket, Key=key, Body=body)


class TestS3Prune:
    """s3_prune must never delete an orphan on the same run it's first seen,
    and must wait out the grace period before deleting (Principle 1)."""

    @mock_aws
    def test_first_sight_tags_but_does_not_delete(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)

        # Local dir has index.html; S3 has an extra orphan.
        (tmp_path / 'index.html').write_text('<html></html>')
        monkeypatch.chdir(tmp_path)
        _put(s3_client, bucket, 'index.html')
        _put(s3_client, bucket, 'old.html')

        # confirm must not even be reached (nothing eligible to delete yet).
        monkeypatch.setattr(scram, 'confirm',
                            lambda q: (_ for _ in ()).throw(AssertionError("no prompt expected")))

        deleted = scram.s3_prune(mock_session, bucket, dist_id=None,
                                 grace_seconds=3600, now=1000.0)

        assert deleted == set()
        # The orphan is still present and now carries the orphan tag.
        tags = scram._get_object_tags(s3_client, bucket, 'old.html')
        assert scram.PRUNE_TAG_KEY in tags
        # The live file is untagged.
        assert scram.PRUNE_TAG_KEY not in scram._get_object_tags(s3_client, bucket, 'index.html')

    @mock_aws
    def test_not_deleted_before_grace_elapses(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        monkeypatch.chdir(tmp_path)  # no local files
        _put(s3_client, bucket, 'old.html')

        # First run at t=1000 tags it.
        scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0)

        monkeypatch.setattr(scram, 'confirm',
                            lambda q: (_ for _ in ()).throw(AssertionError("no prompt expected")))

        # Second run only 100s later: still inside the grace window.
        deleted = scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1100.0)

        assert deleted == set()
        # Object still exists.
        head = s3_client.head_object(Bucket=bucket, Key='old.html')
        assert head is not None

    @mock_aws
    def test_deleted_after_grace_with_confirmation(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        monkeypatch.chdir(tmp_path)
        _put(s3_client, bucket, 'old.html')

        # Tag at t=1000.
        scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0)

        # Approve deletion.
        monkeypatch.setattr(scram, 'confirm', lambda q: True)

        # Well past the grace window.
        deleted = scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0 + 4000)

        assert deleted == {'old.html'}
        from botocore.exceptions import ClientError
        with pytest.raises(ClientError):
            s3_client.head_object(Bucket=bucket, Key='old.html')

    @mock_aws
    def test_declining_keeps_object(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        monkeypatch.chdir(tmp_path)
        _put(s3_client, bucket, 'old.html')

        scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0)

        # Decline deletion even though grace elapsed.
        monkeypatch.setattr(scram, 'confirm', lambda q: False)
        deleted = scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0 + 4000)

        assert deleted == set()
        assert s3_client.head_object(Bucket=bucket, Key='old.html') is not None

    @mock_aws
    def test_reappeared_file_clears_orphan_tag(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        monkeypatch.chdir(tmp_path)
        _put(s3_client, bucket, 'old.html')

        # Tag it as orphaned.
        scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0)
        assert scram.PRUNE_TAG_KEY in scram._get_object_tags(s3_client, bucket, 'old.html')

        # The file reappears locally before the grace elapsed.
        (tmp_path / 'old.html').write_text('<html>back</html>')

        monkeypatch.setattr(scram, 'confirm',
                            lambda q: (_ for _ in ()).throw(AssertionError("no prompt expected")))
        deleted = scram.s3_prune(mock_session, bucket, grace_seconds=3600, now=1000.0 + 4000)

        assert deleted == set()
        # Orphan tag cleared, object intact.
        assert scram.PRUNE_TAG_KEY not in scram._get_object_tags(s3_client, bucket, 'old.html')

    @mock_aws
    def test_live_files_never_tagged(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)

        (tmp_path / 'index.html').write_text('<html></html>')
        (tmp_path / 'style.css').write_text('body{}')
        monkeypatch.chdir(tmp_path)
        _put(s3_client, bucket, 'index.html')
        _put(s3_client, bucket, 'style.css')

        deleted = scram.s3_prune(mock_session, bucket, grace_seconds=0, now=1000.0)

        assert deleted == set()
        for key in ('index.html', 'style.css'):
            assert scram.PRUNE_TAG_KEY not in scram._get_object_tags(s3_client, bucket, key)
