"""Tests for S3-related functionality."""
import pytest
import hashlib
import pathlib
from moto import mock_aws
import scram


class TestS3Buckets:
    """Test S3 bucket creation and management."""
    
    @mock_aws
    def test_s3_buckets_creates_main_bucket(self, mock_session):
        """Test that main bucket is created."""
        bucket = 'test-example.com'
        log_bucket = 'test-example.com-logs'
        
        scram.s3_buckets(mock_session, bucket, log_bucket)
        
        s3_client = mock_session.client('s3')
        response = s3_client.list_buckets()
        bucket_names = [b['Name'] for b in response['Buckets']]
        
        assert bucket in bucket_names
        assert log_bucket in bucket_names
    
    @mock_aws
    def test_s3_buckets_idempotent(self, mock_session):
        """Test that calling s3_buckets twice doesn't fail."""
        bucket = 'test-example.com'
        log_bucket = 'test-example.com-logs'
        
        scram.s3_buckets(mock_session, bucket, log_bucket)
        scram.s3_buckets(mock_session, bucket, log_bucket)
        
        s3_client = mock_session.client('s3')
        response = s3_client.list_buckets()
        bucket_names = [b['Name'] for b in response['Buckets']]
        
        assert bucket_names.count(bucket) == 1
        assert bucket_names.count(log_bucket) == 1

    def test_ensure_bucket_reraises_on_access_denied(self):
        """A 403 from head_bucket must NOT trigger a create; it should re-raise.

        Regression for the old bare `except:` that treated any head_bucket
        failure as "bucket missing" and tried to create it.
        """
        from botocore.exceptions import ClientError
        from unittest.mock import MagicMock

        s3_client = MagicMock()
        s3_client.head_bucket.side_effect = ClientError(
            {
                'Error': {'Code': 'AccessDenied', 'Message': 'Forbidden'},
                'ResponseMetadata': {'HTTPStatusCode': 403},
            },
            'HeadBucket'
        )

        with pytest.raises(ClientError):
            scram._ensure_bucket(s3_client, 'us-east-1', 'someone-elses-bucket')

        # Must not have attempted to create a bucket it can't access
        s3_client.create_bucket.assert_not_called()

    def test_ensure_bucket_creates_on_404(self):
        """A 404 from head_bucket means the bucket is absent and should be created."""
        from botocore.exceptions import ClientError
        from unittest.mock import MagicMock

        s3_client = MagicMock()
        s3_client.head_bucket.side_effect = ClientError(
            {
                'Error': {'Code': '404', 'Message': 'Not Found'},
                'ResponseMetadata': {'HTTPStatusCode': 404},
            },
            'HeadBucket'
        )

        scram._ensure_bucket(s3_client, 'us-east-1', 'brand-new-bucket')

        s3_client.create_bucket.assert_called_once_with(Bucket='brand-new-bucket')

    def test_ensure_bucket_sets_location_constraint_outside_us_east_1(self):
        """Buckets outside us-east-1 require a LocationConstraint."""
        from botocore.exceptions import ClientError
        from unittest.mock import MagicMock

        s3_client = MagicMock()
        s3_client.head_bucket.side_effect = ClientError(
            {
                'Error': {'Code': '404', 'Message': 'Not Found'},
                'ResponseMetadata': {'HTTPStatusCode': 404},
            },
            'HeadBucket'
        )

        scram._ensure_bucket(s3_client, 'eu-west-1', 'eu-bucket')

        s3_client.create_bucket.assert_called_once_with(
            Bucket='eu-bucket',
            CreateBucketConfiguration={'LocationConstraint': 'eu-west-1'}
        )

    @mock_aws
    def test_s3_buckets_enforces_public_access_block(self, mock_session):
        """Principle 3: both buckets must have a fully-locked Public Access Block."""
        bucket = 'example.com'
        log_bucket = 'scram-examplecom'

        scram.s3_buckets(mock_session, bucket, log_bucket)

        s3_client = mock_session.client('s3')
        for b in (bucket, log_bucket):
            cfg = s3_client.get_public_access_block(Bucket=b)['PublicAccessBlockConfiguration']
            assert cfg['BlockPublicAcls'] is True
            assert cfg['IgnorePublicAcls'] is True
            assert cfg['BlockPublicPolicy'] is True
            assert cfg['RestrictPublicBuckets'] is True

    @mock_aws
    def test_lock_down_bucket_is_idempotent(self, mock_session):
        """Applying the public access block twice must not error (re-runnable)."""
        bucket = 'example.com'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)

        scram._lock_down_bucket(s3_client, bucket)
        scram._lock_down_bucket(s3_client, bucket)

        cfg = s3_client.get_public_access_block(Bucket=bucket)['PublicAccessBlockConfiguration']
        assert cfg['RestrictPublicBuckets'] is True


class TestS3Policy:
    """Test S3 bucket policy configuration."""
    
    @mock_aws
    def test_s3_policy_sets_cloudfront_access(self, mock_session):
        """Test that bucket policy allows CloudFront access."""
        bucket = 'test-example.com'
        log_bucket = 'test-example.com-logs'
        distribution = 'E1234567890ABC'
        
        # Create buckets first
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        s3_client.create_bucket(Bucket=log_bucket)
        
        scram.s3_policy(mock_session, bucket, log_bucket, distribution)
        
        # Verify policy was set
        policy = s3_client.get_bucket_policy(Bucket=bucket)
        assert 'cloudfront.amazonaws.com' in policy['Policy']
        assert distribution in policy['Policy']

    @mock_aws
    def test_s3_policy_uses_caller_provided_log_bucket(self, mock_session):
        """Regression: s3_policy must apply the policy to the log bucket name
        passed by the caller, not a recomputed 'bucket + -logs' name.

        The real caller uses a 'scram-<name>' prefix for the log bucket, which
        differs from '<bucket>-logs'. A prior bug overrode the argument and
        targeted a bucket that was never created.
        """
        bucket = 'example.com'
        # Deliberately NOT 'example.com-logs' — mirrors the real 'scram-' prefix
        log_bucket = 'scram-examplecom'
        distribution = 'E1234567890ABC'

        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        s3_client.create_bucket(Bucket=log_bucket)

        scram.s3_policy(mock_session, bucket, log_bucket, distribution)

        # The policy must have been applied to the caller-provided log bucket.
        # If the old override were back, this bucket would have no policy and
        # get_bucket_policy would raise NoSuchBucketPolicy.
        log_policy = s3_client.get_bucket_policy(Bucket=log_bucket)
        assert 'delivery.logs.amazonaws.com' in log_policy['Policy']
        assert log_bucket in log_policy['Policy']

    @mock_aws
    def test_s3_policy_preserves_unrelated_statements(self, mock_session):
        """Principle 1: s3_policy must merge, not clobber a pre-existing policy."""
        import json

        bucket = 'example.com'
        log_bucket = 'scram-examplecom'
        distribution = 'E1234567890ABC'

        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        s3_client.create_bucket(Bucket=log_bucket)

        # Pre-existing, unrelated policy statement on the content bucket.
        preexisting = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "SomeOtherTeamStatement",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999999999999:role/other"},
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/*",
                }
            ]
        }
        s3_client.put_bucket_policy(Bucket=bucket, Policy=json.dumps(preexisting))

        scram.s3_policy(mock_session, bucket, log_bucket, distribution)

        result = json.loads(s3_client.get_bucket_policy(Bucket=bucket)['Policy'])
        sids = {s['Sid'] for s in result['Statement']}

        # Both the unrelated statement and SCRAM's statement must be present.
        assert 'SomeOtherTeamStatement' in sids
        assert 'SCRAM-AllowCloudFrontServicePrincipalReadOnly' in sids

    @mock_aws
    def test_s3_policy_updates_own_statement_in_place(self, mock_session):
        """Re-running must replace SCRAM's own statement, not duplicate it."""
        import json

        bucket = 'example.com'
        log_bucket = 'scram-examplecom'

        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        s3_client.create_bucket(Bucket=log_bucket)

        scram.s3_policy(mock_session, bucket, log_bucket, 'EOLDDIST')
        scram.s3_policy(mock_session, bucket, log_bucket, 'ENEWDIST')

        result = json.loads(s3_client.get_bucket_policy(Bucket=bucket)['Policy'])
        scram_statements = [
            s for s in result['Statement']
            if s['Sid'] == 'SCRAM-AllowCloudFrontServicePrincipalReadOnly'
        ]
        # Exactly one SCRAM statement, pointing at the newest distribution.
        assert len(scram_statements) == 1
        assert 'ENEWDIST' in json.dumps(scram_statements[0])
        assert 'EOLDDIST' not in json.dumps(scram_statements[0])


class TestChecksums:
    """Test checksum calculation and comparison."""
    
    def test_calculate_file_checksum(self, tmp_path):
        """Test SHA256 checksum calculation."""
        test_file = tmp_path / 'test.txt'
        content = b'Hello, World!'
        test_file.write_bytes(content)
        
        expected_hash = hashlib.sha256(content).hexdigest()
        actual_hash = scram.calculate_file_checksum(test_file)
        
        assert actual_hash == expected_hash
    
    def test_build_local_checksum_map(self, temp_website_files):
        """Test building checksum map from local files."""
        checksum_map = scram.build_local_checksum_map(temp_website_files)
        
        assert 'index.html' in checksum_map
        assert 'style.css' in checksum_map
        assert 'script.js' in checksum_map
        assert 'subdir/page.html' in checksum_map
        assert len(checksum_map) == 4
    
    def test_build_local_checksum_map_excludes_git(self, tmp_path):
        """Test that .git directory is excluded."""
        (tmp_path / '.git').mkdir()
        (tmp_path / '.git' / 'config').write_text('git config')
        (tmp_path / 'index.html').write_text('<html></html>')
        
        checksum_map = scram.build_local_checksum_map(tmp_path)
        
        assert 'index.html' in checksum_map
        assert '.git/config' not in checksum_map
    
    @mock_aws
    def test_get_s3_checksums(self, mock_session):
        """Test retrieving checksums from S3."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        # Upload file with checksum metadata
        test_checksum = 'abc123def456'
        s3_client.put_object(
            Bucket=bucket,
            Key='test.html',
            Body=b'<html></html>',
            Metadata={'sha256': test_checksum}
        )
        
        checksum_map = scram.get_s3_checksums(s3_client, bucket)
        
        assert 'test.html' in checksum_map
        assert checksum_map['test.html'] == test_checksum
    
    @mock_aws
    def test_get_s3_checksums_empty_bucket(self, mock_session):
        """Test getting checksums from empty bucket."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        checksum_map = scram.get_s3_checksums(s3_client, bucket)
        
        assert checksum_map == {}

    @mock_aws
    def test_get_s3_checksums_skips_objects_without_metadata(self, mock_session):
        """Objects lacking sha256 metadata should be omitted, not crash."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)

        # One object with checksum metadata, one without
        s3_client.put_object(
            Bucket=bucket,
            Key='tracked.html',
            Body=b'<html></html>',
            Metadata={'sha256': 'deadbeef'}
        )
        s3_client.put_object(
            Bucket=bucket,
            Key='legacy.html',
            Body=b'<html></html>'
            # no Metadata at all
        )

        checksum_map = scram.get_s3_checksums(s3_client, bucket)

        assert checksum_map == {'tracked.html': 'deadbeef'}
        assert 'legacy.html' not in checksum_map


class TestContentType:
    """Test content-type resolution via mimetypes + overrides."""

    def test_common_web_types(self):
        import pathlib
        assert scram._content_type_for(pathlib.Path('a.html')) == 'text/html; charset=utf-8'
        assert scram._content_type_for(pathlib.Path('a.css')) == 'text/css; charset=utf-8'
        assert scram._content_type_for(pathlib.Path('a.js')) == 'application/javascript; charset=utf-8'
        assert scram._content_type_for(pathlib.Path('a.json')) == 'application/json; charset=utf-8'
        assert scram._content_type_for(pathlib.Path('a.svg')) == 'image/svg+xml; charset=utf-8'

    def test_modern_binary_types(self):
        import pathlib
        assert scram._content_type_for(pathlib.Path('a.webp')) == 'image/webp'
        assert scram._content_type_for(pathlib.Path('a.woff2')) == 'font/woff2'
        assert scram._content_type_for(pathlib.Path('a.ico')) == 'image/x-icon'
        assert scram._content_type_for(pathlib.Path('a.wasm')) == 'application/wasm'

    def test_png_via_mimetypes(self):
        import pathlib
        assert scram._content_type_for(pathlib.Path('a.png')) == 'image/png'

    def test_unknown_extension_falls_back(self):
        import pathlib
        assert scram._content_type_for(pathlib.Path('a.unknownext')) == 'application/octet-stream'
        assert scram._content_type_for(pathlib.Path('LICENSE')) == 'application/octet-stream'


class TestS3Sync:
    """Test S3 synchronization functionality."""
    
    @mock_aws
    def test_s3_sync_uploads_new_files(self, mock_session, temp_website_files, monkeypatch):
        """Test that new files are uploaded."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        # Change to temp directory
        monkeypatch.chdir(temp_website_files)
        
        uploaded = scram.s3_sync(mock_session, bucket)
        
        assert len(uploaded) == 4
        assert 'index.html' in uploaded
        
        # Verify files were uploaded
        response = s3_client.list_objects_v2(Bucket=bucket)
        keys = [obj['Key'] for obj in response['Contents']]
        assert 'index.html' in keys
    
    @mock_aws
    def test_s3_sync_skips_unchanged_files(self, mock_session, temp_website_files, monkeypatch):
        """Test that unchanged files are not re-uploaded."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        monkeypatch.chdir(temp_website_files)
        
        # First sync
        scram.s3_sync(mock_session, bucket)
        
        # Second sync should skip all files
        uploaded = scram.s3_sync(mock_session, bucket)
        
        assert len(uploaded) == 0
    
    @mock_aws
    def test_s3_sync_uploads_modified_files(self, mock_session, temp_website_files, monkeypatch):
        """Test that modified files are re-uploaded."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        monkeypatch.chdir(temp_website_files)
        
        # First sync
        scram.s3_sync(mock_session, bucket)
        
        # Modify a file
        (temp_website_files / 'index.html').write_text('<html><body>Modified</body></html>')
        
        # Second sync should upload only modified file
        uploaded = scram.s3_sync(mock_session, bucket)
        
        assert len(uploaded) == 1
        assert 'index.html' in uploaded
    
    @mock_aws
    def test_s3_sync_sets_content_types(self, mock_session, temp_website_files, monkeypatch):
        """Test that correct content types are set."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        monkeypatch.chdir(temp_website_files)
        
        scram.s3_sync(mock_session, bucket)
        
        # Check content types (text types carry an explicit UTF-8 charset)
        html_obj = s3_client.head_object(Bucket=bucket, Key='index.html')
        assert html_obj['ContentType'] == 'text/html; charset=utf-8'
        
        css_obj = s3_client.head_object(Bucket=bucket, Key='style.css')
        assert css_obj['ContentType'] == 'text/css; charset=utf-8'
        
        js_obj = s3_client.head_object(Bucket=bucket, Key='script.js')
        assert js_obj['ContentType'] == 'application/javascript; charset=utf-8'
    
    @mock_aws
    def test_s3_sync_sets_cache_control(self, mock_session, temp_website_files, monkeypatch):
        """Test that cache control headers are set correctly."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        monkeypatch.chdir(temp_website_files)
        
        scram.s3_sync(mock_session, bucket)
        
        obj = s3_client.head_object(Bucket=bucket, Key='index.html')
        assert 'max-age=0' in obj['CacheControl']
        assert 'must-revalidate' in obj['CacheControl']

    @mock_aws
    def test_s3_sync_unknown_extension_uses_octet_stream(self, mock_session, tmp_path, monkeypatch):
        """Files with an unrecognized extension default to application/octet-stream."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)

        # A file with an extension not in the content_types map
        (tmp_path / 'data.unknownext').write_bytes(b'\x00\x01\x02binary')
        monkeypatch.chdir(tmp_path)

        uploaded = scram.s3_sync(mock_session, bucket)

        assert 'data.unknownext' in uploaded
        obj = s3_client.head_object(Bucket=bucket, Key='data.unknownext')
        assert obj['ContentType'] == 'application/octet-stream'

    @mock_aws
    def test_s3_sync_no_extension_uses_octet_stream(self, mock_session, tmp_path, monkeypatch):
        """Files with no extension at all also default to binary/octet-stream."""
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)

        (tmp_path / 'LICENSE').write_text('some license text')
        monkeypatch.chdir(tmp_path)

        uploaded = scram.s3_sync(mock_session, bucket)

        assert 'LICENSE' in uploaded
        obj = s3_client.head_object(Bucket=bucket, Key='LICENSE')
        assert obj['ContentType'] == 'application/octet-stream'
