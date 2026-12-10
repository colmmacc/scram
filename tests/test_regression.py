"""Regression tests for cross-function and CLI-wiring bugs."""
import sys
from unittest.mock import MagicMock

import boto3
from moto import mock_aws
import pytest

import scram


@pytest.fixture(autouse=True)
def restore_scram_globals():
    """main() mutates module globals; isolate them between tests."""
    saved = (
        scram.OUTPUT_MODE,
        scram.DRY_RUN,
        scram.ASSUME_YES,
        scram.ROUTE53_SYNC_MAX_ATTEMPTS,
        scram.ROUTE53_SYNC_DELAY,
        scram.SCAN_INCLUDE_HIDDEN,
        set(scram.SCAN_EXCLUDED_FILES),
        list(scram._JSON_RECORDS),
        list(scram.SYNC_FAILURES),
    )
    yield
    (
        scram.OUTPUT_MODE,
        scram.DRY_RUN,
        scram.ASSUME_YES,
        scram.ROUTE53_SYNC_MAX_ATTEMPTS,
        scram.ROUTE53_SYNC_DELAY,
        scram.SCAN_INCLUDE_HIDDEN,
        scram.SCAN_EXCLUDED_FILES,
        scram._JSON_RECORDS,
        scram.SYNC_FAILURES,
    ) = saved


class TestDomainResolution:
    """The primary domain is stable; aliases map to parent hosted zones."""

    def test_primary_stays_first_and_aliases_map_to_parent(self):
        domains, parents, d2p = scram.resolve_domains(
            'www.example.com',
            ['example.com', 'blog.example.com', 'example.com'],
        )

        # Primary identity is preserved, duplicates removed.
        assert domains == ['www.example.com', 'example.com', 'blog.example.com']
        assert parents == ['example.com']
        assert d2p == {
            'www.example.com': 'example.com',
            'example.com': 'example.com',
            'blog.example.com': 'example.com',
        }

    def test_wildcard_maps_to_parent_zone(self):
        domains, parents, d2p = scram.resolve_domains(
            'example.com', ['*.example.com', 'www.example.com']
        )

        assert parents == ['example.com']
        assert d2p['*.example.com'] == 'example.com'
        assert d2p['www.example.com'] == 'example.com'

    def test_wildcard_only_still_finds_its_zone(self):
        domains, parents, d2p = scram.resolve_domains('*.example.com', [])

        assert domains == ['*.example.com']
        assert parents == ['example.com']
        assert d2p['*.example.com'] == 'example.com'


class TestFileSelection:
    """Operational and secret files must never be published."""

    def test_excludes_secrets_config_and_vcs(self, tmp_path):
        scram.configure_file_scan()
        (tmp_path / '.env').write_text('SECRET=1')
        (tmp_path / '.gitignore').write_text('*.log')
        (tmp_path / '.github').mkdir()
        (tmp_path / '.github' / 'workflow.yml').write_text('ci')
        (tmp_path / '.git').mkdir()
        (tmp_path / '.git' / 'config').write_text('git')
        (tmp_path / 'scram.toml').write_text('spa = true')
        (tmp_path / 'aliases').write_text('www.example.com')
        (tmp_path / '.scramignore').write_text('ignored.txt\nprivate/\n')
        (tmp_path / 'ignored.txt').write_text('ignore me')
        (tmp_path / 'private').mkdir()
        (tmp_path / 'private' / 'key.txt').write_text('ignore me')
        (tmp_path / 'node_modules').mkdir()
        (tmp_path / 'node_modules' / 'dep.js').write_text('dep')
        (tmp_path / '.well-known').mkdir()
        (tmp_path / '.well-known' / 'security.txt').write_text('contact')
        (tmp_path / 'index.html').write_text('<html></html>')

        files = scram.build_local_checksum_map(tmp_path)

        assert set(files) == {'index.html', '.well-known/security.txt'}

    def test_include_hidden_is_opt_in(self, tmp_path):
        scram.configure_file_scan()
        (tmp_path / '.env').write_text('SECRET=1')
        (tmp_path / 'index.html').write_text('<html></html>')

        assert set(scram.build_local_checksum_map(tmp_path)) == {'index.html'}
        assert set(scram.build_local_checksum_map(tmp_path, include_hidden=True)) == {
            'index.html', '.env'
        }

    def test_custom_config_path_is_excluded(self, tmp_path, monkeypatch):
        (tmp_path / 'site.toml').write_text('spa = true')
        (tmp_path / 'index.html').write_text('<html></html>')
        monkeypatch.chdir(tmp_path)

        scram.configure_file_scan('site.toml')
        files = scram.build_local_checksum_map(tmp_path)

        assert set(files) == {'index.html'}
        scram.configure_file_scan()


class TestACMCoverage:
    """The certificate must cover aliases, and pending certs must resume."""

    @mock_aws
    def test_certificate_covers_all_aliases(self, mock_session, mock_sleep,
                                            mock_acm_issued):
        route53 = mock_session.client('route53')
        route53.create_hosted_zone(Name='example.com', CallerReference='test')

        hosted_zones = scram.route53_zones(mock_session, ['example.com'])
        domains = ['example.com', 'www.example.com', 'blog.example.com']
        d2p = {domain: 'example.com' for domain in domains}

        cert_arn = scram.acm(mock_session, domains, hosted_zones, d2p)

        assert cert_arn is not None
        cert = mock_session.client(
            'acm', region_name='us-east-1'
        ).describe_certificate(CertificateArn=cert_arn)['Certificate']
        cert_domains = {
            cert['DomainName'], *cert.get('SubjectAlternativeNames', [])
        }
        assert set(domains).issubset(cert_domains)

    @mock_aws
    def test_certificate_covers_wildcard_with_parent_zone(
            self, mock_session, mock_sleep, mock_acm_issued):
        route53 = mock_session.client('route53')
        route53.create_hosted_zone(Name='example.com', CallerReference='test')

        hosted_zones = scram.route53_zones(mock_session, ['example.com'])
        domains, parents, d2p = scram.resolve_domains(
            'example.com', ['*.example.com']
        )
        assert parents == ['example.com']

        cert_arn = scram.acm(mock_session, domains, hosted_zones, d2p)

        assert cert_arn is not None
        cert = mock_session.client(
            'acm', region_name='us-east-1'
        ).describe_certificate(CertificateArn=cert_arn)['Certificate']
        cert_domains = {
            cert['DomainName'], *cert.get('SubjectAlternativeNames', [])
        }
        assert '*.example.com' in cert_domains

    @mock_aws
    def test_pending_certificate_is_resumed_not_duplicated(
            self, mock_session, mock_sleep, mock_acm_issued):
        route53 = mock_session.client('route53')
        route53.create_hosted_zone(Name='example.com', CallerReference='test')
        hosted_zones = scram.route53_zones(mock_session, ['example.com'])

        acm_client = mock_session.client('acm', region_name='us-east-1')
        existing_arn = acm_client.request_certificate(
            DomainName='example.com', ValidationMethod='DNS'
        )['CertificateArn']

        cert_arn = scram.acm(
            mock_session, ['example.com'], hosted_zones,
            {'example.com': 'example.com'},
        )

        assert cert_arn == existing_arn
        certs = acm_client.list_certificates(
            CertificateStatuses=['ISSUED', 'PENDING_VALIDATION']
        )['CertificateSummaryList']
        assert len(certs) == 1


class TestMainWiring:
    """CLI wiring regressions: bucket identity, cert domains, modes."""

    def _config(self):
        return {
            **scram.CONFIG_DEFAULTS,
            'security_headers': dict(scram.DEFAULT_SECURITY_HEADERS),
        }

    def test_setup_uses_primary_bucket_and_all_domains(
            self, tmp_path, monkeypatch):
        site = tmp_path / 'www.example.com'
        site.mkdir()
        monkeypatch.chdir(site)
        monkeypatch.setattr(sys, 'argv', [
            'scram.py', '--setup', 'example.com', 'blog.example.com'
        ])

        calls = {}
        monkeypatch.setattr(scram.boto3, 'Session', lambda: MagicMock())
        monkeypatch.setattr(scram, 'load_config', lambda path: self._config())
        monkeypatch.setattr(
            scram, 'route53_zones',
            lambda session, parents: {'example.com': {'Id': 'Z1'}},
        )

        def fake_acm(session, domains, hosted_zones, d2p):
            calls['cert_domains'] = list(domains)
            return 'arn:cert'

        monkeypatch.setattr(scram, 'acm', fake_acm)

        def fake_s3_buckets(session, bucket, log_bucket):
            calls['bucket'] = bucket
            return True

        monkeypatch.setattr(scram, 's3_buckets', fake_s3_buckets)

        def fake_cloudfront(session, domains, cert_arn, **kwargs):
            calls['cloudfront_bucket'] = kwargs.get('bucket')
            return 'dist-1'

        monkeypatch.setattr(scram, 'cloudfront', fake_cloudfront)
        monkeypatch.setattr(scram, 'cloudfront_reconcile', lambda *a, **k: None)
        monkeypatch.setattr(scram, 's3_policy', lambda *a: None)
        monkeypatch.setattr(scram, 'cloudfront_logging', lambda *a: None)
        monkeypatch.setattr(
            scram, 'route53_aliases',
            lambda session, zones, d2p, dist_id: calls.update(alias_map=dict(d2p)),
        )
        monkeypatch.setattr(scram, 's3_sync', lambda session, bucket, **kwargs: set())
        monkeypatch.setattr(
            scram, 'cloudfront_distribution', lambda session, domains: 'dist-1'
        )
        monkeypatch.setattr(scram, 'cloudfront_invalidation', lambda *a: None)
        monkeypatch.setattr(scram, 'build_local_checksum_map', lambda path: {})
        monkeypatch.setattr(scram, 'verify_deployment', lambda *a: True)
        monkeypatch.setattr(scram, 'SYNC_FAILURES', [])

        scram.main()

        assert calls['bucket'] == 'www.example.com'
        assert calls['cloudfront_bucket'] == 'www.example.com'
        assert calls['cert_domains'] == [
            'www.example.com', 'example.com', 'blog.example.com'
        ]
        assert calls['alias_map']['www.example.com'] == 'example.com'
        assert calls['alias_map']['blog.example.com'] == 'example.com'

    def test_plan_does_not_verify_planned_uploads(self, tmp_path, monkeypatch):
        site = tmp_path / 'example.com'
        site.mkdir()
        monkeypatch.chdir(site)
        monkeypatch.setattr(sys, 'argv', ['scram.py', '--plan'])

        monkeypatch.setattr(scram.boto3, 'Session', lambda: MagicMock())
        monkeypatch.setattr(scram, 'load_config', lambda path: self._config())
        monkeypatch.setattr(
            scram, 's3_sync', lambda session, bucket, **kwargs: {'new.html'}
        )
        monkeypatch.setattr(
            scram, 'cloudfront_distribution', lambda session, domains: 'dist-1'
        )
        monkeypatch.setattr(scram, 'cloudfront_invalidation', lambda *a: None)
        monkeypatch.setattr(
            scram, 'verify_deployment',
            lambda *a: (_ for _ in ()).throw(
                AssertionError('dry-run must not verify')
            ),
        )
        monkeypatch.setattr(scram, 'SYNC_FAILURES', [])

        scram.main()

    def test_register_does_not_fall_through_to_sync(
            self, tmp_path, monkeypatch):
        site = tmp_path / 'example.com'
        site.mkdir()
        monkeypatch.chdir(site)
        monkeypatch.setattr(sys, 'argv', ['scram.py', '--register'])

        calls = {}
        monkeypatch.setattr(scram.boto3, 'Session', lambda: MagicMock())
        monkeypatch.setattr(scram, 'load_config', lambda path: self._config())
        monkeypatch.setattr(
            scram, 'route53_register',
            lambda session, domains: calls.setdefault('registered', domains),
        )
        monkeypatch.setattr(
            scram, 's3_sync',
            lambda *a: (_ for _ in ()).throw(
                AssertionError('register must not sync')
            ),
        )
        monkeypatch.setattr(scram, 'SYNC_FAILURES', [])

        scram.main()

        assert calls['registered'] == ['example.com']

    @mock_aws
    def test_fresh_setup_plan_succeeds_without_resources(
            self, tmp_path, monkeypatch, aws_credentials, capsys):
        """A dry-run must tolerate resources that do not exist yet."""
        site = tmp_path / 'example.com'
        site.mkdir()
        (site / 'index.html').write_text('<html></html>')
        monkeypatch.chdir(site)
        monkeypatch.setattr(sys, 'argv', [
            'scram.py', '--setup', '--plan', 'www.example.com'
        ])

        scram.main()

        captured = capsys.readouterr()
        assert '[plan]' in captured.out
        assert 'Traceback' not in captured.out


class TestManagedConfigReconciliation:
    """Reused CloudFront resources must pick up config changes."""

    def test_headers_policy_update_preserves_unmanaged_fields(self, monkeypatch):
        old_config = {
            'Name': 'SCRAM-example.com',
            'Comment': 'old',
            'SecurityHeadersConfig': {'StrictTransportSecurity': {
                'AccessControlMaxAgeSec': 1,
                'Override': True,
            }},
            'CorsConfig': {'AllowOrigins': {'Items': ['*'], 'Quantity': 1}},
        }
        policy = {
            'ResponseHeadersPolicy': {
                'Id': 'policy-1',
                'ResponseHeadersPolicyConfig': old_config,
            }
        }

        cf = MagicMock()
        cf.get_response_headers_policy_config.return_value = {
            'ResponseHeadersPolicyConfig': old_config,
            'ETag': 'etag-1',
        }
        session = MagicMock()
        session.client.return_value = cf

        monkeypatch.setattr(
            scram, '_iter_response_headers_policies', lambda client: [policy]
        )
        monkeypatch.setattr(scram, 'confirm', lambda question: True)
        monkeypatch.setattr(scram, 'DRY_RUN', False)

        policy_id = scram.cloudfront_response_headers_policy(
            session, 'example.com', scram.DEFAULT_SECURITY_HEADERS
        )

        assert policy_id == 'policy-1'
        cf.update_response_headers_policy.assert_called_once()
        merged = cf.update_response_headers_policy.call_args.kwargs[
            'ResponseHeadersPolicyConfig'
        ]
        assert merged['CorsConfig'] == old_config['CorsConfig']
        assert merged['SecurityHeadersConfig'] == \
            scram._security_headers_config(
                'SCRAM-example.com', scram.DEFAULT_SECURITY_HEADERS
            )['SecurityHeadersConfig']

    def test_reconcile_updates_headers_and_spa(self, monkeypatch):
        config = {
            'PriceClass': 'PriceClass_All',
            'DefaultCacheBehavior': {},
            'CustomErrorResponses': {'Quantity': 0},
        }
        cf = MagicMock()
        cf.get_distribution_config.return_value = {
            'DistributionConfig': config,
            'ETag': 'etag-1',
        }
        session = MagicMock()
        session.client.return_value = cf

        monkeypatch.setattr(scram, 'confirm', lambda question: True)
        monkeypatch.setattr(scram, 'DRY_RUN', False)

        scram.cloudfront_reconcile(
            session, 'dist-1', price_class='PriceClass_All',
            spa=True, headers_policy_id='policy-1',
        )

        updated = cf.update_distribution.call_args.kwargs['DistributionConfig']
        assert updated['DefaultCacheBehavior']['ResponseHeadersPolicyId'] == 'policy-1'
        assert updated['CustomErrorResponses']['Quantity'] == 2


class TestBucketSafety:
    """Adopting an existing bucket must not silently change its exposure."""

    @mock_aws
    def test_existing_bucket_pab_requires_confirmation(
            self, mock_session, monkeypatch):
        from botocore.exceptions import ClientError

        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket='existing.example')
        monkeypatch.setattr(scram, 'confirm', lambda question: False)

        locked = scram._lock_down_bucket(
            s3, 'existing.example', confirm_existing=True
        )

        assert locked is False
        with pytest.raises(ClientError):
            s3.get_public_access_block(Bucket='existing.example')

    @mock_aws
    def test_existing_bucket_already_locked_skips_confirmation(
            self, mock_session, monkeypatch):
        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket='existing.example')
        s3.put_public_access_block(
            Bucket='existing.example',
            PublicAccessBlockConfiguration=scram.PUBLIC_ACCESS_BLOCK,
        )
        monkeypatch.setattr(
            scram, 'confirm',
            lambda question: (_ for _ in ()).throw(
                AssertionError('should not prompt when already locked')
            ),
        )

        assert scram._lock_down_bucket(
            s3, 'existing.example', confirm_existing=True
        ) is True


class TestTeardownSafety:
    """A distribution that cannot be deleted must stop teardown."""

    @mock_aws
    def test_empty_bucket_deletes_all_versions(self, mock_session):
        s3 = mock_session.client('s3')
        bucket = 'versioned.example'
        s3.create_bucket(Bucket=bucket)
        s3.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration={'Status': 'Enabled'},
        )
        s3.put_object(Bucket=bucket, Key='index.html', Body=b'one')
        s3.put_object(Bucket=bucket, Key='index.html', Body=b'two')

        assert scram._empty_bucket(s3, bucket) is True
        versions = s3.list_object_versions(Bucket=bucket)
        assert versions.get('Versions', []) == []
        assert versions.get('DeleteMarkers', []) == []

    def test_disable_timeout_does_not_delete_distribution(self, monkeypatch):
        cf = MagicMock()
        cf.get_distribution_config.return_value = {
            'DistributionConfig': {'Enabled': True},
            'ETag': 'etag-1',
        }
        cf.update_distribution.return_value = {'ETag': 'etag-2'}
        cf.get_distribution.return_value = {
            'Distribution': {'Status': 'InProgress'},
            'ETag': 'etag-2',
        }

        class FakeSession:
            def client(self, service_name, **kwargs):
                return cf

        monkeypatch.setattr(scram, 'ROUTE53_SYNC_MAX_ATTEMPTS', 2)
        monkeypatch.setattr(scram.time, 'sleep', lambda seconds: None)

        deleted = scram._destroy_distribution(FakeSession(), 'dist-1')

        assert deleted is False
        cf.delete_distribution.assert_not_called()