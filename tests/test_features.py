"""Tests for the extended status, release, security, and ops features."""
import gzip
import json
from unittest.mock import MagicMock

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws
import pytest

import scram


@pytest.fixture(autouse=True)
def restore_scram_globals():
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
        scram._ACTIVE_LOCK,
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
        scram._ACTIVE_LOCK,
    ) = saved


class TestCacheRules:

    def test_first_matching_rule_wins(self):
        rules = [
            {'pattern': '*.html', 'max_age': 0},
            {'pattern': '/assets/*', 'max_age': 31536000, 'immutable': True},
        ]
        assert scram._cache_control_for('index.html', rules) == \
            'public, max-age=0, must-revalidate'
        assert scram._cache_control_for('assets/app.js', rules) == \
            'public, max-age=31536000, immutable'
        assert scram._cache_control_for('other.txt', rules) == \
            scram.DEFAULT_CACHE_CONTROL

    @mock_aws
    def test_sync_reuploads_when_cache_policy_changes(
            self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket=bucket)
        (tmp_path / 'index.html').write_text('<html>v1</html>')
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(scram, 'configure_file_scan', lambda *a, **k: None)

        rules = [{'pattern': '*.html', 'max_age': 60}]
        scram.s3_sync(mock_session, bucket, cache_rules=rules)
        obj = s3.head_object(Bucket=bucket, Key='index.html')
        assert obj['CacheControl'] == 'public, max-age=60'

        # Same content, new cache policy: must be re-uploaded.
        uploaded = scram.s3_sync(
            mock_session, bucket,
            cache_rules=[{'pattern': '*.html', 'max_age': 120}],
        )
        assert uploaded == {'index.html'}
        obj = s3.head_object(Bucket=bucket, Key='index.html')
        assert obj['CacheControl'] == 'public, max-age=120'


class TestRouterFeatures:

    def test_loads_redirects_and_rewrites(self, tmp_path):
        path = tmp_path / '_redirects'
        path.write_text(
            '# comment\n'
            '/old /new 301\n'
            '/app /index.html 200\n'
            'bad-line\n'
            '/bad /x 999\n'
        )

        rules = scram._load_redirects(path)

        assert rules == [
            {'from': '/old', 'to': '/new', 'status': 301},
            {'from': '/app', 'to': '/index.html', 'status': 200},
        ]

    def test_router_function_includes_all_behaviors(self):
        code = scram._router_function_code(
            [{'from': '/old', 'to': '/new', 'status': 301}],
            maintenance=True,
            basic_auth={'username': 'u', 'password': 'p'},
            maintenance_html='<h1>Down</h1>',
        )

        assert code is not None
        assert 'Down' in code
        assert '"statusCode": 503' in code
        assert 'statusCode: 401' in code
        assert '"/old": "/new"' in code

    def test_no_router_when_no_features_enabled(self):
        assert scram._router_function_code([], False, None) is None

    def test_custom_error_pages_and_spa_precedence(self):
        cfg = scram._custom_error_responses(
            spa=True, error_pages={'404': '/404.html', '500': '/500.html'}
        )
        by_code = {item['ErrorCode']: item for item in cfg['Items']}
        assert by_code[500]['ResponsePagePath'] == '/500.html'
        assert by_code[404]['ResponsePagePath'] == '/index.html'
        assert by_code[404]['ResponseCode'] == '200'

    def test_router_function_created_and_published(self, monkeypatch):
        cf = MagicMock()
        cf.get_function.side_effect = ClientError(
            {'Error': {'Code': 'NoSuchFunction'}}, 'GetFunction'
        )
        cf.create_function.return_value = {'ETag': 'etag-1'}
        cf.publish_function.return_value = {
            'FunctionSummary': {
                'FunctionMetadata': {'FunctionARN': 'arn:function/router'}
            }
        }
        session = MagicMock()
        session.client.return_value = cf
        monkeypatch.setattr(scram, 'DRY_RUN', False)

        managed, arn = scram._ensure_router_function(
            session, 'example.com', 'function handler(event) {}'
        )

        assert managed is True
        assert arn == 'arn:function/router'
        cf.create_function.assert_called_once()
        cf.publish_function.assert_called_once()


class TestWAF:

    @mock_aws
    def test_creates_ip_sets_and_web_acl(self, mock_session):
        managed, arn = scram._ensure_waf_web_acl(
            mock_session, 'example.com', ['10.0.0.0/8', '2001:db8::/32']
        )

        assert managed is True
        assert arn is not None
        waf = mock_session.client('wafv2', region_name='us-east-1')
        ip_sets = waf.list_ip_sets(Scope='CLOUDFRONT')['IPSets']
        assert len(ip_sets) == 2

    @mock_aws
    def test_empty_allowlist_does_not_touch_waf(self, mock_session):
        managed, arn = scram._ensure_waf_web_acl(mock_session, 'example.com', [])
        assert managed is True
        assert arn is None


class TestReleases:

    @mock_aws
    def test_release_deploy_and_rollback(self, mock_session, tmp_path,
                                         monkeypatch, mock_sleep):
        bucket = 'example.com'
        log_bucket = 'scram-examplecom'
        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket=bucket)
        s3.create_bucket(Bucket=log_bucket)

        acm = mock_session.client('acm', region_name='us-east-1')
        cert_arn = acm.request_certificate(
            DomainName='example.com', ValidationMethod='DNS'
        )['CertificateArn']
        dist_id = scram.cloudfront(mock_session, ['example.com'], cert_arn)
        assert dist_id is not None

        (tmp_path / 'index.html').write_text('<html>v1</html>')
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(scram, 'configure_file_scan', lambda *a, **k: None)
        monkeypatch.setattr(scram, 'confirm', lambda question: True)
        monkeypatch.setattr(scram, '_wait_for_distribution_deployed',
                            lambda *a, **k: True)
        monkeypatch.setattr(scram, 'cloudfront_invalidation',
                            lambda *a, **k: None)

        release_id, uploaded = scram.deploy_release(
            mock_session, bucket, log_bucket, dist_id, ['example.com'],
            [], 'releases', 2,
        )

        assert release_id is not None
        assert uploaded == {'index.html'}
        assert scram._current_origin_path(mock_session, dist_id) == \
            f'/releases/{release_id}'
        manifests = scram._list_release_manifests(mock_session, log_bucket)
        assert [m['id'] for m in manifests] == [release_id]

        (tmp_path / 'index.html').write_text('<html>v2</html>')
        second_id, _ = scram.deploy_release(
            mock_session, bucket, log_bucket, dist_id, ['example.com'],
            [], 'releases', 2,
        )
        assert second_id != release_id

        assert scram.rollback_release(
            mock_session, bucket, log_bucket, dist_id,
            release_id, 'releases',
        ) is True
        assert scram._current_origin_path(mock_session, dist_id) == \
            f'/releases/{release_id}'


class TestPreview:

    @mock_aws
    def test_preview_lifecycle(self, mock_session, tmp_path, monkeypatch):
        (tmp_path / 'index.html').write_text('<html></html>')
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(scram, 'configure_file_scan', lambda *a, **k: None)
        monkeypatch.setattr(scram, 'confirm', lambda question: True)
        monkeypatch.setattr(scram, '_wait_for_distribution_deployed',
                            lambda *a, **k: True)
        monkeypatch.setattr(scram, '_destroy_distribution',
                            lambda *a, **k: True)

        dist_id = scram.preview_deploy(mock_session, 'demo')
        assert dist_id is not None
        state = json.loads(scram.PREVIEW_STATE_FILE.read_text())
        assert state['distribution_id'] == dist_id

        assert scram.preview_destroy(mock_session) is True
        assert not scram.PREVIEW_STATE_FILE.exists()


class TestMonitoringAndStats:

    @mock_aws
    def test_monitoring_creates_alarms(self, mock_session):
        assert scram._ensure_monitoring(
            mock_session, 'example.com', 'DIST',
            'ops@example.com', 'arn:aws:acm:us-east-1:1:certificate/x',
        ) is True
        cloudwatch = mock_session.client('cloudwatch', region_name='us-east-1')
        names = {
            alarm['AlarmName']
            for alarm in cloudwatch.describe_alarms()['MetricAlarms']
        }
        assert 'SCRAM-example.com-5xx' in names
        assert 'SCRAM-example.com-cert-expiry' in names

    @mock_aws
    def test_stats_reads_gzip_logs(self, mock_session, capsys):
        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket='scram-logs')
        lines = [
            '#Version: 1.0',
            '2026-12-09\t12:00:00\tIAD\t100\t1.2.3.4\tGET\t'
            'example.com\t/index.html\t200\t-',
            '2026-12-09\t12:00:01\tIAD\t0\t1.2.3.4\tGET\t'
            'example.com\t/missing\t404\t-',
        ]
        s3.put_object(
            Bucket='scram-logs',
            Key='AWSLogs/1/CloudFront/test.gz',
            Body=gzip.compress('\n'.join(lines).encode()),
        )

        scram.site_stats(mock_session, 'example.com', 'scram-logs', days=7)
        out = capsys.readouterr().out
        assert 'Requests: 2' in out
        assert '/missing' in out


class TestCIGenerator:

    def test_generates_workflow_and_policies(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        session = MagicMock()
        session.client.return_value.get_caller_identity.return_value = {
            'Account': '123456789012'
        }
        monkeypatch.setattr(scram, 'confirm', lambda question: True)

        assert scram.init_ci(
            session, 'example.com', 'scram-examplecom',
            github_repo='acme/site', branch='main',
        ) is True

        workflow = (tmp_path / '.github' / 'workflows' / 'scram.yml').read_text()
        assert 'aws-actions/configure-aws-credentials@v4' in workflow
        assert 'vars.AWS_ROLE_ARN' in workflow
        policy = json.loads(
            (tmp_path / '.scram' / 'ci' / 'iam-policy.json').read_text()
        )
        assert policy['Statement'][0]['Sid'] == 'SCRAMBucketAccess'
        trust = json.loads(
            (tmp_path / '.scram' / 'ci' / 'trust-policy.json').read_text()
        )
        assert 'acme/site' in json.dumps(trust)


class TestDeployLock:

    @mock_aws
    def test_lock_is_exclusive_and_released(self, mock_session):
        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket='scram-logs')
        scram._ACTIVE_LOCK = None

        first = scram._acquire_deploy_lock(
            mock_session, 'example.com', 'scram-logs'
        )
        assert first
        assert scram._acquire_deploy_lock(
            mock_session, 'example.com', 'scram-logs'
        ) is None

        scram._ACTIVE_LOCK = first
        scram._release_active_lock()
        assert scram._acquire_deploy_lock(
            mock_session, 'example.com', 'scram-logs'
        )