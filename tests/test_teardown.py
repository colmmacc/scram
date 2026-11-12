"""Tests for the destroy/teardown flow."""
import pytest
from moto import mock_aws
import scram


def _setup_site(mock_session, domains):
    """Create a minimal live-ish setup: zone, cert, buckets, distribution, alias."""
    route53 = mock_session.client('route53')
    zone = route53.create_hosted_zone(Name=domains[0], CallerReference='z')['HostedZone']
    hosted_zones = {domains[0]: zone}

    acm_client = mock_session.client('acm')
    cert_arn = acm_client.request_certificate(
        DomainName=domains[0], ValidationMethod='DNS'
    )['CertificateArn']

    bucket = domains[0]
    log_bucket = 'scram-' + ''.join(c for c in bucket if c.isalnum() or c == '-')
    scram.s3_buckets(mock_session, bucket, log_bucket)

    dist_id = scram.cloudfront(mock_session, domains, cert_arn)
    return bucket, log_bucket, dist_id


class TestDestroy:

    @mock_aws
    def test_destroy_requires_confirmation(self, mock_session, monkeypatch):
        domains = ['example.com']
        bucket, log_bucket, dist_id = _setup_site(mock_session, domains)

        # Decline the top-level confirmation: nothing should be deleted.
        monkeypatch.setattr(scram, 'confirm', lambda q: False)

        scram.destroy(mock_session, domains, domains, {domains[0]: domains[0]},
                      bucket, log_bucket)

        # Buckets still present.
        s3 = mock_session.client('s3')
        names = [b['Name'] for b in s3.list_buckets()['Buckets']]
        assert bucket in names
        assert log_bucket in names

    @mock_aws
    def test_destroy_removes_buckets_and_distribution(self, mock_session, monkeypatch):
        domains = ['example.com']
        bucket, log_bucket, dist_id = _setup_site(mock_session, domains)

        # Put an object in the content bucket to exercise the empty step.
        s3 = mock_session.client('s3')
        s3.put_object(Bucket=bucket, Key='index.html', Body=b'<html></html>')

        monkeypatch.setattr(scram, 'confirm', lambda q: True)

        scram.destroy(mock_session, domains, domains, {domains[0]: domains[0]},
                      bucket, log_bucket)

        names = [b['Name'] for b in s3.list_buckets()['Buckets']]
        assert bucket not in names
        assert log_bucket not in names

        cf = mock_session.client('cloudfront')
        remaining = cf.list_distributions().get('DistributionList', {}).get('Items', [])
        assert all(d['Id'] != dist_id for d in remaining)

    @mock_aws
    def test_destroy_keeps_zone_by_default(self, mock_session, monkeypatch):
        domains = ['example.com']
        bucket, log_bucket, dist_id = _setup_site(mock_session, domains)

        monkeypatch.setattr(scram, 'confirm', lambda q: True)

        scram.destroy(mock_session, domains, domains, {domains[0]: domains[0]},
                      bucket, log_bucket, destroy_zone=False)

        # Hosted zone must still exist (not part of default teardown).
        route53 = mock_session.client('route53')
        zones = [z['Name'].rstrip('.') for z in route53.list_hosted_zones()['HostedZones']]
        assert 'example.com' in zones

    @mock_aws
    def test_destroy_zone_when_requested(self, mock_session, monkeypatch):
        domains = ['example.com']
        bucket, log_bucket, dist_id = _setup_site(mock_session, domains)

        monkeypatch.setattr(scram, 'confirm', lambda q: True)

        scram.destroy(mock_session, domains, domains, {domains[0]: domains[0]},
                      bucket, log_bucket, destroy_zone=True)

        route53 = mock_session.client('route53')
        zones = [z['Name'].rstrip('.') for z in route53.list_hosted_zones()['HostedZones']]
        assert 'example.com' not in zones

    @mock_aws
    def test_destroy_dry_run_changes_nothing(self, mock_session, monkeypatch):
        domains = ['example.com']
        bucket, log_bucket, dist_id = _setup_site(mock_session, domains)
        s3 = mock_session.client('s3')
        s3.put_object(Bucket=bucket, Key='index.html', Body=b'x')

        monkeypatch.setattr(scram, 'DRY_RUN', True)
        monkeypatch.setattr(scram, 'confirm', lambda q: True)

        scram.destroy(mock_session, domains, domains, {domains[0]: domains[0]},
                      bucket, log_bucket, destroy_zone=True)

        # Everything still present.
        names = [b['Name'] for b in s3.list_buckets()['Buckets']]
        assert bucket in names and log_bucket in names
        obj = s3.head_object(Bucket=bucket, Key='index.html')
        assert obj is not None
