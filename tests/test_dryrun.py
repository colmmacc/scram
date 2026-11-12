"""Tests that --plan / DRY_RUN makes no mutating AWS calls."""
import pytest
from moto import mock_aws
import scram


class TestDryRunSync:

    @mock_aws
    def test_s3_sync_dry_run_uploads_nothing(self, mock_session, tmp_path, monkeypatch):
        bucket = 'example.com'
        s3 = mock_session.client('s3')
        s3.create_bucket(Bucket=bucket)

        (tmp_path / 'index.html').write_text('<html></html>')
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(scram, 'DRY_RUN', True)

        uploaded = scram.s3_sync(mock_session, bucket)

        # It still reports what *would* upload...
        assert 'index.html' in uploaded
        # ...but nothing is actually in the bucket.
        listing = s3.list_objects_v2(Bucket=bucket)
        assert listing.get('KeyCount', 0) == 0

    @mock_aws
    def test_bucket_not_created_in_dry_run(self, mock_session, monkeypatch):
        monkeypatch.setattr(scram, 'DRY_RUN', True)
        scram.s3_buckets(mock_session, 'example.com', 'scram-examplecom')

        s3 = mock_session.client('s3')
        names = [b['Name'] for b in s3.list_buckets()['Buckets']]
        assert names == []

    @mock_aws
    def test_distribution_not_created_in_dry_run(self, mock_session, sample_domains, monkeypatch):
        acm_client = mock_session.client('acm')
        cert_arn = acm_client.request_certificate(
            DomainName=sample_domains[0], ValidationMethod='DNS'
        )['CertificateArn']

        monkeypatch.setattr(scram, 'DRY_RUN', True)
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)

        # Returns a sentinel, but no real distribution exists.
        assert dist_id == 'DRYRUN-DIST'
        cf = mock_session.client('cloudfront')
        items = cf.list_distributions().get('DistributionList', {}).get('Items', [])
        assert items == []

    @mock_aws
    def test_acm_dry_run_requests_nothing(self, mock_session, monkeypatch):
        route53 = mock_session.client('route53')
        route53.create_hosted_zone(Name='example.com', CallerReference='z')
        hosted_zones = scram.route53_zones(mock_session, ['example.com'])

        monkeypatch.setattr(scram, 'DRY_RUN', True)
        arn = scram.acm(mock_session, ['example.com'], hosted_zones)

        assert arn == 'DRYRUN-CERT-ARN'
        acm_client = mock_session.client('acm', region_name='us-east-1')
        certs = acm_client.list_certificates()['CertificateSummaryList']
        assert certs == []
