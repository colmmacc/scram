"""Tests for CloudFront distribution drift reconciliation."""
import pytest
from moto import mock_aws
import scram


def _make_dist(mock_session, domains, price_class='PriceClass_All'):
    acm_client = mock_session.client('acm')
    cert_arn = acm_client.request_certificate(
        DomainName=domains[0], ValidationMethod='DNS'
    )['CertificateArn']
    return scram.cloudfront(mock_session, domains, cert_arn, price_class=price_class)


class TestCloudFrontReconcile:

    @mock_aws
    def test_no_change_when_price_class_matches(self, mock_session, sample_domains, monkeypatch):
        dist_id = _make_dist(mock_session, sample_domains, price_class='PriceClass_All')

        # confirm must not be called when there's no drift.
        monkeypatch.setattr(scram, 'confirm',
                            lambda q: (_ for _ in ()).throw(AssertionError("no prompt expected")))

        scram.cloudfront_reconcile(mock_session, dist_id, price_class='PriceClass_All')

        cf = mock_session.client('cloudfront')
        cfg = cf.get_distribution_config(Id=dist_id)['DistributionConfig']
        assert cfg['PriceClass'] == 'PriceClass_All'

    @mock_aws
    def test_updates_on_drift_when_confirmed(self, mock_session, sample_domains, monkeypatch):
        dist_id = _make_dist(mock_session, sample_domains, price_class='PriceClass_All')

        monkeypatch.setattr(scram, 'confirm', lambda q: True)
        scram.cloudfront_reconcile(mock_session, dist_id, price_class='PriceClass_100')

        cf = mock_session.client('cloudfront')
        cfg = cf.get_distribution_config(Id=dist_id)['DistributionConfig']
        assert cfg['PriceClass'] == 'PriceClass_100'

    @mock_aws
    def test_declining_leaves_distribution_unchanged(self, mock_session, sample_domains, monkeypatch):
        dist_id = _make_dist(mock_session, sample_domains, price_class='PriceClass_All')

        monkeypatch.setattr(scram, 'confirm', lambda q: False)
        scram.cloudfront_reconcile(mock_session, dist_id, price_class='PriceClass_100')

        cf = mock_session.client('cloudfront')
        cfg = cf.get_distribution_config(Id=dist_id)['DistributionConfig']
        assert cfg['PriceClass'] == 'PriceClass_All'

    @mock_aws
    def test_dry_run_does_not_update(self, mock_session, sample_domains, monkeypatch):
        dist_id = _make_dist(mock_session, sample_domains, price_class='PriceClass_All')

        monkeypatch.setattr(scram, 'DRY_RUN', True)
        # confirm must not be called in dry-run.
        monkeypatch.setattr(scram, 'confirm',
                            lambda q: (_ for _ in ()).throw(AssertionError("no prompt in dry-run")))
        scram.cloudfront_reconcile(mock_session, dist_id, price_class='PriceClass_100')

        cf = mock_session.client('cloudfront')
        cfg = cf.get_distribution_config(Id=dist_id)['DistributionConfig']
        assert cfg['PriceClass'] == 'PriceClass_All'
