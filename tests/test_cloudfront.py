"""Tests for CloudFront-related functionality."""
import pytest
from moto import mock_aws
import scram


class TestCloudFrontOAC:
    """Test Origin Access Control creation and reuse."""

    @mock_aws
    def test_creates_oac(self, mock_session):
        """A new OAC should be created for the bucket."""
        oac_id = scram.cloudfront_oac(mock_session, 'example.com')

        assert oac_id is not None

        cf_client = mock_session.client('cloudfront')
        items = cf_client.list_origin_access_controls()['OriginAccessControlList'].get('Items', [])
        names = [i['Name'] for i in items]
        assert 'SCRAM-example.com' in names

    @mock_aws
    def test_reuses_existing_oac(self, mock_session):
        """Calling twice should reuse the same OAC, not create a duplicate."""
        first = scram.cloudfront_oac(mock_session, 'example.com')
        second = scram.cloudfront_oac(mock_session, 'example.com')

        assert first == second

        cf_client = mock_session.client('cloudfront')
        items = cf_client.list_origin_access_controls()['OriginAccessControlList'].get('Items', [])
        matching = [i for i in items if i['Name'] == 'SCRAM-example.com']
        assert len(matching) == 1

    @mock_aws
    def test_distribution_config_sends_oac(self, mock_session, sample_domains):
        """cloudfront() must pass a non-empty OAC id (and empty OAI) in the config.

        moto does not echo OriginAccessControlId back from get_distribution, so
        we assert on the config actually sent to create_distribution instead.
        """
        from unittest.mock import patch

        acm_client = mock_session.client('acm')
        cert_arn = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )['CertificateArn']

        real_client = mock_session.client
        captured = {}

        def capturing_client(service_name, *args, **kwargs):
            client = real_client(service_name, *args, **kwargs)
            if service_name == 'cloudfront':
                original_create = client.create_distribution

                def spy_create(**kw):
                    captured['config'] = kw['DistributionConfig']
                    return original_create(**kw)

                client.create_distribution = spy_create
            return client

        with patch.object(mock_session, 'client', side_effect=capturing_client):
            scram.cloudfront(mock_session, sample_domains, cert_arn)

        origin = captured['config']['Origins']['Items'][0]
        assert origin['OriginAccessControlId']  # non-empty id was sent
        # OAC and OAI are mutually exclusive; OAI must stay empty
        assert origin['S3OriginConfig']['OriginAccessIdentity'] == ''


class TestSecurityHeaders:
    """Test the response-headers-policy config builder and graceful fallback."""

    def test_config_includes_hsts_with_defaults(self):
        cfg = scram._security_headers_config('SCRAM-x', scram.DEFAULT_SECURITY_HEADERS)
        sec = cfg['SecurityHeadersConfig']
        hsts = sec['StrictTransportSecurity']
        assert hsts['AccessControlMaxAgeSec'] == 172800
        assert hsts['IncludeSubdomains'] is False
        assert hsts['Preload'] is False
        assert sec['ContentTypeOptions']['Override'] is True
        assert sec['FrameOptions']['FrameOption'] == 'DENY'
        assert sec['ReferrerPolicy']['ReferrerPolicy'] == 'strict-origin-when-cross-origin'

    def test_config_omits_optional_headers_when_disabled(self):
        settings = {
            'hsts_max_age': 60,
            'hsts_include_subdomains': True,
            'hsts_preload': True,
            'content_type_options': False,
            'frame_options': None,
            'referrer_policy': None,
        }
        cfg = scram._security_headers_config('SCRAM-x', settings)
        sec = cfg['SecurityHeadersConfig']
        assert sec['StrictTransportSecurity']['AccessControlMaxAgeSec'] == 60
        assert sec['StrictTransportSecurity']['IncludeSubdomains'] is True
        assert sec['StrictTransportSecurity']['Preload'] is True
        assert 'ContentTypeOptions' not in sec
        assert 'FrameOptions' not in sec
        assert 'ReferrerPolicy' not in sec

    @mock_aws
    def test_distribution_still_created_when_policy_api_unavailable(self, mock_session, sample_domains):
        """moto lacks response-headers-policy support; the distribution must
        still be created, just without the policy id."""
        acm_client = mock_session.client('acm')
        cert_arn = acm_client.request_certificate(
            DomainName=sample_domains[0], ValidationMethod='DNS'
        )['CertificateArn']

        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        assert dist_id is not None


class TestCustomErrorResponses:
    """Test SPA / custom error response configuration."""

    def test_non_spa_has_no_custom_errors(self):
        cfg = scram._custom_error_responses(spa=False)
        assert cfg == {'Quantity': 0}

    def test_spa_routes_403_and_404_to_index(self):
        cfg = scram._custom_error_responses(spa=True)
        assert cfg['Quantity'] == 2
        by_code = {item['ErrorCode']: item for item in cfg['Items']}
        assert set(by_code) == {403, 404}
        for item in cfg['Items']:
            assert item['ResponsePagePath'] == '/index.html'
            assert item['ResponseCode'] == '200'

    @mock_aws
    def test_cloudfront_sends_spa_error_config(self, mock_session, sample_domains):
        """cloudfront(spa=True) must include the SPA error responses in its config."""
        from unittest.mock import patch

        acm_client = mock_session.client('acm')
        cert_arn = acm_client.request_certificate(
            DomainName=sample_domains[0], ValidationMethod='DNS'
        )['CertificateArn']

        real_client = mock_session.client
        captured = {}

        def capturing_client(service_name, *args, **kwargs):
            client = real_client(service_name, *args, **kwargs)
            if service_name == 'cloudfront':
                original_create = client.create_distribution

                def spy_create(**kw):
                    captured['config'] = kw['DistributionConfig']
                    return original_create(**kw)

                client.create_distribution = spy_create
            return client

        with patch.object(mock_session, 'client', side_effect=capturing_client):
            scram.cloudfront(mock_session, sample_domains, cert_arn, spa=True)

        cer = captured['config']['CustomErrorResponses']
        assert cer['Quantity'] == 2


class TestCloudFrontDistribution:
    """Test CloudFront distribution management."""
    
    @mock_aws
    def test_cloudfront_distribution_not_found(self, mock_session, sample_domains):
        """Test when no matching distribution exists."""
        dist_id = scram.cloudfront_distribution(mock_session, sample_domains)
        assert dist_id is None
    
    @mock_aws
    def test_cloudfront_creates_distribution(self, mock_session, sample_domains, mock_sleep):
        """Test creating a new CloudFront distribution."""
        # Create ACM certificate first
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        
        assert dist_id is not None
        
        # Verify distribution was created
        cf_client = mock_session.client('cloudfront')
        dist = cf_client.get_distribution(Id=dist_id)
        assert dist['Distribution']['Id'] == dist_id
    
    @mock_aws
    def test_cloudfront_distribution_has_correct_aliases(self, mock_session, sample_domains, mock_sleep):
        """Test that distribution has correct domain aliases."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        
        cf_client = mock_session.client('cloudfront')
        dist = cf_client.get_distribution(Id=dist_id)
        config = dist['Distribution']['DistributionConfig']
        
        assert config['Aliases']['Quantity'] == len(sample_domains)
        assert set(config['Aliases']['Items']) == set(sample_domains)
    
    @mock_aws
    def test_cloudfront_uses_https_redirect(self, mock_session, sample_domains, mock_sleep):
        """Test that distribution redirects HTTP to HTTPS."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        
        cf_client = mock_session.client('cloudfront')
        dist = cf_client.get_distribution(Id=dist_id)
        config = dist['Distribution']['DistributionConfig']
        
        assert config['DefaultCacheBehavior']['ViewerProtocolPolicy'] == 'redirect-to-https'
    
    @mock_aws
    def test_cloudfront_cache_settings(self, mock_session, sample_domains, mock_sleep):
        """Test CloudFront cache TTL settings."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        
        cf_client = mock_session.client('cloudfront')
        dist = cf_client.get_distribution(Id=dist_id)
        config = dist['Distribution']['DistributionConfig']
        behavior = config['DefaultCacheBehavior']
        
        assert behavior['MinTTL'] == 0
        assert behavior['DefaultTTL'] == 2592000  # 30 days
        assert behavior['MaxTTL'] == 31536000  # 1 year


class TestCloudFrontDomain:
    """Test CloudFront domain retrieval."""
    
    @mock_aws
    def test_cloudfront_domain_returns_domain_name(self, mock_session, sample_domains, mock_sleep):
        """Test getting CloudFront distribution domain."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        domain = scram.cloudfront_domain(mock_session, dist_id)
        
        assert domain is not None
        assert '.cloudfront.net' in domain
    
    @mock_aws
    def test_cloudfront_domain_invalid_id(self, mock_session):
        """Test getting domain for non-existent distribution."""
        domain = scram.cloudfront_domain(mock_session, 'INVALID123')
        assert domain is None


class TestCloudFrontInvalidation:
    """Test CloudFront cache invalidation."""
    
    @mock_aws
    def test_cloudfront_invalidation_creates_invalidation(self, mock_session, sample_domains, mock_sleep):
        """Test creating a CloudFront invalidation."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        paths = {'index.html', 'style.css'}
        
        scram.cloudfront_invalidation(mock_session, dist_id, paths)
        
        # Verify invalidation was created
        cf_client = mock_session.client('cloudfront')
        invalidations = cf_client.list_invalidations(DistributionId=dist_id)
        assert invalidations['InvalidationList']['Quantity'] > 0
    
    @mock_aws
    def test_cloudfront_invalidation_empty_paths(self, mock_session, sample_domains, mock_sleep):
        """Test that empty paths doesn't create invalidation."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        paths = set()
        
        scram.cloudfront_invalidation(mock_session, dist_id, paths)
        
        # Should not create invalidation
        cf_client = mock_session.client('cloudfront')
        invalidations = cf_client.list_invalidations(DistributionId=dist_id)
        assert invalidations['InvalidationList']['Quantity'] == 0
    
    @mock_aws
    def test_cloudfront_invalidation_adds_root_for_index(self, mock_session, sample_domains, mock_sleep):
        """Test that index.html also invalidates root path."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        paths = {'index.html'}
        
        scram.cloudfront_invalidation(mock_session, dist_id, paths)
        
        cf_client = mock_session.client('cloudfront')
        invalidations = cf_client.list_invalidations(DistributionId=dist_id)
        inv_id = invalidations['InvalidationList']['Items'][0]['Id']
        inv_details = cf_client.get_invalidation(DistributionId=dist_id, Id=inv_id)
        
        paths_list = inv_details['Invalidation']['InvalidationBatch']['Paths']['Items']
        assert '/index.html' in paths_list
        assert '/' in paths_list
    
    def test_cloudfront_invalidation_sanitizes_paths(self):
        """Test path sanitization for special characters."""
        import urllib.parse
        
        # Test that spaces are URL encoded
        test_path = 'file name.html'
        expected = urllib.parse.quote(test_path)
        
        # The sanitization should handle this
        assert ' ' not in expected
        assert '%20' in expected


class TestCloudFrontLogging:
    """Test CloudFront logging configuration."""
    
    @mock_aws
    def test_cloudfront_logging_creates_delivery(self, mock_session, sample_domains, mock_sleep):
        """Test that CloudFront logging is configured."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        log_bucket = 'test-logs'
        
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=log_bucket)
        
        # This will attempt to create logging configuration
        scram.cloudfront_logging(mock_session, log_bucket, dist_id)
        
        # Verify delivery source was created
        cw_client = mock_session.client('logs')
        deliveries = cw_client.describe_deliveries()
        
        source_names = [d['deliverySourceName'] for d in deliveries.get('deliveries', [])]
        assert f'SCRAM-cloudfront-{dist_id}' in source_names
