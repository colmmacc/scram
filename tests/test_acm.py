"""Tests for ACM certificate management."""
import pytest
from moto import mock_aws
from unittest.mock import patch, MagicMock
import scram


class TestACM:
    """Test ACM certificate creation and validation."""
    
    @mock_aws
    def test_acm_finds_existing_certificate(self, mock_session, sample_domains, mock_sleep, mock_acm_issued):
        """Test finding an existing certificate that covers all domains."""
        acm_client = mock_session.client('acm')
        route53_client = mock_session.client('route53')
        
        # Create hosted zones
        hosted_zones = {}
        for domain in sample_domains:
            response = route53_client.create_hosted_zone(
                Name=domain,
                CallerReference=f'test-{domain}'
            )
            hosted_zones[domain] = response['HostedZone']
        
        # Create a certificate
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains[0],
            SubjectAlternativeNames=sample_domains[1:],
            ValidationMethod='DNS'
        )
        existing_arn = cert_response['CertificateArn']
        
        # Should find the existing certificate
        cert_arn = scram.acm(mock_session, sample_domains, hosted_zones)
        
        assert cert_arn is not None
        assert cert_arn == existing_arn
    
    @mock_aws
    def test_acm_creates_new_certificate(self, mock_session, sample_domains, mock_sleep, mock_acm_issued):
        """Test creating a new certificate."""
        route53_client = mock_session.client('route53')
        
        # Create hosted zones
        hosted_zones = {}
        for domain in sample_domains:
            response = route53_client.create_hosted_zone(
                Name=domain,
                CallerReference=f'test-{domain}'
            )
            hosted_zones[domain] = response['HostedZone']
        
        cert_arn = scram.acm(mock_session, sample_domains, hosted_zones)
        
        assert cert_arn is not None
        
        # Verify certificate was created
        acm_client = mock_session.client('acm')
        cert_details = acm_client.describe_certificate(CertificateArn=cert_arn)
        assert cert_details['Certificate']['DomainName'] == sample_domains[0]


class TestACMRegion:
    """ACM certs for CloudFront must be requested in us-east-1."""

    @mock_aws
    def test_acm_client_pinned_to_us_east_1(self, mock_session, mock_sleep, mock_acm_issued):
        from unittest.mock import patch

        route53_client = mock_session.client('route53')
        route53_client.create_hosted_zone(Name='example.com', CallerReference='r')
        hosted_zones = scram.route53_zones(mock_session, ['example.com'])

        real_client = mock_session.client
        acm_regions = []

        def capturing_client(service_name, *args, **kwargs):
            if service_name == 'acm':
                acm_regions.append(kwargs.get('region_name'))
            return real_client(service_name, *args, **kwargs)

        with patch.object(mock_session, 'client', side_effect=capturing_client):
            scram.acm(mock_session, ['example.com'], hosted_zones)

        # Every ACM client created inside acm() must target us-east-1.
        assert acm_regions, "acm() did not create an ACM client"
        assert all(region == 'us-east-1' for region in acm_regions)


class _StubACMClient:
    """Minimal ACM client stub that lets tests control exactly what
    describe_certificate returns, independent of moto.

    This is deliberately not moto-backed: real AWS and moto both echo the
    primary domain into SubjectAlternativeNames, which masks the DomainName
    matching bug. By controlling the describe payload directly we can place a
    domain ONLY in DomainName and prove the match still works.
    """

    def __init__(self, certs):
        # certs: list of dicts with keys 'arn', 'domain_name', 'sans', 'status'
        self._certs = certs
        self.request_certificate_calls = []
        self._next_arn = len(certs)

    def list_certificates(self, **kwargs):
        return {
            'CertificateSummaryList': [
                {'CertificateArn': c['arn']} for c in self._certs
            ]
        }

    def describe_certificate(self, CertificateArn):
        for c in self._certs:
            if c['arn'] == CertificateArn:
                return {
                    'Certificate': {
                        'CertificateArn': c['arn'],
                        'DomainName': c['domain_name'],
                        'SubjectAlternativeNames': c['sans'],
                        'Status': c['status'],
                        'DomainValidationOptions': [],
                    }
                }
        raise KeyError(CertificateArn)

    def request_certificate(self, **kwargs):
        self.request_certificate_calls.append(kwargs)
        arn = f'arn:aws:acm:us-east-1:111111111111:certificate/new-{self._next_arn}'
        self._next_arn += 1
        # Newly requested certs report ISSUED immediately so acm()'s validation
        # wait loop exits on the first check (these tests only care about which
        # ARN is chosen, not the validation flow).
        self._certs.append({
            'arn': arn,
            'domain_name': kwargs['DomainName'],
            'sans': kwargs.get('SubjectAlternativeNames', []),
            'status': 'ISSUED',
        })
        return {'CertificateArn': arn}


class _StubSession:
    """Session that hands back a fixed ACM stub and a no-op route53 client.

    acm() requests a route53 client unconditionally; it is only used when
    creating DNS validation records, which these matching-focused tests never
    reach (new certs report ISSUED immediately).
    """

    def __init__(self, acm_client):
        self._acm = acm_client

    def client(self, service_name, *args, **kwargs):
        if service_name == 'acm':
            return self._acm
        if service_name == 'route53':
            return MagicMock()
        raise AssertionError(f"unexpected client requested: {service_name}")


class TestACMCertificateMatching:
    """Regression tests for existing-certificate matching logic.

    Guards against a bug where the certificate's DomainName (a string) was
    passed to set.update(), splitting it into individual characters instead
    of adding the whole domain. That made the "covers all domains" check fail
    and caused duplicate certificates to be requested.
    """

    def test_reuses_cert_when_domain_only_in_domain_name(self):
        """Match must succeed when the domain is present ONLY in DomainName.

        SANs are empty here, so the only way the match can pass is if
        DomainName is added to the comparison set as a whole string. With the
        old `set.update(DomainName)` bug the string is split into characters
        and the match fails, causing a new certificate to be requested.
        """
        acm_client = _StubACMClient([
            {
                'arn': 'arn:aws:acm:us-east-1:111111111111:certificate/existing',
                'domain_name': 'example.com',
                'sans': [],  # deliberately empty to isolate the DomainName path
                'status': 'ISSUED',
            }
        ])
        session = _StubSession(acm_client)

        cert_arn = scram.acm(session, ['example.com'], hosted_zones={})

        assert cert_arn == 'arn:aws:acm:us-east-1:111111111111:certificate/existing'
        assert acm_client.request_certificate_calls == []  # nothing new requested

    def test_reuses_cert_matching_across_domain_name_and_sans(self):
        """A multi-domain request is covered by DomainName + SANs combined."""
        acm_client = _StubACMClient([
            {
                'arn': 'arn:aws:acm:us-east-1:111111111111:certificate/existing',
                'domain_name': 'example.com',
                'sans': ['www.example.com'],
                'status': 'ISSUED',
            }
        ])
        session = _StubSession(acm_client)

        cert_arn = scram.acm(
            session, ['example.com', 'www.example.com'], hosted_zones={}
        )

        assert cert_arn == 'arn:aws:acm:us-east-1:111111111111:certificate/existing'
        assert acm_client.request_certificate_calls == []

    def test_does_not_reuse_cert_missing_a_domain(self):
        """A cert that doesn't cover every requested domain is not reused."""
        acm_client = _StubACMClient([
            {
                'arn': 'arn:aws:acm:us-east-1:111111111111:certificate/partial',
                'domain_name': 'example.com',
                'sans': [],
                'status': 'ISSUED',
            }
        ])
        session = _StubSession(acm_client)

        # blog.example.com is not covered, so a new cert must be requested
        cert_arn = scram.acm(
            session, ['example.com', 'blog.example.com'], hosted_zones={}
        )

        assert cert_arn != 'arn:aws:acm:us-east-1:111111111111:certificate/partial'
        assert len(acm_client.request_certificate_calls) == 1

