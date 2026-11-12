"""Tests for wildcard domain support."""
import pytest
from moto import mock_aws
import scram


class TestWildcardDomains:
    """Test wildcard domain functionality."""
    
    @mock_aws
    def test_acm_with_wildcard_domain(self, mock_session, sample_domains_with_wildcard, mock_sleep, mock_acm_issued):
        """Test creating ACM certificate with wildcard domain."""
        route53_client = mock_session.client('route53')
        
        # Create hosted zone for parent domain
        response = route53_client.create_hosted_zone(
            Name='example.com',
            CallerReference='test-example.com'
        )
        parent_zone = response['HostedZone']
        
        # Both parent and wildcard use the same hosted zone
        hosted_zones = {
            'example.com': parent_zone,
            '*.example.com': parent_zone
        }
        
        # Wildcard should use parent zone
        cert_arn = scram.acm(mock_session, sample_domains_with_wildcard, hosted_zones)
        
        assert cert_arn is not None
        
        # Verify certificate includes wildcard
        acm_client = mock_session.client('acm')
        cert_details = acm_client.describe_certificate(CertificateArn=cert_arn)
        cert_domains = set([cert_details['Certificate']['DomainName']])
        cert_domains.update(cert_details['Certificate'].get('SubjectAlternativeNames', []))
        
        assert 'example.com' in cert_domains
        assert '*.example.com' in cert_domains
    
    @mock_aws
    def test_cloudfront_with_wildcard_domain(self, mock_session, sample_domains_with_wildcard, mock_sleep, mock_acm_issued):
        """Test creating CloudFront distribution with wildcard domain."""
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains_with_wildcard[0],
            SubjectAlternativeNames=sample_domains_with_wildcard[1:],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains_with_wildcard, cert_arn)
        
        assert dist_id is not None
        
        # Verify distribution has wildcard in aliases
        cf_client = mock_session.client('cloudfront')
        dist = cf_client.get_distribution(Id=dist_id)
        config = dist['Distribution']['DistributionConfig']
        
        aliases = set(config['Aliases']['Items'])
        assert 'example.com' in aliases
        assert '*.example.com' in aliases
    
    @mock_aws
    def test_route53_aliases_with_wildcard(self, mock_session, sample_domains_with_wildcard, mock_sleep, mock_acm_issued):
        """Test creating Route 53 aliases with wildcard domain."""
        route53_client = mock_session.client('route53')
        
        # Create hosted zone
        response = route53_client.create_hosted_zone(
            Name='example.com',
            CallerReference='test-example.com'
        )
        parent_zone = response['HostedZone']
        
        # Both parent and wildcard use the same zone
        hosted_zones = {
            'example.com': parent_zone,
            '*.example.com': parent_zone
        }
        
        # Create CloudFront distribution
        acm_client = mock_session.client('acm')
        cert_response = acm_client.request_certificate(
            DomainName=sample_domains_with_wildcard[0],
            ValidationMethod='DNS'
        )
        cert_arn = cert_response['CertificateArn']
        
        dist_id = scram.cloudfront(mock_session, sample_domains_with_wildcard, cert_arn)
        
        # Create domain to parent mapping (wildcard uses parent zone)
        domains_to_parents = {
            'example.com': 'example.com',
            '*.example.com': 'example.com'
        }
        
        scram.route53_aliases(mock_session, hosted_zones, domains_to_parents, dist_id)
        
        # Verify wildcard A and AAAA records were created
        zone_id = hosted_zones['example.com']['Id']
        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        
        wildcard_records = [r for r in records['ResourceRecordSets'] 
                           if r['Name'].rstrip('.') == '*.example.com']
        
        assert len(wildcard_records) >= 2  # A and AAAA
        record_types = [r['Type'] for r in wildcard_records]
        assert 'A' in record_types
        assert 'AAAA' in record_types
    
    def test_wildcard_domain_filtering(self):
        """Test that wildcard domains are handled in domain filtering."""
        domains = ['example.com', '*.example.com', 'www.example.com']
        domains.sort(key=len)
        
        parent_domains = []
        domains_to_parents = {}
        
        for domain in domains:
            domains_to_parents[domain] = domain
            is_subdomain = False
            for parent in parent_domains:
                # Wildcard is a subdomain of parent
                if domain.endswith('.' + parent) or (domain.startswith('*.') and domain[2:] == parent):
                    is_subdomain = True
                    domains_to_parents[domain] = parent
                    break
            
            if not is_subdomain:
                parent_domains.append(domain)
        
        # Only example.com should be a parent domain
        assert len(parent_domains) == 1
        assert parent_domains[0] == 'example.com'
        
        # Wildcard and www should map to parent
        assert domains_to_parents['*.example.com'] == 'example.com'
        assert domains_to_parents['www.example.com'] == 'example.com'
    
    @mock_aws
    def test_complete_setup_with_wildcard(self, mock_session, sample_domains_with_wildcard, temp_website_files, monkeypatch, mock_sleep, mock_acm_issued):
        """Test complete setup workflow with wildcard domain."""
        monkeypatch.chdir(temp_website_files)
        
        route53_client = mock_session.client('route53')
        
        # Create hosted zone for parent domain
        response = route53_client.create_hosted_zone(
            Name='example.com',
            CallerReference='test-example.com'
        )
        parent_zone = response['HostedZone']
        
        # Both parent and wildcard use the same zone
        hosted_zones = {
            'example.com': parent_zone,
            '*.example.com': parent_zone
        }
        
        # Get certificate
        cert_arn = scram.acm(mock_session, sample_domains_with_wildcard, hosted_zones)
        assert cert_arn is not None
        
        # Create buckets
        bucket = sample_domains_with_wildcard[0]
        log_bucket = f'{bucket}-logs'
        scram.s3_buckets(mock_session, bucket, log_bucket)
        
        # Create CloudFront distribution
        dist_id = scram.cloudfront(mock_session, sample_domains_with_wildcard, cert_arn)
        assert dist_id is not None
        
        # Set S3 policy
        scram.s3_policy(mock_session, bucket, log_bucket, dist_id)
        
        # Create Route 53 aliases
        domains_to_parents = {
            'example.com': 'example.com',
            '*.example.com': 'example.com'
        }
        scram.route53_aliases(mock_session, hosted_zones, domains_to_parents, dist_id)
        
        # Verify wildcard alias was created
        zone_id = hosted_zones['example.com']['Id']
        records = route53_client.list_resource_record_sets(HostedZoneId=zone_id)
        
        wildcard_a_records = [r for r in records['ResourceRecordSets'] 
                             if r['Name'].rstrip('.') == '*.example.com' and r['Type'] == 'A']
        assert len(wildcard_a_records) == 1
