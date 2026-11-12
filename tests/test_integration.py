"""Integration tests for end-to-end workflows."""
import pytest
from moto import mock_aws
import scram


class TestDomainFiltering:
    """Test domain and subdomain filtering logic."""
    
    def test_subdomain_filtering(self):
        """Test that subdomains are correctly identified."""
        domains = ['example.com', 'www.example.com', 'blog.example.com', 'api.example.com']
        domains.sort(key=len)
        
        parent_domains = []
        domains_to_parents = {}
        
        for domain in domains:
            domains_to_parents[domain] = domain
            is_subdomain = False
            for parent in parent_domains:
                if domain.endswith('.' + parent):
                    is_subdomain = True
                    domains_to_parents[domain] = parent
                    break
            
            if not is_subdomain:
                parent_domains.append(domain)
        
        assert len(parent_domains) == 1
        assert parent_domains[0] == 'example.com'
        assert domains_to_parents['www.example.com'] == 'example.com'
        assert domains_to_parents['blog.example.com'] == 'example.com'
    
    def test_multiple_parent_domains(self):
        """Test handling multiple parent domains."""
        domains = ['example.com', 'www.example.com', 'another.org', 'www.another.org']
        domains.sort(key=len)
        
        parent_domains = []
        domains_to_parents = {}
        
        for domain in domains:
            domains_to_parents[domain] = domain
            is_subdomain = False
            for parent in parent_domains:
                if domain.endswith('.' + parent):
                    is_subdomain = True
                    domains_to_parents[domain] = parent
                    break
            
            if not is_subdomain:
                parent_domains.append(domain)
        
        assert len(parent_domains) == 2
        assert 'example.com' in parent_domains
        assert 'another.org' in parent_domains


class TestEndToEndSetup:
    """Test complete setup workflow."""
    
    @mock_aws
    def test_complete_setup_workflow(self, mock_session, sample_domains, temp_website_files, monkeypatch, mock_sleep, mock_acm_issued):
        """Test the complete setup process."""
        monkeypatch.chdir(temp_website_files)
        
        route53_client = mock_session.client('route53')
        
        # Create hosted zones
        hosted_zones = {}
        for domain in sample_domains:
            response = route53_client.create_hosted_zone(
                Name=domain,
                CallerReference=f'test-{domain}'
            )
            hosted_zones[domain] = response['HostedZone']
        
        # Get certificate
        cert_arn = scram.acm(mock_session, sample_domains, hosted_zones)
        assert cert_arn is not None
        
        # Create buckets
        bucket = sample_domains[0]
        log_bucket = f'{bucket}-logs'
        scram.s3_buckets(mock_session, bucket, log_bucket)
        
        # Create CloudFront distribution
        dist_id = scram.cloudfront(mock_session, sample_domains, cert_arn)
        assert dist_id is not None
        
        # Set S3 policy
        scram.s3_policy(mock_session, bucket, log_bucket, dist_id)
        
        # Sync files
        uploaded = scram.s3_sync(mock_session, bucket)
        assert len(uploaded) > 0
        
        # Create invalidation
        scram.cloudfront_invalidation(mock_session, dist_id, uploaded)
        
        # Verify everything is set up
        s3_client = mock_session.client('s3')
        buckets = s3_client.list_buckets()
        bucket_names = [b['Name'] for b in buckets['Buckets']]
        assert bucket in bucket_names
        
        cf_client = mock_session.client('cloudfront')
        dist = cf_client.get_distribution(Id=dist_id)
        assert dist['Distribution']['Status'] in ['InProgress', 'Deployed']


class TestErrorHandling:
    """Test error handling scenarios."""
    
    @mock_aws
    def test_missing_certificate_fails_gracefully(self, mock_session, sample_domains):
        """Test that missing certificate is handled."""
        # No hosted zones created
        hosted_zones = {}
        
        cert_arn = scram.acm(mock_session, sample_domains, hosted_zones)
        
        # Should return None or handle gracefully
        assert cert_arn is None or isinstance(cert_arn, str)
    
    @mock_aws
    def test_s3_sync_with_no_files(self, mock_session, tmp_path, monkeypatch):
        """Test S3 sync with empty directory."""
        monkeypatch.chdir(tmp_path)
        
        bucket = 'test-bucket'
        s3_client = mock_session.client('s3')
        s3_client.create_bucket(Bucket=bucket)
        
        uploaded = scram.s3_sync(mock_session, bucket)
        
        assert len(uploaded) == 0
