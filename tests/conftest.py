"""Shared test fixtures and configuration."""
import pytest
import boto3
from moto import mock_aws
from unittest.mock import patch


@pytest.fixture
def aws_credentials(monkeypatch):
    """Mock AWS credentials for moto."""
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'testing')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'testing')
    monkeypatch.setenv('AWS_SECURITY_TOKEN', 'testing')
    monkeypatch.setenv('AWS_SESSION_TOKEN', 'testing')
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')


@pytest.fixture
def mock_session(aws_credentials):
    """Create a mocked boto3 session."""
    with mock_aws():
        session = boto3.Session(region_name='us-east-1')
        yield session


@pytest.fixture
def mock_sleep(monkeypatch):
    """Mock time.sleep to make tests run instantly."""
    monkeypatch.setattr('time.sleep', lambda x: None)


@pytest.fixture
def mock_acm_issued(monkeypatch):
    """Mock ACM certificate to be issued immediately."""
    import boto3
    original_client = boto3.Session.client
    
    def patched_client(self, service_name, *args, **kwargs):
        client = original_client(self, service_name, *args, **kwargs)
        
        if service_name == 'acm':
            original_describe = client.describe_certificate
            call_count = {'count': 0}
            
            def mock_describe(**kwargs):
                result = original_describe(**kwargs)
                call_count['count'] += 1
                
                # After first call, mark as ISSUED
                if call_count['count'] > 1:
                    result['Certificate']['Status'] = 'ISSUED'
                    for opt in result['Certificate'].get('DomainValidationOptions', []):
                        opt['ValidationStatus'] = 'SUCCESS'
                
                return result
            
            client.describe_certificate = mock_describe
        
        return client
    
    monkeypatch.setattr('boto3.Session.client', patched_client)


@pytest.fixture
def sample_domains():
    """Sample domain list for testing."""
    return ['example.com', 'www.example.com', 'blog.example.com']


@pytest.fixture
def sample_domains_with_wildcard():
    """Sample domain list with wildcard for testing."""
    return ['example.com', '*.example.com']


@pytest.fixture
def temp_website_files(tmp_path):
    """Create temporary website files for testing."""
    (tmp_path / 'index.html').write_text('<html><body>Hello</body></html>')
    (tmp_path / 'style.css').write_text('body { margin: 0; }')
    (tmp_path / 'script.js').write_text('console.log("test");')
    (tmp_path / 'subdir').mkdir()
    (tmp_path / 'subdir' / 'page.html').write_text('<html><body>Page</body></html>')
    return tmp_path
