# SCRAM - Static Content Rapid AWS Manager

A Python tool for managing AWS infrastructure for static websites.

## Features

- Domain registration with Route 53
- ACM certificate management with automatic DNS validation
- S3 bucket creation and synchronization
- CloudFront distribution setup with caching
- Automatic cache invalidation on content changes
- Subdomain support

## Installation

```bash
pip install -r requirements-dev.txt
```

## Usage

### Register domains

```bash
mkdir example.com
cd example.com
python scram.py --register www.example.com blog.example.com
```

### Setup infrastructure

```bash
python scram.py --setup www.example.com blog.example.com
```

### Sync files

Simply run without flags to sync current directory to S3:

```bash
python scram.py
```

## Testing

Run all tests:

```bash
pytest
```

Run with coverage:

```bash
pytest --cov=scram --cov-report=html
```

Run specific test file:

```bash
pytest tests/test_s3.py
```

Run tests excluding slow/integration tests:

```bash
pytest -m "not slow and not integration"
```

## AWS Credentials

Configure AWS credentials using one of these methods:

- AWS CLI: `aws configure`
- Environment variables: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
- IAM role (when running on EC2)

## License

Apache License 2.0
