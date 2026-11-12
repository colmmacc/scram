# SCRAM - Static Content Rapid AWS Manager

A Python tool for managing AWS infrastructure for static websites.

## Features

- Domain registration with Route 53
- Hosted zone creation for domains that don't have one yet
- ACM certificate management with automatic DNS validation (pinned to us-east-1
  for CloudFront)
- S3 bucket creation and synchronization
- Correct content types via `mimetypes` (with UTF-8 charset for text)
- Cache-safe pruning of deleted files (`--prune`)
- CloudFront distribution setup with Origin Access Control (OAC) and caching
- Security response headers (HSTS, nosniff, frame options, referrer policy)
- Single-page-app routing (`--spa`)
- Automatic cache invalidation on content changes
- Post-deploy verification that fetches files over HTTPS and compares checksums
  (non-zero exit code on failure, for CI)
- Concurrent Route 53 INSYNC waiting (configurable budget)
- Dry-run previews (`--plan`) and teardown (`--destroy`)
- CloudFront price-class config and drift reconciliation
- Optional `scram.toml` config file
- Human, `--quiet`, and `--json` output modes
- Subdomain and wildcard domain support

## Design principles

SCRAM is built around three principles (see `DESIGN.md` for the full statement):

1. **Safe** — it never silently overwrites a live resource. If a run would
   replace an existing DNS record that points elsewhere, or a bucket policy
   statement it didn't create, it pauses and asks for confirmation.
2. **One-shot** — apart from registering a domain, a single run creates and
   configures everything needed (hosted zone, certificate, buckets,
   distribution, DNS aliases) and is safe to re-run whether none, some, or all
   of those resources already exist.
3. **Locked down** — the S3 content bucket is never public. Content is served
   only through CloudFront via Origin Access Control, and an S3 Public Access
   Block is enforced on the bucket.

## Installation

For runtime use:

```bash
pip install -r requirements.txt
```

For development and running the test suite:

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

### Preview changes (`--plan`)

Dry-run mode shows what a command would create, change, upload, or delete
without making any changes. Read-only calls still run so the plan reflects real
current state:

```bash
python scram.py --setup --plan
```

### Setup infrastructure

```bash
python scram.py --setup www.example.com blog.example.com
```

When reusing an existing CloudFront distribution, SCRAM also reconciles a few
managed settings (currently the price class) back to the desired configuration,
confirming before any change.

### Tear down (`--destroy`)

Remove the infrastructure SCRAM created, in dependency order, confirming each
destructive step:

```bash
python scram.py --destroy
```

This disables and deletes the CloudFront distribution, empties and deletes the
S3 buckets, removes the Route 53 alias records, and deletes the ACM certificate
(if not in use elsewhere). The **hosted zone is kept by default** — deleting it
breaks DNS for everything in it — so removing it requires the explicit
`--destroy-zone` flag. Combine with `--plan` to preview a teardown first.

This creates everything needed in one run: a hosted zone (if missing), an ACM
certificate, the S3 content and log buckets, a CloudFront distribution with
Origin Access Control, and the Route 53 alias records. Re-running is safe — it
fills in only what's missing and leaves existing resources alone.

If a hosted zone has to be created for a domain registered outside Route 53,
scram prints the new zone's nameservers. Point your registrar at them for DNS
to resolve.

### Sync files

Simply run without flags to sync current directory to S3:

```bash
python scram.py
```

### Deployment verification

After syncing, scram fetches the deployed files over HTTPS and compares their
checksums against your local copies. By default it only verifies the files that
changed in this run. To verify every local file instead:

```bash
python scram.py --verify-all
```

Because CloudFront propagation is uneven, verification retries each file a few
times (5 attempts, 5 seconds apart) before reporting a failure.

### Single-page apps

For client-side-routed apps, `--spa` configures CloudFront to serve
`/index.html` with a 200 for 403/404 responses so deep links work:

```bash
python scram.py --setup --spa
```

### Pruning deleted files

By default `s3_sync` only uploads; it never removes objects whose local files
were deleted. Pass `--prune` to remove orphaned objects, using a cache-safe,
two-phase approach:

```bash
python scram.py --prune
```

1. On the first run, an orphaned object (in S3 but not locally) is **tagged**,
   not deleted — so anything still caching a reference to it keeps working.
2. On a later run, once the tag is older than the grace period (default 1 day),
   the object becomes eligible for deletion. After confirmation it is deleted
   and its path is invalidated on CloudFront.

This deferral exists because deleting immediately could break content still
cached in browsers or at CloudFront edges. The grace period must outlast the
longest cache lifetime; tune it with `--prune-grace <seconds>`. If a file
reappears locally before deletion, its orphan tag is cleared automatically.

### Configuration file

Per-site settings can live in a `scram.toml` file in the site directory instead
of being passed as flags every run. Command-line flags take precedence over the
config file, which takes precedence over built-in defaults.

```toml
# scram.toml
spa = true
prune = true
prune_grace = 86400
price_class = "PriceClass_100"      # PriceClass_All | PriceClass_200 | PriceClass_100
route53_sync_attempts = 60          # INSYNC poll budget (attempts)
route53_sync_delay = 5              # seconds between INSYNC polls
domains = ["www.example.com", "blog.example.com"]

[security_headers]
hsts_max_age = 31536000
hsts_include_subdomains = true
# hsts_preload = true   # opt-in; hard to walk back once set
```

Point at a different file with `--config path/to/file.toml`. Unknown keys are
warned about and ignored.

### Security headers

The CloudFront distribution attaches a response headers policy with sensible
security defaults: HSTS (short `max-age` by default, so it's easy to walk back),
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and a referrer
policy. Tune these under `[security_headers]` in `scram.toml`. HSTS
`includeSubDomains` and `preload` are off by default and should be enabled
deliberately, since browsers honor them for the full `max-age`.

### Output modes

- Default: human-readable, colored (color auto-disables when output isn't a
  terminal, and respects `NO_COLOR`).
- `--quiet`: only prints failures.
- `--json`: emits a single JSON object of events, for CI/automation.

Note: `--json`/`--quiet` affect presentation only. Process exit codes are what
automation should branch on — SCRAM exits non-zero when deployment verification
fails.

### Confirmation prompts and `--yes`

To honor the "safe" principle, scram asks before overwriting a live resource —
for example, a DNS record that already points somewhere other than this
CloudFront distribution. For non-interactive runs (CI, automation), skip these
prompts with `--yes`:

```bash
python scram.py --setup --yes
```

Use `--yes` only when you're certain overwriting existing resources is intended.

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
