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
- Safe file selection: never publishes VCS metadata, virtualenvs, `scram.toml`,
  `aliases`, or dotfiles (except `.well-known`); additional exclusions via
  `.scramignore`
- Stable site identity: the bucket comes from the primary domain, not from
  whichever alias happens to sort first
- Immutable release deployments with retention and one-command rollback
- Per-path cache rules and CloudFront compression
- Redirects/rewrites, custom error pages, and maintenance mode
- Private staging via basic auth or a WAF IP allowlist
- CloudWatch alarms and CloudFront log summaries
- Ephemeral preview environments
- CI workflow and IAM/OIDC policy generation
- Read-only `status`, `diff`, and release `history` commands
- Best-effort remote deploy locking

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
# bucket = "my-site-bucket"         # default: primary domain (directory name)
# include_hidden = false            # publish dotfiles other than .well-known
# releases = true                   # immutable release prefixes + rollback
# keep_releases = 5
# compress = true
# maintenance = false
# locking = true
# ip_allowlist = ["203.0.113.0/24"]
# monitoring = true
# alarm_email = "ops@example.com"

[security_headers]
hsts_max_age = 31536000
hsts_include_subdomains = true
# hsts_preload = true   # opt-in; hard to walk back once set
```

Cache rules, custom error pages, redirects, and basic auth are covered in the
sections below.

Point at a different file with `--config path/to/file.toml`. Unknown keys are
warned about and ignored. Malformed config or values of the wrong type stop the
run rather than silently falling back to defaults.

The bucket name defaults to the primary domain (the site directory name), not
the first alias, so adding or removing aliases cannot switch buckets. Set
`bucket` explicitly if you need a different name. When upgrading from an older
SCRAM that derived the bucket from the shortest domain, set `bucket` to the
existing bucket name to avoid creating a new one.

### File selection and `.scramignore`

SCRAM only publishes site content. It skips VCS metadata, virtualenvs,
`node_modules`, `scram.toml`, `aliases`, `.scramignore`, and dotfiles by default.
`.well-known` is the one hidden directory that is published, since it is public
by convention. Set `include_hidden = true` to opt into publishing other
hidden files.

Add additional glob exclusions in `.scramignore` (one per line, `#` comments
allowed). The same file selection is used for sync, prune, and verification:

```text
# .scramignore
private/
*.draft.html
notes.txt
```

### Releases and rollback

Set `releases = true` to deploy each sync to an immutable prefix
(`releases/<release-id>/`) and switch the CloudFront origin to it. The previous
release stays available, so a bad deploy can be rolled back without uploading
anything:

```bash
python scram.py --setup --yes       # deploys a new release
python scram.py --history           # list releases and the current one
python scram.py --rollback          # roll back to the previous release
python scram.py --rollback 20261210T120000Z-abc1234
```

`keep_releases` controls how many old releases are retained (default 5). The
current release is always kept. Release manifests are stored in the log bucket
under `scram-state/` and in `.scram/releases/`.

### Cache rules and compression

Set cache lifetimes per path with `[[cache]]` rules. Rules are evaluated in
order and the first match wins. Use this to make HTML revalidatable while
fingerprinted assets are cached for a year:

```toml
compress = true

[[cache]]
pattern = "*.html"
max_age = 0

[[cache]]
pattern = "/assets/*"
max_age = 31536000
immutable = true
```

Changing a rule re-uploads affected files with the new `Cache-Control` header.

### Redirects, rewrites, error pages, and maintenance

A `_redirects` file (override with `redirects_file`) supports redirects and
internal rewrites:

```text
# from to [status]
/old /new 301
/app /index.html 200
```

Custom error pages are configured with `[error_pages]`. SPA mode still wins for
403/404 so client-side routing keeps working:

```toml
[error_pages]
404 = "/404.html"
500 = "/500.html"
```

Set `maintenance = true` to return a 503 for every request. Put a
`maintenance.html` file in the site directory to customize the page.

These behaviors are implemented as a CloudFront Function. Only functions SCRAM
created are managed; a pre-existing function on the distribution is left alone.

### Private/staging access

For non-production sites, SCRAM can restrict access:

```toml
# IP allowlist -> WAF web ACL (AWS WAF charges apply)
ip_allowlist = ["203.0.113.0/24", "2001:db8::/32"]

# Or basic auth (mutually independent of the allowlist)
[basic_auth]
username = "preview"
password = "use-a-dedicated-password"
```

Basic-auth credentials are embedded in the CloudFront Function code, so anyone
with `cloudfront:GetFunction` can read them. Use a dedicated password and
restrict that permission. The config file itself is never published.

### Monitoring and log stats

Set `monitoring = true` and `alarm_email` to create CloudWatch alarms for
CloudFront 5xx responses and ACM certificate expiry, with an SNS email
subscription (the recipient must confirm it). Summarize the access logs
CloudFront already writes with:

```bash
python scram.py --stats --stats-days 7
```

### Preview environments

Deploy the current directory to a temporary private bucket and a
`*.cloudfront.net` distribution, with no DNS or certificate changes:

```bash
python scram.py --preview --preview-name my-branch
python scram.py --preview-destroy
```

Preview state lives in `.scram/preview.json`.

### CI generation

Generate a GitHub Actions workflow plus IAM and OIDC trust policies:

```bash
python scram.py --init-ci --github-repo OWNER/REPOSITORY --ci-branch main
```

This writes `.github/workflows/scram.yml` and `.scram/ci/{iam-policy,trust-policy}.json`,
then prints the remaining setup steps (OIDC provider, role, repository
variable). Review the IAM policy before attaching it.

### Status, diff, and locking

```bash
python scram.py --status    # read-only resource report
python scram.py --diff      # local/remote and config differences
python scram.py --history   # release history
```

Mutating commands take a best-effort remote lock in the log bucket to prevent
concurrent deploys. Use `--no-lock` or `locking = false` to disable it. Locks
expire after 30 minutes so a crashed deploy does not block forever.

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
- `--json`: emits a single JSON object of events, for CI/automation. It is
  non-interactive: any operation that would require confirmation is declined
  unless `--yes` is also supplied.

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
