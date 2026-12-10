# SCRAM Design Principles

SCRAM (Static Content Rapid AWS Manager) sets up and maintains the AWS
infrastructure for hosting a static website. Its behavior is governed by three
core principles. Any change to SCRAM must uphold all three.

## 1. Safe

SCRAM must not silently break existing, live resources.

- Before modifying or replacing anything that could disrupt a resource already
  serving traffic (a hosted zone, an in-use DNS record, a distribution, a
  bucket policy), SCRAM should detect the situation, back out, and ask the user
  to confirm rather than overwriting.
- Destructive or potentially disruptive operations (overwriting an existing DNS
  record that points somewhere else, replacing a bucket policy that already has
  unrelated statements, deleting anything) require explicit confirmation.
- Read/describe/list operations are always safe and need no confirmation.
- Concurrent deploys are guarded by a best-effort remote lock in the log
  bucket; it expires so a crashed run does not block the site forever.
- SCRAM only removes CloudFront Functions and WAF associations it created.
  Pre-existing resources are adopted only when their identity is unambiguous.

## 2. One-shot

Apart from buying/registering a domain, a single SCRAM run must create and
configure **every** resource needed to serve the site, and must be safe to
re-run.

Resources SCRAM owns end-to-end:

- Route 53 hosted zone(s)
- ACM certificate (with DNS validation)
- S3 content bucket and log bucket
- CloudFront distribution (with Origin Access Control)
- Route 53 alias records (A/AAAA) pointing at CloudFront
- Optional immutable release prefixes, monitoring alarms, redirects, custom
  error pages, and access controls

Requirements:

- **If none exist**, SCRAM creates them all.
- **If all exist**, SCRAM completes successfully without creating duplicates
  (idempotent).
- **If some exist**, SCRAM fills in only what is missing.

Domain registration is the sole exception: it may require out-of-band time
(up to days) and human/billing involvement, so it is a separate, opt-in step.

## 3. Locked down

The S3 content bucket must not be publicly accessible.

- Public access is served **only** through CloudFront, authenticated via Origin
  Access Control (OAC).
- SCRAM must enforce an S3 Public Access Block on the content bucket (and log
  bucket) so that bucket/object ACLs and public bucket policies cannot expose
  content, regardless of account-level defaults.
- The bucket policy grants read access only to the CloudFront service principal
  for the specific distribution.
- The principle also extends to the HTTP responses served: the distribution
  attaches a response headers policy (HSTS, `X-Content-Type-Options`, frame
  options, referrer policy) so the site ships secure defaults. HSTS is
  conservative by default (short `max-age`, no `includeSubDomains`/`preload`)
  because it is sticky and hard to walk back.
- The local file scan is deny-by-default for operational and secret-bearing
  files: VCS metadata, virtualenvs, `scram.toml`, `aliases`, and dotfiles
  (other than `.well-known`) are never published unless explicitly enabled.
- Staging/preview environments use the same private-bucket-plus-OAC model.
  Basic auth and WAF allowlists are available when a preview must not be
  public, and basic-auth credentials are treated as visible to IAM users who
  can read CloudFront Functions.
