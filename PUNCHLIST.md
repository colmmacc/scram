# SCRAM punch list

Known remaining work and deliberate limitations. The three core principles
(safe / one-shot / locked-down) are implemented and covered by the test suite.

## Recently added

- Read-only `status`, `diff`, and release `history` commands.
- Immutable release deployments (`releases = true`) with retention and
  `--rollback`, plus deployment manifests in the log bucket and `.scram/`.
- Per-path cache rules and CloudFront compression.
- `_redirects`, custom error pages, maintenance mode, and a CloudFront Function
  router for redirects/auth/maintenance.
- Basic auth and WAF IP allowlists for staging/private sites.
- CloudWatch alarms (`monitoring = true`) and `--stats` log summaries.
- Ephemeral `--preview` / `--preview-destroy` environments.
- `--init-ci` GitHub Actions + IAM/OIDC policy generation.
- Best-effort remote deploy locking.
- Route 53 registrar nameserver updates when the domain is in the same account.

## Deliberate limitations

- **`failure()` is usually non-fatal.** Setup aborts on missing certificates or
  distributions, insecure buckets, sync failures, invalid config, and failed
  verification. Other `failure()` calls (for example "not found, creating it")
  are progress signals and do not fail the run. `--json`/`--quiet` are
  presentation-only; branch on the exit code in automation.

- **Drift reconciliation is partial.** Price class, compression, custom error
  responses, security-header policy, and router/WAF associations are
  reconciled. TTLs, origin settings, and the ACM/OAC configuration are still
  create-time only.

- **Basic auth is not a secrets store.** The generated CloudFront Function
  contains the Basic token, so anyone with `cloudfront:GetFunction` can read
  it. Use dedicated credentials and restrict that permission. Signed
  URLs/cookies are not implemented.

- **WAF removal is conservative.** An allowlist is managed only while
  `ip_allowlist` is non-empty. Removing the last CIDR does not disassociate a
  web ACL automatically; remove it deliberately after checking it is not
  shared.

- **Releases are not instantaneous.** Switching the CloudFront origin path is
  subject to normal CloudFront propagation. Rollback switches back to an
  existing prefix and invalidates `/*`, but is still bounded by propagation.

- **Preview environments are unadvertised, not private.** They use a private
  bucket and OAC, but the default `*.cloudfront.net` URL is publicly reachable.
  Add `basic_auth` or `ip_allowlist` if the preview must be restricted.

- **CI generation is GitHub-only for now.** The generated IAM policy is
  service-scoped where AWS supports it, but CloudFront/ACM/Route 53 still
  require broad resource permissions for a one-shot setup. Review before
  attaching.

- **Teardown scope.** `--destroy` removes the distribution, buckets, alias
  records, and (if unused) the certificate. The hosted zone is only deleted with
  `--destroy-zone`. OACs, response-headers policies, WAF objects, and the
  remote lock/manifest objects are not all explicitly deleted.

## Follow-ups not yet done

- **Distribution adoption checks.** Reusing an existing distribution does not
  yet verify that its origin bucket matches the bucket SCRAM is managing.

- **Signed URLs/cookies and Cognito-backed auth** are not implemented.

## Notes

- moto does not implement CloudFront response-headers policies or CloudFront
  Functions completely, so those are tested via config builders, generated
  JavaScript, and API spies rather than a full round-trip.
- The repo root is itself a Python virtualenv; `.gitignore` ignores the venv
  machinery and `.scram/` state while keeping project source trackable. Run
  tests with `./bin/python -m pytest`.
- The regression suite includes CLI-level tests for domain/certificate/bucket
  wiring, dry-run behavior, and mode dispatch so cross-function bugs don't
  reappear.