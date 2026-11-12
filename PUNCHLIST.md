# SCRAM punch list

Known remaining work and deliberate limitations, as of the latest changes.
Everything here is either a conscious trade-off or a smaller follow-up; the
three core principles (safe / one-shot / locked-down) are implemented and
covered by the test suite.

## Deliberate limitations

- **`failure()` is non-fatal.** Only explicit exit points (missing cert, missing
  distribution, failed verification) set a non-zero exit code. Many `failure()`
  calls are benign ("not found, creating it"), so they intentionally do not fail
  the run. Making mid-run failures fatal would require separating "warning" from
  "error" throughout. `--json`/`--quiet` are presentation-only; branch on the
  exit code in automation.

- **Drift reconciliation is partial.** `cloudfront_reconcile()` reconciles the
  CloudFront price class on a reused distribution. It does not yet reconcile SPA
  custom error responses, the response-headers policy association, TTLs, or the
  ACM/OAC configuration — those are applied at create time only.

- **Teardown scope.** `--destroy` removes the distribution, buckets, alias
  records, and (if unused) the certificate. The hosted zone is only deleted with
  `--destroy-zone`. The OAC and response-headers policy are not explicitly
  deleted (they are account-level, reusable, and harmless to leave).

## Follow-ups not yet done

- **CI wiring.** Verification sets a non-zero exit code and `--json` exists, but
  there is no CI config in the repo that uses them.

- **Uncommitted work.** All changes across these sessions are uncommitted
  working-tree changes; committing is left to the maintainer.

## Notes

- moto does not implement CloudFront response-headers policies, so those are
  tested via the config builder and a config-spy rather than a round-trip.
- The repo root is itself a Python virtualenv; `.gitignore` ignores the venv
  machinery while keeping project source trackable. Run tests with `./bin/python
  -m pytest`.
