# SCRAM Principles (always apply)

When working on `scram.py` or its tests, uphold these three principles. See
`DESIGN.md` for the full statement.

1. **Safe** — Never silently overwrite or break a live resource. If a change
   could disrupt something already serving traffic (hosted zone, in-use DNS
   record, distribution, existing bucket policy), detect it, back out, and ask
   the user to confirm. Read/describe/list are always fine.

2. **One-shot** — Except for domain registration, one run must create and
   configure everything needed (hosted zone, ACM cert, S3 content + log
   buckets, CloudFront distribution with OAC, Route 53 alias records) and must
   be idempotent: work whether none, some, or all resources already exist.

3. **Locked down** — The S3 content bucket must not be publicly accessible.
   Enforce an S3 Public Access Block, serve only via CloudFront + OAC, and
   grant the bucket policy only to the distribution's CloudFront service
   principal.
