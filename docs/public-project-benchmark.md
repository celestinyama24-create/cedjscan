# Public project benchmark

SecuScan's public-project benchmark scans pinned source snapshots from public repositories.
It is an exploratory static-analysis baseline: a finding is not automatically a confirmed
vulnerability, and an empty report is not proof that an application is secure.

## Pinned targets

| Framework | Repository | Commit | Scanned source |
|---|---|---|---|
| Flask | [miguelgrinberg/microblog](https://github.com/miguelgrinberg/microblog) | `a975ef64864354867c88e0ed3a17ba7d17dca752` | `app/` |
| Django | [CircleCI-Public/circleci-demo-python-django](https://github.com/CircleCI-Public/circleci-demo-python-django) | `2bbf84b270e6de0888ea7f551a749b938f6194ba` | `catalog/`, `locallibrary/` |
| FastAPI | [gabryelvs/owasp-security-lab](https://github.com/gabryelvs/owasp-security-lab) | `20cbeab3e0f80bec66f11f843350bc77369a482b` | `app/` |


The pinned FastAPI OWASP Security Lab contains paired vulnerable and fixed routes for
IDOR, SQL injection, information disclosure, debug exposure, JWT verification, and SSRF.
It is intentionally insecure and is scanned as source only; SecuScan does not install,
start, or send requests to this application. Its vulnerable and secure modules provide
useful paired static-analysis examples, but each alert still requires source-level review.

The benchmark deliberately scans application source directories rather than migrations,
tests, vendored files, or dependency packages. The exact commits are pinned so subsequent
runs are reproducible and do not silently change when upstream default branches move.

## Reference scan coverage

The pinned PyGoat snapshot currently produces findings across SQL injection (`SQLI-002`),
reflected XSS (`XSS-003`), and unsafe template handling (`XSS-010`), alongside other
security categories. The reference workflow explicitly requires both XSS rules to be
present. This is a regression guard against losing a known detection on this fixture; it
is not a claim that all XSS variants are detected.

## Manually reviewed public-project findings

The pinned Flask Microblog snapshot contains a command construction in `app/cli.py`:

- The `translate init` command accepts `lang` as a Click command-line argument.
- That value is concatenated into a string passed to `os.system()`.
- Because the argument is not constrained to a safe language-code allowlist and is interpreted by a shell, this is a command-injection pattern.
- SecuScan reports it as `CMD-001`; the public benchmark now requires this known-positive detection to remain present.

This is a CLI attack surface, not evidence of a remotely exploitable web endpoint. Practical impact depends on who can invoke the command and whether an attacker can influence its arguments.

The same Flask snapshot contains a redirect check that rejects a non-empty
`urlsplit(next_page).netloc`. This blocks ordinary absolute URLs with an external host,
but it does not validate the URL scheme. SecuScan retains `REDIR-001` for this pattern
rather than treating it as a proven false positive. Scheme-specific browser behavior and
the exact impact still require focused validation.

The latest scan also reports two `IDOR-001` candidates in
`app/api/users.py`: the followers and following collection endpoints. Both require a
valid API token, but neither checks that the caller owns the target user. The model's
serialized user representation publishes links to these endpoints, which suggests that
the social graph is intentionally readable. This is not enough to prove the intended
privacy policy, so both alerts remain review candidates rather than confirmed
vulnerabilities or proven false positives. Authentication alone is not object-level
authorization.

The same source contains a direct chained lookup in `get_user` that the current
function-local detector does not report. This is a known coverage gap, not evidence of
a missed vulnerability in this particular public-profile endpoint. Chained lookup
support should be added only with paired private-resource and intentionally public
fixtures to control false positives.

A detailed source review and classification is recorded in
[the 2026-12-26 benchmark review](public-project-benchmark-review-2026-12-26.md).

## Interpretation

- A reported finding requires manual source review and, where possible, a focused reproducer.
- A false positive is recorded only after the reported code path is shown to be safe.
- A missed vulnerability can only be assessed against an independently established expected
  result; absence of findings alone does not establish coverage.
- The public-project workflow also enforces file-specific known-positive regressions in the
pinned FastAPI lab: the hard-coded secret, MD5 password digest, SQL injection, disabled JWT
signature verification, request-body SSRF, and raw-SQL IDOR in the intentionally vulnerable
note route. These are source-pattern regression guards, not a statement that the entire
application has been assessed or that every other alert is confirmed.

The benchmark workflow stores raw JSON reports and a rule-count summary as artifacts.
- The Flask Microblog `CMD-001` check is a known-positive regression guard; the other
  findings remain subject to individual review.

Run it with GitHub Actions using **Reference security scan** or **Public project benchmark**.
The workflows fail when SecuScan itself fails or a pinned expected rule is no longer detected;
they do not fail merely because findings are reported.


## FastAPI public-project review — 2026-12-26

The pinned `gabryelvs/owasp-security-lab` snapshot now produces ten findings:

| Rule | Count | Source locations | Manual interpretation |
|---|---:|---|---|
| `SEC-001` | 1 | `app/security.py:5` | Expected hard-coded JWT signing secret in the intentionally vulnerable lab. |
| `CRYPTO-001` | 1 | `app/db.py:46` | MD5 is used to create a password digest for seeded lab accounts; weak password-storage pattern in the deliberately vulnerable fixture. |
| `SQLI-001` | 1 | `app/vulns/a03_injection/vulnerable.py:23` | Expected positive: user-supplied login fields are interpolated into SQL. |
| `JWT-001` | 1 | `app/vulns/a07_auth/vulnerable.py:11` | Expected positive: JWT signature verification is explicitly disabled. |
| `SSRF-001` | 2 | `app/vulns/a10_ssrf/{vulnerable,secure}.py` | Both endpoints send the request-body URL to HTTPX. The so-called secure version's separate DNS preflight does not pin the address used by the subsequent connection; retain as a candidate pending runtime validation. |
| `IDOR-001` | 4 | `app/vulns/a01_access_control/{vulnerable,secure}.py`; `app/vulns/a02_crypto/{vulnerable,secure}.py` | Two raw-SQL note lookups and two user-profile lookups are reported. The A01 "secure" route compares ownership with caller-supplied `X-User-Id`, which does not establish authenticated identity. A02 user-profile access may be intentionally public; intended policy is undocumented, so these remain candidates rather than confirmed vulnerabilities or false positives. |

### Missed patterns found during source review

- **IDOR / BOLA:** `app/vulns/a01_access_control/vulnerable.py` selects a note by the route's `note_id` and returns the row without comparing its `owner_id` to the caller. The paired route compares `owner_id` with `x_user_id`, but that value comes directly from the caller-controlled `X-User-Id` header; without trusted authentication middleware, a caller can choose another user's ID. Therefore the paired route does not establish a trusted identity boundary either. The initial scanner missed both raw SQLite `execute(...).fetchone()` flows. This is a confirmed coverage gap, not a false-positive classification.
- **SSRF:** `app/vulns/a10_ssrf/vulnerable.py` passes `req.url` from a Pydantic request-body model to `httpx.get()`. The initial scan missed it because the scanner did not mark Pydantic model parameters on FastAPI route handlers as untrusted input. PR #179 added this source tracking; the next scan now reports candidates in both SSRF route variants.
- **Sensitive response fields:** `app/vulns/a02_crypto/vulnerable.py` returns `dict(row)` after `SELECT *`, exposing plaintext, MD5, and bcrypt password fields. The current rule set has no dedicated response-field exposure rule for this pattern; it remains a documented coverage gap.


The two A01 candidates validate the raw-SQL row lookup extension. The A02 candidates
also demonstrate an important policy boundary: a route parameter named `user_id`
and a returned row are not enough to establish that a profile is private. The lab
does not document whether user profiles are intended to be publicly readable, so
the scanner's candidates must remain unresolved until that policy is clarified.
The vulnerable A02 route additionally serializes password fields from `SELECT *`;
this is a sensitive-response exposure pattern for which SecuScan currently has no
dedicated rule. The existing MD5 alert is not a substitute for that response check.

The secure SSRF counterpart validates a hostname with `socket.gethostbyname()` and then makes a separate request with `httpx.get()`. Because validation and connection resolution are separate, DNS rebinding remains a concern; the static scanner's candidate alert should not be suppressed solely because a preflight DNS check exists. Runtime validation is still required.

These observations come from source review of the pinned public snapshot. They are not claims that every reported alert is exploitable in a deployed service.
