# Access-control and IDOR coverage

## Current status

SecuScan provides an **experimental, narrow candidate rule** named `IDOR-001`.
It does not prove exploitability and is not general IDOR coverage. Findings mean
that a request-controlled identifier appears to select an unscoped object that is
returned or modified without a recognized object-level authorization guard.

The rule is deliberately conservative:

- Recognizes a narrow parameterized raw-SQL `SELECT ... WHERE id = ?` followed
  by `fetchone()`, in addition to common Django ORM lookup expressions,
  `get_object_or_404`, and Flask-SQLAlchemy's `db.get_or_404()` / `db.first_or_404()` helpers and
  SQLAlchemy `.query(...).filter(...).first()` chains (including FastAPI-style
  route functions) when an explicit route/function parameter named `id` / `pk`
  or ending in `_id` / `_pk` reaches the lookup.
- Detects supported ORM lookups embedded directly in a top-level `return`
  expression, including chained serialization calls, while retaining owner/public
  scope checks.
- Tracks common route parameters ending in `_id` or `_pk`, and selected direct
  request-input expressions.
- Recognizes owner filters only when their value is explicitly tied to the current principal (`request.user`, `self.request.user`, `current_user`, or their `id` / `pk`); arbitrary owner parameters or other user objects do not count as authorization. Explicit `is_public=True` scopes remain recognized.
- Allows a simple terminating `if row is None: raise ...` not-found check without
  treating it as authorization.
- Recognizes narrow dominating denial guards: `if not permission_check(object): return/raise/abort(...)`
  and `if row["owner_id"] != current_user.id: raise ...`. The guard must occur
  after the lookup and before the detected sensitive sink. A client-controlled
  identity header is not accepted as the authenticated principal.
- Suppresses confident findings when an unrecognized/standalone authorization
  helper is present, rather than assuming that helper is ineffective.
- Skips loops, exception handling, context managers, match statements, and
  conditional structures outside the supported denial-guard shape.

Authentication decorators alone do not establish object-level authorization.
Public routes and public records must not be reported solely for lacking login
requirements.

## Known limitations

Nested functions, lambdas, and classes do not provide authorization guards or control-flow evidence for their enclosing function.

This is a function-local AST heuristic. It does not comprehensively model:

- Multi-function or interprocedural data flow.
- Custom ORM managers, repository layers, aliases, or policy engines.
- Raw SQL beyond a parameterized `SELECT ... WHERE id = ?` / `fetchone()`
  shape, and query parameter bindings other than the supported positional form.
- Flask-SQLAlchemy lookups keyed by arbitrary route values such as `username`;
  these are not assumed to be IDORs because public profile/resource routes are common.
- Positive-branch authorization patterns, complex `else`/nested branches, or
  guards whose behavior cannot be inferred statically.
- All possible read sinks, indirect mutations, or framework response APIs.
- Direct-return lookups nested in conditional/branch structures or custom
  repository abstractions; unsupported control flow is still skipped.
- Runtime identity, tenant boundaries, or whether a record is actually reachable
  by another user.

A missing finding is not evidence that an endpoint is safe. A finding is a
potential object-level authorization gap, not a confirmed vulnerability.

## Validation corpus

The controlled Flask, Django, and FastAPI fixtures cover:

| Case | Expected result |
|---|---|
| Unscoped lookup followed by object response, including a supported direct return | `IDOR-001` candidate |
| Unscoped lookup followed by object mutation | `IDOR-001` candidate |
| Lookup constrained by owner/tenant | No `IDOR-001` |
| Explicit public-record scope | No `IDOR-001` |
| Recognized permission helper or current-principal owner comparison in a dominating denial guard | No `IDOR-001` |
| Client-controlled owner identifier (for example, an untrusted request header) | `IDOR-001` candidate remains |
| Custom/standalone authorization helper | No confident finding; unresolved |
| Guard after the sensitive operation | Candidate remains |
| Branch structures outside the supported guard shape | Skipped conservatively |

The CI benchmark asserts positive findings on each framework's vulnerable fixture
and no IDOR findings on the safe and guarded fixtures. This validates only those
controlled patterns; it does not establish general detection accuracy.

## Next validation requirements

Before treating access-control coverage as production-ready:

1. Expand positive and negative fixtures for Flask, Django, and additional
   supported frameworks.
2. Validate branch dominance, aliases, object read sinks, and indirect mutation
   sinks against independently reviewed examples.
3. Benchmark more pinned public projects and manually review every IDOR candidate.
4. Measure both false positives and missed vulnerabilities; do not infer either
   rate from the small fixture corpus.
5. Keep unresolved custom authorization logic explicitly outside the confident
   detection boundary.

## Audit conclusion

`IDOR-001` is an experimental candidate detector with limited straight-line and
simple dominating-guard support. SecuScan must not be described as providing
complete IDOR or broken-access-control protection.


### Owner-scope confidence boundary

A query keyword such as `owner_id` is not sufficient by itself to establish
authorization. The value must be a recognized current-principal expression.
For example, `owner_id=attacker_supplied_owner_id` and
`owner=other_user` remain IDOR candidates; `owner_id=current_user.id`
and `owner=request.user` are treated as scoped. Aliases and custom principal
providers are not inferred and may remain unresolved.
