# PayLab security assessment

**Target:** PayLab card API (`vulnerable` tag), a lab application with fake data, run on localhost.  
**Method:** manual source code review, then each finding reproduced against the running service.  
**Scoring:** CVSS 3.1 base score.

## Summary

| ID | Finding | Severity | CVSS | Fix commit |
|---|---|---|---|---|
| PL-01 | Unsigned JWTs are accepted | Critical | 9.8 | `a15328b` |
| PL-02 | Cardholder can call the admin route | High | 8.1 | `1a4d45d` |
| PL-03 | Any user can read any card (BOLA) | Medium | 6.5 | `99b290c` |
| PL-04 | Cardholder can raise their own limit (mass assignment) | Medium | 6.5 | `1a456cc` |
| PL-05 | SQL injection in transaction search | Medium | 6.5 | `da63005` |
| PL-06 | Full card number and CVV in responses | Medium | 4.3 | `294c2a0` |

**Fix first:** PL-01, because it needs no account and defeats every other control. Then PL-02 and PL-03.

## PL-01: Unsigned JWTs are accepted

**Critical (9.8)** · `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
API2:2023 Broken Authentication · CWE-347

**Cause.** The server reads the signing algorithm from the token itself and skips the signature check when it says `none`. The signing key is also short and hard-coded.

**Reproduce.** Send `GET /api/cards/102` with a token whose header is `{"alg":"none"}`, whose payload claims `"sub":"2","role":"ADMIN"` and whose signature is empty. The vulnerable build returns 200.

**Impact.** Anyone, without an account, can act as any user, including an administrator.

**Fix** (`git show a15328b`). Verify with PyJWT, pin `HS256`, require `exp` and `sub`, and load a strong secret from the environment (random per run if unset).

## PL-02: Cardholder can call the admin route

**High (8.1)** · `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`  
API5:2023 Broken Function Level Authorization · CWE-862

**Cause.** `/api/admin/cards/{id}/controls` checks that the caller is logged in but not that they are an admin.

**Reproduce.** Log in as `alice` and `PUT /api/admin/cards/102/controls` with `{"dailyLimit":1,"status":"BLOCKED"}`.

**Impact.** Any customer can block or re-limit any card.

**Fix** (`git show 1a4d45d`). A `require_admin` dependency returns 403. The body is validated (limit 0 to 10,000; status from a fixed list).

## PL-03: Any user can read any card (BOLA)

**Medium (6.5)** · `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`  
API1:2023 Broken Object Level Authorization · CWE-639

**Cause.** The card is looked up by ID alone.

**Reproduce.** Log in as `alice` and request `GET /api/cards/102`, which belongs to Bob.

**Impact.** Card IDs are sequential, so a user can walk through other customers' cards. With PL-06 this exposes full card data, so the pair is worse than either score suggests.

**Fix** (`git show 99b290c`). Add the owner to the query. Another user's card returns 404, the same as a missing one.

## PL-04: Cardholder can raise their own limit (mass assignment)

**Medium (6.5)** · `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`  
API3:2023 Broken Object Property Level Authorization · CWE-915

**Cause.** The update route accepts `dailyLimit` and `status` as well as `nickname`.

**Reproduce.** Log in as `alice` and `PATCH /api/cards/101` with `{"dailyLimit":999999}`.

**Impact.** A customer can remove their own spending control or unblock a blocked card.

**Fix** (`git show 1a456cc`). A strict request model allows `nickname` only and rejects unknown fields with 422.

## PL-05: SQL injection in transaction search

**Medium (6.5)** · `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`  
OWASP Top 10 2021 A03: Injection · CWE-89

**Cause.** The search term is formatted into the SQL string.

**Reproduce.** Log in as `alice` and search for `%' OR '1%'='1`. The result includes Bob's transactions.

**Impact.** The owner filter can be bypassed to read other customers' data.

**Fix** (`git show da63005`). Use bound parameters for both the owner ID and the search term.

## PL-06: Full card number and CVV in responses

**Medium (4.3)** · `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`  
API3:2023 Broken Object Property Level Authorization · CWE-200

**Cause.** The card response returns the stored row, including the full number and CVV.

**Reproduce.** Log in as `alice` and request `GET /api/cards/101`.

**Impact.** Card data ends up in browsers, logs and proxies. PCI DSS does not allow the CVV to be stored after authorization.

**Fix** (`git show 294c2a0`). Return the last four digits only and remove the CVV from the database.

## Not covered

- No rate limiting on login.
- No token revocation; tokens live for one hour.
- No TLS, security logging or audit trail.
- The database is a single in-memory SQLite connection, which is not suitable for production.
- Infrastructure and cloud configuration were out of scope.
