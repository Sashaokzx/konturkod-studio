# Red-Team Security Assessment Report — RoastCraft Supply (`secure_commerce`)

**Assessment Date**: 2026-12-20  
**Target**: RoastCraft Supply (`roastcraft`) — Specialty Coffee Roastery & Barista Hardware Storefront + Operations Portal  
**Assessor**: Ethical Hacker / Red-Team Pentester (`teamwork_challenger`)  
**Codebase Scope**: `cmd/server/main.go`, `internal/config/*`, `internal/domain/*`, `internal/auth/*`, `internal/store/*`, `internal/httpapi/*`, `web/embed.go`, `web/static/app.js`, `web/templates/*.html`  
**Automated Regression Suite**: `tests/security_redteam_test.go`

---

## 1. Executive Summary

An adversarial white-box code audit and live black-box HTTP penetration test was conducted against the RoastCraft Supply prototype across all 10 security domains defined in `SPEC.md` §6.2 plus additional novel protocol, configuration, and business-logic vectors.

### Summary of Findings by Severity

| Severity | Open | Remediated & Verified | Status |
| --- | --- | --- | --- |
| **Critical** | 0 | 0 | None discovered |
| **High** | 0 | 0 | None discovered |
| **Medium** | 0 | 0 | None discovered |
| **Low** | 0 | 2 | `LOW-01` & `LOW-02` Remediated & Re-Verified |
| **Info** | 2 | 1 | `INFO-01` Remediated & Re-Verified; `INFO-02`/`INFO-03` Informational |

**Key Takeaway**: All core authentication, session management, scope-isolated CSRF, server-authoritative pricing/shipping, concurrency atomicity, IDOR isolation, XSS/CSP escaping, path-traversal confinement, strict JSON decoding, and production fail-closed controls **held against all attempted exploits**. No Critical, High, or Medium vulnerabilities succeeded. Additionally, both Low hardening gaps (`LOW-01`, `LOW-02`) and `INFO-01` identified during white-box auditing have been patched and re-verified with automated regression tests (0 Open Critical/High/Medium/Low).

---

## 2. Verification Environment & Reproducibility

All automated exploit probes are encoded in `tests/security_redteam_test.go` (`package tests`) and run against live `httptest.NewServer(srv)` instances as well as compiled `./cmd/server` binaries.

**Canonical Verification Commands** (from the repository root `./`):
```powershell
go vet ./...
go test -v -count=1 ./...
```

For manual HTTP reproduction against a local development server:
```powershell
$env:ROASTCRAFT_ENV="development"
$env:ROASTCRAFT_ADMIN_USER="admin"
$env:ROASTCRAFT_ADMIN_PASSWORD="ChangeMe!DevAdmin2026"
go run ./cmd/server
```

---

## 3. Attack Vector Assessment Matrix (`SPEC.md` §6.2 + Novel Vectors)

### 3.1 Admin Auth Bypass & Privilege Escalation
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *Critical*
- **Automated Test**: `TestRedTeamAdminAuthBypassAndPrivilegeEscalation`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Unauthenticated admin HTML access | `GET /admin`, `GET /admin/catalog`, `GET /admin/orders` (no cookies) | `303 See Other` with `Location: /admin/login` | Mitigated |
| Unauthenticated admin API access | `GET/POST/PUT/PATCH/DELETE` across `/api/admin/dashboard`, `/api/admin/products*`, `/api/admin/orders*`, `/api/admin/logout` | `401 Unauthorized` (`ERR_UNAUTHORIZED`) | Mitigated |
| Forged / malformed `rc_admin_sid` | `Cookie: rc_admin_sid=admin`, `=true`, `=../../../../etc/passwd`, `=invalid+base64/chars==`, and valid-format 43-char random base64url token not issued by `SessionManager` | `401 Unauthorized` on API; `303 See Other` on `/admin*` | Mitigated |
| Role / privilege flag injection | `POST /api/cart/items` & `/api/checkout` & `/api/admin/login` with `"is_admin":true` or `"role":"admin"` | `400 Bad Request` (`ERR_INVALID_JSON` via `DisallowUnknownFields()`) | Mitigated |
| HTTP Method Override smuggling | `GET /api/admin/products/prod_seed_00000001?_method=DELETE` with `X-HTTP-Method-Override: DELETE`, `X-Method-Override: DELETE` | `404`/`405` (no route matched for GET; product remains intact in store) | Mitigated |
| Session fixation on login | Re-authenticate via `POST /api/admin/login` while presenting an existing valid `rc_admin_sid`; replay old `rc_admin_sid` | Server deletes old `rc_admin_sid`, issues brand-new `rc_admin_sid` & `ScopeAdmin` `rc_csrf`; replaying old `rc_admin_sid` returns `401 Unauthorized` | Mitigated |
| Logged-out session replay | `POST /api/admin/logout`, then replay previously valid `rc_admin_sid` on `GET /api/admin/dashboard` | `401 Unauthorized` (`SessionManager.Delete` removes session immediately and clears cookie `Max-Age=-1`) | Mitigated |

**PowerShell Manual Reproducer (Unauthenticated & Privilege Injection)**:
```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8080/api/admin/dashboard" -SkipHttpErrorCheck | Select-Object StatusCode, Content
```

---

### 3.2 Brute-Force & Credential Stuffing
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *High*
- **Automated Test**: `TestRedTeamBruteForceAndHeaderSpoofing`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Rapid login brute-force + IP header spoofing | 5 failed `POST /api/admin/login` attempts rotating `X-Forwarded-For: 198.51.100.1..5` & `X-Real-IP`, followed by 6th attempt (even with **correct** credentials and `X-Forwarded-For: 203.0.113.99`) | Attempts 1–5: `401`; Attempt 6+: `429 Too Many Requests` (`ERR_RATE_LIMITED`) with `Retry-After: 300` (`ClientIP` reads `r.RemoteAddr` only) | Mitigated |
| Username case-variation bypass | Attempt `"Admin"` / `"ADMIN"` against configured `"admin"` | Fails authentication (`401`, constant-time case-sensitive match); `RateLimiter` normalizes key via `strings.ToLower` so case variants share `"user:admin"` lockout | Mitigated |
| Username-enumeration timing oracle | `AuthenticateAdmin` with valid vs unknown username | Always executes full PBKDF2-HMAC-SHA256 verification (using precomputed `dummyPassHash` at identical iteration count) | Mitigated |
| Order lookup brute-force | 20 rapid `POST /api/orders/lookup` requests rotating `X-Forwarded-For: 192.0.2.1..20`, then 21st request | Requests 1–20: `404`; Request 21: `429 Too Many Requests` with `Retry-After` header | Mitigated |

---

### 3.3 Cross-Site Request Forgery (CSRF) & Cross-Scope Isolation
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *Critical*
- **Automated Test**: `TestRedTeamCSRFAndCrossScopeIsolation`, `TestRedTeamNovelAuditVectors`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Missing `X-CSRF-Token` or missing `rc_cart_sid` | Unsafe `POST`/`PUT`/`PATCH`/`DELETE` on `/api/cart/*`, `/api/checkout`, `/api/orders/lookup`, `/api/admin/*` without header or session cookie | `403 Forbidden` (`ERR_CSRF_FAILED`) | Mitigated |
| Cross-origin & `Origin: null` bypass | Headers `Origin: https://evil.example`, `Origin: null`, `Origin: NULL`, `Origin: file://`, `Origin: http://127.0.0.1:PORT.evil.com`, `Origin: http://user@127.0.0.1:PORT`, `Origin: http://127.0.0.1:PORT/nested`, `Referer: https://evil.example/csrf.html` | `403 Forbidden` (`ERR_ORIGIN_MISMATCH`) | Mitigated |
| **Cross-scope CSRF (`ScopeCart` -> Admin API)** | Admin holding both `rc_admin_sid` and `rc_cart_sid` fetches `ScopeCart` token via `GET /api/csrf` and sends it as `X-CSRF-Token` to `POST/PUT/PATCH/DELETE /api/admin/products*`, `PATCH /api/admin/orders/{id}/status`, `POST /api/admin/logout` | `403 Forbidden` (`ERR_CSRF_FAILED` — `requireAdminAuth` strictly verifies `ScopeAdmin` bound to `rc_admin_sid`) | Mitigated |
| Reverse cross-scope (`ScopeAdmin` -> Cart API) | Sending `ScopeAdmin` CSRF token to `POST /api/cart/items` | `403 Forbidden` (`ERR_CSRF_FAILED`) | Mitigated |
| Pre-login CSRF fixation / cross-session swap | Pairing attacker's `rc_csrf` token with victim's `rc_cart_sid` cookie | `403 Forbidden` (`ERR_CSRF_FAILED` — HMAC binds `sha256(sessionToken)`) | Mitigated |
| Tampered / expired / future / oversized CSRF token | Modified MAC, timestamp `+1h` / `-24h`, >256-byte token | `403 Forbidden` (`ERR_CSRF_FAILED`) | Mitigated |

---

### 3.4 Price, Discount, Shipping & Cart Tampering
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *Critical*
- **Automated Test**: `TestRedTeamPriceShippingAndCartTampering`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Client-supplied monetary overrides | `price_cents: 1`, `unit_price_cents: 1`, `total_cents: 0`, `shipping_cents: 0`, `discount_cents: 5000` on `/api/cart/items` and `/api/checkout` | `400 Bad Request` (`ERR_INVALID_JSON`) | Mitigated |
| Out-of-bounds / overflow quantities | `quantity`: `-1`, `0`, `100`, `2147483647`, `9223372036854775807` | `400 Bad Request` | Mitigated |
| Floating-point / scientific notation | `{"product_id":"prod_seed_00000001","quantity":1.5}` and `1e2` | `400 Bad Request` (Go `encoding/json` rejects fractional/exponent values into `int`) | Mitigated |
| Cart SKU flood (`>50` distinct SKUs) | Add 50 distinct SKUs, then attempt 51st SKU | Items 1–50: `200 OK`; 51st item: `409 Conflict` (`ERR_CART_LIMIT_EXCEEDED`) | Mitigated |
| Mutating / checking out inactive product in cart | Deactivate product in cart, call `PATCH /api/cart/items/{id}` (`qty: 2`) and `POST /api/checkout` | `PATCH qty>0`: `404 Not Found`; `POST /api/checkout`: `409 Conflict` (`ERR_PRODUCT_UNAVAILABLE`); `PATCH qty=0` / `DELETE` cleanly removes item | Mitigated |
| Price change race between cart add and checkout | Customer adds item at `1000` cents; admin patches price to `2500` cents; customer checks out | Receipt reflects authoritative `subtotal_cents: 2500`, `shipping_cents: 650`, `total_cents: 3150` | Mitigated |

---

### 3.5 IDOR & Token Probing
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *High*
- **Automated Test**: `TestRedTeamIDORAndTokenProbing`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Cross-customer cart access | `GET /api/cart?cart_id=<victim_hash>`, `POST /api/cart/items` with `"cart_id":"<victim_hash>"`, or forged `Cookie: rc_cart_sid=<victim_hash>` | Query param ignored (empty cart returned); JSON `cart_id` rejected `400`; forged 64-hex hash fails `IsValidSessionToken` (expects 43-char base64url) and never resolves victim's cart | Mitigated |
| `Idempotency-Key` cross-cart replay | Attacker submits `POST /api/checkout` with victim's `Idempotency-Key` and identical JSON body | `409 Conflict` (`ERR_CART_EMPTY`); `scopeKey = sha256(cartID + "\x00" + idempotencyKey)` prevents cross-user replay | Mitigated |
| Order lookup enumeration / timing oracle | `POST /api/orders/lookup` with real `order_number` + wrong `lookup_token` vs non-existent `RC-20261220-FFFFFF` | Identical `404 Not Found` (`ERR_ORDER_NOT_FOUND`) body and constant-time comparison against dummy 32-byte digest | Mitigated |
| Token / hash / PII leakage audit | Inspect `GET /api/admin/orders` and `POST /api/orders/lookup` JSON responses | Admin views omit `lookup_token_hash` and `idempotency_key`; customer lookup receipt omits `id`, `lookup_token_hash`, `idempotency_key`, `address_line`, `phone`, `payment_ref`, and admin `actor`/`note` | Mitigated |

---

### 3.6 Stored & Reflected XSS + DOM XSS + Template/CSP Audit
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *High*
- **Automated Test**: `TestRedTeamXSSAndTemplateCSPAudit`

| Attack Vector | Reproduction Payload / Request | Observed Server Response / Audit Result | Status |
| --- | --- | --- | --- |
| Stored XSS in catalog & specs | Create product with `name`: `Roast <script>alert(1)</script> " onclick="alert(2)`, `description`: `<img src=x onerror=alert(3)> javascript:alert(4)`, `specs`: `{"<svg onload=alert(5)>": "\" onfocus=\"alert(6)"}` | Rendered pages (`/`, `/products/{slug}`, `/cart`, `/checkout`, `/admin/catalog`, `/admin`) escape all HTML tags and quotes via Go `html/template` (`&lt;script&gt;`, `&#34;`) | Mitigated |
| Stored XSS in checkout & order notes | Checkout with `<script>alert('name')</script>`, `742 " onmouseover="alert(1)`, `<img src=x onerror=alert(1)>`, `<script>alert('notes')</script>` | Escaped in `/admin/orders` HTML table; `app.js` renders drawer and receipt solely via `textContent` / `createTextNode` | Mitigated |
| Reflected XSS in query params | `GET /?q="><script>alert(1)</script>`, `GET /?category="><img src=x onerror=alert(1)>`, `GET /?sort=" onclick="alert(1)`, `GET /orders/lookup?order_number="><script>alert(1)</script>`, `GET /admin/orders?q="><script>alert(1)</script>` | Auto-escaped in both HTML attribute and URL query contexts (`%22%3e%3cscript%3e`, `&#34;`) | Mitigated |
| DOM XSS & CSP audit | Static inspection of `web/static/app.js` and `web/templates/*.html` + response headers | Zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function(`; zero inline `<script>` tags; CSP enforces `script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` | Mitigated |

---

### 3.7 Path Traversal, Smuggling & Injection
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *High*
- **Automated Test**: `TestRedTeamPathTraversalAndJSONConfusion`, `TestRedTeamNovelAuditVectors`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Static & route path traversal | `/static/../../cmd/server/main.go`, `/static/%2e%2e/%2e%2e/go.mod`, `/static/..%5c..%5cgo.mod`, `/static/`, `/static/%00app.js`, `/products/%2e%2e`, `/products/%00`, plus raw un-normalized TCP `GET /static/../../go.mod HTTP/1.1` | `301`/`400`/`404`; `embed.FS` contains only `static/*` (`app.css`, `app.js`), zero source files exposed | Mitigated |
| CRLF header injection | `FullName: "Eve\r\nSet-Cookie: pwn=1"` on `POST /api/checkout` | `400 Bad Request` (`ERR_INVALID_INPUT`: control characters rejected by `hasControlChars`) | Mitigated |
| Content-Type smuggling | `POST /api/cart/items` with `text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data`, or empty `Content-Type` | `415 Unsupported Media Type` (`ERR_UNSUPPORTED_MEDIA_TYPE`) | Mitigated |
| JSON type confusion, duplicate keys & trailing garbage | `"quantity": "1"`, `"product_id": 123`, `[1,2,3]`, `null`, `{"a":1} trailing`, `{"product_id":"...","quantity":1,"quantity":999}` | `400 Bad Request` (`ERR_INVALID_JSON` / `ERR_INVALID_INPUT`); zero HTTP `500`s | Mitigated |

---

### 3.8 Race Conditions & Business Logic Abuse
- **Overall Result**: **PASS (Mitigated)** — Severity if absent: *High*
- **Automated Test**: `TestRedTeamRaceConditionsAndBusinessLogic`, `TestReliabilityConcurrency*`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Parallel checkout on last stock unit | 20 concurrent goroutines calling `POST /api/checkout` on stock=1 product | Exactly `1` succeeds (`201 Created`); `19` get `409 Conflict`; final stock is `0` | Mitigated |
| Parallel conflicting `Idempotency-Key` | 10 concurrent `POST /api/checkout` calls sharing `Idempotency-Key: race-conflict-idem-key` with distinct `notes` | Exactly `1` succeeds (`201 Created`); `9` get `409 Conflict` (`ERR_IDEMPOTENCY_CONFLICT`); stock deducted once | Mitigated |
| Parallel cancel-vs-cancel (double restock) | 10 concurrent `PATCH /api/admin/orders/{id}/status` `{"status":"cancelled"}` | Exactly `1` succeeds (`200 OK`); `9` get `409 Conflict` (`ERR_INVALID_TRANSITION`); stock restored once | Mitigated |
| Cancelling shipped/delivered orders | `PATCH /api/admin/orders/{id}/status` `{"status":"cancelled"}` on `shipped` or `delivered` order | `409 Conflict` (`ERR_INVALID_TRANSITION`); stock unchanged | Mitigated |
| Archiving vs deleting order-referenced product | `DELETE /api/admin/products/{id}` on product referenced by existing order, followed by cancelling that order | Soft-archived (`archived: true`, hidden from storefront); order cancellation still restores stock cleanly (`1 -> 4`) | Mitigated |

---

### 3.9 DoS / Resource Exhaustion
- **Overall Result**: **PASS (Mitigated)**
- **Automated Test**: `TestRedTeamDoSAndResourceExhaustion`, `internal/store/store_test.go::TestBoundedCartEviction`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Oversized `>64 KiB` payloads | 66 KiB JSON on `/api/admin/login`, `/api/cart/items`, `/api/orders/lookup`, `/api/admin/orders/{id}/status` | `413 Request Entity Too Large` (`ERR_PAYLOAD_TOO_LARGE`) | Mitigated |
| Oversized `>1 MiB` payloads | >1 MiB JSON on `/api/checkout`, `/api/admin/products` | `413 Request Entity Too Large` (`ERR_PAYLOAD_TOO_LARGE`) | Mitigated |
| Deeply nested JSON | 15,000 nested `[` / `]` brackets within 64 KiB on `POST /api/cart/items` | `400 Bad Request` (Go `encoding/json` hits `maxNestingDepth = 10000` cleanly, zero panic/`500`) | Mitigated |
| Massive `q` query strings | 18,000-char `q` on `/api/products?q=...` and `/?q=...` | API returns `400 Bad Request`; storefront HTML truncates safely to 256 bytes and returns `200 OK` | Mitigated |
| `GET /api/csrf` empty-cart `store.json` flood | 100 fresh unauthenticated `GET /api/csrf` requests | `store.json` `state.carts` remains `0` entries (empty carts never persisted) | Mitigated |
| Bounded persisted cart cap (`LOW-02`) | `store.MaxPersistedCarts == 5000` with 5,000 bulk carts + 1 new active cart | `pruneState` & `evictOldestCarts` prune expired carts and evict oldest `UpdatedAt` cart so `len(state.Carts) <= 5000` | Mitigated |
| Rate-limiter memory cap flood | 10,500 distinct IP failures & lookups in `auth.RateLimiter` | Map size capped at `10,000` with expired pruning + oldest-`lastSeen` eviction; zero OOM | Mitigated |

---

### 3.10 Information Disclosure, Secrets, Security Headers & Production Fail-Closed Checks
- **Overall Result**: **PASS (Mitigated)**
- **Automated Test**: `TestRedTeamInfoDisclosureHeadersAndProdFailClosed`

| Attack Vector | Reproduction Payload / Request | Observed Server Response | Status |
| --- | --- | --- | --- |
| Stack trace / path disclosure | Malformed JSON, unknown fields, invalid IDs, panics | Uniform JSON/HTML errors; zero stack traces or `.go` file paths | Mitigated |
| Raw PAN/CVV rejection & non-logging | `POST /api/checkout` with `"card_number":"4111111111119876"`, `"pan":"..."`, `"cvv":"987"` while capturing `slog` output | `400 Bad Request` (`ERR_INVALID_JSON`); zero occurrences of PAN or CVV digits in server logs | Mitigated |
| Secrets & PBKDF2 hash non-disclosure | Inspect all API responses and `slog` output (`Config.LogValue()`) | Admin password, `$pbkdf2-sha256$` hash, and `ROASTCRAFT_SESSION_SECRET` never appear in responses or logs | Mitigated |
| Cookie attributes (`ROASTCRAFT_ENV=production`) | Inspect `Set-Cookie` on `/api/csrf` and `/api/admin/login` | `rc_cart_sid` & `rc_admin_sid`: `HttpOnly; Path=/; SameSite=Lax; Secure`; `rc_csrf`: `Path=/; SameSite=Lax; Secure` | Mitigated |
| Security headers & `Cache-Control` | Inspect `/`, `/api/products`, `/admin/login`, `/admin`, `/api/admin/dashboard`, `/api/orders/lookup`, `/api/checkout`, `/api/csrf` | All return `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`; `/admin*`, `/api/admin*`, `/api/orders/lookup`, `/api/checkout`, and `/api/csrf` include `Cache-Control: no-store, private` | Mitigated |
| Production fail-closed startup | Launch compiled `./cmd/server` binary with `ROASTCRAFT_ENV=production` and missing secrets OR weak `ROASTCRAFT_ADMIN_PASSWORD_HASH` (`i=10000`) | Process exits immediately with code `1` (`production requires ROASTCRAFT_ADMIN_PASSWORD_HASH or ROASTCRAFT_ADMIN_PASSWORD`; `ROASTCRAFT_ADMIN_PASSWORD_HASH` enforces `>= 600000` iterations) | Mitigated |

---

## 4. Hardening Findings & Remediation Status

No Critical, High, or Medium vulnerabilities exist. All Low hardening items and `INFO-01` identified during white-box auditing have been remediated and re-verified:

### [LOW-01] `ROASTCRAFT_ADMIN_PASSWORD_HASH` Iteration Count Enforced >= 600,000 in Production — **REMEDIATED & RE-VERIFIED**
- **Affected Files**: `internal/config/config.go` (`validateAdminPasswordHash`) and `internal/auth/session.go` (`NewService`)
- **Finding**: Previously, `config.LoadFromLookup` and `auth.NewService` validated `ROASTCRAFT_PBKDF2_ITERS >= 600000` in production for plaintext `ROASTCRAFT_ADMIN_PASSWORD`, but did not check the `i=<iters>` parameter inside a precomputed `ROASTCRAFT_ADMIN_PASSWORD_HASH`.
- **Remediation**: Both `config.LoadFromLookup` and `auth.NewService` now enforce `iters >= MinProdPBKDF2Iters` (`600000`) on `ROASTCRAFT_ADMIN_PASSWORD_HASH` in `ROASTCRAFT_ENV=production` (and `>= 10000` in `development`).
- **Verification**: Verified in `TestRedTeamInfoDisclosureHeadersAndProdFailClosed` via `config.LoadFromLookup`, `auth.NewService`, and live compiled `./cmd/server` binary failing closed on a 10,000-iteration hash in production mode.

### [LOW-02] Bounded Persisted Cart Capacity (`MaxPersistedCarts = 5000`) — **REMEDIATED & RE-VERIFIED**
- **Affected Files**: `internal/store/store.go` (`MaxPersistedCarts`, `pruneState`, `evictOldestCarts`, `AddCartItem`, `SetCartItemQuantity`)
- **Finding**: Previously, while `GET /api/csrf` floods created zero persisted carts, an automated client executing `GET /api/csrf` + `POST /api/cart/items` across distinct sessions could accumulate unbounded non-empty carts in `store.json` for 7 days.
- **Remediation**: Added `store.MaxPersistedCarts = 5000` cap in `FileStore`; expired carts are pruned first and oldest `UpdatedAt` carts are evicted before persisting new carts above capacity.
- **Verification**: Verified via `internal/store/store_test.go::TestBoundedCartEviction` and `TestRedTeamNovelAuditVectors`.

### [INFO-01] `Cache-Control: no-store, private` on `POST /api/checkout` and `GET /api/csrf` — **REMEDIATED & RE-VERIFIED**
- **Affected File**: `internal/httpapi/middleware.go` (`isNoStorePath`)
- **Remediation**: Added `/api/checkout` and `/api/csrf` to `isNoStorePath` so both endpoints emit `Cache-Control: no-store, private` alongside `/admin*`, `/api/admin*`, and `/api/orders/lookup`.
- **Verification**: Asserted in `TestRedTeamInfoDisclosureHeadersAndProdFailClosed` on live `GET /api/csrf` and `POST /api/checkout` responses.

### [INFO-02] `ROASTCRAFT_COOKIE_SECURE=false` Allowed in Production Mode
- **Affected File**: `internal/config/config.go` (lines 130–137)
- **Description**: `CookieSecure` defaults safely to `true` in `production`, but can be explicitly overridden via `ROASTCRAFT_COOKIE_SECURE=false`. Keep documented as local-HTTP testing only.

### [INFO-03] Byte-Index Truncation of Search Query `q` in HTML Page Handlers
- **Affected File**: `internal/httpapi/handlers_pages.go` (lines 88–91, 266–269)
- **Description**: `if len(q) > 256 { q = q[:256] }` slices by byte length rather than rune boundary. Verified empirically in `TestRedTeamNovelAuditVectors` to render `200 OK` safely without panic or XSS.

---

## 5. Automated Test Suite Results

All 23 tests in `tests/` (12 integration/reliability tests + 11 red-team security test suites) and `go vet ./...` passed with zero errors:

- `TestRedTeamAdminAuthBypassAndPrivilegeEscalation` — **PASS**
- `TestRedTeamBruteForceAndHeaderSpoofing` — **PASS**
- `TestRedTeamCSRFAndCrossScopeIsolation` — **PASS**
- `TestRedTeamPriceShippingAndCartTampering` — **PASS**
- `TestRedTeamIDORAndTokenProbing` — **PASS**
- `TestRedTeamXSSAndTemplateCSPAudit` — **PASS**
- `TestRedTeamPathTraversalAndJSONConfusion` — **PASS**
- `TestRedTeamRaceConditionsAndBusinessLogic` — **PASS**
- `TestRedTeamDoSAndResourceExhaustion` — **PASS**
- `TestRedTeamInfoDisclosureHeadersAndProdFailClosed` — **PASS**
- `TestRedTeamNovelAuditVectors` — **PASS**

---

## 6. Phase 2: KonturKod Admin Hardening Addendum

Following the rebrand to **КонтурКод** (IT & digital services storefront), a second adversarial audit specifically targeted the administrative portal. The following hardening upgrades were implemented in pure Go stdlib and verified by automated tests (`tests/hardening_features_test.go` and updated suites):

| Upgrade | Implementation | Verification |
| --- | --- | --- |
| **Hidden Hashed Admin Path + 404 Honeypot** | `internal/config/config.go` (`ROASTCRAFT_ADMIN_PATH` with validation rejecting predictable/reserved names), `internal/httpapi/server.go` (`GET /admin`, `GET /admin/` return `404` and log `honeypot.admin_probe`) | `TestIntegrationAdminLifecycleAndOrderFSM`, `TestRedTeamAdminAuthBypassAndPrivilegeEscalation` |
| **Isolated Admin JavaScript** | Admin logic split into `web/static/admin.js` (loaded only when `.AdminBase` is set); public `web/static/app.js` contains zero `/api/admin/` references | `TestHardeningPublicJSNoAdminLeakAndCustomCardImages`, `TestRedTeamNovelAuditVectors` (DOM sink audit on `admin.js`) |
| **Optional TOTP 2FA (RFC 6238)** | `internal/auth/totp.go` (`ROASTCRAFT_ADMIN_TOTP_SECRET`), +/-1 step window with constant-time compare and replay protection (`lastUsedStep`) | `TestHardeningAdminTOTPAndReplayProtection` |
| **PBKDF2 Concurrency Guard & Eviction Safety** | `internal/auth/session.go` (`loginSem` cap of 4 concurrent PBKDF2 checks + TOCTOU re-check); `internal/auth/ratelimit.go` refuses to evict actively locked buckets when unlocked buckets exist | `TestRedTeamBruteForceAndHeaderSpoofing`, `internal/auth` test suite |
| **Session Control & `RevokeAll`** | `AdminSession` records `ClientIP` and hashed `User-Agent`; `maxActiveAdminSessions` lowered to `16`; added `POST /api/admin/logout-all` | `TestHardeningAdminTestOrderAndLogoutAll` |
| **Origin/Headers Hardening** | `internal/auth/csrf.go` rejects `Sec-Fetch-Site: cross-site`; `internal/httpapi/middleware.go` sets `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, `Cross-Origin-Opener-Policy: same-origin` on hidden admin routes, and `Strict-Transport-Security` when `CookieSecure=true` | `TestRedTeamInfoDisclosureHeadersAndProdFailClosed` |
| **Security Audit Log & Admin Test-Order Tool** | `internal/httpapi/audit.go` bounded ring (`80` events) surfaced on the admin dashboard + structured `slog` output for logins, denials, CSRF failures, honeypot probes, and order changes; `POST /api/admin/orders/test` creates a real order to verify the 5-step tracker end-to-end | `TestHardeningAdminTestOrderAndLogoutAll` |
