# SitePulse — SEO, Metadata and Tech Stack Extractor API

A production-grade, zero-dependency Cloudflare Workers API (TypeScript, standard Web APIs only) that analyzes any public web page.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | /health | Health check: status ok, service sitepulse-api, version 1.0.0 |
| GET | / | JSON service overview |
| GET | /openapi.json | OpenAPI 3.0.3 specification |
| GET | /v1/extract?url= | SEO metadata, Open Graph, Twitter Cards, JSON-LD, headings, content stats, SEO audit score and grade |
| GET | /v1/tech?url= | Technology stack detection (126 signatures) and security headers audit |
| GET | /v1/links?url= | Deduplicated links grouped into internal, external, social, mailto, tel and feeds |
| POST | /v1/batch | Body with a urls array, up to 10 URLs, analyzed in parallel |
| GET | /v1/stats | Capabilities, limits and supported signature count |

All endpoints send CORS headers (Access-Control-Allow-Origin: *); OPTIONS returns 204.

## Behavior and limits

- Fetch: descriptive User-Agent, 10 second timeout, up to 5 redirects followed manually, HTML capped at 2 MB.
- SSRF protection: only http and https are allowed. Loopback, private, link-local, CGNAT, multicast and reserved IPv4 ranges, IPv6 loopback/ULA/link-local, numeric non-dotted IP forms, single-label hosts, embedded credentials, and localhost, .local, .internal, .lan, .home, .corp, .intranet, .arpa names are rejected with HTTP 400. Every redirect hop is re-validated.
- Errors: 400 invalid or blocked URL, 422 invalid batch, 502 unreachable target, 504 timeout, 404 unknown endpoint.

## SEO score

Starts at 100 and subtracts penalties for missing or poor title and description, missing canonical, H1 problems, missing viewport, lang or charset, non-HTTPS, noindex, incomplete Open Graph or Twitter tags, missing image alt text, thin content and missing structured data. Grades: A 90+, B 80+, C 65+, D 50+, F below 50.

## Security headers score

HSTS 25, CSP 25, X-Frame-Options 15 (CSP frame-ancestors accepted), X-Content-Type-Options 15, Referrer-Policy 10, Permissions-Policy 10; up to 10 points deducted for version disclosure or missing HTTPS.

## Development

    node test/run-tests.mjs
    npx wrangler deploy --dry-run --outdir=/tmp/sitepulse-bundle
    npx wrangler deploy

No npm dependencies are required at runtime.
