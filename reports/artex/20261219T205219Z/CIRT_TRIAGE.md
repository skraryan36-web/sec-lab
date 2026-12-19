# ARTEX CIRT Triage & Evidence Summary
- **Bundle:** `reports/artex/20261219T205219Z`

## Secret & IOC Highlights (Redacted)
- `juice-shop-lib/insecurity.ts` | `private-key` | Severity: `HIGH`

## HTTP Header Posture
```text
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Permissions-Policy: payment=(self)
X-Recruiting: /#/jobs
Accept-Ranges: bytes
Cache-Control: public, max-age=0
Last-Modified: Sat, 19 Dec 2026 07:20:26 GMT
ETag: W/"2700-1a28d2c6290"
Content-Type: text/html; charset=UTF-8
Content-Length: 9984
Vary: Accept-Encoding
Date: Sat, 19 Dec 2026 20:54:26 GMT
Connection: keep-alive
Keep-Alive: timeout=5
```

## Integrity Checksums
```text
3d5f5389d37457c1ea7f158a1385620b6e7dacff3463767c2c82a26bb4ad5fdd  reports/artex/20261219T205219Z/headers.txt
a066966cd7360e17946f95b602afb791c93ccf7891c93a09df16ec4a8d0d1f7a  reports/artex/20261219T205219Z/manifest.md
2804fb409df9617706e34fbb1ca886f1bb172377b8360f44e611ac4c7bc5b8e7  reports/artex/20261219T205219Z/semgrep.json
7947ebe531936ec7418c656c82933cd033d2af544105f5399ff51f9fc3adc993  reports/artex/20261219T205219Z/trivy.json
```
