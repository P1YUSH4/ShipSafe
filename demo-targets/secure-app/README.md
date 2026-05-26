# Secure demo target

The same dashboard UI, but with no secrets in client code, a strict CSP, and proper headers. Used to verify that ShipSafe does not generate false positives on well-configured sites.

Served by `npm run demo:serve` on http://localhost:4002 with full security headers.
