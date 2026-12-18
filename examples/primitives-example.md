# Primitives (fixture, fictional)
2026-01-02 | h1-example-co | GET /api/orders/{id} | any user reads another user's order, leaks invoice token | possible chain {gives: id-leak, token-leak; needs: enumeration}
2026-01-02 | h1-example-co | GET /invoice/{token} | token grants invoice download | {gives: export-unauth; needs: token-leak}
2026-01-03 | h1-example-co | GET /orders?q= | order search, 404 vs 403 tells whether an id exists | {gives: enumeration; needs: open-redirect}
