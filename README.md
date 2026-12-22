# Arbi Alimansyah — Cybersecurity Portfolio

Personal portfolio of **Arbi Alimansyah**, Senior Cybersecurity Engineer & Security Architect (Jakarta, Indonesia).
Static Vite + React + TypeScript frontend deployed on **Cloudflare Pages** with **Pages Functions** at the edge, KV-backed rate limiting, Cloudflare Turnstile, and a live Edge Security Audit Lab.

- Production: https://arbialimansyah.pages.dev
- Repository: https://github.com/ArbiAlimansyah/arbi-alimansyah-sec-portfolio

## Stack

- Vite 6, React 18, TypeScript (strict), Tailwind CSS 3
- Cloudflare Pages + Pages Functions (`functions/`)
- Cloudflare Workers KV (`RATE_LIMIT_KV`) for privacy-preserving rate limiting
- Cloudflare Turnstile (server-side `siteverify`) on the contact form
- GitHub Actions → Cloudflare Pages auto-deploy on `main`

## Local development

```bash
npm install
npm run dev            # http://localhost:5173 (Vite; /api/* uses local fallbacks)
npm run preview:edge   # build + wrangler pages dev dist --port 8788 (real Functions + simulated KV)
npm run typecheck      # SPA + Functions typecheck
npm run build          # typecheck + production build to dist/
```

## API surface (`functions/api/`)

| Endpoint | Method | Purpose | Rate limit |
|---|---|---|---|
| `/api/edge-telemetry` | GET | Visitor `request.cf` posture (PoP, TLS, HTTP) | — |
| `/api/contact` | GET | Public security config (Turnstile site key, rate-limit status) | — |
| `/api/contact` | POST | Validated, sanitized contact dispatch with Turnstile + KV limit | 5 / 600s |
| `/api/simulate-siem` | POST | Synthetic SIEM/SOAR + AI triage pipeline | 30 / 60s |
| `/api/simulate-gitlab` | POST | Synthetic Shift-Left DevSecOps pipeline | 30 / 60s |
| `/api/security-audit` | GET | Live self-audit of response headers, TLS, CSP, cache, API isolation | 20 / 60s |

Rate-limit keys are `SHA-256(ip)` truncated to 16 hex chars — raw visitor IPs are never persisted. Responses include `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Window`, and `Retry-After` on HTTP 429.

## Security posture

- CSP deny-by-default in `public/_headers` and `functions/_middleware.ts`
  (allow-lists: `challenges.cloudflare.com` for Turnstile, `static.cloudflareinsights.com` + `cloudflareinsights.com` for Web Analytics, Google Fonts).
- HSTS 2-year preload, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`.
- 32 KB request body cap on `/api/*`, same-origin preflight handling, `Cache-Control: no-store` on JSON.
- RFC 9116 disclosure policy at `/.well-known/security.txt` (`public/.well-known/`).
- `robots.txt` + `sitemap.xml` in `public/`.

## Deployment

Production deploys are handled by **Cloudflare Pages Git integration**: every push to `main`
is built and deployed by Cloudflare (no GitHub Actions secrets required).

- Project: `arbialimansyah` (`https://arbialimansyah.pages.dev`)
- Production branch: `main`
- Build command: `npm run build`
- Build output directory: `dist`
- Functions config: `wrangler.toml` (`pages_build_output_dir = "dist"`, KV binding, vars)

`.github/workflows/ci.yml` runs typecheck + build on every push/PR as a status check only.

Manual direct deploy remains available if needed (via Wrangler CLI, authenticated with OAuth):

```bash
npm run build
npx wrangler pages deploy dist --project-name=arbialimansyah --branch=main
```

> Note: once a Pages project is Git-integrated it cannot be switched back to Direct Upload-only;
> disable automatic deployments under **Settings → Build → Branch control** if you ever want to pause Git builds.

## Dashboard steps (one-time)

### Turnstile

Widget site key: `0x4AAAAAAG88ewD15Nykeauv` (explicit render with `action: "contact"`).

1. Store/rotate the secret (never commit it):
   ```bash
   "$WRANGLER4_BIN" pages secret put TURNSTILE_SECRET_KEY --project-name=arbialimansyah
   ```
2. Runtime vars in `wrangler.toml`:
   ```toml
   TURNSTILE_ENABLED = "true"
   TURNSTILE_SITE_KEY = "0x4AAAAAAG88ewD15Nykeauv"
   TURNSTILE_HOSTNAMES = "arbialimansyah.pages.dev"
   ```
3. Redeploy (`npm run deploy` or push to `main`).

Server-side `siteverify` requires `success === true`, `action === "contact"`, and a `hostname` present in `TURNSTILE_HOSTNAMES`
(local `localhost` / `127.0.0.1` are only added when `ENVIRONMENT !== "production"`).

The contact form reads `GET /api/contact` at runtime, renders the widget when enabled, blocks submit without a token, and resets the token after each attempt.

### Web Analytics

Dashboard → **Analytics & Logs → Web Analytics → Add a site** → select the Pages project `arbialimansyah`.
For `*.pages.dev`, Cloudflare injects the beacon automatically; CSP already permits it.

### KV namespace

Already provisioned and bound in `wrangler.toml`:

- `RATE_LIMIT_KV` id `077b363c46d540d9b61107708d4a217b` (preview `8c44b5df70e64190a862f12191768f80`)
