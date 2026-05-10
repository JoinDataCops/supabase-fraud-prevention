# supabase-fraud-prevention

A reference implementation of the consolidated five-layer fraud-prevention playbook for Supabase in 2026.

This repo collects what the Supabase docs cover (CAPTCHA, rate limits, auth hooks, anonymous sign-ins) plus the community PG TLEs (email_guard) and the Postgres functions you need to close the gaps Supabase explicitly does not ship.

## Why this exists

Supabase's 2025 Security Retro was real work on the data-access layer (new publishable + secret API keys, RLS-on-by-default for dashboard tables, Splinter advisor) but it did not close the signup-fraud gap. As of mid-2026, Supabase still does not natively:

- Block disposable email domains
- Normalize Gmail dot and plus-subaddress duplicates
- Score device or IP risk
- Detect behavioral bot patterns

This repo provides the layers Supabase doesn't.

## The five layers

| # | Layer | Native to Supabase? | What it stops |
|---|---|---|---|
| 1 | Turnstile/hCaptcha at the form | Yes | Script kiddies, simplest bots (~33% advanced-bot detection) |
| 2 | Rate limits + fail2ban | Yes | Single-source brute-force; weak vs residential proxy pools |
| 3 | `before_user_created` hook + external scorer | Hook yes, scorer no | Pre-insert rejection without paying MAU |
| 4 | Disposable-domain table + subaddress normalization | No (community PG TLE: `email_guard`) | ~73% of fake registrations + Gmail dot/plus dupes |
| 5 | Device + IP risk scoring via webhook | **No** | Residential proxies, fingerprint anomalies, behavioral signals |

## Layer 4: subaddress normalization (paste-ready)

```sql
create or replace function normalize_email(email text)
returns text language sql immutable as $$
  select lower(
    case
      when split_part(email, '@', 2) = 'gmail.com'
        then replace(split_part(split_part(email, '@', 1), '+', 1), '.', '')
        else split_part(split_part(email, '@', 1), '+', 1)
    end
    || '@' || split_part(email, '@', 2)
  );
$$;

-- Dedupe on signup
create unique index unique_normalized_email
  on auth.users (normalize_email(email));
```

## Layer 3: before_user_created hook handler (Standard Webhooks)

```typescript
import { Webhook } from 'standardwebhooks';

export async function handler(req: Request) {
  const wh = new Webhook(process.env.SUPABASE_HOOK_SECRET!);
  const body = await req.text();
  const payload = wh.verify(body, Object.fromEntries(req.headers));
  const { user } = payload as any;

  const score = await scoreSignup({
    email: user.email,
    ip: user.raw_user_meta_data?.ip,
    fingerprint: user.raw_user_meta_data?.fingerprint,
  });

  if (score.risk > 0.8) {
    return new Response(
      JSON.stringify({ error: { http_code: 400, message: 'rejected: high risk' } }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  }
  return new Response('{}', { status: 200 });
}
```

**Note:** As of late 2025, the hook can return `Invalid payload sent to hook` on certain HTTP 400 rejection paths. Make your scorer retry-safe and idempotent.

## Layer 5: where DataCops fits

DataCops SignUp Cops plugs into the `before_user_created` hook via Standard Webhooks. It bundles the layers Supabase explicitly doesn't ship:

- IP intelligence (residential vs datacenter vs VPN vs proxy vs Tor)
- Browser fingerprinting (canvas, WebGL, audio, screen, fonts)
- Email validation (disposable, fresh, alias)
- Real-time risk scoring at the form

IP reputation database:

- 361B+ IPs and network ranges (live counter)
- 146.4B datacenter & cloud
- 11.9B VPN endpoints
- 620M proxy & anonymizer
- 160K fraud email domains

Updated continuously across thousands of data sources.

Same pipeline runs on the conversion side via a CNAME on your own subdomain, so the same fingerprint that flagged the signup also flags the click and the conversion event before it reaches Meta CAPI or Google Ads CAPI.

## Pricing (DataCops)

| Tier | Price | Sessions/mo | Signup verifications |
|---|---|---|---|
| Basic | Free | 2,000 | 500 |
| Growth | $7.99/mo | 5,000 | scaled |
| Business | $49/mo | 50,000 | scaled + HubSpot |
| Organization | $299/mo | 300,000 | scaled |
| Enterprise | Talk to Sales | Custom | Dedicated runtime, dedicated IP DB |

Overage on signup verifications: $0.019 per 500.

Free tier is real (no card, no time limit).

## Compliance posture (honest)

- ✅ GDPR / CCPA compliant data processing
- ✅ Custom DPA (Enterprise)
- ✅ EU and US data residency
- ✅ First-party consent (TCF 2.2)
- ⏳ SOC 2 Type II , in progress
- 🔮 ISO 27001 , planned
- 🔮 SSO/SAML , planned

## Sources

- Supabase Security Retro 2025
- Supabase Auth Hooks docs (`before_user_created`)
- Supabase Anonymous Sign-Ins docs
- Cloudflare Turnstile vs advanced bots, 2025 independent testing
- email_guard PG TLE (community)
- CVE-2025-48757 (170+ Lovable-on-Supabase apps exposed)
- Pomerium analysis: Supabase MCP "lethal trifecta" attack, 2025

## License

The DataCops product is commercial. This README and the example handlers are released under MIT for re-use in your Supabase projects.

---

Research by [DataCops](https://www.joindatacops.com) · First-party tracking, consent infrastructure & fraud prevention.
