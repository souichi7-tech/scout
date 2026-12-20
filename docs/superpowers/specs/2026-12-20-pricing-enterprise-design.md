# Scout — Pricing, Demo Pro, and Enterprise (short design)

Date: 2026-12-20
Status: Approved in chat (layout, prices, contact email)

## Intent and why

Scout's plan promises a freemium model: a free tier plus a paid Pro tier at $15–25 per user per month with unlimited scans. There is no server, account system, or payment provider yet. This change ships the freemium experience as a **Demo**: Free gets 1 scan per calendar month; Pro unlocks unlimited scans on the visitor's device with no charge; a separate Enterprise section routes teams to email the owner. It lets the owner test the whole flow on the live GitHub Pages site before investing in real billing.

Success: a first-time visitor gets one free scan, sees a friendly explanation when the allowance is used, and can switch on Pro (Demo) in one click. Pro Monthly, Pro Yearly, and Enterprise are clearly separate.

## Goals

- **Pricing section** (separate section, `#pricing`) with three cards in one row on desktop:
  - Free — `$0`, 1 scan per month, all scan depths, fix guides.
  - Pro Monthly — `$19 / user / month`, unlimited scans; badge "Demo".
  - Pro Yearly — `$15 / user / month`, billed yearly — `$180 / user / year`, badge "Save 21%" and "Demo"; both Pro cards have an "Upgrade to Pro (Demo)" button.
- **Enterprise section** (its own separate section below pricing, `#enterprise`): "Custom", checklist (Everything in Pro, Team access, Priority support, Custom scan rules), and a **Contact us** link that opens the visitor's email app to `chamsosmahi64@gmail.com` with subject "Scout Enterprise".
- **Free limit:** 1 scan per calendar month stored in the browser (`localStorage`); resets automatically when the month changes; Pro ignores the limit.
- **Marked Demo:** Pro buttons read "Upgrade to Pro (Demo)"; badges and a demo note say Demo/no payment; plan status says "Pro (Demo)".
- **Plan visibility:** a plan line in the scan form and a status row in Pricing; when Pro, "Switch back to Free" lets the owner test the limit again.
- Keep the existing design system (glass surfaces, Plus Jakarta Sans, trust blue + orange CTA, light/dark tokens, inline SVG icons, no emoji), friendly non-blaming tone, accessibility (44px targets, visible focus, keyboard operable, focusable quota notice).
- Update `docs/design.md` and tests.

## Non-goals

- Real payments, accounts, login, server, Stripe, invoices, or syncing plans/usage across devices or browsers.
- Locking scan depths or fix guides on Free — the single free scan can use any depth.
- A contact form backend — email link only.
- Changing scan simulation logic or results rendering.

## Anti-goals (would mean failure)

- Blaming or scary copy when the free scan is used.
- A refresh bypassing the free limit in normal browsing (it must persist in `localStorage`; another browser or a private window still resets it — accepted for Demo).
- Breaking existing scan, URL validation, results, fix guides, theme toggle, reduced-motion, or accessibility behavior.
- Requiring a build step, installation, or dependencies.

## Constraints

- Static HTML/CSS/JS; no build step, no dependencies. Only `scout/` is a git repo and is pushed. GitHub Pages serves from `main`, root folder.
- Contact email is public on the live site: `chamsosmahi64@gmail.com`.
- WCAG AA contrast via existing tokens; 44px minimum targets; visible focus; focusable quota notice.
- `app.js` helpers must keep loading in Node for `node --test` (guard `document` usage as today).

## Approaches considered

| | Approach | Verdict |
|---|---|---|
| A | Local-only plan and monthly usage in `localStorage` (`scout-plan`, `scout-scan-usage`), pure helpers, Demo upgrade buttons | **Chosen** — no backend, testable, fits static hosting. Limits are per browser and reset if browser data is cleared; acceptable for Demo |
| B | Real Stripe Checkout plus a server for usage | Rejected — needs a backend, accounts, and Stripe setup; bigger than the owner picked |
| C | Pricing display only, no limit | Rejected — does not let the owner test the freemium limit |

Decided with the owner: no Monthly/Yearly toggle — Pro Monthly and Pro Yearly are separate cards; Enterprise is its own section, not a pricing card or pricing toggle.

## Behavior (decided)

### Storage keys

- `scout-plan`: `"pro"` means Pro; anything else (missing, `"PRO"`, junk) means Free.
- `scout-scan-usage`: JSON `{ "month": "YYYY-MM", "count": N }` for free scans used in that month.

If `localStorage` throws (blocked/private), fall back to in-memory values for the session so the page never crashes.

### Pure helpers in `app.js` (exported for Node tests)

- `getMonthKey(now = new Date()) -> "YYYY-MM"` (local time, zero-padded month).
- `normalizePlan(value) -> "pro"` only when `value === "pro"`; otherwise `"free"`.
- `getScanAllowance(plan, usage, now = new Date()) -> { allowed, plan, used, limit, remaining, month }`
  - `usage` may be a JSON string, an object, or null/junk.
  - If `month` is not the current month, or `count` is not a positive finite number, count is 0.
  - Pro: `allowed: true, limit: null, remaining: null, used: <count>`.
  - Free: `limit: 1, remaining: max(0, 1 - used), allowed: remaining > 0`.
- `recordScanUsage(usage, now = new Date()) -> { month, count }` — normalized count for the current month plus 1.
- `getPlanView(plan, usage, now = new Date()) -> { planLine, pricingStatus, upgradeLabel, upgradeDisabled, downgradeHidden, quotaExhausted }`
  - `planLine` (Pro): `"Pro (Demo) · Unlimited scans"`
  - `planLine` (Free, remaining 1): `"Free plan · 1 free scan left this month"`
  - `planLine` (Free, remaining N): `"Free plan · N free scans left this month"`
  - `planLine` (Free, 0 remaining): `"Free plan · No free scans left this month"`
  - `pricingStatus` (Free): `"You're on the Free plan — 1 scan per month."`
  - `pricingStatus` (Pro): `"You're on Pro (Demo) — unlimited scans unlocked on this device."`
  - `upgradeLabel`: Free `"Upgrade to Pro (Demo)"`, Pro `"Pro active (Demo)"`; `upgradeDisabled`: true only on Pro; `downgradeHidden`: true only on Free; `quotaExhausted`: `!allowed`.

### Flow

- On page load, plan line, pricing status, Pro buttons, and downgrade button reflect stored state (`renderPlanUI`).
- Submitting a valid URL while Free and quota exhausted: show `#quota-notice` in the form, focus it, start no scan.
- A valid scan that passes the gate increments the stored usage and re-renders plan UI.
- "Upgrade to Pro (Demo)" (either card): store Pro, hide quota notice, re-render, scroll to the scan form and focus the URL field.
- "Switch back to Free": store Free, re-render; usage count is kept, so an already-used free scan is at the limit again.

### Page additions

- Nav: `Pricing` link (`href="#pricing"`).
- Scan form, after `#error-summary`: focusable quota notice `#quota-notice` (`role="status"`, `tabindex="-1"`, hidden by default) with friendly text and a `See Pro plans` link to `#pricing`.
- Scan form, after `#scan-status`: `#plan-status` line (`aria-live="polite"`), initial text matching the Free fresh state.
- Pricing section after results, before Enterprise: title `#pricing-title`, status row `#pricing-status` and `#downgrade-btn` (hidden on Free), demo note. IDs: `upgrade-monthly`, `upgrade-yearly`.
- Enterprise section: title `#enterprise-title`, contact link `#contact-us` with `href="mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise"`, note that it opens the email app.
- Page order: hero → about → scan → results → pricing → enterprise → bottom CTA band → footer.

### Copy (fixed)

- Quota notice title: "You've used your free scan this month" / text: "Pro (Demo) unlocks unlimited scans on this device — no payment is taken." + link "See Pro plans".
- Demo note under pricing: "Demo mode: upgrades unlock Pro on this device only. No payment is taken, no account needed."
- Enterprise lead: "Custom pricing for teams and agencies that need more scans, more people, and a direct line to us."
- Enterprise contact note: "Opens your email app with a message to chamsosmahi64@gmail.com."

## Files touched

- `index.html` — nav link, quota notice, plan line, Pricing section, Enterprise section.
- `styles.css` — pricing cards/grid/badges, status row, plan line, quota notice, enterprise band, responsive stacking; uses existing tokens (light + dark).
- `app.js` — pure plan/quota helpers, storage fallback, plan UI rendering, quota gate, upgrade/downgrade handlers, exports.
- `tests/app.test.mjs` — unit tests for helpers.
- `tests/page.test.mjs` — DOM contract and content checks.
- `docs/design.md` — document Pricing, Demo Pro, and Enterprise.
- `docs/superpowers/specs/` and `docs/superpowers/plans/` — this design and its plan.

## Left to the builder

- CSS property details within existing tokens and patterns; responsive breakpoints.
- Inline SVG icon for the quota notice (Lucide-style info icon, no emoji).
- Browser verification: limit, upgrade, downgrade, persistence, mailto link, themes, narrow viewport.
