# Pricing, Demo Pro, and Enterprise Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a Pricing section (Free, Pro Monthly, Pro Yearly), a separate Enterprise contact section, and a browser-only Demo Pro upgrade that enforces 1 free scan per calendar month.

**Architecture:** Pure plan/quota functions and view strings in `app.js` (Node-testable, exported) sit above static sections in `index.html` styled with `styles.css`; a thin DOM layer in `app.js` reads/writes `localStorage` (`scout-plan`, `scout-scan-usage`) and gates the existing simulated scan.

**Tech Stack:** Static HTML, CSS, vanilla JS (single `app.js`, no build step, no dependencies), Node's built-in `node:test` runner, browser verification via OpenCode browser tools.

**Spec:** `docs/superpowers/specs/2026-12-20-pricing-enterprise-design.md`

## Global Constraints

- Static HTML/CSS/JS only; no build step, no dependencies, no framework.
- Only the `scout/` folder is a git repo and gets pushed; branch `main` tracks `origin/main`.
- Contact email (public): `chamsosmahi64@gmail.com`; Enterprise link `mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise`.
- Prices: Free `$0` / 1 scan per month; Pro Monthly `$19 / user / month`; Pro Yearly `$15 / user / month`, `$180 per user / year`, `Save 21%`. No toggle — separate cards. All depths allowed on Free.
- No emoji icons; inline outline SVGs only. Reuse existing design tokens (light + dark). 44px minimum targets.
- Original coin colors: reuse `var(--*)` tokens, no new hard-coded palette except low-alpha accent borders consistent with existing CSS.
- Keep `app.js` loadable in Node (`if (typeof document !== "undefined")` guards stay).
- Run tests from `scout/`: `node --test "tests/app.test.mjs" "tests/page.test.mjs"`.

## Review Focus

- Usage stored in `localStorage` is corrupt or hand-edited (not JSON, negative count, string count) → treated as 0 used, scan allowed, no crash. Test pin: Task 1.
- Calendar month rolls over (usage from last month) → Free allowance resets to 1 even if last month's count was high. Test pin: Task 1.
- Plan value is missing or anything other than exact `"pro"` (for example `"PRO"`) → treated as Free, not Pro. Test pin: Task 1 (`normalizePlan`).
- Free visitor with the scan already used → blocked on submit with friendly notice focused, no scan starts; Pro bypasses the limit; downgrade keeps usage so the limit applies again. Test pin: Task 1 (`getPlanView`/`getScanAllowance`) + Task 3 browser check.
- Clicking "Upgrade to Pro (Demo)" while the quota notice is visible → notice hides, buttons become "Pro active (Demo)" disabled, downgrade shows, next scan works; state survives reload. Test pin: Task 1 view state + Task 3 browser check.

---

### Task 1: Plan and quota helpers with unit tests

**Files:**
- Modify: `tests/app.test.mjs` (append tests and destructure new exports)
- Modify: `app.js` (add constants + pure helpers near the top, after `CONFIG`; extend `module.exports`)

**Interfaces:**
- Consumes: nothing new.
- Produces (all exported from `app.js`):
  - `getMonthKey(now = new Date()) -> string` — local `"YYYY-MM"`.
  - `normalizePlan(value) -> "pro" | "free"` — `"pro"` only for strict equality; else `"free"`.
  - `getScanAllowance(plan, usage, now = new Date()) -> { allowed: boolean, plan: "pro"|"free", used: number, limit: number|null, remaining: number|null, month: string }`
  - `recordScanUsage(usage, now = new Date()) -> { month: string, count: number }`
  - `getPlanView(plan, usage, now = new Date()) -> { planLine: string, pricingStatus: string, upgradeLabel: string, upgradeDisabled: boolean, downgradeHidden: boolean, quotaExhausted: boolean }`

- [ ] **Step 1: Write the failing tests**

In `tests/app.test.mjs`, add the new names to the destructuring at the top:

```js
const { getMonthKey, normalizePlan, getScanAllowance, recordScanUsage, getPlanView } = app;
```

Append:

```js
const DEC = new Date(2026, 11, 20);
const USED_DEC = JSON.stringify({ month: "2026-12", count: 1 });

test("getMonthKey: zero-padded local year-month", () => {
  assert.equal(getMonthKey(new Date(2026, 0, 3)), "2026-01");
  assert.equal(getMonthKey(DEC), "2026-12");
});

test("normalizePlan: only exact 'pro' unlocks Pro", () => {
  assert.equal(normalizePlan("pro"), "pro");
  assert.equal(normalizePlan("PRO"), "free");
  assert.equal(normalizePlan(""), "free");
  assert.equal(normalizePlan(null), "free");
  assert.equal(normalizePlan(undefined), "free");
});

test("getScanAllowance: fresh Free gets 1 scan", () => {
  assert.deepEqual(getScanAllowance("free", null, DEC), {
    allowed: true, plan: "free", used: 0, limit: 1, remaining: 1, month: "2026-12",
  });
});

test("getScanAllowance: used Free scan is blocked", () => {
  const a = getScanAllowance("free", USED_DEC, DEC);
  assert.equal(a.allowed, false);
  assert.equal(a.used, 1);
  assert.equal(a.remaining, 0);
  assert.equal(a.limit, 1);
});

test("getScanAllowance: new month resets the Free allowance", () => {
  const lastMonth = JSON.stringify({ month: "2026-11", count: 4 });
  assert.deepEqual(getScanAllowance("free", lastMonth, DEC), {
    allowed: true, plan: "free", used: 0, limit: 1, remaining: 1, month: "2026-12",
  });
});

test("getScanAllowance: Pro ignores usage", () => {
  const a = getScanAllowance("pro", JSON.stringify({ month: "2026-12", count: 99 }), DEC);
  assert.equal(a.allowed, true);
  assert.equal(a.plan, "pro");
  assert.equal(a.limit, null);
  assert.equal(a.remaining, null);
  assert.equal(a.used, 99);
});

test("getScanAllowance: corrupt usage counts as zero, object usage accepted", () => {
  for (const bad of ["not json", "null", "[]", JSON.stringify({ month: "2026-12", count: "x" }),
    JSON.stringify({ month: "2026-12", count: -3 }), JSON.stringify({ month: "2026-12", count: 1.9 })]) {
    const a = getScanAllowance("free", bad, DEC);
    if (bad.includes("1.9")) {
      assert.equal(a.used, 1);
      assert.equal(a.allowed, false);
    } else {
      assert.equal(a.used, 0);
      assert.equal(a.allowed, true);
    }
  }
  assert.equal(getScanAllowance("free", { month: "2026-12", count: 1 }, DEC).allowed, false);
});

test("recordScanUsage: increments within the month and resets across months", () => {
  assert.deepEqual(recordScanUsage(null, DEC), { month: "2026-12", count: 1 });
  assert.deepEqual(recordScanUsage(USED_DEC, DEC), { month: "2026-12", count: 2 });
  assert.deepEqual(recordScanUsage(JSON.stringify({ month: "2026-11", count: 4 }), DEC),
    { month: "2026-12", count: 1 });
});

test("getPlanView: Free fresh state", () => {
  assert.deepEqual(getPlanView("free", null, DEC), {
    planLine: "Free plan · 1 free scan left this month",
    pricingStatus: "You're on the Free plan — 1 scan per month.",
    upgradeLabel: "Upgrade to Pro (Demo)",
    upgradeDisabled: false,
    downgradeHidden: true,
    quotaExhausted: false,
  });
});

test("getPlanView: Free used state", () => {
  const v = getPlanView("free", USED_DEC, DEC);
  assert.equal(v.planLine, "Free plan · No free scans left this month");
  assert.equal(v.quotaExhausted, true);
  assert.equal(v.upgradeDisabled, false);
  assert.equal(v.downgradeHidden, true);
});

test("getPlanView: Pro state", () => {
  assert.deepEqual(getPlanView("pro", USED_DEC, DEC), {
    planLine: "Pro (Demo) · Unlimited scans",
    pricingStatus: "You're on Pro (Demo) — unlimited scans unlocked on this device.",
    upgradeLabel: "Pro active (Demo)",
    upgradeDisabled: true,
    downgradeHidden: false,
    quotaExhausted: false,
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `node --test "tests/app.test.mjs" "tests/page.test.mjs"`
Expected: FAIL — new tests fail with `getMonthKey is not a function` (or undefined destructuring); existing 20 tests still pass.

- [ ] **Step 3: Implement the helpers in `app.js`**

Add a `Plan & quota` section after `CONFIG` (before `elements`) with `const FREE_SCANS_PER_MONTH = 1;`, `const PLAN_KEY = "scout-plan";`, `const USAGE_KEY = "scout-scan-usage";` and these functions:

```js
function getMonthKey(now = new Date()) // `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`
function normalizePlan(value) // value === "pro" ? "pro" : "free"
function normalizeUsage(usage, now = new Date()) // strings JSON.parsed in try/catch; object only; month must equal current key else count 0; count = finite && > 0 ? Math.floor(count) : 0
function getScanAllowance(plan, usage, now = new Date()) // pro: { allowed: true, plan: "pro", used, limit: null, remaining: null, month }; free: remaining = max(0, 1 - used), allowed = remaining > 0
function recordScanUsage(usage, now = new Date()) // { month, count: normalizedCount + 1 }
function getPlanView(plan, usage, now = new Date())
```

`getPlanView` returns exactly (copy is fixed by the spec):
- `planLine`: Pro → `"Pro (Demo) · Unlimited scans"`; Free with remaining > 0 → `` `Free plan · ${remaining} free scan${remaining === 1 ? "" : "s"} left this month` ``; Free with 0 → `"Free plan · No free scans left this month"`.
- `pricingStatus`: Pro → `"You're on Pro (Demo) — unlimited scans unlocked on this device."`; Free → `"You're on the Free plan — 1 scan per month."`.
- `upgradeLabel`: Pro → `"Pro active (Demo)"`; Free → `"Upgrade to Pro (Demo)"`.
- `upgradeDisabled: allowance.plan === "pro"`, `downgradeHidden: allowance.plan !== "pro"`, `quotaExhausted: !allowance.allowed`.

Extend `module.exports` with `getMonthKey, normalizePlan, getScanAllowance, recordScanUsage, getPlanView`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `node --test "tests/app.test.mjs" "tests/page.test.mjs"`
Expected: PASS — all tests green (20 existing + 11 new).

- [ ] **Step 5: Commit**

```bash
git add app.js tests/app.test.mjs
git commit -m "feat: add plan and monthly scan quota helpers"
```

---

### Task 2: Pricing, Enterprise, and quota-notice markup + styles + DOM tests

**Files:**
- Modify: `tests/page.test.mjs`
- Modify: `index.html`
- Modify: `styles.css`

**Interfaces:**
- Consumes: fixed copy/IDs from the spec (Task 1 helpers are not referenced by markup).
- Produces DOM IDs used by Task 3: `quota-notice`, `plan-status`, `pricing`, `pricing-title`, `upgrade-monthly`, `upgrade-yearly`, `pricing-status`, `downgrade-btn`, `enterprise`, `enterprise-title`, `contact-us`. Classes used by CSS/tests: `.pricing-grid`, `.price-card`, `.price-card--featured`, `.price-card__badge`, `.price-card__note`, `.pricing__status`, `.pricing__demo-note`, `.quota-notice`, `.plan-line`, `.enterprise-band`, `.checklist--inline`.

- [ ] **Step 1: Write the failing DOM tests**

In `tests/page.test.mjs`:
- Extend the first test's ID list with `"plan-status", "quota-notice", "pricing", "pricing-title", "upgrade-monthly", "upgrade-yearly", "pricing-status", "downgrade-btn", "enterprise", "enterprise-title", "contact-us"`.
- Append:

```js
test("pricing: three separate cards, save badge, Demo labels, and status/downgrade controls", () => {
  for (const cls of ["pricing-grid", "price-card", "price-card--featured", "price-card__badge", "price-card__note", "pricing__status", "pricing__demo-note", "quota-notice", "plan-line", "enterprise-band", "checklist--inline"]) {
    assert.ok(html.includes(cls), `missing class ${cls}`);
  }
  assert.ok(html.includes('href="#pricing"'), "nav includes Pricing link");
  assert.ok(html.includes("$0") && html.includes("$19") && html.includes("$15"));
  assert.ok(html.includes("$180") && html.includes("Save 21%"));
  assert.ok(html.includes("1 scan per month"), "Free card limit");
  assert.ok(html.includes("Upgrade to Pro (Demo)"));
  assert.ok(html.includes("Demo mode: upgrades unlock Pro on this device only."));
  assert.ok(html.includes('id="downgrade-btn"') && html.includes("Switch back to Free"));
  assert.ok(/id="downgrade-btn"[^>]*hidden/.test(html), "downgrade hidden on Free");
});

test("enterprise: separate section with a mailto Contact us link and quota notice copy", () => {
  assert.ok(html.includes('id="contact-us" href="mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise"'));
  assert.ok(html.includes("Opens your email app with a message to"));
  assert.ok(html.includes("chamsosmahi64@gmail.com"));
  assert.ok(/id="quota-notice"[^>]*role="status"/.test(html));
  assert.ok(/id="quota-notice"[^>]*tabindex="-1"/.test(html) || /tabindex="-1"[^>]*id="quota-notice"/.test(html));
  assert.ok(html.includes("You&#39;ve used your free scan this month") || html.includes("You've used your free scan this month"));
  assert.ok(html.includes("See Pro plans"));
  assert.ok(/id="plan-status"[^>]*aria-live="polite"/.test(html) || /aria-live="polite"[^>]*id="plan-status"/.test(html));
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `node --test "tests/app.test.mjs" "tests/page.test.mjs"`
Expected: FAIL — missing ids/classes in `index.html`.

- [ ] **Step 3: Add markup to `index.html`**

1. Header nav: add `<a class="nav-link" href="#pricing">Pricing</a>` before the "Scan a site" button.
2. In the scan form, right after `#error-summary` close tag, add the quota notice:

```html
<div class="quota-notice" id="quota-notice" role="status" tabindex="-1" hidden>
  <p class="quota-notice__title">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
    You've used your free scan this month
  </p>
  <p class="quota-notice__text">Pro (Demo) unlocks unlimited scans on this device — no payment is taken. <a href="#pricing">See Pro plans</a></p>
</div>
```

3. In the scan form, after `#scan-status`'s closing tag (before `</form>`), add:

```html
<p class="plan-line" id="plan-status" aria-live="polite">Free plan · 1 free scan left this month</p>
```

4. After the `</section>` of `#results` and before `.cta-section`, add the Pricing section. Structure (classes are the contract; copy is fixed):

```html
<section id="pricing" class="section section--white" aria-labelledby="pricing-title">
  <div class="wrap">
    <p class="kicker" data-reveal>Pricing</p>
    <h2 id="pricing-title" data-reveal>Pick the plan that fits your site</h2>
    <p class="section-lead" data-reveal>Start free. Upgrade when you need more scans — prices are per user.</p>
    <div class="pricing-grid">
      <!-- Free card: .price-card; h3 "Free"; blurb "For trying Scout on one site.";
           price $0 + unit "forever"; checklist "1 scan per month", "All scan depths",
           "Fix guides with every finding"; <a class="btn btn--ghost btn--block" href="#scan">Start free</a> -->
      <!-- Pro Monthly card: .price-card.price-card--featured; h3 "Pro Monthly"; badges
           <span class="price-card__badge price-card__badge--demo">Demo</span>; blurb
           "For sites you check every week."; price $19 + unit "/ user / month"; checklist
           "Unlimited scans", "All scan depths", "Fix guides with every finding";
           <button type="button" class="btn btn--primary btn--block" id="upgrade-monthly">Upgrade to Pro (Demo)</button> -->
      <!-- Pro Yearly card: .price-card.price-card--featured; h3 "Pro Yearly"; badges
           "Save 21%" (--save) and "Demo"; blurb "Same unlimited Pro, billed once a year.";
           price $15 + unit "/ user / month"; <p class="price-card__note">Billed yearly — $180 per user / year ($228 if paid monthly)</p>;
           same checklist; <button type="button" class="btn btn--primary btn--block" id="upgrade-yearly">Upgrade to Pro (Demo)</button> -->
    </div>
    <div class="pricing__status-row">
      <p class="pricing__status" id="pricing-status">You're on the Free plan — 1 scan per month.</p>
      <button type="button" class="btn btn--ghost btn--small" id="downgrade-btn" hidden>Switch back to Free</button>
    </div>
    <p class="pricing__demo-note">Demo mode: upgrades unlock Pro on this device only. No payment is taken, no account needed.</p>
  </div>
</section>
```

Write the full card markup (not comments): each card is an `<article class="price-card ...">` with `.price-card__head` (`h3` + `.price-card__badges` wrapper for badges), `.price-card__blurb`, `.price-card__price` (`.price-card__amount` + `.price-card__unit`), `.checklist`, and its CTA. Price card notes:
- Free: `<span class="price-card__amount">$0</span><span class="price-card__unit">forever</span>`
- Pro Monthly: `$19` + `/ user / month`
- Pro Yearly: `$15` + `/ user / month` + note `Billed yearly — $180 per user / year ($228 if paid monthly)`

5. After the Pricing section and before `.cta-section`, add Enterprise:

```html
<section id="enterprise" class="section section--white" aria-labelledby="enterprise-title">
  <div class="wrap">
    <div class="enterprise-band" data-reveal>
      <div class="enterprise-band__copy">
        <p class="kicker">Enterprise</p>
        <h2 id="enterprise-title">Scout for your whole team</h2>
        <p class="enterprise-band__lead">Custom pricing for teams and agencies that need more scans, more people, and a direct line to us.</p>
        <ul class="checklist checklist--inline">
          <li>Everything in Pro</li>
          <li>Team access</li>
          <li>Priority support</li>
          <li>Custom scan rules</li>
        </ul>
      </div>
      <div class="enterprise-band__actions">
        <a class="btn btn--primary" id="contact-us" href="mailto:chamsosmahi64@gmail.com?subject=Scout%20Enterprise">Contact us</a>
        <p class="enterprise-band__note">Opens your email app with a message to <span class="enterprise-band__email">chamsosmahi64@gmail.com</span>.</p>
      </div>
    </div>
  </div>
</section>
```

- [ ] **Step 4: Add styles to `styles.css`**

Add a `Pricing`, `Enterprise`, and quota-notice block before the bottom CTA section (or before responsive tweaks), using existing tokens:
- `.section-lead { margin: -14px 0 28px; max-width: 56ch; color: var(--muted); font-size: 0.98rem; }`
- `.pricing-grid { display: grid; gap: 20px; }` + `@media (min-width: 840px) { .pricing-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }`
- `.price-card`: glass card like `.info-card` (`display: flex; flex-direction: column; padding: var(--space-lg); border-radius: var(--radius-lg); background: var(--glass-bg); border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-border), var(--shadow-md); backdrop-filter + -webkit-backdrop-filter blur(16px) saturate(130%)`). `.price-card--featured { border: 2px solid var(--primary); box-shadow: inset 0 1px 0 var(--glass-border), var(--shadow-lg); }`
- `.price-card__head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }`, head h3 `font-size: 1.05rem; margin: 0;`
- `.price-card__badges { display: flex; flex-wrap: wrap; gap: 6px; }`, `.price-card__badge { padding: 3px 10px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; background: var(--tint-bg); color: var(--primary-darker); border: 1px solid var(--tint-border); }`, `.price-card__badge--save { background: var(--amber-bg); color: var(--accent-ink); border-color: rgba(234, 88, 12, 0.28); }`, `.price-card__badge--demo { background: var(--amber-bg); color: var(--accent-ink); border-color: rgba(234, 88, 12, 0.28); }`
- `.price-card__blurb { margin: 0 0 16px; color: var(--muted); font-size: 0.9rem; }`
- `.price-card__price { display: flex; align-items: baseline; flex-wrap: wrap; gap: 6px; margin: 0 0 6px; }`, `.price-card__amount { font-size: 2.3rem; font-weight: 800; letter-spacing: -0.03em; line-height: 1; }`, `.price-card__unit { color: var(--muted); font-size: 0.85rem; font-weight: 600; }`, `.price-card__note { margin: 0; color: var(--muted); font-size: 0.8rem; }`
- `.price-card .checklist { margin: 16px 0 22px; }`, `.price-card .btn { margin-top: auto; }`
- `.pricing__status-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: center; gap: 10px 16px; margin-top: 24px; }`, `.pricing__status { margin: 0; font-size: 0.92rem; font-weight: 600; color: var(--muted); }`, `.pricing__demo-note { margin: 10px 0 0; text-align: center; font-size: 0.82rem; color: var(--muted); }`
- `.plan-line { margin: 12px 0 0; text-align: center; font-size: 0.85rem; font-weight: 600; color: var(--muted); }`
- `.quota-notice { margin-bottom: 20px; padding: 14px 16px; border: 1px solid var(--tint-border); border-left: 5px solid var(--primary); border-radius: var(--radius-md); background: var(--tint-bg); color: var(--ink); }`, `.quota-notice__title { display: flex; align-items: center; gap: 8px; margin: 0 0 4px; font-weight: 700; font-size: 0.92rem; color: var(--primary-darker); }`, `.quota-notice__title svg { width: 20px; height: 20px; flex: none; }`, `.quota-notice__text { margin: 0; font-size: 0.88rem; }`, `.quota-notice a { color: var(--primary-strong); font-weight: 700; text-decoration: underline; text-underline-offset: 3px; border-radius: 4px; }`, `.quota-notice a:hover { color: var(--primary-darker); }`
- `#enterprise { padding-top: 0; }`, `.enterprise-band { display: grid; gap: var(--space-lg); padding: clamp(24px, 4vw, 40px); border-radius: var(--radius-xl); background: var(--glass-bg); border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-border), var(--shadow-lg); backdrop-filter: blur(18px) saturate(140%); -webkit-backdrop-filter: blur(18px) saturate(140%); }` + `@media (min-width: 760px) { .enterprise-band { grid-template-columns: 1.3fr 0.7fr; align-items: center; } }`
- `.enterprise-band h2 { margin: 0 0 10px; font-size: clamp(1.6rem, 3.6vw, 2.1rem); }`, `.enterprise-band__lead { margin: 0 0 18px; max-width: 52ch; color: var(--muted); font-size: 0.96rem; }`, `.checklist--inline { display: flex; flex-wrap: wrap; gap: 10px 22px; }`
- `.enterprise-band__actions { display: flex; flex-direction: column; align-items: flex-start; gap: 10px; }`, `.enterprise-band__note { margin: 0; max-width: 34ch; color: var(--muted); font-size: 0.8rem; }`, `.enterprise-band__email { color: var(--ink); font-weight: 600; word-break: break-all; }`, and at `@media (min-width: 760px)` align actions `align-items: flex-end; text-align: right;`

Existing tokens handle dark theme; no new theme block is required. Keep all transitions via tokens; reduced-motion rules already cover global `*`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `node --test "tests/app.test.mjs" "tests/page.test.mjs"`
Expected: PASS — all tests green.

- [ ] **Step 6: Commit**

```bash
git add index.html styles.css tests/page.test.mjs
git commit -m "feat: add pricing cards, Enterprise contact section, and quota notice markup"
```

---

### Task 3: Wire Demo Pro, quota gate, and plan UI in `app.js` + docs + verify + push

**Files:**
- Modify: `app.js` (elements, storage helpers, handlers, submit gate, `init`, exports unchanged)
- Modify: `docs/design.md`
- Modify (already committed earlier): no test file changes required; optional assertions in `tests/page.test.mjs` only if a check below fails.

**Interfaces:**
- Consumes: helpers from Task 1 (`getScanAllowance`, `getPlanView`, `recordScanUsage`, `normalizePlan`, `PLAN_KEY`, `USAGE_KEY`); DOM IDs from Task 2.
- Produces: no new exported API.

- [ ] **Step 1: Add element refs in `app.js`'s `elements` object**

```js
planStatus: document.getElementById("plan-status"),
quotaNotice: document.getElementById("quota-notice"),
pricingStatus: document.getElementById("pricing-status"),
downgradeBtn: document.getElementById("downgrade-btn"),
upgradeMonthly: document.getElementById("upgrade-monthly"),
upgradeYearly: document.getElementById("upgrade-yearly"),
```

- [ ] **Step 2: Add storage helpers and DOM actions** (new section after the pure helpers)

- In-memory fallback variables `let memoryPlan = "free"; let memoryUsage = null;`
- One-line shortcut comment above the storage helpers: `// shortcut: plan and usage live only in this browser's localStorage, swap for accounts + server payments when Pro is real`
- `readPlan()`: `localStorage.getItem(PLAN_KEY)` through `normalizePlan`; on throw return `memoryPlan`.
- `writePlan(plan)`: `normalizePlan(plan)` → set `memoryPlan` → `try { localStorage.setItem(PLAN_KEY, next); } catch {}`.
- `readUsage()`: `try { const raw = localStorage.getItem(USAGE_KEY); memoryUsage = raw; return raw; } catch { return memoryUsage; }`.
- `writeUsage(usage)`: `const raw = JSON.stringify(usage); memoryUsage = raw; try { localStorage.setItem(USAGE_KEY, raw); } catch {}`.
- `renderPlanUI()`: compute `const view = getPlanView(readPlan(), readUsage());` then set `elements.planStatus.textContent = view.planLine`, `elements.pricingStatus.textContent = view.pricingStatus`, for both upgrade buttons set `disabled = view.upgradeDisabled` and `textContent = view.upgradeLabel`, set `elements.downgradeBtn.hidden = view.downgradeHidden`; if `!view.quotaExhausted` hide `elements.quotaNotice`. Null-check every element before touching it.
- `showQuotaNotice()`: null-check; `elements.quotaNotice.hidden = false; elements.quotaNotice.focus();` (add `scrollIntoView` only if needed; focus scrolls).
- `handleUpgrade(event)`: `event?.preventDefault?.()`; `writePlan("pro")`; `renderPlanUI()`; `scrollToElement(document.getElementById("scan"), "start")`; `elements.websiteUrl.focus({ preventScroll: true })`.
- `handleDowngrade()`: `writePlan("free")`; `renderPlanUI()`.

- [ ] **Step 3: Gate the submit and wire events**

In `handleScanSubmit`, right after validation succeeds (`setFieldError("")`):
```js
const allowance = getScanAllowance(readPlan(), readUsage());
if (!allowance.allowed) {
  renderPlanUI();
  showQuotaNotice();
  return;
}
writeUsage(recordScanUsage(readUsage()));
renderPlanUI();
```
(Keep the rest of the scan flow unchanged; `elements.isScanning` guard stays first.)

In `init()`: register `handleUpgrade` on `elements.upgradeMonthly` and `elements.upgradeYearly` (click), `handleDowngrade` on `elements.downgradeBtn` (click), and call `renderPlanUI()` once at the end.

- [ ] **Step 4: Update `docs/design.md`**

Add a section `### Pricing, Demo Pro, and Enterprise (2026-12-20)` covering: Free ($0, 1 scan/month), Pro Monthly ($19/user/month), Pro Yearly ($15/user/month, $180/user/year, save 21%), separate Enterprise section with mailto `chamsosmahi64@gmail.com?subject=Scout%20Enterprise`; localStorage keys `scout-plan` and `scout-scan-usage`; monthly reset; Demo marking; quota notice + plan line; "Switch back to Free"; no real payments/accounts; per-browser limit caveat. Also update the "Page Flow" / "Design Summary" list to include Pricing → Enterprise after results. Mention helpers `getMonthKey`, `normalizePlan`, `getScanAllowance`, `recordScanUsage`, `getPlanView`.

- [ ] **Step 5: Run the unit + DOM tests**

Run: `node --test "tests/app.test.mjs" "tests/page.test.mjs"`
Expected: PASS — all tests green.

- [ ] **Step 6: Browser-verify locally**

Serve `scout/` locally (for example `python -m http.server 8137` in `scout/`) and open `http://localhost:8137/` with the OpenCode browser tools. Verify:
1. Fresh storage (clear `localStorage` for the origin first): plan line reads "Free plan · 1 free scan left this month"; pricing shows 3 separate cards + status row + Demo note; Enterprise section below with Contact us `mailto:` link; header Pricing link scrolls to `#pricing`.
2. Run one scan (valid URL): completes; plan line becomes "Free plan · No free scans left this month".
3. Submit again: no scan starts; quota notice appears and receives focus; "See Pro plans" scrolls to pricing.
4. Click Upgrade to Pro (Demo) on either card: plan line "Pro (Demo) · Unlimited scans", pricing status Pro, both upgrade buttons disabled with "Pro active (Demo)", "Switch back to Free" visible, notice hidden, focus on URL field. Refresh: state persists.
5. With Pro, a scan runs. Click "Switch back to Free": back to "Free plan · No free scans left this month"; scan blocked again.
6. Toggle dark theme and check pricing/enterprise/quota notice remain readable; check mobile width (375px) for no horizontal overflow; check no console errors.

- [ ] **Step 7: Commit and push**

```bash
git add app.js docs/design.md
git commit -m "feat: wire Demo Pro upgrades and free monthly scan limit"
git push
```

GitHub Pages republishes the live site at `https://souichi7-tech.github.io/scout/` automatically after the push.
