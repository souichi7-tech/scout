# Scout — Website Security Scanner Design

Tagline: *"Your website's scout — spots trouble before your users do."*

## Intent and why

This page gives website owners and developers a quick, free way to check for reflective cross-site scripting (XSS) vulnerabilities. Most companies building with AI have security as an afterthought — this tool lowers the barrier to checking a basic but critical weakness.

Success: a visitor can enter a URL and get a clear report in under a minute, with one-click guidance on how to fix issues.

## Goals

- **Hero**: Clear headline + scan form — "Does your website have XSS vulnerabilities? Enter a URL below."
- **Scan results**: Clean report showing "no issues found" OR "found X issues with fix suggestions"
- **One-action fixes**: After each finding, a clear button/link to a fix guide — "Add html_escape() here"
- **Trust signals**: "No installation", "No data stored", "Free forever for single URLs"
- **Mobile-first**: Works perfectly on phone — your average developer checks things between meetings
- **Per-user subscription model**: Free tier, then $15-25/user/month for unlimited scans + all vulnerability types

## Non-goals

- No heavy crawler that overloads servers
- No storage of user websites or URLs
- No "you're hacked" alarmism — supportive, coaching tone
- No framework build step — static page, no install, no dependencies

## Anti-goals (would mean failure)

- Implying a scan finding means the site is "completely insecure"
- Showing scary red errors without a clear fix path
- Requiring account creation for the first scan
- Loading slowly on mobile data
- Using security jargon without plain-language explanations

## Constraints and decisions

- **Approach A (picked)**: Static HTML/CSS/JS page — `index.html`, `styles.css`, `app.js`. No build step, no framework, no dependencies; opens from a folder or any free static host. Same approach as the existing Larry Fried Chicken page.
- **Single edit point**: All scan patterns, colors, text live in one `CONFIG` block at the top of `app.js`. Mark values are marked for replacement until real ones are supplied.
- **Scan behavior**: Simulated scan (no real crawler in MVP) — returns findings based on URL characteristics (query params, known patterns). Real scanner would be Phase 2.
- **Free tier**: 1 scan/month, basic XSS report, limited history
- **Pro tier**: Unlimited scans, all vulnerability types (Phase 2+), AI fix suggestions, scan history, team collaboration
- **Language**: English first, more languages later
- **Contrast**: AA WCAG minimum — light on dark or dark on light with sufficient contrast
- **Touch targets**: Minimum 44px buttons, per mobile best practices

## Approaches considered

| | Approach | Verdict |
|---|---|---|
| A | Static HTML/CSS/JS page, simulated scan, WhatsApp/contact for reports | **Chosen** — nothing to maintain, fastest on mobile, free to host, easy to expand |
| B | React/Next.js app with real scanner backend | Rejected — build pipeline and hosting complexity for MVP; still needs a booking service |
| C | Website builder (Carrd, Webflow) | Rejected — monthly cost, generic templates, not buildable from here |

## Left to the owner / builder

- **Owner**: real brand copy, color preferences, logo, any social links, pricing details for Pro tier
- **Builder**: build to the plan below, then verify on a phone-sized viewport — form works, scan runs, results display correctly, focus order, contrast, no console errors

---

## Design Summary

### Page Flow

```
1. Hero section: headline + URL input + "Scan My Website" button
2. User enters URL, clicks scan
3. Simulated scan (1.5-2.5s delay)
4. Results displayed: 
   - If clean: "Great news! No issues found" + encouragement
   - If issues: List of findings + one-line fix suggestion + "See fix guide" link
5. User clicks "Run another scan" or "Upgrade to Pro"
```

### Key Screens

**A. Scan Form** (initial state)
- URL input placeholder: `https://example.com`
- Max pages selector (1-10)
- Depth options: Quick / Medium / Deep
- Submit button

**B. Clean Results**
- Green border/accent
- "Your site looks clean!" title
- Encouraging message
- "Run another scan" button

**C. Issues Results**
- Amber border/accent
- "Found X potential issues" title
- List of findings (type, description, example fix)
- "See fix guide" links
- "Run another scan" button

### Technical Details (from app.js)

- `CONFIG.escapeHTML(value)` — escapes &, <, >, ", ' for safe DOM rendering
- `analyzeReflectiveXSS(text, source)` — returns `{ clean, findings }` object
- `analyzeAuthIssues(text, source)` — detects hardcoded secrets, weak password policy, session management issues
- `analyzeInputValidation(text, source)` — detects SQL injection, command injection, path traversal, XSS payloads
- `simulateScanURL(url, maxPages, depth)` — returns scan results after simulated delay (quick: 1 finding, medium: 2, deep: 6 covering all categories)
- Form validation: required URL with http:// or https:// prefix
- Accessible: aria-live on results, focus-visible outlines, semantic HTML

### Scan Categories (current)

| Category | Analyzer | Finding types |
|----------|----------|---------------|
| Reflected XSS | `analyzeReflectiveXSS` | `reflected-html`, `xss-payload` |
| Authentication | `analyzeAuthIssues` | `hardcoded-secret`, `weak-password-policy`, `session-management` |
| Input Validation | `analyzeInputValidation` | `sql-injection`, `command-injection`, `path-traversal`, `xss-payload` |

Results display shows severity counts (high/medium/low) and per-finding fix guidance. Each finding has an expandable **Fix guide** (aria-expanded + inert panel) showing the fix and example. Clean results show an "All clear" card with a "Run another scan" button.

### Design system (ui-ux-pro-max, 2026-12-19)

- **Source**: `design-system/scout/MASTER.md`, generated by `ui-ux-pro-max` (`--design-system --persist -p "Scout"`): pattern **Hero + Features + CTA**, style **Glassmorphism**, palette **Trust blue + orange CTA**, typography **Plus Jakarta Sans**
- **Palette**: primary blue `#2563EB` (`--primary-strong` #1D4ED8 for text, 6.7:1 on white), orange CTA `#EA580C` with near-black `--on-cta` text (5.4:1; white on orange only reaches 3.6:1), `#F8FAFC` page, `#FFFFFF` cards, `#1E293B` ink, `#475569` muted, `#E2E8F0` borders, `#DC2626` danger
- **Glass surfaces**: header, scanner panel, about cards, scan form, results card and fix guides use translucent backgrounds with `backdrop-filter: blur(...) saturate(...)`, 1px edges, inset highlight and layered shadows over soft blue/orange radial background glows plus a masked dot grid in the hero
- **Typography**: Plus Jakarta Sans (400–800); headings 800 weight
- **Icons**: inline Lucide-style outline SVGs for brand, trust signals, about cards, finding types, clean state, error summary and footer note — no emoji used as icons (checked in `tests/page.test.mjs`)
- **Sections**: hero (headline, trust row, scanner glass panel) → about cards → scan form → results → bottom CTA band → footer
- **Tokens**: spacing (`--space-xs` … `--space-3xl`), radii (`--radius-sm` … `--radius-xl`), shadows, `--focus-ring`, `--control-border`

### UI/UX and motion (2026-12-19)

- **Validation**: focusable error summary (`#error-summary`, `role=alert`, `tabindex=-1`) at the top of the form lists the problem, links to the URL field and receives focus on failed submit; inline `#url-error` + `aria-invalid` are kept; both clear as soon as the user edits the field — no `alert()`
- **Focus**: sticky header offset via `scroll-padding-top` and `scroll-margin-top` on results; after results appear focus moves to `#results-title` (`tabindex=-1`); skip link remains
- **Loading**: animated scan progress bar with per-depth step text inside `#scan-status` (`role=status`, `aria-live` polite)
- **Targets**: primary/secondary buttons 48px min-height; small buttons, nav links, theme toggle, fix-guide buttons and the error-summary link are 44px minimum; `cursor: pointer` on all clickable controls
- **Interactivity**: fix-guide accordion (`aria-expanded`, `inert` collapsed panels), hero and bottom CTAs scroll to the form and focus the URL field, "Run another scan" focuses/selects the URL field
- **Motion**: limited to 1–2 hero elements (headline + scanner panel), animated radar scanner (rings, sweep, floating core), scroll-reveal (`IntersectionObserver`), staggered result items, shimmer progress bar; hover lifts are small `translateY` transforms; all disabled under `prefers-reduced-motion`

### Light / dark theme (2026-12-19)

- **Default**: follows the OS `prefers-color-scheme`; no saved preference means system theme
- **Toggle**: `#theme-toggle` button in the header (moon in light theme, sun in dark), updates `aria-label`/`title`, `meta[name="theme-color"]` (`#f8fafc` light / `#0b1220` dark), and `localStorage["scout-theme"]`
- **No flash**: inline `<head>` script sets `data-theme` on `<html>` before first paint; `app.js` then syncs the button label and meta
- **OS changes**: live OS theme switches are followed until the user manually picks a theme
- **Tokens**: `:root` holds light values; `[data-theme="dark"]` overrides palette and semantic tokens (glass, header, inputs, item surfaces, tint, glows, shadows, select arrow, focus/error rings) and sets `color-scheme: light | dark`
- **Dark palette**: deep navy `#0B1220` page with translucent slate-blue glass (`rgba(22,33,58,…)`), `#E2E8F0` ink, `#94A3B8` muted, `#93C5FD` primary text/icons, orange `#FB923C` CTA with dark text, `#FDBA74` warning text, `#F87171` errors
- **Tests**: `tests/page.test.mjs` checks the toggle id, `data-theme`, `scout-theme`, the dark-theme CSS block, error summary, glass/scroll-padding styles and absence of emoji icons

### Output (after design approval)

- `index.html` — page structure
- `styles.css` — design, colors, layout, responsive
- `app.js` — scan logic, UI interactions
- `docs/design.md` — this document
- `tests/app.test.mjs` — unit tests for scanner utilities
- `tests/page.test.mjs` — DOM contract test (like existing project)