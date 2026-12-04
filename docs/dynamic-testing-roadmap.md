# Dynamic testing roadmap — reaching ARTEX-level coverage on running apps

> **Status:** partly built. The building blocks for M1–M7 exist under `src/bearscan/` (`auth`, `evidence`, `access`, `adapters/zap.py`, `retest`, `coverage`, `benchmark`), but only ZAP's read-only scan is used by a command so far (`bearscan scan --url … --agent planner-worker`). Hand this to any implementer (including another LLM) or to a future bearscan session.
>
> **Goal:** let bearscan validate a **running** application you own or are explicitly authorized to test (your staging), with authentication, captured proof, and retest — closing the gap to [ARTEX](https://github.com/BaaRai/ARTEX) for the parts that actually serve that goal.
>
> **Hard rules for every milestone below:**
> - **Authorized targets only.** A target is accepted only with `--url` pointing at a host the operator affirms they own or are authorized to test; refuse public hosts without that affirmation.
> - **Safe by default.** No state-changing or destructive request without an explicit `--active` opt-in, and never any data-destruction payload.
> - **Staging, not production.** Document this; active testing can create, modify, and read data.
> - **Secrets and PII never persisted in evidence.** Redact tokens, cookies, and personal data before saving (reuse the redaction that `EvidenceReader` already applies to source).

## Scope

**In scope:** authenticated dynamic testing of a target you control, binding each finding to the request/response that proves it, retesting after a fix, a coverage ledger that resumes, and a benchmark harness to measure bearscan against itself over time.

**Deliberately out of scope** (a design choice, not a limitation to "fix"): an autonomous agent that invents novel exploits or chains them to full compromise, and anything built to evade detection or EDR. For the active-attack engine, bearscan **drives [OWASP ZAP](https://www.zaproxy.org/)** (maintained, deterministic, safe to run, Apache-2.0) and optionally **Nuclei DAST** templates, and normalizes their output into bearscan's own `Finding` / SARIF model.

Why delegate the attacking instead of writing a bespoke autonomous attacker:
- For validating *your own* staging you want **repeatable, explainable, non-destructive** checks. A nondeterministic LLM firing novel payloads is flakier, can corrupt data, and is not reproducible run-to-run.
- ZAP already covers the active OWASP surface (injection, XSS, path traversal, SSRF, headers, etc.) and is kept current by a community. Re-implementing it is the largest effort for the smallest gain.
- bearscan's edge stays where it already wins — source, secrets, dependencies, CI gate — and gains a running-app engine without owning exploit code.

## Capability gap (what to close)

| ARTEX capability | bearscan today | Milestone |
|---|---|---|
| Authenticated testing | anonymous crawl only (`web/crawl.py`) | **M1** |
| Access-control proof with ≥2 accounts (IDOR / BOLA / BFLA) | none | **M2** |
| Finding bound to the captured request/response | finding cites a code line (`Evidence` = source snippet) | **M3** |
| Active attack engine | read-only Nuclei exposure tags (`adapters/nuclei.py`) | **M4** (ZAP) |
| Retest: fixed vs. still-open across runs | runs saved, not compared (`core/store.py`) | **M5** |
| Coverage ledger, resume | partial — routes known from the code map | **M6** |
| Measure itself (benchmark) | none | **M7** |

bearscan starts with one structural advantage ARTEX lacks: it already extracts the **route table from source** (`analysis/codemap.py`, `jsroutes.py`, `pyindex.py`) — 600 routes on a real app — so the coverage denominator (M6) and the target list for M1–M4 come for free, instead of being discovered by crawling.

---

## M1 — Authenticated sessions

**Goal:** bearscan acts as a logged-in user, not just an anonymous visitor.

**How:**
- Add an auth module that obtains a session **without handling the password in the agent**. Preferred: the operator logs in in a visible browser window; bearscan (Playwright, already a dependency in `web/crawl.py`) captures the resulting cookies / `Authorization` token from the context. Fallbacks: a stored token passed via env var, or a recorded login script the operator reviews.
- Persist the session as a named **identity** (`--identity alice`), reusable across checks within one run. Never write it to the run file.
- Extend `crawl()` / `_browse()` to attach the identity's cookies/headers and to crawl authenticated areas.

**Done when:** a run against a login-gated staging app maps pages and API calls that are only reachable after login, and the captured session is used for every subsequent request.

## M2 — Multi-account access control (IDOR / BOLA / BFLA)

**Goal:** prove whether one account can reach another account's objects or privileged functions — the #1 OWASP class, and the one scanners miss.

**How:**
- Require **two identities** (`--identity alice --identity bob`), each with at least one owned object id discovered during M1's authenticated crawl.
- For each object-bearing route from the code map (`OBJECT_REFERENCE` detection already exists in `analysis/units.py`): request Alice's object id **as Bob**, and an unauthenticated request. Compare status and body.
- Methodology, in order (mirrors responsible access-control testing): establish the legitimate baseline on each account's **own** object first; only then cross accounts; test a bounded number of ids, never enumerate at scale.
- Classify: cross-account read/write that succeeds → BOLA/IDOR; privileged function reachable by a low-priv role → BFLA; record the exact two requests as proof (M3).

**Done when:** on a known-vulnerable staging app, bearscan reports "Bob read Alice's object at `GET /api/resource/{id}`" with both requests attached, and reports nothing when the control is correctly enforced.

## M3 — Evidence bound to captured traffic

**Goal:** every dynamic finding carries the request/response that proves it, with a stated proof level.

**How:**
- Add an HTTP evidence variant to `core/models.py`. Today `Evidence` is a source snippet; introduce a sibling (e.g. `HttpEvidence`: method, URL, redacted request headers/body, response status, redacted response excerpt, timestamp) and let `Finding.evidence` accept either.
- Add a **proof level** to the finding: `static` (from code, potential) / `observed` (seen in a response) / `confirmed` (the attacker goal was reached, e.g. another user's data returned). Minimum bar for a dynamic "confirmed": the proving bytes appear verbatim in the stored response.
- Redact before persisting: strip `Authorization`, `Cookie`, `Set-Cookie`, and anything matching the secret/PII rules, replacing with a marker. Truncate bodies (reuse `MAX_BODY_CHARS` from `web/snapshot.py`).

**Done when:** opening a saved run shows, per dynamic finding, the exact request and the response excerpt that justifies it, with no secret or PII in the stored text.

## M4 — Active checks via ZAP

**Goal:** an active DAST pass over the authenticated, in-scope surface, normalized into bearscan.

**How:**
- New adapter `adapters/zap.py`, modeled on `adapters/nuclei.py` (ToolSpec, install hints, JSON parse → `Finding`). Drive ZAP in headless/daemon mode via its API.
- Feed ZAP the **authenticated context** from M1 (session token, logged-in state) and the **in-scope URL allow-list** derived from the code map — so it tests the real app surface and nothing out of scope.
- Run the **passive** scan always; run the **active** scan only under `--active`. In active mode, set ZAP to a non-destructive policy (exclude the destruction/DoS-adjacent rules), honor a rate limit (reuse the Nuclei `-rl` pattern), and respect scope strictly.
- Map ZAP alerts → `Finding` with CWE/OWASP, dedupe against bearscan's own rules, and attach M3 evidence.
- Optional: add Nuclei's DAST template set the same way for templated active checks.

**Done when:** `bearscan scan --url <staging> --identity alice --active` produces normalized findings (e.g. reflected XSS, SQLi) each with request/response proof, inside SARIF and the PDF report, and refuses to touch anything outside the allow-list.

## M5 — Retest loop

**Goal:** after a fix, say whether a finding is fixed, still open, or inconclusive.

**How:**
- `core/store.py` already has `latest_run(target)` and `load_run(id)`. Add a retest that, given a prior run, re-executes the **stored proving request** for each finding and compares.
- Verdicts: **fixed** (the original trigger no longer works *and* a normal request from a legitimate user still succeeds), **reproduced** (still works), **inconclusive** (environment differs, session expired, or a rate limit answered first). A single failed request is **not** proof of a fix — require the legitimate-control check too.
- Emit a diff against the prior run: new, fixed, still-open.

**Done when:** `bearscan scan --url <staging> --retest` re-runs the last run's findings and prints a fixed/reproduced/inconclusive verdict per finding, each dated and tied to the current run id.

## M6 — Coverage ledger and resume

**Goal:** make "we tested X of Y" explicit, and let a run continue where it stopped.

**How:**
- Denominator = the code-map route table (already computed). Ledger row per route × area: examined? outcome (finding / ruled-out-by-named-control / not-examined / not-applicable) + reason.
- A "ruled out" needs a named reason (e.g. "guarded by `requireAuth` at `auth.ts:12`"); "not examined" and "not applicable" need a reason too.
- Persist the ledger in the run; on `--resume`, skip routes already examined and continue. "Zero findings" is a valid result only when the ledger is attached.

**Done when:** a run reports "authorization: 41 of 43 routes examined, 2 not reachable in staging", and a resumed run does not re-test what the prior one covered.

## M7 — Self-benchmark

**Goal:** know whether a new bearscan version got better or worse — the thing ARTEX's method is built around and bearscan currently lacks.

**How (mirror ARTEX's method, our own implementation):**
- A version-stamped **ground-truth** file per target app (component + class + mechanism + proof hint; deliberately coarse — no line numbers). Start with the OWASP Juice Shop set already used in evaluation.
- A **judge separate from the subject**: the model grading findings must not be the model that produced them. The judge must first pass a falsification battery (a correct match, a wrong-bug match, a vague non-answer) or it does not run.
- Scoring in gates, never pass/fail: component / class / mechanism keywords / proof. One finding matches at most one ground-truth entry.
- Report every rate with its denominator and a Wilson 95% interval; with ~8 entries, replicate runs before quoting a difference. Stamp each result with the method version, ground-truth version, subject model, judge model.

**Done when:** `make bench` (or a `scripts/benchmark/` runner) scores a bearscan run against the ground truth and emits a stamped report, so two bearscan versions can be compared on the same target.

---

## Where an LLM helps vs. where determinism is required

- **Deterministic (no LLM):** M4 active checks (ZAP), M5 request replay, M6 ledger bookkeeping, M7 scoring arithmetic. These must be repeatable.
- **LLM helps:** M2 deciding which object-bearing routes are worth crossing and interpreting whether a cross-account response really is a leak; M3 summarizing proof; triage of ZAP alerts to cut false positives (bearscan's existing reviewer already does this for static findings — extend it).

## The line this roadmap does not cross

It does **not** build an autonomous agent that writes novel exploits, chains them to compromise, or evades detection. That is the one ARTEX behavior left out, on purpose: for validating your own staging it is the riskiest and least reproducible piece, and ZAP (M4) already performs the active attacking safely and maintainably. If a future need is real adversary emulation by an offensive team, that is what Anthropic's [Cyber Verification Program — Red Team Access](https://support.claude.com/en/articles/14604842-cyber-verification-program) exists for, and it is a different tool than a staging validator.

## Suggested order

M1 → M3 → M2 → M4 → M5 → M6 → M7. M1 and M3 unlock everything else (a session, and a place to put proof); M2 and M4 are the two biggest coverage gains; M5–M7 make results trustworthy over time.
