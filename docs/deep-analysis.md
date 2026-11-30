# Deep analysis

Rules and scanners look at one line at a time. The weaknesses that hurt web applications most often live
across files: a route that forgets the ownership check its siblings have, a helper that trusts a
client-controlled header, a webhook that is open unless a variable is set, a removal that the next request
silently undoes. Deep analysis has the LLM reviewer read the code of every route the way a security
engineer would, following each handler into the functions it calls and the guards it depends on.

It is on by default for `bearscan scan` (path scans with a reviewer), including `bearscan scan --docker`.
Nothing is executed and nothing is sent to your application: it is a code review.

```bash
bearscan scan                       # rules + tools + deep analysis + triage
bearscan scan --deep-budget 60      # cover more of a large application
bearscan scan --no-deep             # rules, tools, and triage only
```

## How it works

1. **Map the application.** bearscan parses the code itself, without the LLM:
   - Python (FastAPI, Starlette, Flask, and other decorator-based routers): every route with its full URL,
     following router prefixes and `include_router` chains across files; the dependencies that guard it,
     including shared lists such as `dependencies=_admin_only` and factories such as
     `Depends(require_level("admin"))`; and the functions the handler calls, resolved through imports up to
     two levels deep.
   - JavaScript and TypeScript: Express, Koa, Fastify, and Hono routes (only in files that load a server
     framework, so client calls such as `api.get("/x")` are not mistaken for routes), Next.js `route.ts`
     handlers and `pages/api`, and Supabase Edge Functions, with authentication middleware names.
   - Authentication and session modules, found by name (`auth`, `security`, `session`, `jwt`, `csrf`,
     `deps`, `middleware`, `permissions`, and similar).
   Tests, migrations, fixtures, docs, examples, and hidden tool folders such as `.github` are left out.
2. **Triage the attack surface.** The reviewer gets a table of every route with its guards and picks the
   ones that most deserve a careful look: routes without the guard their neighbors use, routes that address
   objects by id, state-changing routes without authentication, admin paths without an admin guard, and
   sensitive operations. It reports nothing at this step.
3. **Review the code.** Routes are ranked (picked by the triage, unguarded, addressing an id, changing
   state, sensitive path) and packed into review units: each route's handler, the functions it calls, and
   its guards, with line numbers. Authentication modules form their own units. The reviewer traces where
   request data enters, which checks run, and what it reaches, in these categories: access control (IDOR,
   missing authentication, missing role checks), authentication and sessions, injection, SSRF, data
   exposure, mass assignment, business logic, file handling, cryptography, and configuration.
4. **Ask for more context, once.** If a check could live in code it was not shown, the reviewer can ask for
   up to five more files. bearscan sends only source code files that are part of the scan, never `.env`
   files, keys, credentials, or configuration, and never anything outside the repository.
5. **Prove every finding.** Each finding must quote one exact line of the code it was shown, with its file
   and line. bearscan checks the quote against the file and discards any finding that does not match, so a
   model cannot invent code. Every finding also carries counterevidence (the strongest argument against
   it), a confidence, the smallest fix, and an automated test that fails today and passes once fixed.

Findings below 40% confidence are dropped, and answers about the same line are merged into one.

## Reading the results

Deep findings appear in the same report, JSON, SARIF, and PDF as every other finding:

| Field | Value |
|---|---|
| `rule_id` | `deep.<category>`, for example `deep.access-control` |
| `severity` | From the reviewer, with critical kept only at 80% confidence or more |
| `cwe` | From the reviewer when valid, otherwise the category's default |
| `owasp` | From the category, never from the model (access control, SSRF, data exposure, mass assignment, and file handling map to A01:2025) |
| `review.verdict` | `true_positive` at 70% confidence or more, otherwise `uncertain` |
| `review.counterevidence` | The strongest argument against the finding |
| `remediation` | The fix, then "Confirm with a test: ..." |

They are not sent to the triage reviewer again, because they already carry a verdict. They pass through
the same merging, file roles, and `.bearscanignore` as everything else, and the tool status lists
`deep-analysis` with the number of routes mapped and review units analyzed.

## Budget, time, and cost

`--deep-budget` (default 20, up to 500) caps the triage calls (about one per 300 routes) plus the review
units. A unit may add one follow-up call when the reviewer asks for more files, so the actual number of
calls can be higher; the `deep-analysis` tool status shows it. A note says how many units were left out. On a real FastAPI application with 593 routes, the default budget mapped 600 routes,
reviewed 18 units in about two minutes, and Claude Code reported $2.87. Raise the budget to cover more of a
large application; the most likely problems are reviewed first.

## What it is not

- It does not run your application or send requests to it. To check a running environment, use
  `bearscan scan --url`.
- It reviews what the budget covers, most suspicious first. A clean result for 18 units says nothing about
  the units it did not read.
- Its verdicts are a strong second opinion, not proof. Each finding includes the test that settles it.
- Django `urls.py` routing is not mapped yet; Django views are still covered by the rules, the tools, and
  authentication module review.
