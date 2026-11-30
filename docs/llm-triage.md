# LLM triage

Pattern-based scanners report many false positives. bearscan sends each finding, with a few lines of masked
context, to an LLM that labels it and proposes a fix. The deterministic checks always run first; the
reviewer only adds a verdict on top of them.

- [Backends](#backends)
- [What the reviewer returns](#what-the-reviewer-returns)
- [What reaches the model](#what-reaches-the-model)
- [Limits and costs](#limits-and-costs)

## Backends

Choose one with `--llm` or `BEARSCAN_LLM_PROVIDER`.

| `--llm` | Default model | Runs on | Needs |
|---|---|---|---|
| `claude-code` (default) | your Claude Code default | your Claude subscription or API key | `claude` on `PATH`, signed in once |
| `codex` | your Codex default | your ChatGPT plan or OpenAI API key | `codex` on `PATH`, `codex login` once |
| `ollama` | `qwen2.5-coder` | your machine | `ollama serve` and `ollama pull <model>` |
| `llama` | `qwen-coder` (local GGUF) | your machine | `llama-server` running, e.g. via `bearscan model serve` |
| `litellm` | none, `--model` required | any OpenAI-compatible endpoint | a LiteLLM proxy or compatible server |

### Claude Code

bearscan runs Claude Code headless, from an empty temporary directory, with every tool disabled:

```text
claude -p --output-format json --json-schema <review schema> --system-prompt <reviewer instructions>
       --tools "" --restricted --strict-mcp-config --disable-slash-commands --no-session-persistence
       [--model <model>]
```

The prompt goes through stdin. Because the working directory is empty, Claude Code cannot load the scanned
repository's `CLAUDE.md` or settings, and with no tools it cannot read or change any file. The run reports
its cost, which bearscan shows in the summary. It also works when bearscan itself is started from inside a
Claude Code session.

### Codex

bearscan runs `codex exec` in a read-only sandbox, from an empty temporary directory, with the shell tool
and web search turned off and no session saved:

```text
codex exec --sandbox read-only --skip-git-repo-check --ephemeral --color never
           --output-schema <review schema> --output-last-message <answer file>
           -c features.shell_tool=false -c features.unified_exec=false -c web_search="disabled"
           [--model <model>] -
```

`codex exec` has no system prompt option, so the reviewer instructions come first in the prompt. Codex
does not report a cost, so the summary shows none.

### Ollama

bearscan calls `POST <base-url>/api/chat` with the review JSON schema as `format`, temperature `0`, and
streaming off. The default base URL is `http://localhost:11434`. Larger coding models give better verdicts;
`qwen2.5-coder:14b` or bigger is a good start.

### Local GGUF (llama.cpp)

`--llm llama` sends the review to a local [llama.cpp](https://github.com/ggml-org/llama.cpp) server over its
OpenAI-compatible API (`POST <base-url>/chat/completions`, default `http://localhost:8080/v1`). The code
never leaves your machine and there is no API cost. It is fully optional: without a server running the review
is skipped with a warning and the deterministic scan results are kept.

bearscan ships a small catalog of GGUF models and can download and serve one for you with llama.cpp's own
`-hf` cache:

```text
bearscan model list                       # see the catalog
bearscan model serve                      # download (first run) + serve the default coder on :8080
bearscan scan --path . --llm llama        # in another terminal
```

| Alias | Model | Size | Notes |
|---|---|---|---|
| `qwen-coder` (default) | `unsloth/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M` | ~9 GB | Mainstream coder, recommended. |
| `cyber-tiel` | `peculiar-ragdoll/Cyber-Tiel-Coder-35B-A3B-GGUF-MTP:UD-Q4_K_M` | ~22 GB | Security coder. **Uncensored/abliterated build — opt-in** (`--model cyber-tiel`); only run it on code you own. |

You can also point `--llm llama` at any `llama-server` you started yourself, or at another port with
`--llm-base-url http://localhost:<port>/v1`. See the [local model guide](local-model.md) for hardware and
quant notes.

### LiteLLM and OpenAI-compatible endpoints

bearscan calls `POST <base-url>/chat/completions` with a `json_schema` response format. The default base URL
is `http://localhost:4000/v1`. Set `BEARSCAN_LLM_API_KEY` if the endpoint needs a bearer token.

## What the reviewer returns

For each finding, the reviewer returns:

| Field | Description |
|---|---|
| `verdict` | `true_positive` (shown as *likely real*), `false_positive`, or `uncertain`. |
| `confidence` | Probability from 0 to 1 that the verdict is right. |
| `rationale` | Why, in under 60 words. |
| `counterevidence` | The strongest argument against the verdict. |
| `fix` | The smallest safe change that removes the weakness. Empty for false positives. |

The reviewer weighs five dimensions: reachability, preconditions, reproducibility, scope (production code
versus tests, fixtures, and docs), and impact. It **cannot change a severity, add findings, or drop
findings**: severities come from the rules, and an answer about an unknown finding ID is ignored and noted.

False positives are hidden from the terminal table and kept in the JSON, so you can audit the reviewer.

## What reaches the model

- Each finding's rule, title, severity, CWE, OWASP category, and location.
- The flagged line plus two lines of context on each side, each clipped to 240 characters.
- Every detected secret masked, for example `AKIA...[redacted:20]`. When a private key is found, its
  surrounding lines are replaced with `[context redacted]`.
- All repository text wrapped in `<untrusted-NONCE>` tags with a random nonce per run, and an instruction
  to treat it as data. Any copy of the tag inside the repository text is neutralized, so a file cannot
  close the tag early and inject instructions.

Nothing else from the repository is sent: no full files, no file list, and no git history.

## Limits and costs

- Findings go to the reviewer in batches of 20, up to `--max-review` findings (60 by default), production
  code first and then by severity, so the limit is spent where it matters. The rest are reported as
  *not reviewed*, with a note.
- Dependency findings from osv-scanner and all `--url` findings skip the reviewer, because there is no code
  for it to judge. Findings suppressed by `.bearscanignore` skip it too.
- To stop paying for the same verdicts, accept the dismissed findings once with
  `bearscan ignore --dismissed`; later runs suppress them before the review. As a reference, a run on a
  real repository reviewed 59 findings with Claude Code for $0.34, and the next run skipped the 44 it had
  dismissed.
- If a batch fails, its findings stay unreviewed and the run continues. If the backend is missing or not
  running, the review is skipped with a warning and the scan results are kept.
- As a reference, triaging five findings with Claude Code took about 12 seconds and cost about $0.04.
- Verdicts are a second opinion, not ground truth. Read the *uncertain* findings yourself, and spot-check
  dismissed ones in the JSON.
