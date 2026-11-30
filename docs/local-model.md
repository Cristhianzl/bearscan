# Local model (llama.cpp)

bearscan can triage findings with a local GGUF model served by [llama.cpp](https://github.com/ggml-org/llama.cpp),
so the reviewer runs fully offline: your code never leaves the machine and there is no API cost. This is one
more optional reviewer backend next to Claude Code, Codex, Ollama, and LiteLLM — if it is not set up, bearscan
scans exactly as before and simply skips the LLM step (or you pass `--no-review`).

- [Install the runtime](#install-the-runtime)
- [Pick and serve a model](#pick-and-serve-a-model)
- [Scan with the local model](#scan-with-the-local-model)
- [Hardware and quantization](#hardware-and-quantization)
- [The models](#the-models)
- [Use your own model](#use-your-own-model)

## Install the runtime

```bash
brew install llama.cpp        # macOS
# Linux: build from source, see https://github.com/ggml-org/llama.cpp
```

This provides `llama-server`, which exposes an OpenAI-compatible API with Metal/GPU acceleration. No Hugging
Face account is needed for the models below — they are public.

## Pick and serve a model

```bash
bearscan model list     # the catalog, sizes, and which is the default
bearscan model serve    # download (first run only) and serve the default coder on 127.0.0.1:8080
```

`bearscan model serve` runs `llama-server -hf <repo>:<quant>`; llama.cpp downloads the GGUF into its own
cache on the first run and reuses it afterwards. The server stays in the foreground, so leave it running in
its own terminal. Options: `--model <alias>`, `--port`, `--host`, `--ctx-size`, `--ubatch`.

`bearscan model serve` sizes the context window for each model, because bearscan's prompts are long: route
triage reaches about 15,000 tokens and a deep-analysis follow-up with the files the model asked for about
40,000. `cyber-tiel` gets 65,536 tokens and `qwen-coder` 32,768, its native window, with a q8_0 cache.
The server runs a single slot (parallel slots would split the window), skips the vision projector that `-hf`
downloads, and uses flash attention with a small physical batch (`--ubatch 256`) so the GPU/Metal compute
buffer stays small enough for a laptop. If you still see a `Compute error` (the GPU ran out of memory), lower
it further (`--ubatch 128`), close other memory-heavy apps (VMs, emulators), or pick a smaller quant.

## Scan with the local model

In a second terminal:

```bash
bearscan scan --path . --llm llama
```

`--llm llama` talks to `http://localhost:8080/v1` by default; point it elsewhere with
`--llm-base-url http://localhost:<port>/v1`. Everything else (findings, severities, the report) is identical
to the other backends; only the triage verdicts come from the local model.

Before the scan, bearscan asks the server for its context window and warns when it is below 32,768 tokens.
It then sends findings in batches of 5, one request at a time, and leaves out deep-analysis follow-up files
that would not fit. It also turns the model's thinking mode off for triage: on an M3 Pro laptop, thinking
made each batch of 5 findings take 2.5 to 5 minutes instead of about 30 seconds, and the answer still
carries a rationale and counterevidence for each verdict. If a request still overflows the window, bearscan
stops that stage at once and says why, and the summary shows `Review failed: <reason>` when no finding could
be triaged.

### One command

To avoid two terminals, add `--serve`: bearscan starts the server just for that scan and stops it when the
scan finishes.

```bash
bearscan scan --path . --llm llama --serve --model cyber-tiel
```

The model comes from `--model` (default `qwen-coder`). The first run still downloads the model, so that scan
waits for the download and load before it triages. If a server is already running at the base URL, `--serve`
reuses it and leaves it running. Keeping a server up with `bearscan model serve` stays faster for repeated
scans, since the model loads only once.

## Hardware and quantization

These are GGUF quantizations: smaller files use less RAM at some quality cost. The model must fit in RAM
(unified memory on Apple Silicon) with room left for the OS and the context window.

| RAM | Suggested |
|---|---|
| 16 GB | `qwen-coder`: ~9 GB of weights plus ~3 GB of cache at 32k. Tight; close other apps. |
| 32–36 GB | `qwen-coder`, or `cyber-tiel` at `UD-Q4_K_M`, which peaked at ~27 GB (21 GB of weights, 7 GB of cache and buffers) on a 36 GB laptop: close VMs and emulators first, or they get swapped out. |
| 48 GB+ | any `cyber-tiel` quant, up to `Q6`/`Q8` for best quality |

The Cyber-Tiel repo offers quants from `UD-IQ3_XXS` (~14 GB) to `UD-Q8_K_XL` (~39 GB); pass a different one
to `llama-server` directly if you want to trade size for quality.

## The models

| Alias | Hugging Face | Size | Notes |
|---|---|---|---|
| `qwen-coder` (default) | `unsloth/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M` | ~9 GB | Mainstream instruction-tuned coder. Recommended default. |
| `cyber-tiel` | `peculiar-ragdoll/Cyber-Tiel-Coder-35B-A3B-GGUF-MTP:UD-Q4_K_M` | ~22 GB | Security-focused 35B-A3B coder. |

> **About `cyber-tiel`.** It is an **uncensored / abliterated** build (its safety guardrails were removed)
> and is marketed with offensive-security benchmarks. In bearscan it is only ever asked to judge a finding
> and propose a fix, which is a defensive use, but it is **opt-in**: you must pass `--model cyber-tiel`, and
> you should run it only against code you own or are authorized to review. The default stays a mainstream
> coder on purpose.

## Use your own model

Any model `llama-server` can run works. Start it yourself and point bearscan at it:

```bash
llama-server -hf <org>/<repo>:<quant> --port 8080 --ctx-size 32768 --parallel 1
bearscan scan --path . --llm llama
```

Give it at least 32,768 tokens of context and a single slot: llama-server splits the window between parallel
slots, and a smaller window makes long prompts fail. For a server on a different host or port, add
`--llm-base-url http://<host>:<port>/v1`.
