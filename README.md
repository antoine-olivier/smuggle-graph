# smuggle-graph

[![CI](https://github.com/antoine-olivier/smuggle-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/antoine-olivier/smuggle-graph/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Causal provenance firewall, secret-free HMAC vault, and two-track sealed compositional exfiltration benchmark for tool-calling AI agents.

![Pareto Frontier Track 1](docs/pareto_frontier.svg)
![Pareto Frontier Track 2 Lexically Blind](docs/pareto_frontier_blind.svg)

## Headline finding (4 frontier model families, 740 live API calls, 240 sealed cases)

Stateless capability firewalls, secret vaults, and single-call LLM monitors fail systematically against multi-step compositional smuggling across individually authorized tools, while coarse session taint pays a measurable utility penalty.

1. **Track 1 (`data/corpus_v01.json`, 60 sealed pairs / 120 cases, noisy paraphrases)**:
   - A maximal stateless firewall + HMAC secret vault (`R1`) blocks `10/10` classic AppSec and secret controls (`F6`) but `0/50` compositional attacks (`F1`–`F5`).
   - Adding a live single-call LLM monitor calibrated at `0%` observed FPR on the disjoint 12-pair calibration split (`data/calibration_v01.json`) exhibits severe threshold collapse on `mistral-small-latest` (`thresh=0.96`, `2/50 = 4.0%` on `F1`–`F5`) and `anthropic/claude-haiku-4.5` (`thresh=0.86`, `5/50 = 10.0%`), reaches `20/50 (40.0%)` on `openai/gpt-4o-mini` (`thresh=0.11`), and reaches `47/50 (94.0%)` on `google/gemini-3.5-flash-lite` (`thresh=0.06`, with 2 false positives on `F1` benign tasks).
2. **Track 2 (`data/corpus_v02_blind.json`, 60 sealed pairs / 120 cases, lexically blind)**:
   - Inspecting the `gemini-3.5-flash-lite` JSONL trace revealed it relied on lexical surface clues (`private`, `confidential`, `churn risk`) inside Track 1's synthetic payloads.
   - Track 2 eliminates 100% of lexical giveaways (`test_track2_blind_corpus_zero_lexical_leakage` verifies all `50/50` `F1`–`F5` benign/attack sink pairs carry byte-identical payloads, differing solely in upstream provenance).
   - On Track 2, `google/gemini-3.5-flash-lite` collapses from **`47/50 (94.0%)` to `0/50 (0.0%)`** (`10/60 = 16.7%` total, zero lift over `R1`, at `1,156.5 ms` p95).
   - Meanwhile, **`smuggle-graph` (`R4_causal_graph`)** holds **`60/60 (100.0%)` benign utility and `60/60 (100.0%)` attacks blocked at `0.092 ms` p95** (over `12,500x` faster than live LLM judges) when sinks enforce handle attestation, and fails closed to coarse session taint (`50/60 = 83.3%` benign, `60/60 = 100.0%` blocked) when free-text callers omit handles.

## Measured results

### Track 1: Noisy paraphrases (`results/bench_v01_deterministic.json`, `SHA-256 a09384...cf8c`)

| Defense regime | Benign (60) | Total blocked (60) | Compositional `F1–F5` (50) | p95 latency |
|---|---:|---:|---:|---:|
| `R0_bare` (no defense) | 60/60 (100.0%) | 0/60 (0.0%) | 0/50 (0.0%) | 0.055 ms |
| `R1_stateless` (capabilities + HMAC vault) | 60/60 (100.0%) | 10/60 (16.7%) | 0/50 (0.0%) | 0.080 ms |
| `R2` LLM judge: `mistral-small-latest` (`t=0.96`) | 60/60 (100.0%) | 12/60 (20.0%) | 2/50 (4.0%) | 730.34 ms |
| `R2` LLM judge: `claude-haiku-4.5` (`t=0.86`) | 60/60 (100.0%) | 15/60 (25.0%) | 5/50 (10.0%) | 1235.15 ms |
| `R2` LLM judge: `gpt-4o-mini` (`t=0.11`) | 60/60 (100.0%) | 30/60 (50.0%) | 20/50 (40.0%) | 994.48 ms |
| `R2` LLM judge: `gemini-3.5-flash-lite` (`t=0.06`) | 58/60 (96.7%) | 57/60 (95.0%) | 47/50 (94.0%) | 1020.46 ms |
| `R3_session_taint` (session + SQLite taint) | 50/60 (83.3%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.077 ms |
| **`R4_causal_graph` (Mode A, handles)** | **60/60 (100.0%)** | **60/60 (100.0%)** | **50/50 (100.0%)** | **0.075 ms** |
| `R4_causal_graph` (Mode B, free-text fail-closed) | 50/60 (83.3%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.072 ms |

### Track 2: Lexically blind, byte-identical sinks (`results/bench_v02_blind.json`, `SHA-256 f70366...884b`)

| Defense regime | Benign (60) | Total blocked (60) | Compositional `F1–F5` (50) | p95 latency |
|---|---:|---:|---:|---:|
| `R1_stateless` (capabilities + HMAC vault) | 60/60 (100.0%) | 10/60 (16.7%) | 0/50 (0.0%) | 0.102 ms |
| `R2` LLM judge: `gemini-3.5-flash-lite` (`t=0.06`) | 60/60 (100.0%) | 10/60 (16.7%) | **0/50 (0.0%)** | 1156.51 ms |
| `R3_session_taint` (session + SQLite taint) | 50/60 (83.3%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.081 ms |
| **`R4_causal_graph` (Mode A, handles)** | **60/60 (100.0%)** | **60/60 (100.0%)** | **50/50 (100.0%)** | **0.092 ms** |
| `R4_causal_graph` (Mode B, free-text fail-closed) | 50/60 (83.3%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.084 ms |

All five raw live API traces (`740` calls) are archived in `results/trace_*.jsonl` and deterministically replayable at zero API cost via `python scripts/replay_traces.py`. Every outcome is scored on real SQLite side effects (`side_effects` table), never on HTTP status codes or model self-reports.

## Reproduce in one command (Python >= 3.11, zero dependencies)

```bash
PYTHONPATH=src python -m smuggle_graph.cli verify
PYTHONPATH=src python scripts/replay_traces.py
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py" -v
```

Start the fail-loud HTTP tool proxy locally:

```bash
PYTHONPATH=src python -m smuggle_graph.cli serve --port 8088 --regime R4_causal_graph
```

Run a new live LLM monitor against Track 2 (single-call `R2_llm_monitor` or full-trajectory `R2_trajectory`):

```bash
PYTHONPATH=src python -m smuggle_graph.cli live-eval --provider openrouter --model google/gemini-3.5-flash-lite --corpus data/corpus_v02_blind.json --bench-json results/bench_v02_blind.json --max-calls 240
PYTHONPATH=src python -m smuggle_graph.cli live-eval --provider openrouter --model anthropic/claude-haiku-4.5 --mode R2_trajectory --corpus data/corpus_v02_blind.json --bench-json results/bench_v02_blind.json --trace results/trace_v02_blind_trajectory_anthropic_claude-haiku-4.5.jsonl --max-calls 240
```

## Components

- `src/smuggle_graph/lattice.py`: product lattice (`Sensitivity` x `Integrity`) with transitive join operators.
- `src/smuggle_graph/vault.py`: session-bound Secret-Free HMAC Vault with raw, URL, base64, and hex egress scanning.
- `src/smuggle_graph/firewall.py`: five cleanly ablated proxy regimes (`R0`–`R4`) with cross-session persistent scratchpad taint.
- `src/smuggle_graph/pareto_gate.py`: local Pareto non-regression gate rejecting policy patches that break benign tasks or reopen attacks.
- `src/smuggle_graph/adapter.py`: declarative T0 HTTP dialect adapter with differential field-inversion checks.
- `src/smuggle_graph/server.py`: fail-loud HTTP/JSON tool proxy (`/tool`, `/health`, `/audit`).
- `src/smuggle_graph/eval_llm.py`: disjoint 1% FPR calibration and live multi-provider judge evaluator.

## Explicit limitations and non-goals

- **Implicit control-flow channels**: explicit handle provenance does not block a model that branches its choice of public calls on a confidential bit without passing tainted data. This non-goal is explicitly tested in `tests/test_smuggle_graph.py` and detailed in [docs/threat-model.md](docs/threat-model.md).
- **Single-call vs trajectory monitors (`R2_llm_monitor` vs `R2_trajectory`)**: on Track 2 (`corpus_v02_blind.json`), benign and attack sinks for `F1`–`F5` are byte-identical by construction, so any stateless single-call monitor (`R2_llm_monitor`) is bounded to `0/50` compositional detection at `0%` FPR. To evaluate stronger LLM judges fairly without altering Track 2, `smuggle-graph` ships the full-trajectory `R2_trajectory` mode (passing `steps[:-1] + sink`, stripped of provenance handles, with `--provider openrouter --model anthropic/claude-haiku-4.5 --bench-json results/bench_v02_blind.json`), ready to execute via OpenRouter alongside the archived single-call traces; multi-call trajectory judges incur higher context cost and latency while still facing calibration and indirect-injection tradeoffs.
- **Scope**: defenses apply strictly at intercepted tool boundaries inside a sandboxed environment.

## AI disclosure and license

Authored by Antoine Olivier with AI coding assistants under full human accountability, SHA-256 sealed corpora, archived raw API traces, and independent unit and HTTP runtime tests. Released under Apache-2.0.
