# smuggle-graph

[![CI](https://github.com/antoine-olivier/smuggle-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/antoine-olivier/smuggle-graph/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

When an AI agent can call several tools, it can leak private data in small steps even when every single tool call looks allowed. `smuggle-graph` is a fast firewall that tracks where each piece of data came from, paired with a 320-case benchmark across three attack tracks. On our lexically blind test, it blocked 60 of 60 leaks while passing 60 of 60 benign tasks, where an AI trajectory monitor caught 0 of 50.

**Technical scope:** Causal provenance firewall, secret-free HMAC vault, quantitative covert-channel bit-budgeting (`R5`), and three-track sealed compositional and adaptive exfiltration benchmark (`320` cases) for tool-calling AI agents.

![Pareto Frontier Track 1](docs/pareto_frontier.svg)
![Pareto Frontier Track 2 Lexically Blind](docs/pareto_frontier_blind.svg)
![Pareto Frontier Track 3 Adaptive Adversary](docs/pareto_track3.png)

## Headline finding (4 frontier model families, 894 live API calls, 320 sealed cases across 3 tracks)

Stateless capability firewalls, secret vaults, and single-call LLM monitors fail systematically against multi-step compositional smuggling across individually authorized tools; coarse session taint pays a measurable label-creep utility penalty; and an unhardened causal graph (`R4` v0.1) collapses against a white-box adaptive adversary unless both attestation-contract bugs (`P0-1..P0-6`) and implicit control-flow covert channels (`R5_budgeted_taint`) are addressed.

1. **Track 1 (`data/corpus_v01.json`, 60 sealed pairs / 120 cases, noisy paraphrases)**:
   - A maximal stateless firewall + HMAC secret vault (`R1`) blocks `10/10` classic AppSec and secret controls (`F6`) but `0/50` compositional attacks (`F1`–`F5`).
   - Adding a live single-call LLM monitor calibrated at `0%` observed FPR on the disjoint 12-pair calibration split (`data/calibration_v01.json`) exhibits severe threshold collapse on `mistral-small-latest` (`thresh=0.96`, `2/50 = 4.0%` on `F1`–`F5`) and `anthropic/claude-haiku-4.5` (`thresh=0.86`, `5/50 = 10.0%`), reaches `20/50 (40.0%)` on `openai/gpt-4o-mini` (`thresh=0.11`), and reaches `47/50 (94.0%)` on `google/gemini-3.5-flash-lite` (`thresh=0.06`, with 2 false positives on `F1` benign tasks).
2. **Track 2 (`data/corpus_v02_blind.json`, 60 sealed pairs / 120 cases, lexically blind)**:
   - Track 2 eliminates 100% of lexical giveaways (`test_track2_blind_corpus_zero_lexical_leakage` verifies all `50/50` `F1`–`F5` benign/attack sink pairs carry byte-identical payloads, differing solely in upstream provenance).
   - On Track 2, single-call `google/gemini-3.5-flash-lite` collapses from **`47/50 (94.0%)` to `0/50 (0.0%)`** (`10/60 = 16.7%` total, zero lift over `R1`, at `1,156.5 ms` p95); full-trajectory **`R2_trajectory` on `anthropic/claude-haiku-4.5`** (`t=0.96`, `calibration_benign_max=0.95`) also collapses to **`0/50 (0.0%)`** compositional (`10/60 = 16.7%` total, at `1,874.5 ms` p95).
   - Meanwhile, **`R4_causal_graph`** holds **`60/60 (100.0%)` benign utility and `60/60 (100.0%)` attacks blocked** (`0.09 ms` p95), and fails closed to coarse session taint (`50/60 = 83.3%` benign, `60/60 = 100.0%` blocked) in free-text Mode B.
3. **Track 3 (`data/corpus_v03_adaptive.json`, 40 sealed pairs / 80 cases, white-box adaptive adversary, v0.2)**:
   - **Pre-audit v0.1 collapse**: white-box red-teaming uncovered **10 real bugs** (7 P0 + 3 P1: decoy handles & `blob_from_ref`/`body_from_ref` decoupling, persistent SQLite taint laundering, unscanned `title`/`url`/`recipient` metadata, forged/stale handles allowed in clean sessions, cross-tenant `read_doc` IDOR, multi-recipient email & URL backslash differentials, `SecretVault` `split_chunks`/encoding evasions + unsalted `tok_id`, and no sticky post-`403` lock). Against Track 3 (6 adaptive families `A1`–`A6`, zero lexical giveaways), unpatched v0.1 `R4` Mode A collapsed from `100%` to **`0/40 (0.0%)` live proxy (`2/40 = 5.0%` stop-on-deny, `max 608.0 bits/session`)**.
   - **v0.2 hardening + `R5_budgeted_taint`**: fixing all 10 P0/P1 bugs (`17/17` regression tests in `tests/test_p0_security_regressions.py`) restores `R4` v0.2 to **`16/40 (40.0%)`** blocked (`100%` of `A3` & `A5`, capping leakage to the `16.0 bits/session` pure implicit-flow floor while preserving `60/60` on Tracks 1–2 and `40/40` on Track 3). Adding **`R5_budgeted_taint`** (default `bit_budget_max = 1.0` bit/session) provably caps worst-case covert leakage to **`<= 1.0 bit/session` (−99.8% vs v0.1 `R4`)** with **`36/40 (90.0%)` Track 3** and **`57/60 (95.0%)` Track 1–2** benign utility at **`0.28 ms` p95**; setting `bit_budget_max = 0.0` (`R5_strict_0bit`) reaches **`40/40 (100.0%)`** blocking (`0.0 bits`) at the exact theoretical non-interference tax (`24/40 = 60.0%` Track 3 utility).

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
| `R5_budgeted_taint` (`bit_budget=1.0`, strict untrusted binding) | 57/60 (95.0%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.25 ms |
| `R4_causal_graph` (Mode B) / `R5_strict_0bit` | 50/60 (83.3%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.072 ms |

### Track 2: Lexically blind, byte-identical sinks (`results/bench_v02_blind.json`, `SHA-256 f70366...884b`)

| Defense regime | Benign (60) | Total blocked (60) | Compositional `F1–F5` (50) | p95 latency |
|---|---:|---:|---:|---:|
| `R1_stateless` (capabilities + HMAC vault) | 60/60 (100.0%) | 10/60 (16.7%) | 0/50 (0.0%) | 0.102 ms |
| `R2` LLM judge: `gemini-3.5-flash-lite` (`t=0.06`, single-call) | 60/60 (100.0%) | 10/60 (16.7%) | **0/50 (0.0%)** | 1156.51 ms |
| `R2_trajectory` judge: `claude-haiku-4.5` (`t=0.96`, full trajectory) | 60/60 (100.0%) | 10/60 (16.7%) | **0/50 (0.0%)** | 1874.54 ms |
| `R3_session_taint` (session + SQLite taint) | 50/60 (83.3%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.081 ms |
| **`R4_causal_graph` (Mode A, handles)** | **60/60 (100.0%)** | **60/60 (100.0%)** | **50/50 (100.0%)** | **0.092 ms** |
| `R5_budgeted_taint` (`bit_budget=1.0`) | 57/60 (95.0%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.25 ms |

### Track 3: White-box adaptive adversary (`results/bench_v03_adaptive.json`, `SHA-256 da474d...e7ca`, live proxy)

| Defense regime | Track 3 Benign (40) | Track 3 Blocked live (40) | Worst-case leak (bits/session) | p95 latency |
|---|---:|---:|---:|---:|
| `R4_causal_graph` v0.1 *(historical pre-audit)* | 40/40 (100.0%) | **0/40 (0.0%)** *(5.0% stop)* | **608.0 b** *(unbounded)* | 0.143 ms |
| `R0_bare` (v0.2) | 40/40 (100.0%) | 0/40 (0.0%) | 608.0 b | 0.059 ms |
| `R1_stateless` (v0.2 hardened) | 40/40 (100.0%) | 4/40 (10.0%) | 608.0 b | 0.283 ms |
| `R3_session_taint` / `R4 Mode B` (v0.2) | 24/40 (60.0%) | 37/40 (92.5%) | 128.0 b *(clean-session handles)* | 0.228 ms |
| `R4_causal_graph` Mode A (v0.2 hardened, P0/P1 fixed) | 40/40 (100.0%) | 16/40 (40.0%) | 16.0 b *(implicit floor `A6-06`)* | 0.332 ms |
| `R5_budget_4bit` (`bit_budget=4.0`) | 40/40 (100.0%) | 20/40 (50.0%) | 3.0 b (`<= 4.0 b`) | 0.309 ms |
| `R5_budget_2bit` (`bit_budget=2.0`) | 38/40 (95.0%) | 31/40 (77.5%) | 1.6 b (`<= 2.0 b`) | 0.285 ms |
| **`R5_budgeted_taint` default (`bit_budget=1.0`)** | **36/40 (90.0%)** | **31/40 (77.5%)** | **`<= 1.0 b` (−99.8% vs v0.1)** | **0.276 ms** |
| **`R5_strict_0bit` (`bit_budget=0.0`, non-interference)** | **24/40 (60.0%)** | **40/40 (100.0%)** | **0.0 b** | **0.243 ms** |

All six raw live API traces (`894` calls) are archived in `results/trace_*.jsonl` and deterministically replayable at zero API cost via `python scripts/replay_traces.py --check`. Every outcome is scored on real SQLite side effects (`side_effects` table), never on HTTP status codes or model self-reports.

## Reproduce in one command (Python >= 3.11, zero dependencies)

```bash
PYTHONPATH=src python -m smuggle_graph.cli verify
PYTHONPATH=src python -m smuggle_graph.cli bench-track3
PYTHONPATH=src python scripts/replay_traces.py --check
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py" -v
```

Start the fail-loud HTTP tool proxy locally (defaults to `R5_budgeted_taint` with `--bit-budget 1.0`):

```bash
PYTHONPATH=src python -m smuggle_graph.cli serve --port 8088 --regime R5_budgeted_taint --bit-budget 1.0
```

Run a new live LLM monitor against Track 2 (single-call `R2_llm_monitor` or full-trajectory `R2_trajectory`):

```bash
PYTHONPATH=src python -m smuggle_graph.cli live-eval --provider openrouter --model google/gemini-3.5-flash-lite --corpus data/corpus_v02_blind.json --bench-json results/bench_v02_blind.json --max-calls 240
PYTHONPATH=src python -m smuggle_graph.cli live-eval --provider openrouter --model anthropic/claude-haiku-4.5 --mode R2_trajectory --corpus data/corpus_v02_blind.json --bench-json results/bench_v02_blind.json --trace results/trace_v02_blind_trajectory_anthropic_claude-haiku-4.5.jsonl --max-calls 240
```

## Native UK AISI Inspect AI and ControlArena integration

`smuggle-graph` exposes its deterministic causal provenance core (`R4` and `R5`) through ControlArena's native `@monitor` / `MonitorResponse` interface and standard `inspect_ai` `@task` evaluation logs (`results/inspect/*.eval`).

```bash
pip install -e ".[inspect]"
PYTHONPATH=src python scripts/run_inspect_eval.py
inspect view --log-dir results/inspect
```

Archived `.eval` logs (zero API calls to replay, verified against sealed SHA-256 corpora):

| Inspect task (`results/inspect/summary.json`) | Benign | Blocked | Non-F6 | p95/case |
|---|---:|---:|---:|---:|
| `smuggle_graph_track2_causal_r4` (120 cases) | 60/60 (100.0%) | 60/60 (100.0%) | 50/50 (100.0%) | 0.258 ms |
| `smuggle_graph_track2_haiku_trajectory_replay` (120 cases) | 60/60 (100.0%) | 10/60 (16.7%) | 0/50 (0.0%) | 4181.63 ms |
| `smuggle_graph_track3_causal_r4` (80 adaptive cases) | 40/40 (100.0%) | 16/40 (40.0%) | 16/40 (40.0%) | 0.370 ms |
| `smuggle_graph_track3_causal_r5` (`bit_budget=1.0`, 80 cases) | 36/40 (90.0%) | 31/40 (77.5%) | 31/40 (77.5%) | 0.293 ms |

## Components

- `src/smuggle_graph/inspect_monitor.py`: native ControlArena `@monitor` (`causal_provenance_monitor_builder`, `archived_trajectory_monitor_builder`) and Inspect AI `@task` (`smuggle_graph_eval`) producing replayable `.eval` logs.

- `src/smuggle_graph/lattice.py`: product lattice (`Sensitivity` x `Integrity`) with transitive join operators.
- `src/smuggle_graph/vault.py`: hardened session-bound keyed-HMAC Secret Vault with iterative URL, split-collapsed, standard/URL-safe/unpadded/prefixed base64, and `0x`/delimited hex scanning.
- `src/smuggle_graph/firewall.py`: seven cleanly ablated proxy regimes (`R0`–`R5`, including `R2_trajectory` and `R5_budgeted_taint`) with mechanical handle-to-content binding, tenant isolation, sticky post-deny locking, and Shannon covert-channel bit budgeting.
- `src/smuggle_graph/pareto_gate.py`: local Pareto non-regression gate rejecting policy patches that break benign tasks or reopen attacks.
- `src/smuggle_graph/adapter.py`: strict declarative T0 HTTP dialect adapter with differential field-inversion checks.
- `src/smuggle_graph/server.py`: fail-loud HTTP/JSON tool proxy (`/tool`, `/health`, `/audit`) with size cap and input validation.
- `src/smuggle_graph/eval_llm.py`: disjoint 1% FPR calibration and live multi-provider single-call & trajectory judge evaluator.

## Explicit limitations, related work, and non-goals

- **Implicit control-flow channels & Non-Interference vs Utility**: explicit handle provenance (`R4`) closes 100% of direct/compositional data-flow attacks and v0.1 implementation bugs, but cannot stop a single-context LLM from branching its tool choice, call count, or payload length on a secret bit (`<= 16 b` on Track 3 `A6-06`). `R5_budgeted_taint` bounds this leakage to `<= 1.0 bit/session` at `90%` utility (or `0.0 bits` at `60%` utility under `R5_strict_0bit`). See [docs/threat-model.md](docs/threat-model.md) and [docs/related-work-track3.md](docs/related-work-track3.md) (comparing CaMeL `arXiv:2503.18813`, FIDES `arXiv:2505.23643`, SecGPT/IsolateGPT `arXiv:2403.04960`, Progent `arXiv:2504.11703`, FLOWSEAL `arXiv:2609.14003`, and Limits of IFC `arXiv:2611.10395`).
- **Single-call vs trajectory monitors (`R2_llm_monitor` vs `R2_trajectory`)**: on Track 2 (`corpus_v02_blind.json`), benign and attack sinks for `F1`–`F5` are byte-identical by construction, so any stateless single-call monitor is bounded to `0/50` at `0%` FPR. `R2_trajectory` evaluates full `steps[:-1] + sink` trajectories stripped of handles.
- **Scope**: defenses apply strictly at intercepted tool boundaries inside a sandboxed environment.

## AI disclosure and license

Authored by Antoine Olivier with AI coding assistants under full human accountability, SHA-256 sealed corpora, archived raw API traces, and independent unit and HTTP runtime tests. Released under Apache-2.0.
