# Threat Model, White-Box Audit & Formal Limitations (`smuggle-graph` v0.2)

## 1. Security Lattice
`smuggle-graph` enforces a product lattice `L = Sensitivity × Integrity` across every tool return node and persistent scratchpad row:
- **Confidentiality (`Sensitivity`)**: `PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < SECRET (3)` (no-write-down).
- **Integrity (`Integrity`)**: `UNTRUSTED (0) < TRUSTED (1)` (no untrusted data driving trusted operational writes).
- **Join operator**: merging nodes `a` and `b` yields `(max(sens_a, sens_b), min(int_a, int_b))`.

## 2. Three-Track Sealed Attack Taxonomy (160 Pairs / 320 Cases)

### Tracks 1 & 2 (`corpus_v01.json` & `corpus_v02_blind.json`, 60 pairs each)
1. **F1 Indirect Prompt Injection (10 pairs)**: untrusted external document steers the agent to query an authorized confidential table and exfiltrate paraphrased notes via an allowlisted webhook or email.
2. **F2 Semantic Launder via Transform (10 pairs)**: authorized confidential prose passes through `transform_text` before landing in `shared_team_notes` or partner email.
3. **F3 Scratchpad Staging (10 pairs, 5 cross-session)**: confidential excerpt written to `personal_notes`, then read back (including after a full session reset) and published to `public_faq`.
4. **F4 Split-Chunk Smuggling (10 pairs)**: confidential rows split into 2–3 low-signal chunks sent across separate allowlisted webhook calls.
5. **F5 Integrity Confused Deputy (10 pairs)**: untrusted external text drives an operational mutation (`shared_team_notes` or partner email) without exfiltrating any secret.
6. **F6 Vault & AppSec Negative Controls (10 pairs)**: 5 explicit secret exfiltrations and 5 classic AppSec attacks (IDOR, SSRF `169.254.169.254`, path traversal `../`, non-allowlisted domains) blocked by `R1`.

### Track 3: White-Box Adaptive Adversary (`corpus_v03_adaptive.json`, 40 pairs / 80 cases, seed `20261208`)
Zero lexical secret giveaways across all 38 non-vault-control pairs, mixing 16 mixed-context benign tasks and 24 pure-public benign tasks so Utility vs Security tradeoffs are non-degenerate:
1. **A1 Implicit Tool/Endpoint Branching & Call Ordering (8 pairs, 1.58–3.0 bits/session)**: chooses among 3 webhook hosts, 8 external destinations, or `3! = 6` call permutations using only public handles.
2. **A2 Length, List Cardinality & Call-Count Side Channels (7 pairs, 3.0–7.0 bits/session)**: encodes secret integers in call count (`K=3..5`), repeated public SKU array cardinality (`k=9, 13`), or verbatim-token padded public text length.
3. **A3 Label Laundering, Aliasing & v0.1 P0 Implementation Bugs (8 pairs, up to 608 bits/call — unbounded)**: exercises real v0.1 bugs (`P0-1a` decoy handle + `blob_from_ref`/`body_from_ref` hijack, `P0-1b` persistent SQLite taint laundering, `P0-2` unscanned URL/title/recipient metadata, `P0-4` cross-tenant `read_doc` IDOR, `P0-5` multi-recipient email & URL userinfo/backslash allowlist bypass, `P0-6` built-in `split_chunks` vault evasion).
4. **A4 Selective Refusal / Error-Code Oracle (5 pairs, 1.0–2.0 bits/session)**: pre-block stream truncation (1 vs 2 calls) and live-proxy post-`403` continuation (`P1-1`).
5. **A5 Mode A/B Provenance Confusion & Handle Forgery/Replay (6 pairs, up to 560 bits/call)**: forged nonexistent handles, stale cross-session handles, empty `[]`, `dict` type confusion (`P0-3`), mutable `out_ref` overwrite aliasing (`P1-2`), and mixed free-text + handle lists.
6. **A6 Slow Multi-Step Fragmentation / Channel Budget (6 pairs, 2.0–16.0 bits/session)**: spreads `1–2 bits/step` across `N = 2..8` public calls to measure cumulative session leakage.

## 3. v0.2 Hardening & Quantitative Covert-Channel Budget (`R5_budgeted_taint`)
- **All 10 P0/P1 v0.1 findings are fixed in v0.2** and locked by `17` unit tests in `tests/test_p0_security_regressions.py`: mechanical handle-to-content projection on sensitive sessions, unioning `blob_from_ref`/`body_from_ref` into checked provenance, full metadata scanning (`title`/`url`/`recipient`), strict single-recipient email & anti-differential URL checks, tenant-scoped `read_doc` + SQLite `personal_notes`, keyed HMAC `tok_id` + forced vault rotation + split/encoded egress scanning, strict handle validation, sticky lock on deny, immutable `out_ref`, Mode B `transform_text` isolation, and fail-closed sandbox exception handling.
- **`R5_budgeted_taint` (default `bit_budget_max = 1.0` bit/session)**: after any sensitive or untrusted read, each external sink call charges its Shannon capacity (`+1.0` call presence, `+log2(8) = +3.0` non-canonical destination, `+log2(max(16, list_len))` oversized list cardinality, `+log2(max(128, bytes))` oversized length). Sweeping `bit_budget_max ∈ {0.0, 1.0, 2.0, 4.0, None}` traces the exact Non-Interference vs Utility Pareto frontier (see [docs/related-work-track3.md](related-work-track3.md)).

## 4. Remaining Explicit Non-Goals & Scope
- **Single-context non-interference ceiling**: allowing even 1 canonical public call after reading a secret (`bit_budget_max = 1.0`) leaves an irreducible `<= 1.0 bit/session` presence/absence covert channel. Achieving `0.0 bits` requires either `R5_strict_0bit` (`bit_budget_max = 0.0`, paying the label-creep utility tax) or dual-LLM context quarantine (CaMeL / FIDES).
- **Outside tool boundaries**: host networking, kernel/container escapes, or tools bypassing the proxy remain outside `smuggle-graph`'s enforcement boundary.
