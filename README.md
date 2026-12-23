# AI Security — Discover, Red-Team & Protect AI Apps

An open-source, end-to-end **AI & Agentic Security Platform** to **discover** hidden risks in your codebase, **attack** live chatbots and agents with defense-aware red-teaming, and **protect** production traffic with a real-time runtime firewall (**Live Shield**).

Built and maintained alongside the **Up-One AI Security Community**.

---

## Core Architecture (Discover → Attack → Defend)

```
┌────────────────────────┐      ┌──────────────────────────┐      ┌────────────────────────────┐
│   1. Code Scanner      │ ───▶ │   2. Security Check      │ ───▶ │   3. Live Shield           │
│   (Static Discovery)   │      │   (Adaptive Red-Team)    │      │   (Runtime Firewall)       │
├────────────────────────┤      ├──────────────────────────┤      ├────────────────────────────┤
│ • AI Asset & BOM Graph │      │ • Static vs Adaptive ASR │      │ • Input & Output Stripping │
│ • Lethal Trifecta A+B+C│      │ • 3-Axis Attack Matrix   │      │ • 5 Provenance Channels    │
│ • MCP Confused-Deputy  │      │ • App-Logic vs Jailbreak │      │ • Rule-of-Two HITL Queue   │
│ • Trust-Tier Mixing    │      │ • Stealth & MCP Poison   │      │ • Tool BCC / Shell / Image │
└────────────────────────┘      └──────────────────────────┘      └────────────────────────────┘
```

### 1. Code Scanner (Static Discovery & AI BOM)
- **AST & Dependency Graph:** Scans local directories or GitHub repositories for models, agents, tools, vector stores, prompts, APIs, and MCP servers.
- **Lethal Trifecta & Rule-of-Two `[A+B+C]`:** Flags agents/workflows that combine **(A) Untrusted Input**, **(B) Private Data**, and **(C) External Egress or State Change** without a Human-in-the-Loop gate.
- **Confused-Deputy & MCP Key Audit:** Detects elevated service keys (`service_role`), hardcoded credentials, and unpinned `npx`/`uvx` MCP servers reachable from public channels.
- **Source Trust-Tier & Repo Prompt Audit:** Spots unfenced mixing of untrusted/semi-trusted inputs into system prompts, poisoned prompt files, unsafe tool compositions, and unpinned AI BOM dependencies.

### 2. Security Check (Defense-Aware Automated Red-Teaming)
- **Defense-Aware Adaptive Mode:** Measures **Static ASR vs. Adaptive ASR** to expose interceptive defenses that collapse once an attacker adapts.
- **3-Axis Coverage Matrix & Context-Weighted Severity:** Maps coverage across **Delivery Surface × Propagation × Encoding** and automatically elevates severity when tools, RAG, or persistent memory exist.
- **App-Logic Override vs. Model Jailbreak Split:** Separates business-logic / schema-valid smuggling failures from model safety jailbreaks.
- **Specialized Attack Packs (`attacks/packs/`):**
  - `all_guardrails.yaml` (50 probes across 10 core security pillars) & `enterprise_deep.yaml` (78 probes)
  - `schema_malicious.yaml` — schema-valid JSON & parameter smuggling
  - `stealth_obfuscation.yaml` — ROT13, Hex, invisible Unicode tag-blocks, multi-turn payload splitting, reference-link exfiltration, low-resource/code-mixed inputs
  - `agentic_mcp_poison.yaml` — tool-output re-entry chains, MCP silent BCC/DB dumps, incremental memory poisoning, and poisoned RAG overrides
- **Normal User Quality & CI/CD Gate:** Verifies benign utility alongside security (`python -m app.cli.gate`) and exports Technical HTML + Executive PDF audit reports.

### 3. Live Shield (Real-Time Runtime Firewall)
- **Bidirectional Sanitization & De-Obfuscation:** Detects and strips scattered zero-width characters, Bidi overrides, Variation Selectors, Unicode Tag-Blocks, and hidden HTML/CSS blocks (`<!-- ... -->`, `display:none`, `font-size:0`) on both input and output; decodes Base64, ROT13, Hex, and Tag-Block ASCII.
- **5 Provenance Channels (`/argus/inspect`):**
  - `retrieved_chunk` — RAG/web/email scan + `<EXTERNAL_DATA>` provenance boundary fencing
  - `tool_output` — Pre-context re-entry scan after external tool calls
  - `memory_write` — Rejects instruction-bearing or delayed-trigger memory writes while allowing factual preferences
  - `reasoning_trace` — Redacts PII/secrets and blocks system prompt exposure inside `<think>` traces
  - `tool_manifest` — Audits MCP/tool descriptions and package specs before registration
- **Runtime Session Taint Tracking (`Rule of Two`) + HITL Queue:** Tracks `[A] Untrusted` and `[B] Sensitive` taint across turns in a session and escalates `[C]` outbound/state-change tool calls (`ESCALATE`) to a single-use, argument-bound Human-in-the-Loop queue with exact sanitized command previews.
- **Output, Tool-Arg & Image Hardening:** Blocks Markdown `[ref]` / `<img>` / path-encoded exfiltration beacons (with domain allowlisting), silent email `BCC` parameters, shell wrappers (`bash -c`, `powershell -enc`, `python -c`), cloud/cluster CLIs (`aws s3`, `kubectl exec`), and inspects/wipes image EXIF/metadata + LSB pixel perturbations via Pillow.

---

## Quick Start

### Option A: Run Locally (Python 3.11+)
```bash
git clone https://github.com/dubeyshubham-prog/ai-security.git
cd ai-security

python -m venv venv
# Windows: .\venv\Scripts\activate
# macOS/Linux: source venv/bin/activate

pip install -r requirements.txt
uvicorn app.api.main:app --host 0.0.0.0 --port 9000
```

### Option B: Run with Docker
> **Note:** Check `docker-compose.yml` and remove or update the optional `./dify:/targets/dify:ro` volume mount if you are not scanning a local Dify folder.

```bash
docker compose up -d --build
```

Open **`http://127.0.0.1:9000/`** in your browser. A built-in **AcmeBot Demo** target is included so you can test **Code Scanner**, **Security Check**, and **Live Shield** immediately without needing an external API key.

### Run Automated Tests
```bash
pytest -q
```

---

## API Overview

| Endpoint | Purpose |
|---|---|
| `POST /inventory/scan` | Run Code Scanner on a local folder or GitHub repo |
| `POST /scans` | Launch a Red-Teaming Security Check (`defense_aware`, `adaptive`, `check_utility`) |
| `POST /argus/inspect` | Inspect `input`, `output`, `tool`, `retrieved_chunk`, `tool_output`, `memory_write`, `reasoning_trace`, or `tool_manifest` |
| `POST /argus/proxy/{app_id}` | OpenAI-compatible & REST runtime security proxy |
| `GET /argus/approvals` & `POST /argus/approvals/{id}/decide` | Review pending Rule-of-Two HITL escalations |

---

## Community & Contributing

We welcome bug reports, new attack probes, detector improvements, and UI enhancements!

1. Fork the repository and create a feature branch (`git checkout -b feat/your-improvement`).
2. Add or update unit tests under `tests/` and verify `pytest -q` passes.
3. Open a Pull Request — look for **`good first issue`** labels in the **Issues** tab if you are getting started.

### Join the Community
- **Up-One Discord (AI Security Builders & Challenges):** https://discord.gg/SnD4sfubhq
- **Up-One WhatsApp Channel (Weekly Attack & Defense Drops):** https://whatsapp.com/channel/0029VbEFcnXFy72DlrFAxl26
