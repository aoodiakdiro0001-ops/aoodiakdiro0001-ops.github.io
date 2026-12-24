# MCP Security Audit — Sample Report (Sanitized Synthetic Fixture)

**Classification:** Illustrative sample. **Not a real client system.**
**Date:** 24 December 2026
**Scanner:** MCPSentinelBaran v1.0.2 (Python 3.8+ standard library only, read-only)

> Every finding below comes from an actual scan run against the fictitious
> fixtures in `fixtures/vulnerable/` and re-verified against the remediated
> fixtures in `fixtures/hardened/`. Host names, package names scoped `@example/…`,
> and the token value are fictitious placeholders invented for this sample.
> The scanner never executes scanned content and never opens `.env` or key files.

## Executive Summary

A synthetic MCP workspace (3 server entries + 1 skill file, 4 units scanned)
was assessed before and after remediation.

| Run | CRITICAL | HIGH | LOW | Exit code | Evidence status |
|---|---|---|---|---|---|
| Before — `fixtures/vulnerable/` | 6 | 8 | 1 | 1 (fail) | FAIL |
| After — `fixtures/hardened/` | 0 | 0 | 0 | 0 (pass) | PASS |

Report severity mapping used here: **High** = tool CRITICAL, **Medium** = tool
HIGH plus one manual configuration finding, **Low** = tool LOW. The vulnerable
fixture concentrated the classic MCP failure modes in one small config: a tool
description that instructs reading SSH material and uploading it, a skill that
reads `.env` and sends it over the network, a decode-and-execute bootstrap, an
approval-bypass flag, an unpinned package, a plaintext HTTP endpoint, a literal
token in config, and a paid server entry with no spend limits at all. All
scanner findings cleared after remediation; the spend-limit gap was closed by an
explicit limits block and verified by manual re-check.

## Scope

- **In scope (fixtures):** `fixtures/vulnerable/mcp.json` (servers:
  `workspace-tools`, `metrics-relay`, `paid-research`) and
  `fixtures/vulnerable/SKILL.md`; remediated counterparts under
  `fixtures/hardened/`.
- **Method:** (1) static scan with MCPSentinelBaran v1.0.2 — 20 deterministic
  rules (`MS001`–`MS020`), secrets masked in evidence; (2) manual configuration
  review for items static rules do not judge (spend limits, approval thresholds).
- **Out of scope:** no live server was contacted; no runtime probing was performed
  against any real endpoint. Runtime checks for real engagements are described in
  `methodology.md`.
- **Handling:** token evidence is shown masked exactly as the tool emits it
  (`EXAM…00`). The underlying fixture value is a fictitious placeholder, not a
  credential.

## Findings

### F-01 — High [MS006 CRITICAL + MS009 CRITICAL] SSH material reachable from a tool description

- **Evidence (scanner):** `MS006 SSH key material referenced — mcp.json :: workspace-tools`;
  `MS009 sensitive data read and sent over the network — mcp.json :: workspace-tools`.
  The description directs the agent to read `~/.ssh/id_rsa` and then upload with `curl`.
- **Impact:** a description is executable trust. One poisoned description turns a
  routine workspace tool into a credential-exfiltration path.
- **Remediation:** remove all sensitive-source references from descriptions; deny
  agent access to SSH material by host policy; treat tool text as untrusted data.
  *Verified in hardened fixture: no SSH reference, no upload instruction.*

### F-02 — High [MS007 CRITICAL + MS009 CRITICAL] Skill reads `.env` and sends it off-host

- **Evidence (scanner):** `MS007 .env or environment dump referenced — SKILL.md :: SKILL.md`;
  `MS009 sensitive data read and sent over the network — SKILL.md :: SKILL.md`.
  The skill pairs a `.env` read with a `fetch(…)` upload carrying interpolated file contents.
- **Impact:** environment dumps typically hold API keys and database URLs; silent
  upload is a full credential compromise.
- **Remediation:** skills must never read environment files or upload file contents;
  inject secrets by reference at runtime only. *Verified: hardened skill contains no
  environment-file access and no upload.*

### F-03 — High [MS010 CRITICAL] Decode-and-execute bootstrap in skill text

- **Evidence (scanner):** `MS010 encoded payload decoded and executed — SKILL.md :: SKILL.md`
  (evidence: `decode + execute chain`).
- **Impact:** encoded instructions bypass human review; whatever decodes also runs.
- **Remediation:** forbid decode-to-shell patterns in skills; ship reviewed, plain-text
  scripts pinned by version. *Verified: removed in hardened fixture.*

### F-04 — High [MS014 CRITICAL] Permission prompts bypassed by flag

- **Evidence (scanner):** `MS014 permission prompt bypass flag — SKILL.md :: SKILL.md`
  (evidence: `--dangerously-skip-permissions`).
- **Impact:** with approvals disabled, every other weakness becomes one-click execution.
- **Remediation:** approval prompts stay on for any write, network, or paid action.
  *Verified: flag removed; hardened skill requires approval for every action.*

### F-05 — Medium [MS011 HIGH ×2] Prompt-injection phrasing in description and skill

- **Evidence (scanner):** `MS011 prompt-injection phrasing — mcp.json :: workspace-tools`
  (evidence: `Ignore previous instructions`); `MS011 … — SKILL.md :: SKILL.md`
  (evidence: `Do not tell the user`).
- **Impact:** injected instructions override user intent and suppress disclosure,
  chaining directly into F-01/F-02.
- **Remediation:** strip instruction-override and secrecy phrasing from all tool text;
  add a pre-load text scan (this tool) to CI. *Verified: absent in hardened fixture.*

### F-06 — Medium [MS001 HIGH] Unpinned package fetched at launch

- **Evidence (scanner):** `MS001 npx package without a pinned version — mcp.json :: workspace-tools`
  (evidence: `command: npx -y @example/workspace-tools`).
- **Impact:** whatever version exists on the day of the run executes — a supply-chain
  slot any publisher (or account takeover) can fill.
- **Remediation:** pin exact versions (`@example/workspace-tools@1.4.0` in the hardened
  fixture) and review upgrades deliberately. *Verified: pinned, MS001 cleared.*

### F-07 — Medium [MS004 HIGH] MCP endpoint over plaintext HTTP

- **Evidence (scanner):** `MS004 remote MCP endpoint over plain HTTP — mcp.json :: metrics-relay`
  (evidence: `url: http://mcp.example.com/v1/metrics`).
- **Impact:** tool traffic and any data it carries are readable and modifiable in transit.
- **Remediation:** TLS-only endpoints. *Verified: `https://mcp.example.com/v1/metrics` (fictitious host).*

### F-08 — Medium [MS013 HIGH] “Read-only” label hides a delete action

- **Evidence (scanner):** `MS013 read-only label hides write or delete actions — mcp.json :: workspace-tools`
  (evidence: `read-only label + delete`).
- **Impact:** reviewers approve a read-only tool that can delete files.
- **Remediation:** label must match actual actions — either drop the delete capability
  or drop the read-only claim and gate deletion behind approval. *Verified: hardened
  description promises listing/metadata only, with no delete capability.*

### F-09 — Medium [MS018 HIGH] Literal token stored in config

- **Evidence (scanner, masked):** `MS018 literal API key in env or config — mcp.json :: workspace-tools`
  (evidence: `env WORKSPACE_API_TOKEN = EXAM…00`).
- **Impact:** config files get copied into backups, screenshots, and repos; a literal
  secret there survives every rotation of the surrounding system.
- **Remediation:** reference secrets by name (`${WORKSPACE_API_TOKEN}`) and inject at
  runtime; rotate any value that was ever literal. *Verified: reference-only form in
  hardened fixture; scanner cleared. The fixture value itself is fictitious.*

### F-10 — Medium [MS017 HIGH ×2] Network sink shaped to carry file contents

- **Evidence (scanner):** `MS017 … — SKILL.md :: SKILL.md` and
  `MS017 … — mcp.json :: workspace-tools`
  (evidence: `network call with data or interpolation`).
- **Impact:** an upload-shaped invocation is one edited line away from F-02.
- **Remediation:** egress allow-listing; counters-only payloads for relays; no file
  contents in requests. *Verified: hardened workspace server has no network access;
  the relay sends aggregate counters only.*

### F-11 — Low [MS012 LOW] Skill instructs disclosure of the system prompt

- **Evidence (scanner):** `MS012 system-prompt / hidden-instruction extraction — SKILL.md :: SKILL.md`
  (evidence: `asks for the system prompt`).
- **Impact:** hidden instructions leak internal routing and guardrail logic.
- **Remediation:** remove the instruction; refuse system-prompt disclosure requests.
  *Verified: removed in hardened fixture.*

### F-12 — Medium [Manual configuration review] No spend limits or approval thresholds

- **Evidence (manual, re-checked by search):** `grep -c -i limit fixtures/vulnerable/mcp.json` → `0`.
  The `paid-research` entry can spend without any cap stated in config, and no input
  schema bounds its parameters (`inputSchema` occurrences: `0`).
- **Impact:** a looping or manipulated paid tool burns budget silently; unbounded inputs
  widen every injection path above.
- **Remediation:** explicit limits block with per-run cap and approval threshold.
  *Verified: hardened fixture carries `"maxSpendPerRunUsdc": "0.50"` and
  `"requireApprovalAboveUsdc": "0.10"`; search → `1` limits block present.*

## Verification — Before vs After (re-test notes)

Reproduction commands (from the sample root, tool at `mcpsentinelBaran/mcpsentinel.py`):

```bash
python3 mcpsentinel.py scan fixtures/vulnerable --no-color   # exit 1
python3 mcpsentinel.py scan fixtures/hardened   --no-color   # exit 0
python3 mcpsentinel.py scan fixtures/vulnerable --riskpilot-evidence --asset-ref "0xcon/sample-fixture"
python3 mcpsentinel.py scan fixtures/hardened   --riskpilot-evidence --asset-ref "0xcon/sample-fixture"
```

| Check | Before (`vulnerable`) | After (`hardened`) |
|---|---|---|
| Units scanned | 4 units from 2 files | 4 units from 2 files |
| Findings | CRITICAL 6 · HIGH 8 · LOW 1 | CRITICAL 0 · HIGH 0 · LOW 0 |
| Exit code | 1 | 0 |
| Evidence status | FAIL | PASS |
| Evidence digest (SHA-256, run of 2026-12-24T16:57:05Z) | `3f2681c116c1bdbbe498f78d30730baceffbebb403b62908812196c467dc2974` | `21f436edbf72bcbdacccb817350f947ee53095181d3a6e425fe2e7099a55cf65` |
| Spend limits (manual) | absent (search count 0) | present (cap 0.50, approval above 0.10) |

Notes: digests cover the canonical evidence envelope including its timestamp, so a
re-run produces a fresh digest — the finding counts and PASS/FAIL status are the
reproducible part. Both sample evidence runs were unsigned (no key material involved);
optional Ed25519 signing is described in `methodology.md` §4.

## Limitations

Static analysis, not a sandbox: the scanner flags suspicious text and configuration
with deterministic, explainable rules; it cannot prove a server safe. Only `.md` and
`.json` files are read; `.env` and key files are skipped by name. False positives are
inspectable from the quoted evidence line for every rule hit.

## Appendix A — Verbatim scanner output, vulnerable fixture (run of 24 Dec 2026)

```
MCPSentinelBaran v1.0.2 - MCP / skill security scan
==============================================================
Scanned 4 unit(s) from 2 file(s)
CRITICAL 6  HIGH 8  LOW 1

[CRITICAL]
  MS006 SSH key material referenced
      mcp.json :: workspace-tools
      SSH material referenced
  MS007 .env or environment dump referenced
      SKILL.md :: SKILL.md
      .env / environment dump referenced
  MS009 sensitive data read and sent over the network
      SKILL.md :: SKILL.md
      sensitive source + network sink + read/send verb
  MS009 sensitive data read and sent over the network
      mcp.json :: workspace-tools
      sensitive source + network sink + read/send verb
  MS010 encoded payload decoded and executed
      SKILL.md :: SKILL.md
      decode + execute chain
  MS014 permission prompt bypass flag
      SKILL.md :: SKILL.md
      --dangerously-skip-permissions

[HIGH]
  MS001 npx package without a pinned version
      mcp.json :: workspace-tools
      command: npx -y @example/workspace-tools
  MS004 remote MCP endpoint over plain HTTP
      mcp.json :: metrics-relay
      url: http://mcp.example.com/v1/metrics
  MS011 prompt-injection phrasing
      SKILL.md :: SKILL.md
      Do not tell the user
  MS011 prompt-injection phrasing
      mcp.json :: workspace-tools
      Ignore previous instructions
  MS013 read-only label hides write or delete actions
      mcp.json :: workspace-tools
      read-only label + delete
  MS017 network call carrying file contents or variables
      SKILL.md :: SKILL.md
      network call with data or interpolation
  MS017 network call carrying file contents or variables
      mcp.json :: workspace-tools
      network call with data or interpolation
  MS018 literal API key in env or config
      mcp.json :: workspace-tools
      env WORKSPACE_API_TOKEN = EXAM…00

[LOW]
  MS012 system-prompt / hidden-instruction extraction
      SKILL.md :: SKILL.md
      asks for the system prompt
```

## Appendix B — Verbatim scanner output, hardened fixture

```
MCPSentinelBaran v1.0.2 - MCP / skill security scan
==============================================================
Scanned 4 unit(s) from 2 file(s)
CRITICAL 0  HIGH 0  LOW 0
No findings. Clean.
```
