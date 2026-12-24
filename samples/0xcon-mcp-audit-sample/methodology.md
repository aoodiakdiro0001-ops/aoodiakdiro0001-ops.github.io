# MCP Audit Methodology — MCPSentinelBaran (one-page summary)

Tool: **MCPSentinelBaran v1.0.2** — deterministic static scanner for MCP manifests,
tool lists, and `SKILL.md` files. Python 3.8+ standard library only. Read-only: it
never executes scanned content, never opens `.env` or private-key files (skipped by
name), needs no network access, and masks every secret it prints. Companion sample:
`sample_mcp_audit_report.md` (sanitized synthetic fixture, not a real client).

## 1. Scope & Authorization Boundaries

Work starts from a written scope: which configs, skills, and hosts are in bounds, what
evidence may be captured, and what is explicitly out. Scanning is read-only by design —
files are parsed, never executed. Any active probing beyond static review requires
separate authorization and an approval gate before it runs. Secrets encountered during
review are handled as evidence (masked on sight), never copied into reports in usable
form.

## 2. Static / Config & Tool-Permission Audit

Parse `mcp.json` / tool-list JSON and skill markdown, then apply 20 explainable rules
(`MS001`–`MS020`) in four groups: **supply chain** (unpinned `npx`/`uvx`, download piped
to shell, plaintext-HTTP endpoints, unpinned URL/git installs), **data theft** (SSH
material, `.env` dumps, credential stores, sensitive-source-plus-network-sink, encoded
payloads decoded and executed), **hidden power** (prompt-injection phrasing, system-prompt
extraction, read-only labels hiding write/delete actions, permission-bypass flags, shell
primitives, writes outside the project, network sinks carrying file contents), and
**secrets & tricks** (literal keys, private-key blocks, hidden unicode). A manual pass
covers what patterns alone cannot judge: least-privilege tool scope, input-schema bounds,
label-versus-action consistency, and spend limits with approval thresholds. Exit code 1
on any CRITICAL makes the scan a CI gate (`scan --no-color` for logs, `--json` for automation).

## 3. Runtime / Pre-Deployment Checks

Static findings decide what deserves a live probe; nothing active runs without approval.
Pre-deployment checks then exercise, inside authorized scope only: prompt-injection
resistance in tool text and retrieved content, data-exfiltration paths (sensitive source →
network sink), SSRF-shaped requests and redirect handling, and spend-limit enforcement
under repeated or manipulated invocations. In the companion sample all targets are inert
fixtures, so this stage is represented by the static verdict plus manual configuration
review — no live endpoint was contacted, and no runtime result is claimed.

## 4. Evidence Integrity & Signed Artifacts

Findings are reproducible by construction: fixed rules, quoted evidence lines, secrets
masked (`EXAM…00` style), and machine-readable output (`--json`, or
`--riskpilot-evidence` for a structured envelope). The evidence mode canonicalizes the
envelope as JCS (sorted keys, compact separators), records an idempotency key
(`mcpsentinel:evidence:<asset>:<commit>:<version>`), and always computes a SHA-256
`reportDigest` over the canonical bytes. When the operator supplies an Ed25519 key
externally (`--sign-key-hex`, key held outside the tool), the envelope additionally
carries an `ed25519-jcs-v1` signature and key ID; without a key the digest alone
anchors integrity, and no key material ever appears in output. The sample runs were
unsigned by design; their before/after digests are quoted in the sample report with
their timestamp, since re-runs mint fresh timestamps (finding counts and PASS/FAIL
status are the stable, reproducible part).

## 5. Remediation & Re-verification Handoff

Remediation order follows severity: remove exfiltration paths and bypass flags first,
then injection phrasing, pinning, transport, label honesty, and secret handling; close
with explicit spend limits. Fixes stay minimal and example-shaped — the hardened fixture
in the sample changes exactly the flagged lines and nothing else. Re-verification is a
fresh scan of the remediated tree: zero findings, exit 0, PASS evidence envelope, paired
with the original FAIL envelope as the before/after record. Residual risk is stated
plainly: static rules find known-bad patterns and cannot prove a server safe, so the
handoff names what was checked, what was not, and which runtime probes remain for the
owner's pre-deployment gate.

---

*Reporting grades in samples: High = tool CRITICAL, Medium = tool HIGH or manual
configuration gap, Low = tool LOW. Tool rules: MS001–MS020 as listed in §2.*
