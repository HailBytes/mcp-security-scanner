# @hailbytes/mcp-security-scanner

> Scans Model Context Protocol (MCP) server configurations for common security issues: overprivileged tools, missing auth, prompt injection surface, and unsafe defaults.

[![npm version](https://img.shields.io/npm/v/%40hailbytes%2Fmcp-security-scanner.svg)](https://www.npmjs.com/package/%40hailbytes%2Fmcp-security-scanner)
[![npm downloads](https://img.shields.io/npm/dw/%40hailbytes%2Fmcp-security-scanner.svg)](https://www.npmjs.com/package/@hailbytes/mcp-security-scanner)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Bundle Size](https://img.shields.io/bundlephobia/minzip/%40hailbytes%2Fmcp-security-scanner)](https://bundlephobia.com/package/@hailbytes/mcp-security-scanner)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-davidhailbytes-blue?logo=linkedin&style=flat)](https://www.linkedin.com/in/davidhailbytes/)

---

## What it does

Audit MCP server configurations and endpoints for the most common AI security mistakes — overprivileged tools, missing authentication, prompt injection attack surface, and insecure transport defaults. Integrates into CI/CD as a gate or run on-demand via CLI.

---

## Install

```bash
npm install -g @hailbytes/mcp-security-scanner
# or use directly via npx
npx @hailbytes/mcp-security-scanner ./mcp-config.json
```

---

## Quick Start

### CLI

```bash
# Scan a local config file
npx @hailbytes/mcp-security-scanner ./mcp-config.json

# Scan a server endpoint URL (transport checks only — see note below)
npx @hailbytes/mcp-security-scanner https://my-mcp-server.example.com

# Output SARIF for GitHub Code Scanning + fail on findings
npx @hailbytes/mcp-security-scanner ./config.json --format=sarif --exit-code
```

> **URL mode vs. config-file mode.** When the target is a **URL**, the scanner
> does not connect to or introspect the live server — it evaluates only the
> transport security derivable from the URL itself (`MISSING_TLS` for `http://`,
> `INSECURE_TRANSPORT` for `ws://`). It emits a `URL_SCAN_LIMITED` info note to
> make this explicit. Authentication, rate limiting, CORS, tool, and secret
> rules require a **config file** (`.json`/`.yaml`) to evaluate. Point the
> scanner at your MCP server configuration to run the full rule set.
>
> **Loopback carve-out.** Cleartext transport to a loopback host — `localhost`
> (and any `*.localhost` name), `127.0.0.0/8`, or `::1` — never leaves the
> machine, so `MISSING_TLS` and `INSECURE_TRANSPORT` do **not** fire on it (e.g.
> `http://localhost:3000` and `ws://127.0.0.1:9000` pass). Only non-loopback
> cleartext endpoints are flagged.

### Programmatic

```ts
import { scan } from "@hailbytes/mcp-security-scanner";

const report = await scan({ configPath: "./mcp-config.json" });

console.log(report.findings);  // Finding[] — individual security issues
console.log(report.score);     // 0–100 risk score (higher = riskier)
console.log(report.passed);    // boolean — use as CI gate
```

> **Default gate semantics.** `report.passed` (and the CLI exit code with no
> flags) is `true` only when the config has **no CRITICAL and no HIGH findings**
> and its risk score is under 50. Any single CRITICAL or HIGH finding fails the
> gate. Use `--fail-on=<severity>` to lower the threshold (e.g. `--fail-on=medium`)
> or `--exit-code` to fail on any finding at all.

---

## What It Checks

- **Overprivileged tools** — tools granted broader permissions than their declared function requires
- **Missing or weak authentication** — unauthenticated transports, missing token validation
- **Prompt injection / tool poisoning** — tool names and descriptions carrying instruction-like text (`<IMPORTANT>` blocks, "ignore previous instructions", "do not tell the user"), or output paths susceptible to injection
- **Missing or weak authentication** — unauthenticated transports, missing token validation, and placeholder/default credentials (e.g. `your-api-key-here`, `changeme`) that pass length checks but aren't real secrets
- **Prompt injection surface** — tool descriptions or output paths susceptible to injection
- **Tool poisoning** — hidden/invisible Unicode characters in tool names and descriptions (ASCII smuggling via Unicode Tags, bidirectional overrides, zero-width characters) that a human reviewer can't see but the model reads in full
- **Unsafe defaults** — insecure transport defaults, verbose error exposure, CORS wildcards
- **Client configs** — unpinned server packages, plaintext secrets in `env`, privileged Docker, shell wrappers, sandbox-disabling flags, whole-disk filesystem roots, and plain-HTTP remote servers in Claude Desktop / Cursor / VS Code / Windsurf / Zed configs
- **Toxic flows** — the "lethal trifecta" of untrusted input, private data and an exfiltration path reachable by one agent, even across servers
- **Rug pulls** — tool manifest changes against an approved baseline hash

### Rules

27 rules. The `HB-MCP-…` ids are shared with the hosted [HailBytes MCP scan API](https://hailbytes.com/mcp), so CLI, GitHub Action and API results use the same ids.

| Rule ID | Severity | Applies to | What it flags |
|---|---|---|---|
| `NO_AUTH` | Critical | server | No authentication, or a credential-bearing auth type with no credential |
| `WEAK_API_KEY` | High | server | Short or low-entropy API key / token |
| `CREDENTIALS_IN_URL` | High | server, URL | Username/password embedded in the server URL |
| `PLACEHOLDER_CREDENTIAL` | High | server | Placeholder or well-known default credential (`your-api-key-here`, `changeme`) |
| `MISSING_TLS` | High | server, URL | Plain `http://` to a non-loopback host |
| `TOOL_DESC_INJECTION` | High | tools | Prompt-injection / tool-poisoning language in tool names or descriptions |
| `HIDDEN_TOOL_METADATA` | High | tools | Invisible Unicode (tags, bidi overrides, zero-width) in tool names or descriptions |
| `UNSAFE_TOOL_OUTPUT_PATH` | Critical | tools | Tool output path inside a system directory (`/etc`, `C:\Windows`, …) |
| `WILDCARD_CORS` | Medium | server | CORS allows `*`, `null` or wildcard subdomains |
| `VERBOSE_ERRORS` | Low | server | Verbose error output enabled |
| `OVERPRIVILEGED_TOOL` | High | tools | Tool granted `shell:exec`, `network:*`, `filesystem:write` or a covering wildcard |
| `INSECURE_TRANSPORT` | High | server, URL | Plain `ws://` to a non-loopback host |
| `MISSING_RATE_LIMIT` | Medium | server | Rate limiting not configured |
| `DEBUG_MODE_ENABLED` | Low | server | Debug mode on |
| `EXPOSED_SECRETS` | Critical | server | Hardcoded secrets anywhere in the config (reported redacted) |
| `UNRESTRICTED_FILE_ACCESS` | High | tools | Tool with `filesystem:*` or read + write |
| `HB-MCP-HIDDEN-TEXT` | High (Medium for base64) | tools | Text hidden in HTML comments, `<IMPORTANT>`/`<system>` tags or base64 blobs; invisible Unicode in parameter descriptions |
| `HB-MCP-TOOL-SHADOWING` | Medium | tools | Two or more tools with the same name |
| `HB-MCP-MANIFEST-CHANGED` | High | tools | Tool manifest hash differs from `--baseline-hash` (possible rug pull) |
| `HB-MCP-LETHAL-TRIFECTA` | High (Medium across servers) | tools, client | Untrusted input + private data + an exfiltration path reachable by one agent |
| `HB-MCP-UNPINNED-PACKAGE` | Medium | client | `npx`/`uvx`/`bunx`/`pipx`/`pnpm`/`yarn` package without an exact version |
| `HB-MCP-ENV-SECRET` | High | client | Plaintext secret in a server's `env` or `headers` (masked in output) |
| `HB-MCP-INSECURE-URL` | High | client | Remote server reached over plain `http://` |
| `HB-MCP-DOCKER-PRIVILEGED` | High | client | Container with `--privileged`, host network/PID, `docker.sock` or `/` mounts |
| `HB-MCP-SHELL-WRAPPER` | Medium | client | Server launched through `bash -c`, `cmd /c` or `powershell -Command` |
| `HB-MCP-DANGEROUS-FLAG` | Medium | client | Sandbox-disabling flag (`--dangerously-*`, `--no-sandbox`, `--allow-all`, `--yolo`) |
| `HB-MCP-BROAD-FS-ROOT` | High | client | Filesystem server rooted at `/`, a drive root or a home directory |

`URL_SCAN_LIMITED` (Info) is not a rule: it is the note added to URL-mode scans.

### Client configs

Point the scanner at an MCP **client** config — Claude Desktop
`claude_desktop_config.json`, Cursor `.cursor/mcp.json`, VS Code `.vscode/mcp.json`,
Windsurf, or Zed (`mcpServers`, `servers`, `context_servers` or `mcp.servers`) —
and every server entry is scanned. The report has `configType: "client"`, each
finding names its `server`, and `servers[]` gives a score and pass/fail per
server. Stdio servers (`command` with no `url`) skip the network rules (auth, TLS,
CORS, rate limits), since they are local child processes.

```bash
npx @hailbytes/mcp-security-scanner --format=table ~/.cursor/mcp.json
```

### Rug-pull detection

For server configs (and raw `tools/list` responses), the report includes
`manifestHash`, a SHA-256 of the canonical tool list. Store it once you have
reviewed the tools, and pass it back on later scans:

```bash
npx @hailbytes/mcp-security-scanner --baseline-hash=sha256:<hash> ./mcp-server.json
```

If any tool name, description or input schema has changed, `HB-MCP-MANIFEST-CHANGED`
fires. The hash matches the hosted API's `manifestHash`.

---

## See Also

- [`@hailbytes/mcp-server-template`](https://github.com/HailBytes/mcp-server-template) — production-ready MCP server scaffold with auth built-in
- [HailBytes MCP documentation](https://hailbytes.com/mcp)

---

*Part of the [HailBytes](https://hailbytes.com) open-source security toolkit.*