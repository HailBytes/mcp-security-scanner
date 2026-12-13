# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-12

Brings the npm package and CLI up to the hosted HailBytes MCP scan API (#69):
27 rules (16 package rules plus the 11 `HB-MCP-…` rules that until now ran only
in the hosted API) and full scanning of MCP client configs. The hosted rule ids
are kept verbatim so CLI, GitHub Action and API results can be compared and
suppressed by the same id. Everything listed under the earlier "Unreleased"
notes below also ships in this release.

### Added
- **MCP client-config scanning.** Files with an `mcpServers` (Claude Desktop,
  Cursor, Windsurf), `servers` (VS Code), `context_servers` (Zed) or
  `mcp.servers` map are detected (`report.configType: "client"`) and every
  server entry is scanned on its own. Findings carry `server: "<name>"`, the
  report adds per-server `servers[]` results (score, pass/fail, counts), SARIF
  messages name the server, and `--format=table` prefixes titles with
  `[server]`. Stdio servers (`command`, no `url`) are local child processes, so
  the network rules (`NO_AUTH`, `WEAK_API_KEY`, `MISSING_TLS`,
  `INSECURE_TRANSPORT`, `WILDCARD_CORS`, `MISSING_RATE_LIMIT`) are skipped for
  them; a server's `env` is checked by `HB-MCP-ENV-SECRET` only (masked) rather
  than also by `EXPOSED_SECRETS`.
- Client-config rules: `HB-MCP-UNPINNED-PACKAGE` (MEDIUM, npx/bunx/uvx/pipx/pnpm/yarn
  without an exact version), `HB-MCP-ENV-SECRET` (HIGH, plaintext secret in
  `env`/`headers`; `${env:…}`, `${input:…}`, `$VAR` and `op://` references are
  fine), `HB-MCP-INSECURE-URL` (HIGH, remote `http://` server; loopback
  excluded), `HB-MCP-DOCKER-PRIVILEGED` (HIGH, `--privileged`, host
  network/PID, `docker.sock`, `/` mounts, `--cap-add ALL`),
  `HB-MCP-SHELL-WRAPPER` (MEDIUM, `bash -c` / `cmd /c` / `powershell -Command`),
  `HB-MCP-DANGEROUS-FLAG` (MEDIUM, `--dangerously-*`, `--no-sandbox`,
  `--allow-all`, `--yolo`, …), `HB-MCP-BROAD-FS-ROOT` (HIGH, filesystem server
  rooted at `/`, a drive root or a home directory).
- Tool rules: `HB-MCP-HIDDEN-TEXT` (HIGH; MEDIUM for base64) for text hidden
  in HTML comments, `<IMPORTANT>`/`<system>` pseudo-tags or long base64 blobs
  in tool and parameter descriptions, and invisible Unicode in *parameter*
  descriptions (invisible Unicode in a tool's own name/description stays with
  `HIDDEN_TOOL_METADATA`, so it is not reported twice);
  `HB-MCP-TOOL-SHADOWING` (MEDIUM, duplicate tool names).
- `HB-MCP-LETHAL-TRIFECTA` (HIGH, or MEDIUM when the capabilities only combine
  across servers): toxic-flow analysis for untrusted input + private data + an
  exfiltration path reachable by one agent. `report.toxicFlow` lists which
  tools/servers bring each capability.
- Rug-pull detection: server configs report `manifestHash` (SHA-256 of the
  canonical tool list, identical to the hosted API's) and `toolCount`. Pass an
  approved hash back as `scan({ baselineHash })` / `--baseline-hash=sha256:…`
  and `HB-MCP-MANIFEST-CHANGED` (HIGH) fires when tools change.
- Raw `tools/list` responses (`{"result":{"tools":[…]}}`) are accepted as
  server configs. Tool `inputSchema` / `input_schema` / `parameters` is kept on
  `ParsedMcpConfig.tools`.
- New exports: `manifestHash`, `isManifestHash`, `normalizeRawConfig`,
  `clientServerMap`, and the `ClientServer`, `ServerLaunch`, `ConfigType`,
  `ToxicFlowReport`, `FlowCapability`, `ServerResult` types. `Rule` gains an
  optional `checkClient(servers)` for rules that judge a client config as a whole.

### Changed
- `SecurityReport` now always includes `configType`. A tool granted
  `shell:exec` alone also raises `HB-MCP-LETHAL-TRIFECTA` (shell access gives
  untrusted input, private data and exfiltration at once).

### Security
- `EXPOSED_SECRETS` no longer echoes detected secrets in its own output. The
  rule's `evidence` previously included the matched credential verbatim (only
  truncated past 60 chars), so a scan report — stdout/JSON, and any artifact or
  CI log derived from it — re-exposed the very secrets it was flagging. Findings
  now report each match by type and length only (e.g. `OpenAI API key (29 chars,
  redacted)`), never the value.
### Added
- New `PLACEHOLDER_CREDENTIAL` rule (HIGH). Flags `transport.auth.apiKey` /
  `transport.auth.token` values that are placeholders (`your-api-key-here`,
  `<REPLACE_ME>`, `{{API_KEY}}`, filler like `xxxxxxxx`) or well-known
  default/weak secrets (`changeme`, `password`, `admin`, …). Previously a *long*
  placeholder (≥ 32 chars, not JWT-shaped) satisfied `NO_AUTH` and passed
  `WEAK_API_KEY`, so a config shipped with an unfilled credential went green.
  Matching is anchored to the whole normalized value (defaults) or high-signal
  phrases (placeholders) to keep false positives near zero — a real random key
  and a JWT are not flagged.

### Fixed
- **`MISSING_TLS` / `INSECURE_TRANSPORT` no longer fire a false HIGH on loopback
  hosts (#48).** Both rules flagged any `http://` / `ws://` URL as a cleartext
  network-eavesdropping risk, including loopback addresses (`localhost`,
  `127.0.0.0/8`, `::1`) where traffic never leaves the machine. This failed the
  default gate on the most common local-development setup (e.g.
  `http://localhost:3000`). Loopback cleartext is now suppressed; non-loopback
  cleartext endpoints are still flagged exactly as before.

### Changed
- **Default CI/CD gate now fails on HIGH findings, not just CRITICAL (#47).**
  The pass decision was `score < 50 && no CRITICAL`; because HIGH findings are
  weighted 15 and the threshold is 50, a config could accumulate **three HIGH
  findings and still report `PASSED` / exit 0** (e.g. tools granted
  `shell:exec`, `network:*`, and `filesystem:*` at once). HIGH findings are real
  compromise vectors, so a single CRITICAL **or** HIGH finding now vetoes the
  default gate: `passed = score < 50 && no CRITICAL && no HIGH`. This is a
  deliberate tightening — pipelines that were green *because of* HIGH findings
  will now turn red. To keep the old behaviour explicitly, gate on the score or
  use `--fail-on=critical`. Sub-HIGH findings (MEDIUM/LOW) still pass by default;
  use `--fail-on=medium` / `--exit-code` for stricter gating.

### Fixed
- **`NO_AUTH` now fires when a credential-requiring `auth.type` is declared with
  no credential (#54).** The check treated any non-disabled `auth.type` as proof
  of authentication, so a config like `auth: { type: "bearer" }` with no
  `apiKey`/`token` — e.g. a deploy-time secret that never populated — sailed
  through the flagship CRITICAL gate with **0 findings / `PASSED`**. Credential-
  bearing types (`bearer`, `token`, `apikey`/`api_key`/`api-key`, `basic`) now
  require a non-empty in-config secret; their absence reports CRITICAL `NO_AUTH`.
  Mechanisms whose credential lives outside the config (`mtls`, `oauth`,
  `oauth2`, `oidc`, `cert`) still pass on the type alone — no regression to the
  #24 carve-out. Empty-string credentials (`apiKey: ""` / `token: ""`) are now
  treated as absent, so they surface as `NO_AUTH` rather than being mislabelled a
  "weak" (length-0) `WEAK_API_KEY` HIGH that still passed the default gate.
- URL/endpoint mode no longer produces false findings (#27). Scanning a URL
  previously ran every config rule against an effectively empty config, so any
  endpoint always emitted a CRITICAL `NO_AUTH` and a MEDIUM `MISSING_RATE_LIMIT`
  and always failed — even for a secure, authenticated server. URL mode now runs
  only the rules a URL can actually answer (`MISSING_TLS`, `INSECURE_TRANSPORT`)
  and emits an INFO `URL_SCAN_LIMITED` note explaining that live introspection
  is not performed and that a config file is required for the full rule set.
- `WEAK_API_KEY`: now also length-checks `auth.token`, not just `auth.apiKey`
  (#26). A short (< 32 char) opaque bearer token previously passed the gate even
  though an identical value in `apiKey` was flagged HIGH. JWT-shaped tokens are
  exempt (structured, effectively always > 32 chars); finding evidence now names
  the offending field (`apiKey` vs `token`).
- YAML configs are now parsed correctly (#19). The previous hand-rolled parser
  only handled flat scalar keys, silently dropping nested `transport.auth` (a
  false `NO_AUTH`) and the `tools:` sequence-of-maps (all tool rules skipped). A
  YAML config and its JSON equivalent now produce identical results. Still
  zero-dependency — the parser is indentation-driven.
- `MISSING_TLS`: scoped to the HTTP family so a secure `wss://` transport is no
  longer flagged "uses plain HTTP", and `ws://` is no longer double-counted
  (it remains covered by `INSECURE_TRANSPORT`).
- CLI: `--rule` now rejects unknown/typo'd rule IDs with exit code 2 (#11).
  Previously an unrecognized rule filtered the rule set to nothing, producing a
  silent false "PASSED" — a security gate bypassed by a typo. `--help` now lists
  the valid rule IDs.
- `NO_AUTH`: fixed a CRITICAL false negative where declaring
  `transport.auth.type: "none"` (or `disabled`/`off`/`false`/`anonymous`)
  satisfied the auth check, so an explicitly unauthenticated server passed the
  gate. An auth `type` now only counts as authentication when it names a real
  mechanism; placeholder/disabled values are treated as no auth.
- Restored the test suite / green CI: `import.meta.url` in `src/sarif.ts` could
  not compile under the Jest `module: CommonJS` transform, so the `sarif` and
  `scanner` test suites silently failed to run (and the test gate had been
  effectively disabled). Jest now runs ts-jest in ESM mode, matching the
  package's published ESM build. Also fixed a stale SARIF version assertion that
  was hard-coded to `0.0.1`; it now reads the version from `package.json`.
- CLI: accept `--output=` as an alias for `--format=`. The README and dev.to
  launch post documented `--output=sarif`, but the CLI rejected it as an unknown
  flag (exit 2), so the documented quick-start command failed.

### Changed
- Extracted CLI argument parsing into a pure, side-effect-free `parseArgs()`
  (`src/args.ts`) with direct unit-test coverage (`src/__tests__/args.test.ts`).

### Added
- Initial scaffold: project structure, TypeScript configuration, and package metadata.
- Added real scanner implementation with 8 security rules, CLI, Jest test suite, ESLint config.
  - Auth rules: NO_AUTH, WEAK_API_KEY, MISSING_TLS
  - Injection rules: TOOL_DESC_INJECTION, UNSAFE_TOOL_OUTPUT_PATH
  - Config rules: WILDCARD_CORS, VERBOSE_ERRORS, OVERPRIVILEGED_TOOL
  - CLI entry point (`mcp-security-scanner <config-path-or-url>`)
  - Jest test suite with 35 tests across scanner and scorer
  - ESLint + @typescript-eslint wired up with zero warnings
- Added 5 new runtime security rules (`src/rules/runtime-rules.ts`):
  - `INSECURE_TRANSPORT` (HIGH): fires when `transport.url` uses unencrypted `ws://`
  - `MISSING_RATE_LIMIT` (MEDIUM): fires when `rateLimit` is absent or `enabled: false`
  - `DEBUG_MODE_ENABLED` (LOW): fires when `debug: true` is set
  - `EXPOSED_SECRETS` (CRITICAL): scans all raw string values for common secret patterns (OpenAI API key, GitHub PAT, AWS access key, password assignments)
  - `UNRESTRICTED_FILE_ACCESS` (HIGH): fires when a tool has `filesystem:*` or both `filesystem:read` and `filesystem:write` permissions
- Added SARIF 2.1.0 output support (`src/sarif.ts`):
  - `toSarif(report, configPath?)` converts a `SecurityReport` to a minimal SARIF 2.1.0 document
  - Severity mapping: critical/high → `error`, medium → `warning`, low/info → `note`
  - Includes tool driver metadata and per-result artifact locations
- Enhanced CLI with rich flag parsing (`src/cli.ts`):
  - `--format=json|sarif|table` (default: json)
  - `--exit-code` — exit 1 on any finding regardless of score
  - `--fail-on=critical|high|medium|low` — force fail at a minimum severity level
  - `--rule=RULE_ID` — filter to specific rules (repeatable)
  - `--help` / `-h` — display usage information
  - `--format=table` renders an ASCII table sorted by severity with a summary line
- Implemented `failOn` in `scan()` (`src/scanner.ts`): forces `passed=false` when any finding meets or exceeds the configured severity threshold
- Updated `ParsedMcpConfig` with `rawStrings?: string[]` field populated from all string values in the raw config object (used by `EXPOSED_SECRETS` rule)
- Added example configuration files:
  - `examples/secure-config.json` — a passing config with auth, HTTPS/WSS, scoped CORS, rate limiting, no debug
  - `examples/vulnerable-config.json` — a deliberately failing config triggering 8+ rules
  - `examples/minimal-config.json` — bare minimum valid config with just a `serverUrl`
- Expanded test suite to 70 tests (added `sarif.test.ts` and new cases in `scanner.test.ts`)

[Unreleased]: https://github.com/HailBytes/mcp-security-scanner/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/HailBytes/mcp-security-scanner/releases/tag/v1.1.0
