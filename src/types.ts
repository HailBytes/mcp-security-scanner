/**
 * Severity levels for security findings.
 * Higher severity = higher risk.
 */
export enum Severity {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  INFO = 'info',
}

/**
 * Unique identifiers for each security rule.
 */
export enum RuleId {
  NO_AUTH = 'NO_AUTH',
  WEAK_API_KEY = 'WEAK_API_KEY',
  CREDENTIALS_IN_URL = 'CREDENTIALS_IN_URL',
  PLACEHOLDER_CREDENTIAL = 'PLACEHOLDER_CREDENTIAL',
  MISSING_TLS = 'MISSING_TLS',
  TOOL_DESC_INJECTION = 'TOOL_DESC_INJECTION',
  HIDDEN_TOOL_METADATA = 'HIDDEN_TOOL_METADATA',
  UNSAFE_TOOL_OUTPUT_PATH = 'UNSAFE_TOOL_OUTPUT_PATH',
  WILDCARD_CORS = 'WILDCARD_CORS',
  VERBOSE_ERRORS = 'VERBOSE_ERRORS',
  OVERPRIVILEGED_TOOL = 'OVERPRIVILEGED_TOOL',
  INSECURE_TRANSPORT = 'INSECURE_TRANSPORT',
  MISSING_RATE_LIMIT = 'MISSING_RATE_LIMIT',
  DEBUG_MODE_ENABLED = 'DEBUG_MODE_ENABLED',
  EXPOSED_SECRETS = 'EXPOSED_SECRETS',
  UNRESTRICTED_FILE_ACCESS = 'UNRESTRICTED_FILE_ACCESS',
  /**
   * Informational note emitted when scanning a live URL/endpoint. URL mode can
   * only evaluate transport security from the URL itself; the full rule set
   * requires a config file. Not a vulnerability — INFO severity, never fails a gate.
   */
  URL_SCAN_LIMITED = 'URL_SCAN_LIMITED',

  // ── Rules shared with the hosted HailBytes MCP scan API ────────────────────
  // These keep the hosted API's `HB-MCP-…` ids verbatim so CLI, Action and API
  // results can be compared and suppressed by the same id.

  /** Hidden text in tool/parameter descriptions: HTML comments, pseudo-system tags, base64 blobs. */
  HB_MCP_HIDDEN_TEXT = 'HB-MCP-HIDDEN-TEXT',
  /** Two or more tools with the same name. */
  HB_MCP_TOOL_SHADOWING = 'HB-MCP-TOOL-SHADOWING',
  /** Tool manifest hash differs from the approved `baselineHash` (rug pull). */
  HB_MCP_MANIFEST_CHANGED = 'HB-MCP-MANIFEST-CHANGED',
  /** Client config: server package run via npx/uvx/… without a pinned version. */
  HB_MCP_UNPINNED_PACKAGE = 'HB-MCP-UNPINNED-PACKAGE',
  /** Client config: plaintext secret in a server's `env` or `headers`. */
  HB_MCP_ENV_SECRET = 'HB-MCP-ENV-SECRET',
  /** Client config: remote server reached over plain http://. */
  HB_MCP_INSECURE_URL = 'HB-MCP-INSECURE-URL',
  /** Client config: Docker/Podman server with --privileged, host net/PID, docker.sock or / mounts. */
  HB_MCP_DOCKER_PRIVILEGED = 'HB-MCP-DOCKER-PRIVILEGED',
  /** Client config: server started through `bash -c` / `cmd /c` / `powershell -Command`. */
  HB_MCP_SHELL_WRAPPER = 'HB-MCP-SHELL-WRAPPER',
  /** Client config: server started with a sandbox-disabling flag. */
  HB_MCP_DANGEROUS_FLAG = 'HB-MCP-DANGEROUS-FLAG',
  /** Client config: filesystem server rooted at a whole disk or home directory. */
  HB_MCP_BROAD_FS_ROOT = 'HB-MCP-BROAD-FS-ROOT',
  /** Untrusted input + private data + exfiltration path reachable by one agent. */
  HB_MCP_LETHAL_TRIFECTA = 'HB-MCP-LETHAL-TRIFECTA',
}

/**
 * A single security finding produced by a rule.
 */
export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  title: string;
  description: string;
  evidence?: string;
  remediation: string;
  docsUrl?: string;
  /**
   * Client configs only: the `mcpServers` entry this finding belongs to.
   * Unset for server configs and for cross-server findings.
   */
  server?: string;
}

/**
 * Configuration for a scan run.
 */
export interface ScanConfig {
  /** Path to an MCP server config file (.json or .yaml/.yml). */
  configPath?: string;
  /** URL to a live MCP server. */
  serverUrl?: string;
  /** Subset of rule IDs to run. Runs all rules if omitted. */
  rules?: RuleId[];
  /** Minimum severity level that causes the scan to fail. */
  failOn?: Severity;
  /**
   * `manifestHash` from an earlier, approved scan ("sha256:<64 hex>"). When the
   * current tool manifest hashes differently, HB-MCP-MANIFEST-CHANGED fires.
   */
  baselineHash?: string;
}

/** Which kind of config was scanned. */
export type ConfigType = 'server' | 'client';

/** Agent capabilities used by toxic-flow (lethal trifecta) analysis. */
export type FlowCapability = 'untrustedInput' | 'privateData' | 'exfiltration';

/**
 * Toxic-flow summary: which tools (server configs) or servers (client configs)
 * bring each capability. All three together is the lethal trifecta.
 */
export interface ToxicFlowReport {
  untrustedInput: string[];
  privateData: string[];
  exfiltration: string[];
  lethalTrifecta: boolean;
  /** Client configs only: capabilities per server. */
  perServer?: Record<string, FlowCapability[]>;
}

/** Per-server result for client configs. */
export interface ServerResult {
  name: string;
  score: number;
  passed: boolean;
  summary: SeveritySummary;
  findingCount: number;
}

/**
 * Summary counts by severity.
 */
export interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

/**
 * The output of a completed scan.
 */
export interface SecurityReport {
  findings: Finding[];
  /** Risk score 0 (safest) – 100 (most risk). */
  score: number;
  /** True when score < 50 and there are no CRITICAL or HIGH findings. */
  passed: boolean;
  summary: SeveritySummary;
  scannedAt: string;
  durationMs: number;
  /**
   * "client" when the file is an MCP client config (`mcpServers`, `servers`,
   * `context_servers` or `mcp.servers` map — Claude Desktop, Cursor, VS Code,
   * Windsurf, Zed); "server" otherwise.
   */
  configType: ConfigType;
  /**
   * Server configs with tools: SHA-256 of the canonical tool list. Store it and
   * pass it back as `baselineHash` to detect later changes. Null when there are no tools.
   */
  manifestHash?: string | null;
  /** Server configs: number of tools declared. */
  toolCount?: number;
  /** Toxic-flow (lethal trifecta) analysis. */
  toxicFlow?: ToxicFlowReport;
  /** Client configs: per-server score and pass/fail. */
  servers?: ServerResult[];
}
