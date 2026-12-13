import {
  ScanConfig,
  SecurityReport,
  Finding,
  RuleId,
  Severity,
  SeveritySummary,
  ServerResult,
} from './types.js';
import { parseConfig, ParsedMcpConfig } from './parser.js';
import { getAllRules, Rule } from './rules/index.js';
import { clientFlow, serverFlow } from './rules/flow-rules.js';
import { computeScore, computeSummary } from './scorer.js';

/**
 * Severity ordering for failOn comparison.
 * Higher number = higher severity.
 */
const SEVERITY_ORDER: Record<Severity, number> = {
  [Severity.INFO]: 0,
  [Severity.LOW]: 1,
  [Severity.MEDIUM]: 2,
  [Severity.HIGH]: 3,
  [Severity.CRITICAL]: 4,
};

/**
 * Rules that can be meaningfully evaluated from a URL alone, without a config
 * file or live introspection. In URL mode only these run — the remaining rules
 * have no data to inspect, so reporting their missing inputs as findings would
 * be a false positive on every endpoint.
 */
const URL_EVALUABLE_RULES = new Set<RuleId>([
  RuleId.MISSING_TLS,
  RuleId.INSECURE_TRANSPORT,
  // Credentials in the userinfo component are visible in the URL string itself,
  // so this is genuinely evaluable in URL mode (unlike auth/rate-limit rules).
  RuleId.CREDENTIALS_IN_URL,
]);

/**
 * Rules about a network-facing endpoint (auth, TLS, CORS, rate limits). In a
 * client config, a stdio server (a `command` with no `url`) is a local child
 * process, so these rules do not apply to it and are skipped.
 */
const NETWORK_RULES = new Set<RuleId>([
  RuleId.NO_AUTH,
  RuleId.WEAK_API_KEY,
  RuleId.MISSING_TLS,
  RuleId.INSECURE_TRANSPORT,
  RuleId.WILDCARD_CORS,
  RuleId.MISSING_RATE_LIMIT,
]);

/**
 * Pass/fail decision shared by the whole report and per-server results.
 *
 * Default gate: a config passes only when it has no CRITICAL and no HIGH
 * findings, and its aggregate risk score is under 50. HIGH findings
 * (overprivileged tools, missing TLS, weak credentials, prompt-injection
 * surface) are real compromise vectors, so — like CRITICAL — a single one
 * vetoes the pass. Without the HIGH veto, up to three HIGH findings
 * (3 × 15 = 45) sit under the 50-point line and the gate would report a
 * false PASS on a genuinely dangerous config. See #47.
 *
 * `failOn` additionally forces a fail when any finding meets the threshold.
 */
function gate(
  findings: Finding[],
  failOn?: Severity
): { score: number; summary: SeveritySummary; passed: boolean } {
  const score = computeScore(findings);
  const summary = computeSummary(findings);
  let passed = score < 50 && summary.critical === 0 && summary.high === 0;
  if (failOn !== undefined) {
    const threshold = SEVERITY_ORDER[failOn];
    if (findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold)) passed = false;
  }
  return { score, summary, passed };
}

/**
 * Scan an MCP client config: run every per-server rule on each server entry
 * (tagging findings with the server name), then the cross-server rules.
 */
function scanClient(
  parsed: ParsedMcpConfig,
  rules: Rule[],
  failOn?: Severity
): { findings: Finding[]; servers: ServerResult[] } {
  const servers = parsed.clientServers ?? [];
  const perServerRules = rules.filter((r) => !r.checkClient);
  const crossServerRules = rules.filter((r) => r.checkClient);

  const findings: Finding[] = [];
  const results: ServerResult[] = [];
  for (const server of servers) {
    const launch = server.config.launch;
    const stdio = Boolean(launch?.command) && !launch?.url;
    const serverFindings = perServerRules
      .filter((r) => !(stdio && NETWORK_RULES.has(r.id)))
      .flatMap((r) => r.check(server.config))
      .map((f) => ({ ...f, server: server.name }));
    findings.push(...serverFindings);
    const g = gate(serverFindings, failOn);
    results.push({
      name: server.name,
      score: g.score,
      passed: g.passed,
      summary: g.summary,
      findingCount: serverFindings.length,
    });
  }
  for (const rule of crossServerRules) findings.push(...rule.checkClient!(servers));
  return { findings, servers: results };
}

/**
 * Informational note emitted in URL mode explaining that live introspection is
 * not performed and that a config file is required for the full rule set.
 */
function urlScanLimitedNote(): Finding {
  return {
    ruleId: RuleId.URL_SCAN_LIMITED,
    severity: Severity.INFO,
    title: 'URL Scan — Transport Checks Only',
    description:
      'A URL/endpoint was scanned. URL mode does not connect to or introspect ' +
      'the live server; it only evaluates transport security derivable from the ' +
      'URL itself (TLS / WebSocket scheme). Authentication, rate limiting, CORS, ' +
      'tool, and secret rules require a config file to evaluate.',
    remediation:
      'To run the full rule set, scan the MCP server configuration file ' +
      '(.json/.yaml) instead of, or in addition to, the URL.',
    docsUrl: 'https://hailbytes.com/mcp/docs/rules/URL_SCAN_LIMITED',
  };
}

/**
 * Scan an MCP server configuration for security issues.
 *
 * @param config - Scan configuration (file path, server URL, and optional rule filters).
 * @returns A SecurityReport with findings, a risk score, and pass/fail status.
 */
export async function scan(config: ScanConfig): Promise<SecurityReport> {
  const startMs = Date.now();
  const scannedAt = new Date().toISOString();

  const parsedConfig = await parseConfig(config);

  // URL mode: a live URL was given with no config file. Only transport rules
  // are evaluable; the rest would report missing config data as false findings.
  const isUrlMode = Boolean(config.serverUrl) && !config.configPath;

  let rules = getAllRules();

  // Filter to specific rule IDs if requested
  if (config.rules && config.rules.length > 0) {
    const ruleSet = new Set<RuleId>(config.rules);
    rules = rules.filter((r) => ruleSet.has(r.id));
  }

  // In URL mode, restrict to the rules a URL can actually answer.
  if (isUrlMode) {
    rules = rules.filter((r) => URL_EVALUABLE_RULES.has(r.id));
  }

  const isClient = parsedConfig.configType === 'client';
  const findings: Finding[] = [];
  let servers: ServerResult[] | undefined;
  if (isClient) {
    const result = scanClient(parsedConfig, rules, config.failOn);
    findings.push(...result.findings);
    servers = result.servers;
  } else {
    for (const rule of rules) {
      findings.push(...rule.check(parsedConfig));
    }
  }

  // Surface, as a non-failing INFO note, what URL mode did and did not check.
  if (isUrlMode) {
    findings.push(urlScanLimitedNote());
  }

  const { score, summary, passed } = gate(findings, config.failOn);

  const report: SecurityReport = {
    findings,
    score,
    passed,
    summary,
    scannedAt,
    durationMs: 0,
    configType: isClient ? 'client' : 'server',
  };

  if (isClient) {
    report.servers = servers;
    report.toxicFlow = clientFlow(parsedConfig.clientServers ?? []);
  } else if (!isUrlMode) {
    report.manifestHash = parsedConfig.manifestHash ?? null;
    report.toolCount = parsedConfig.tools?.length ?? 0;
    report.toxicFlow = serverFlow(parsedConfig);
  }

  report.durationMs = Date.now() - startMs;
  return report;
}
