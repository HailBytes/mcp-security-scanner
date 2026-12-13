// @hailbytes/mcp-security-scanner
// Main public API

export { scan } from './scanner.js';
export type {
  ScanConfig,
  SecurityReport,
  Finding,
  SeveritySummary,
  ConfigType,
  FlowCapability,
  ToxicFlowReport,
  ServerResult,
} from './types.js';
export { Severity, RuleId } from './types.js';
export type { ParsedMcpConfig, ClientServer, ServerLaunch } from './parser.js';
export { normalizeRawConfig, clientServerMap } from './parser.js';
export { manifestHash, isManifestHash } from './manifest.js';
export type { Rule } from './rules/index.js';
export { getAllRules } from './rules/index.js';
export { computeScore, computeSummary } from './scorer.js';
