import { Finding, RuleId, Severity } from '../types.js';
import { ClientServer, ParsedMcpConfig } from '../parser.js';

/**
 * A security rule that checks a parsed MCP config.
 *
 * For MCP client configs (server maps), `check` runs once per server entry with
 * that entry's normalized config. A rule that must judge the servers together
 * (e.g. capabilities that combine across servers) implements `checkClient`
 * instead; when present it replaces the per-server `check` for client configs.
 */
export interface Rule {
  id: RuleId;
  severity: Severity;
  title: string;
  check(config: ParsedMcpConfig): Finding[];
  checkClient?(servers: ClientServer[]): Finding[];
}

// Lazy imports to avoid circular deps at build time
import { authRules } from './auth-rules.js';
import { injectionRules } from './injection-rules.js';
import { configRules } from './config-rules.js';
import { runtimeRules } from './runtime-rules.js';
import { toolRules } from './tool-rules.js';
import { clientRules } from './client-rules.js';
import { flowRules } from './flow-rules.js';

/**
 * Return all registered security rules.
 */
export function getAllRules(): Rule[] {
  return [
    ...authRules,
    ...injectionRules,
    ...configRules,
    ...runtimeRules,
    ...toolRules,
    ...clientRules,
    ...flowRules,
  ];
}
