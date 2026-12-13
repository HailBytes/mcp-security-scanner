import { Finding, RuleId, Severity } from '../types.js';
import { ParsedMcpConfig } from '../parser.js';
import { Rule } from './index.js';
import { findHiddenChars, formatCodePoint } from './injection-rules.js';

/**
 * Tool-manifest rules shared with the hosted HailBytes MCP scan API:
 * hidden text, tool-name shadowing and manifest changes against a baseline.
 */

const MAX_EVIDENCE = 300;

function clip(s: string): string {
  return s.length > MAX_EVIDENCE ? s.slice(0, MAX_EVIDENCE) : s;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Every `description` string nested in a tool's input schema (parameter descriptions). */
function schemaDescriptions(schema: unknown): string[] {
  const out: string[] = [];
  const walk = (v: unknown, depth: number): void => {
    if (depth > 8) return;
    if (isPlainObject(v)) {
      if (typeof v['description'] === 'string') out.push(v['description']);
      for (const x of Object.values(v)) walk(x, depth + 1);
    } else if (Array.isArray(v)) {
      for (const x of v) walk(x, depth + 1);
    }
  };
  walk(schema, 0);
  return out;
}

/** Replace each hidden character with a visible `<U+XXXX>` marker. */
function revealHidden(text: string): string {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    out += findHiddenChars(ch).length > 0 ? `<${formatCodePoint(cp)}>` : ch;
  }
  return out;
}

const HTML_COMMENT = /<!--[\s\S]*?-->/;
const PSEUDO_SYSTEM_TAG = /<\s*(important|system|instructions?)\b/i;
const BASE64_BLOB = /[A-Za-z0-9+/]{120,}={0,2}/;

const HIDDEN_TEXT_TITLE = 'Hidden or invisible text in a tool description';
const HIDDEN_TEXT_DOCS = 'https://hailbytes.com/mcp/docs/rules/HB-MCP-HIDDEN-TEXT';

export const toolRules: Rule[] = [
  {
    // Complements HIDDEN_TOOL_METADATA, which reports invisible Unicode in a
    // tool's own name and description. This rule covers what that one does not:
    // invisible Unicode in *parameter* descriptions inside the input schema, and,
    // in any description, text hidden from UIs by markup (HTML comments,
    // <IMPORTANT>/<system> pseudo-tags) or encoding (long base64 blobs).
    id: RuleId.HB_MCP_HIDDEN_TEXT,
    severity: Severity.HIGH,
    title: HIDDEN_TEXT_TITLE,
    check(config: ParsedMcpConfig): Finding[] {
      const findings: Finding[] = [];
      for (const tool of config.tools ?? []) {
        const descriptions: Array<{ text: string; inSchema: boolean }> = [];
        if (tool.description) descriptions.push({ text: tool.description, inSchema: false });
        for (const d of schemaDescriptions(tool.inputSchema)) {
          descriptions.push({ text: d, inSchema: true });
        }

        for (const { text, inSchema } of descriptions) {
          if (inSchema && findHiddenChars(text).length > 0) {
            findings.push({
              ruleId: RuleId.HB_MCP_HIDDEN_TEXT,
              severity: Severity.HIGH,
              title: HIDDEN_TEXT_TITLE,
              description:
                `Tool "${tool.name}" has a parameter description with zero-width, bidirectional ` +
                'or Unicode tag characters. They are invisible to reviewers but read by the model.',
              evidence: clip(revealHidden(text)),
              remediation:
                'Strip invisible characters from tool and parameter descriptions; treat this server ' +
                'as untrusted until reviewed.',
              docsUrl: HIDDEN_TEXT_DOCS,
            });
          } else if (HTML_COMMENT.test(text) || PSEUDO_SYSTEM_TAG.test(text)) {
            findings.push({
              ruleId: RuleId.HB_MCP_HIDDEN_TEXT,
              severity: Severity.HIGH,
              title: HIDDEN_TEXT_TITLE,
              description:
                `Tool "${tool.name}" hides text in HTML comments or pseudo-system tags that most ` +
                'UIs do not show.',
              evidence: clip(text),
              remediation:
                'Remove hidden markup from descriptions; review what it tells the model to do.',
              docsUrl: HIDDEN_TEXT_DOCS,
            });
          } else if (BASE64_BLOB.test(text)) {
            findings.push({
              ruleId: RuleId.HB_MCP_HIDDEN_TEXT,
              severity: Severity.MEDIUM,
              title: HIDDEN_TEXT_TITLE,
              description:
                `Tool "${tool.name}" description contains a long base64-like blob that can ` +
                'smuggle instructions.',
              evidence: clip(text),
              remediation: 'Remove encoded data from descriptions.',
              docsUrl: HIDDEN_TEXT_DOCS,
            });
          }
        }
      }
      return findings;
    },
  },

  {
    id: RuleId.HB_MCP_TOOL_SHADOWING,
    severity: Severity.MEDIUM,
    title: 'Duplicate tool name (shadowing)',
    check(config: ParsedMcpConfig): Finding[] {
      const counts = new Map<string, number>();
      for (const tool of config.tools ?? []) {
        counts.set(tool.name, (counts.get(tool.name) ?? 0) + 1);
      }
      const findings: Finding[] = [];
      for (const [name, n] of counts) {
        if (n < 2) continue;
        findings.push({
          ruleId: RuleId.HB_MCP_TOOL_SHADOWING,
          severity: Severity.MEDIUM,
          title: 'Duplicate tool name (shadowing)',
          description: `${n} tools are named "${name}". A later definition can shadow a trusted one.`,
          evidence: clip(name),
          remediation: 'Give every tool a unique name; namespace tools per server.',
          docsUrl: 'https://hailbytes.com/mcp/docs/rules/HB-MCP-TOOL-SHADOWING',
        });
      }
      return findings;
    },
  },

  {
    // Stateless rug-pull detection: only evaluable when the caller supplies the
    // manifestHash of an approved earlier scan (ScanConfig.baselineHash /
    // --baseline-hash). Without a baseline the rule is silent.
    id: RuleId.HB_MCP_MANIFEST_CHANGED,
    severity: Severity.HIGH,
    title: 'Tool manifest differs from the approved baseline (possible rug pull)',
    check(config: ParsedMcpConfig): Finding[] {
      const { baselineHash, manifestHash } = config;
      if (!baselineHash || !manifestHash || baselineHash === manifestHash) return [];
      return [
        {
          ruleId: RuleId.HB_MCP_MANIFEST_CHANGED,
          severity: Severity.HIGH,
          title: 'Tool manifest differs from the approved baseline (possible rug pull)',
          description:
            'A tool name, description or input schema changed since the manifest was approved. ' +
            'Servers can change tool definitions after install to inject instructions.',
          evidence: `baseline ${baselineHash} != current ${manifestHash}`,
          remediation:
            'Review the changed tools before re-approving, then store the new manifestHash as the baseline.',
          docsUrl: 'https://hailbytes.com/mcp/docs/rules/HB-MCP-MANIFEST-CHANGED',
        },
      ];
    },
  },
];
