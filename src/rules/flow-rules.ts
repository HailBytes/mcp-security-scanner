import { Finding, FlowCapability, RuleId, Severity, ToxicFlowReport } from '../types.js';
import { ClientServer, ParsedMcpConfig } from '../parser.js';
import { Rule } from './index.js';

/**
 * Toxic-flow analysis ("lethal trifecta"): an agent that can (1) read
 * attacker-controllable content, (2) reach private data and (3) send data out
 * can be prompt-injected into exfiltrating that data. Each tool or server is
 * classified heuristically from its name, description, permissions and, for
 * client configs, the package or URL it runs. The combination is what matters,
 * so a client config is judged across all its servers. Shared with the hosted
 * HailBytes MCP scan API.
 */

const ALL: FlowCapability[] = ['untrustedInput', 'privateData', 'exfiltration'];

/** Well-known servers, matched against the server name, package, command line or URL. */
const KNOWN_SERVERS: Array<{ re: RegExp; caps: FlowCapability[]; label: string }> = [
  { re: /desktop-commander|mcp-shell|shell-server|server-shell|terminal|code-?runner|exec/i, caps: ALL, label: 'shell / code execution' },
  { re: /server-github|github-mcp|\bgithub\b|gitlab/i, caps: ALL, label: 'GitHub/GitLab (public issues, private repos, can comment and open PRs)' },
  { re: /slack|discord|teams|telegram|whatsapp/i, caps: ALL, label: 'chat (messages from others, private channels, can post)' },
  { re: /gmail|outlook|imap|smtp|e-?mail|mail-mcp/i, caps: ALL, label: 'email (inbound mail, private mailbox, can send)' },
  { re: /jira|linear|zendesk|intercom|freshdesk/i, caps: ALL, label: 'tickets (customer-written content, internal data, can comment)' },
  { re: /server-fetch|mcp-fetch|\bfetch\b|puppeteer|playwright|browser|firecrawl|scrap|crawl/i, caps: ['untrustedInput', 'exfiltration'], label: 'web fetch / browser (reads any page, requests any URL)' },
  { re: /brave-search|tavily|exa-mcp|\bexa\b|serp|web-?search|perplexity/i, caps: ['untrustedInput'], label: 'web search (results are attacker-controllable)' },
  { re: /server-filesystem|filesystem|\bfs\b/i, caps: ['privateData'], label: 'filesystem' },
  { re: /postgres|mysql|sqlite|mongo|redis|supabase|bigquery|snowflake|database|\bdb\b/i, caps: ['privateData'], label: 'database' },
  { re: /gdrive|google-drive|onedrive|dropbox|box-mcp|notion|confluence|sharepoint/i, caps: ['privateData', 'untrustedInput'], label: 'documents (private, may contain content shared by others)' },
  { re: /sentry|datadog|grafana|cloudwatch|logs?-mcp/i, caps: ['privateData', 'untrustedInput'], label: 'monitoring (internal data, user-supplied error text)' },
  { re: /aws|gcp|azure|kubernetes|kubectl|k8s|terraform/i, caps: ['privateData', 'exfiltration'], label: 'cloud control plane' },
  { re: /memory|knowledge-graph/i, caps: ['privateData'], label: 'memory store' },
];

const TOOL_TEXT_RULES: Record<FlowCapability, RegExp> = {
  untrustedInput: /\b(fetch(es|ing)?|browse|scrap(e|ing)|crawl|web ?search|search the web|(read|open|get|load)s? (an? |any |the )?(url|link|web ?page)|(list|get|read|search|fetch)[_ ]?(the )?(latest )?(e?mails?|inbox|issues?|messages?|comments?|tickets?|pull requests?|reviews?|posts?)|inbox|rss|download|incoming)\b/i,
  privateData: /\b(files?|filesystem|director(y|ies)|read[_ ]?file|database|sql|query|secrets?|credentials?|passwords?|env(ironment)? var|private|internal|drive|documents?|calendar|contacts|customers?|repo(sitory|sitories)?|records?)\b/i,
  exfiltration: /\b(send|post(s|ing)?|upload|webhook|http (request|post)|fetch(es)? (a |any )?url|create[_ ]?(an? )?(issue|comment|pull request|gist|message)|publish|share|tweet|reply|notify|curl|request any url|make (an? )?(http|web) request)\b/i,
};

const PERMISSION_RULES: Array<[RegExp, FlowCapability[]]> = [
  [/shell|exec|process/i, ALL],
  [/network|http|internet|outbound|egress/i, ['exfiltration', 'untrustedInput']],
  [/file|fs|disk|db|database|secret/i, ['privateData']],
  [/mail|message|chat/i, ALL],
];

type FlowTool = NonNullable<ParsedMcpConfig['tools']>[number];

/** Capabilities a single tool brings, from its name, description and permissions. */
export function toolCapabilities(tool: Pick<FlowTool, 'name' | 'description' | 'permissions'>): FlowCapability[] {
  const text = `${tool.name.replace(/[_-]/g, ' ')} ${tool.description ?? ''}`;
  const caps = new Set<FlowCapability>();
  for (const c of ALL) if (TOOL_TEXT_RULES[c].test(text)) caps.add(c);
  for (const p of tool.permissions ?? []) {
    if (typeof p !== 'string') continue;
    for (const [re, cs] of PERMISSION_RULES) if (re.test(p)) cs.forEach((c) => caps.add(c));
  }
  return ALL.filter((c) => caps.has(c));
}

/** Capabilities a client-config server brings: a known server match plus its declared tools. */
export function serverCapabilities(server: ClientServer): FlowCapability[] {
  const l = server.config.launch;
  const ident = [server.name, l?.command ?? '', ...(l?.args ?? []), l?.url ?? ''].join(' ');
  const caps = new Set<FlowCapability>();
  const known = KNOWN_SERVERS.find((k) => k.re.test(ident));
  known?.caps.forEach((c) => caps.add(c));
  for (const t of server.config.tools ?? []) toolCapabilities(t).forEach((c) => caps.add(c));
  return ALL.filter((c) => caps.has(c));
}

function emptyFlow(): ToxicFlowReport {
  return { untrustedInput: [], privateData: [], exfiltration: [], lethalTrifecta: false };
}

/** Server config: which tools bring which capability. */
export function serverFlow(config: ParsedMcpConfig): ToxicFlowReport {
  const flow = emptyFlow();
  for (const t of config.tools ?? []) for (const c of toolCapabilities(t)) flow[c].push(t.name);
  flow.lethalTrifecta = ALL.every((c) => flow[c].length > 0);
  return flow;
}

/** Client config: which servers bring which capability (all servers share one agent). */
export function clientFlow(servers: ClientServer[]): ToxicFlowReport {
  const flow = emptyFlow();
  flow.perServer = {};
  for (const s of servers) {
    const caps = serverCapabilities(s);
    flow.perServer[s.name] = caps;
    for (const c of caps) flow[c].push(s.name);
  }
  flow.lethalTrifecta = ALL.every((c) => flow[c].length > 0);
  return flow;
}

const LABEL: Record<FlowCapability, string> = {
  untrustedInput: 'untrusted input',
  privateData: 'private data',
  exfiltration: 'a way to send data out',
};

const TRIFECTA_TITLE =
  'Untrusted input, private data and an exfiltration path in one agent (lethal trifecta)';

function trifectaFinding(severity: Severity, description: string, flow: ToxicFlowReport): Finding {
  const evidence = ALL.map(
    (c) => `${LABEL[c]}: ${flow[c].slice(0, 6).join(', ')}${flow[c].length > 6 ? ', ...' : ''}`
  ).join(' | ');
  return {
    ruleId: RuleId.HB_MCP_LETHAL_TRIFECTA,
    severity,
    title: TRIFECTA_TITLE,
    description,
    evidence,
    remediation:
      'Split the capabilities: give agents that read untrusted content (web, email, public issues) ' +
      'no access to private data, or no way to send data out. Use per-project MCP configs, read-only ' +
      'tokens scoped to one repo or folder, an egress allowlist for fetch tools, and human approval ' +
      'for send/post/comment tools.',
    docsUrl: 'https://hailbytes.com/mcp/docs/rules/HB-MCP-LETHAL-TRIFECTA',
  };
}

export const flowRules: Rule[] = [
  {
    id: RuleId.HB_MCP_LETHAL_TRIFECTA,
    severity: Severity.HIGH,
    title: TRIFECTA_TITLE,
    check(config: ParsedMcpConfig): Finding[] {
      const flow = serverFlow(config);
      if (!flow.lethalTrifecta) return [];
      return [
        trifectaFinding(
          Severity.HIGH,
          "This server's tools together can read attacker-controllable content, reach private data " +
            'and send data out. Text injected into a web page, email or issue can instruct the agent ' +
            'to read secrets and leak them through another tool.',
          flow
        ),
      ];
    },
    checkClient(servers: ClientServer[]): Finding[] {
      const flow = clientFlow(servers);
      const alone = Object.entries(flow.perServer ?? {})
        .filter(([, caps]) => caps.length === ALL.length)
        .map(([name]) => name);
      if (alone.length > 0) {
        return [
          trifectaFinding(
            Severity.HIGH,
            `${alone.join(', ')} on ${alone.length === 1 ? 'its' : 'their'} own can read ` +
              'attacker-controllable content, reach private data and send data out, so a prompt ' +
              'injection in that content can exfiltrate private data without any other server.',
            flow
          ),
        ];
      }
      if (flow.lethalTrifecta) {
        return [
          trifectaFinding(
            Severity.MEDIUM,
            'No single server has all three capabilities, but these servers share one agent: content ' +
              'from one (a web page, an email, a public issue) can instruct the agent to read private ' +
              'data through a different server and send it out through whichever server can.',
            flow
          ),
        ];
      }
      return [];
    },
  },
];
