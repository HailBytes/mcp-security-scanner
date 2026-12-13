import { Finding, RuleId, Severity } from '../types.js';
import { ParsedMcpConfig, ServerLaunch } from '../parser.js';
import { Rule } from './index.js';
import { isLoopbackHost } from './url-utils.js';

/**
 * Rules for MCP *client* configs (Claude Desktop / Cursor / VS Code / Windsurf /
 * Zed server maps). Each runs once per server entry and inspects how that server
 * is launched or reached (`config.launch`); on a plain server config `launch` is
 * unset and these rules are silent. Shared with the hosted HailBytes MCP scan API.
 */

const MAX_EVIDENCE = 300;

function clip(s: string): string {
  return s.length > MAX_EVIDENCE ? s.slice(0, MAX_EVIDENCE) : s;
}

function docs(id: RuleId): string {
  return `https://hailbytes.com/mcp/docs/rules/${id}`;
}

/** Executable name without directory or Windows extension, lower-cased. */
function commandBase(command: string | undefined): string {
  return (command ?? '')
    .split(/[\\/]/)
    .pop()!
    .toLowerCase()
    .replace(/\.(exe|cmd|bat)$/, '');
}

function commandLine(l: ServerLaunch): string {
  return clip([l.command ?? '', ...l.args].join(' '));
}

/**
 * True for a path that exposes a whole disk or a home directory: "/", "C:\\",
 * "~", "$HOME", "%USERPROFILE%", "/home/alice", "C:\\Users\\alice" and the like.
 * Project folders below those ("~/code/app") are not broad.
 */
export function isBroadRoot(a: string): boolean {
  const p = a.trim().replace(/\\/g, '/').replace(/\/+$/, '');
  if (p === '' && a.trim().startsWith('/')) return true; // "/"
  if (/^[a-z]:$/i.test(p)) return true; // C:\
  if (/^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$\{env:(HOME|USERPROFILE)\})$/i.test(p)) return true;
  if (/^(\/home|\/Users|\/root|[a-z]:\/Users)(\/[^/]+)?$/i.test(p)) return true;
  return false;
}

/** Package runners whose first non-flag argument is a package spec. */
const PACKAGE_RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pipx', 'pnpm', 'yarn']);
const RUNNER_SUBCOMMANDS = new Set(['dlx', 'run', 'exec']);

const SHELLS = new Set(['bash', 'sh', 'zsh', 'cmd', 'powershell', 'pwsh']);
const SHELL_EXEC_FLAG = /^(-c|\/c|-command|-encodedcommand)$/i;

const DANGEROUS_FLAG =
  /^--(allow-all|dangerously[\w-]*|no-sandbox|yolo|unsafe[\w-]*|disable-security[\w-]*|allow-write-all)/i;

const SECRET_KEY = /(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)/i;
const SECRET_VALUE = /^(sk-|ghp_|github_pat_|xox[bap]-|AKIA|AIza|glpat-)/;
/**
 * Values that reference a secret rather than contain it: `$VAR`, `${VAR}`,
 * `${env:VAR}`, `${input:id}`, a 1Password `op://` reference, `<placeholder>`, or empty.
 */
const SECRET_REFERENCE =
  /^(\$\{?[A-Za-z_][A-Za-z0-9_:-]*\}?|\$\{input:[^}]+\}|op:\/\/\S*|<[^>]+>|)$/;

export const clientRules: Rule[] = [
  {
    id: RuleId.HB_MCP_UNPINNED_PACKAGE,
    severity: Severity.MEDIUM,
    title: 'Server package is not pinned to a version',
    check(config: ParsedMcpConfig): Finding[] {
      const l = config.launch;
      if (!l) return [];
      const base = commandBase(l.command);
      if (!PACKAGE_RUNNERS.has(base)) return [];

      const pkg = l.args.find((a) => !a.startsWith('-') && !RUNNER_SUBCOMMANDS.has(a));
      if (!pkg) return [];

      const isScoped = pkg.startsWith('@');
      const at = isScoped ? pkg.indexOf('@', 1) : pkg.indexOf('@');
      const version =
        base === 'uvx' || base === 'pipx'
          ? (/==[\w.]+/.exec(pkg)?.[0] ?? (at > 0 ? pkg.slice(at + 1) : ''))
          : at > 0
            ? pkg.slice(at + 1)
            : '';
      if (version && version !== 'latest' && !/^[\^~*]/.test(version)) return [];

      const bare = isScoped || at < 0 ? pkg.split('@').slice(0, isScoped ? 2 : 1).join('@') : pkg;
      return [
        {
          ruleId: RuleId.HB_MCP_UNPINNED_PACKAGE,
          severity: Severity.MEDIUM,
          title: 'Server package is not pinned to a version',
          description:
            `Server "${l.name}" runs "${pkg}" without a fixed version, so a compromised or ` +
            'hijacked release runs automatically on next start.',
          evidence: commandLine(l),
          remediation: `Pin an exact version, e.g. ${base} ${bare}@1.2.3.`,
          docsUrl: docs(RuleId.HB_MCP_UNPINNED_PACKAGE),
        },
      ];
    },
  },

  {
    id: RuleId.HB_MCP_SHELL_WRAPPER,
    severity: Severity.MEDIUM,
    title: 'Server launched through a shell wrapper',
    check(config: ParsedMcpConfig): Finding[] {
      const l = config.launch;
      if (!l) return [];
      const base = commandBase(l.command);
      if (!SHELLS.has(base) || !l.args.some((a) => SHELL_EXEC_FLAG.test(a))) return [];
      return [
        {
          ruleId: RuleId.HB_MCP_SHELL_WRAPPER,
          severity: Severity.MEDIUM,
          title: 'Server launched through a shell wrapper',
          description:
            `Server "${l.name}" is started through ${base}, which hides what actually runs and ` +
            'allows command chaining.',
          evidence: commandLine(l),
          remediation: 'Invoke the server binary directly with an argument array.',
          docsUrl: docs(RuleId.HB_MCP_SHELL_WRAPPER),
        },
      ];
    },
  },

  {
    id: RuleId.HB_MCP_DOCKER_PRIVILEGED,
    severity: Severity.HIGH,
    title: 'Docker server runs privileged or with host access',
    check(config: ParsedMcpConfig): Finding[] {
      const l = config.launch;
      if (!l) return [];
      const base = commandBase(l.command);
      if (base !== 'docker' && base !== 'podman') return [];
      const args = l.args;
      const bad = args.filter(
        (a, i) =>
          a === '--privileged' ||
          /^--network(=|$)host/.test(a + (a === '--network' ? `=${args[i + 1]}` : '')) ||
          /^--pid(=|$)host/.test(a) ||
          /^\/(:|$)/.test(a) ||
          /docker\.sock/.test(a) ||
          a === '--cap-add=ALL' ||
          (a === '--cap-add' && args[i + 1] === 'ALL')
      );
      if (bad.length === 0) return [];
      return [
        {
          ruleId: RuleId.HB_MCP_DOCKER_PRIVILEGED,
          severity: Severity.HIGH,
          title: 'Docker server runs privileged or with host access',
          description: `Server "${l.name}" container has host-level access (${bad.join(', ')}).`,
          evidence: commandLine(l),
          remediation:
            'Drop --privileged, host networking/PID, the Docker socket and root-filesystem mounts.',
          docsUrl: docs(RuleId.HB_MCP_DOCKER_PRIVILEGED),
        },
      ];
    },
  },

  {
    id: RuleId.HB_MCP_DANGEROUS_FLAG,
    severity: Severity.MEDIUM,
    title: 'Server started with a sandbox-disabling flag',
    check(config: ParsedMcpConfig): Finding[] {
      const l = config.launch;
      if (!l) return [];
      const flag = l.args.find((a) => DANGEROUS_FLAG.test(a));
      if (!flag) return [];
      return [
        {
          ruleId: RuleId.HB_MCP_DANGEROUS_FLAG,
          severity: Severity.MEDIUM,
          title: 'Server started with a sandbox-disabling flag',
          description: `Server "${l.name}" is started with ${flag}.`,
          evidence: commandLine(l),
          remediation: `Remove ${flag} and grant only the access the server needs.`,
          docsUrl: docs(RuleId.HB_MCP_DANGEROUS_FLAG),
        },
      ];
    },
  },

  {
    id: RuleId.HB_MCP_BROAD_FS_ROOT,
    severity: Severity.HIGH,
    title: 'Filesystem server exposes a whole disk or home directory',
    check(config: ParsedMcpConfig): Finding[] {
      const l = config.launch;
      if (!l) return [];
      const isFilesystem =
        l.args.some((a) => /filesystem/i.test(a)) || /filesystem/i.test(commandBase(l.command));
      if (!isFilesystem) return [];
      const broad = l.args.filter((a) => isBroadRoot(a));
      if (broad.length === 0) return [];
      return [
        {
          ruleId: RuleId.HB_MCP_BROAD_FS_ROOT,
          severity: Severity.HIGH,
          title: 'Filesystem server exposes a whole disk or home directory',
          description:
            `Server "${l.name}" gives the agent read/write access to ${broad.join(', ')}: SSH keys, ` +
            'browser profiles, cloud credentials and every repository on the machine.',
          evidence: commandLine(l),
          remediation:
            'Allow only the project directories the agent needs, e.g. ~/code/my-project.',
          docsUrl: docs(RuleId.HB_MCP_BROAD_FS_ROOT),
        },
      ];
    },
  },

  {
    id: RuleId.HB_MCP_ENV_SECRET,
    severity: Severity.HIGH,
    title: 'Plaintext secret in server env',
    check(config: ParsedMcpConfig): Finding[] {
      const l = config.launch;
      if (!l) return [];
      const findings: Finding[] = [];
      for (const field of ['env', 'headers'] as const) {
        const map = l[field];
        if (!map) continue;
        for (const [k, v] of Object.entries(map)) {
          const looksSecret =
            SECRET_KEY.test(k) || SECRET_VALUE.test(v) || /^Bearer\s+\S{12,}/.test(v);
          if (!looksSecret || SECRET_REFERENCE.test(v.trim()) || v.length < 8) continue;
          findings.push({
            ruleId: RuleId.HB_MCP_ENV_SECRET,
            severity: Severity.HIGH,
            title: 'Plaintext secret in server env',
            description:
              `Server "${l.name}" has a plaintext secret in ${field}.${k}. Config files are ` +
              'synced, shared and read by other tools.',
            // Never echo the secret: first 4 characters plus a fixed mask.
            evidence: `${field}.${k} = ${v.slice(0, 4)}${'*'.repeat(8)}`,
            remediation:
              'Reference an environment variable or secret manager instead ' +
              '(e.g. "${env:MY_TOKEN}" or "${input:token}").',
            docsUrl: docs(RuleId.HB_MCP_ENV_SECRET),
          });
        }
      }
      return findings;
    },
  },

  {
    id: RuleId.HB_MCP_INSECURE_URL,
    severity: Severity.HIGH,
    title: 'Remote server over plain HTTP',
    check(config: ParsedMcpConfig): Finding[] {
      const url = config.launch?.url;
      if (!url || !/^http:\/\//i.test(url) || isLoopbackHost(url)) return [];
      return [
        {
          ruleId: RuleId.HB_MCP_INSECURE_URL,
          severity: Severity.HIGH,
          title: 'Remote server over plain HTTP',
          description:
            `Server "${config.launch!.name}" is reached over plain HTTP; tokens and tool results ` +
            'can be read or altered in transit.',
          evidence: clip(url),
          remediation: 'Use https://.',
          docsUrl: docs(RuleId.HB_MCP_INSECURE_URL),
        },
      ];
    },
  },
];
