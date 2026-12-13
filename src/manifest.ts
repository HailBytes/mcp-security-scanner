import { createHash } from 'crypto';

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Recursively sort object keys so equivalent schemas serialize identically. */
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (isPlainObject(v)) {
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonical(v[k])])
    );
  }
  return v;
}

/**
 * SHA-256 over the canonical tool manifest: each tool's name, description and
 * input schema (`inputSchema` / `input_schema` / `parameters`), keys sorted and
 * tools ordered by name, serialized without whitespace.
 *
 * Tool order and key order do not change the hash; any change to a name,
 * description or schema does. Identical to the hosted HailBytes MCP scan API's
 * `manifestHash`, so a hash from either can be used as the other's baseline.
 *
 * @returns `"sha256:<64 hex>"`
 */
export function manifestHash(tools: Array<Record<string, unknown>>): string {
  const list = tools
    .map((t) =>
      canonical({
        name: t['name'] ?? null,
        description: t['description'] ?? null,
        inputSchema: t['inputSchema'] ?? t['input_schema'] ?? t['parameters'] ?? null,
      })
    )
    .sort((a, b) =>
      String((a as { name: unknown }).name).localeCompare(String((b as { name: unknown }).name))
    );
  return 'sha256:' + createHash('sha256').update(JSON.stringify(list)).digest('hex');
}

/** True for a well-formed manifest hash ("sha256:" + 64 lowercase hex). */
export function isManifestHash(value: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(value);
}
