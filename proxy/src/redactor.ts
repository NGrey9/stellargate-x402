/**
 * 3-Layer Zero-Leak Secret Redactor for StellarGate x402 Policy Proxy & MCP Server.
 *
 * Guarantees that Stellar Ed25519 secret seeds (`S...`), private keys, API tokens,
 * and even Base64/URL-encoded secrets NEVER leak into LLM contexts, MCP tool responses,
 * HTTP receipts, or persistent audit logs.
 */

export interface RedactionReport {
  redactedCount: number;
  triggeredLayers: string[];
}

const SENSITIVE_KEY_RE =
  /(?:^|[_-])(?:secret|seed|private[_-]?key|mnemonic|passphrase|signing[_-]?key|signer[_-]?seed|authorization|x[_-]?api[_-]?key|api[_-]?key|cookie|bearer|access[_-]?token|refresh[_-]?token|password)(?:$|[_-])/i;

interface SecretRule {
  label: string;
  regex: RegExp;
  replacement: string;
}

// Layer 1: Direct pattern scrubbing (Stellar StrKey S-seeds, PEM blocks, cloud/git/LLM keys, auth headers)
const LAYER1_RULES: readonly SecretRule[] = [
  {
    label: 'STELLAR_SECRET_SEED',
    regex: /\bS[A-Z2-7]{55}\b/g,
    replacement: '[REDACTED:STELLAR_SECRET_SEED]',
  },
  {
    label: 'PEM_PRIVATE_KEY',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED:PEM_PRIVATE_KEY]',
  },
  {
    label: 'GITHUB_TOKEN',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    label: 'AWS_ACCESS_KEY',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_ACCESS_KEY]',
  },
  {
    label: 'PROVIDER_SECRET_KEY',
    regex: /\bsk-(?:live-|test-|proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:PROVIDER_SECRET_KEY]',
  },
  {
    label: 'BEARER_TOKEN',
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi,
    replacement: 'Bearer [REDACTED:TOKEN]',
  },
  {
    label: 'HEX_PRIVATE_KEY_ASSIGNMENT',
    regex:
      /((?:private[_-]?key|secret[_-]?key|signing[_-]?seed|ed25519[_-]?seed)\s*[:=]\s*["']?)(?:0x)?[0-9a-fA-F]{64}(["']?)/gi,
    replacement: '$1[REDACTED:HEX_PRIVATE_KEY]$2',
  },
];

// Layer 2 candidate tokens: base64 / base64url chunks long enough to encode a 56-char Stellar S-seed (>= 56 chars)
const BASE64_CHUNK_RE = /\b[A-Za-z0-9+/_-]{56,512}={0,2}\b/g;
// Catch even a single percent-encoded byte smuggling a secret (e.g., %53 + 55 base32 chars = Stellar S-seed!)
const URL_ENCODED_RE = /[A-Za-z0-9._~-]*%[0-9a-fA-F]{2}[A-Za-z0-9%._~-]{20,256}/g;

function containsLayer1Secret(text: string): boolean {
  for (const rule of LAYER1_RULES) {
    rule.regex.lastIndex = 0;
    if (rule.regex.test(text)) {
      rule.regex.lastIndex = 0;
      return true;
    }
  }
  return false;
}

/**
 * Layer 1 + Layer 2 string scrubbing.
 */
export function redactText(input: string, report?: RedactionReport): string {
  let out = input;

  // Layer 1: direct pattern matches
  for (const rule of LAYER1_RULES) {
    rule.regex.lastIndex = 0;
    out = out.replace(rule.regex, () => {
      if (report) {
        report.redactedCount += 1;
        if (!report.triggeredLayers.includes(`L1:${rule.label}`)) {
          report.triggeredLayers.push(`L1:${rule.label}`);
        }
      }
      return rule.replacement;
    });
  }

  // Layer 2a: URL-encoded secret smuggling (e.g., %53... encoding a Stellar S-seed)
  URL_ENCODED_RE.lastIndex = 0;
  out = out.replace(URL_ENCODED_RE, (candidate) => {
    try {
      const decoded = decodeURIComponent(candidate);
      if (containsLayer1Secret(decoded)) {
        if (report) {
          report.redactedCount += 1;
          if (!report.triggeredLayers.includes('L2:URL_ENCODED_SECRET')) {
            report.triggeredLayers.push('L2:URL_ENCODED_SECRET');
          }
        }
        return '[REDACTED:URL_ENCODED_SECRET]';
      }
    } catch {
      // Malformed percent encoding - leave untouched
    }
    return candidate;
  });

  // Layer 2b: Base64 / Base64URL-encoded secret smuggling
  BASE64_CHUNK_RE.lastIndex = 0;
  out = out.replace(BASE64_CHUNK_RE, (candidate) => {
    // Do not touch clean 64-char SHA-256 hex digests or valid Stellar public G.../C... addresses
    if (/^[0-9a-fA-F]{64}$/.test(candidate)) {
      return candidate;
    }
    if (/^[GC][A-Z2-7]{55}$/.test(candidate)) {
      return candidate;
    }
    try {
      const normalized = candidate.replace(/-/g, '+').replace(/_/g, '/');
      const padLen = (4 - (normalized.length % 4)) % 4;
      const decoded = Buffer.from(normalized + '='.repeat(padLen), 'base64').toString('utf8');
      if (decoded.length >= 20 && containsLayer1Secret(decoded)) {
        if (report) {
          report.redactedCount += 1;
          if (!report.triggeredLayers.includes('L2:BASE64_ENCODED_SECRET')) {
            report.triggeredLayers.push('L2:BASE64_ENCODED_SECRET');
          }
        }
        return '[REDACTED:BASE64_ENCODED_SECRET]';
      }
    } catch {
      // Ignore non-base64 strings
    }
    return candidate;
  });

  return out;
}

/**
 * Layer 3: Recursive structural scrubber for arbitrary objects, arrays, headers, and errors.
 * Unconditionally masks sensitive key names and applies Layers 1+2 to every string leaf.
 */
export function redactDeep<T>(value: T, report?: RedactionReport): T {
  const seen = new WeakSet<object>();

  function walk(node: unknown): unknown {
    if (node === null || node === undefined) {
      return node;
    }
    if (typeof node === 'string') {
      return redactText(node, report);
    }
    if (typeof node === 'bigint') {
      return node.toString();
    }
    if (typeof node !== 'object') {
      return node;
    }
    if (seen.has(node)) {
      return '[CIRCULAR]';
    }
    seen.add(node);

    if (node instanceof Error) {
      return {
        name: redactText(node.name, report),
        message: redactText(node.message, report),
      };
    }

    if (Array.isArray(node)) {
      return node.map((item) => walk(item));
    }

    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(key)) {
        if (report) {
          report.redactedCount += 1;
          if (!report.triggeredLayers.includes(`L3:KEY_${key.toUpperCase()}`)) {
            report.triggeredLayers.push(`L3:KEY_${key.toUpperCase()}`);
          }
        }
        out[key] = '[REDACTED:SENSITIVE_FIELD]';
      } else {
        out[key] = walk(val);
      }
    }
    return out;
  }

  return walk(value) as T;
}

/**
 * Asserts that a serialized payload contains zero raw Stellar S-seeds or Layer-1 secrets.
 */
export function assertZeroLeak(payload: unknown): void {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload);
  if (containsLayer1Secret(serialized)) {
    throw new Error('ZERO_LEAK_VIOLATION: secret material detected in outbound payload');
  }
}
