import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  '.open-next',
  'dist',
  'build',
  '.venv',
  '__pycache__',
  'coverage',
]);

export const SECRET_RULES = [
  { id: 'SEC_STRIPE_LIVE', label: 'Stripe live key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { id: 'SEC_ANTHROPIC_KEY', label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'SEC_OPENAI_KEY', label: 'OpenAI API key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g },
  { id: 'SEC_GOOGLE_API', label: 'Google / Gemini API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'SEC_GITHUB_PAT', label: 'GitHub personal access token', regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b/g },
  { id: 'SEC_AWS_KEY', label: 'AWS access key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  {
    id: 'SEC_CLOUDFLARE_TOKEN',
    label: 'Cloudflare API token',
    regex: /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])/g,
    validate: (value, content, index) => {
      if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value) || /^[0-9a-f]{40}$/i.test(value)) return false;
      const lineStart = content.lastIndexOf('\n', index) + 1;
      const newline = content.indexOf('\n', index);
      const line = content.slice(lineStart, newline === -1 ? content.length : newline);
      return /(?:CLOUDFLARE|CF_API|CF_TOKEN|WRANGLER)/i.test(line);
    },
  },
  {
    id: 'SEC_SUPABASE_SERVICE_ROLE',
    label: 'Supabase service-role JWT',
    regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g,
    validate: value => {
      try {
        const payload = JSON.parse(Buffer.from(value.split('.')[1], 'base64url').toString('utf8'));
        return payload.role === 'service_role';
      } catch {
        return false;
      }
    },
  },
  { id: 'SEC_PRIVATE_KEY', label: 'PEM private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
];

export const FAKE_FALLBACK_RULES = [
  {
    id: 'MOCK_CATCH_RETURN',
    label: 'Silent fake fallback returned inside catch block',
    regex: /catch\s*(?:\([^)]*\))?\s*\{[\s\S]{0,240}?(?:mock|dummy|fake|placeholder|fallbackScore|hardcoded)/gi,
  },
];

export const SLOP_WORD_REGEX =
  /\b(delve|tapestry|game-changer|revolutionary|transformative|unlock the power|at the end of the day|let that sink in|navigate the landscape)\b/gi;

export const UNICODE_DASH_REGEX = /[\u2013\u2014]/g;

const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.env', '.json', '.yml', '.yaml']);
const COPY_EXTS = new Set(['.md', '.mdx', '.txt', '.tsx', '.jsx', '.html']);

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Audit a single string of source or copy text.
 * Zero external dependencies; deterministic sub-millisecond checks.
 */
export function auditText(content, filePath = 'input.ts', options = {}) {
  const findings = [];
  const ext = path.extname(filePath).toLowerCase();
  const checkSecrets = options.secrets !== false;
  const checkMocks = options.mocks !== false && CODE_EXTS.has(ext) && !/test|spec|fixture/i.test(filePath);
  const checkSlop = options.slop !== false && COPY_EXTS.has(ext);
  const checkDashes = options.dashes !== false && COPY_EXTS.has(ext);

  if (checkSecrets) {
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(content)) !== null) {
        if (rule.validate && !rule.validate(m[0], content, m.index)) continue;
        if (/REDACTED|EXAMPLE|DUMMY|YOUR_KEY/i.test(m[0])) continue;
        findings.push({
          severity: 'BLOCK',
          ruleId: rule.id,
          file: filePath,
          line: lineNumberAt(content, m.index),
          message: `Detected ${rule.label}`,
        });
      }
    }
  }

  if (checkMocks) {
    for (const rule of FAKE_FALLBACK_RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(content)) !== null) {
        findings.push({
          severity: 'BLOCK',
          ruleId: rule.id,
          file: filePath,
          line: lineNumberAt(content, m.index),
          message: rule.label,
        });
      }
    }
  }

  if (checkSlop) {
    SLOP_WORD_REGEX.lastIndex = 0;
    let m;
    while ((m = SLOP_WORD_REGEX.exec(content)) !== null) {
      findings.push({
        severity: 'WARN',
        ruleId: 'SLOP_PHRASE',
        file: filePath,
        line: lineNumberAt(content, m.index),
        message: `AI filler phrase "${m[0]}"`,
      });
    }
  }

  if (checkDashes) {
    UNICODE_DASH_REGEX.lastIndex = 0;
    let m;
    while ((m = UNICODE_DASH_REGEX.exec(content)) !== null) {
      findings.push({
        severity: 'WARN',
        ruleId: 'UNICODE_DASH',
        file: filePath,
        line: lineNumberAt(content, m.index),
        message: `Unicode dash (U+${m[0].codePointAt(0).toString(16).toUpperCase()})`,
      });
    }
  }

  return findings;
}

/**
 * Match a single path segment against a wildcard pattern (`*` and `?`)
 * using iterative two-pointer matching (linear time, zero regex backtracking).
 */
function matchSegment(pattern, text) {
  let p = 0;
  let t = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (t < text.length) {
    if (p < pattern.length && (pattern[p] === '?' || pattern[p] === text[t])) {
      p++;
      t++;
    } else if (p < pattern.length && pattern[p] === '*') {
      starIdx = p++;
      matchIdx = t;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      t = ++matchIdx;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') p++;
  return p === pattern.length;
}

// Match path segments against pattern segments where ** matches 0+ segments.
// Uses iterative DP so repeated globstar patterns run in O(N*M).
function matchSegments(patternSegs, pathSegs) {
  const m = patternSegs.length;
  const n = pathSegs.length;
  const prev = new Uint8Array(n + 1);
  prev[0] = 1;

  for (let i = 0; i < m; i++) {
    const pSeg = patternSegs[i];
    const curr = new Uint8Array(n + 1);
    if (pSeg === '**') {
      curr[0] = prev[0];
      for (let j = 1; j <= n; j++) {
        curr[j] = prev[j] || curr[j - 1];
      }
    } else {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && matchSegment(pSeg, pathSegs[j - 1])) {
          curr[j] = 1;
        }
      }
    }
    prev.set(curr);
  }
  return prev[n] === 1;
}

// Compile a single safe ignore pattern into a linear-time predicate.
// Supports # comments, trailing / directories, globstar, *, and ?.
function compileIgnorePattern(rawPattern) {
  let pattern = rawPattern.trim().replace(/\\/g, '/');
  if (!pattern || pattern.startsWith('#')) return null;

  const isDirOnly = pattern.endsWith('/');
  if (isDirOnly) pattern = pattern.slice(0, -1);
  if (pattern.startsWith('./')) pattern = pattern.slice(2);
  const anchored = pattern.startsWith('/');
  if (anchored) pattern = pattern.slice(1);
  if (!pattern) return null;

  const rawSegs = pattern.split('/').filter(Boolean);
  const patternSegs = [];
  for (const seg of rawSegs) {
    if (seg === '**' && patternSegs[patternSegs.length - 1] === '**') continue;
    patternSegs.push(seg);
  }
  const hasSlash = rawSegs.length > 1;
  const effective = anchored || hasSlash ? patternSegs : ['**', ...patternSegs];

  return (relPath, isDir = false) => {
    const normalized = relPath.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!normalized) return false;
    const pathSegs = normalized.split('/');

    if (isDirOnly) {
      if (!isDir && pathSegs.length === 1) return false;
      const limit = isDir ? pathSegs.length : pathSegs.length - 1;
      for (let k = 1; k <= limit; k++) {
        if (matchSegments(effective, pathSegs.slice(0, k))) return true;
      }
      return false;
    }

    if (matchSegments(effective, pathSegs)) return true;
    if (!isDir && pathSegs.length > 1) {
      for (let k = 1; k < pathSegs.length; k++) {
        if (matchSegments(effective, pathSegs.slice(0, k))) return true;
      }
    }
    return false;
  };
}

/**
 * Load `.shipguardignore` from `rootDir` (if present) into predicate functions.
 */
export function loadIgnorePatterns(rootDir) {
  const ignorePath = path.join(rootDir, '.shipguardignore');
  if (!fs.existsSync(ignorePath)) return [];
  let text;
  try {
    text = fs.readFileSync(ignorePath, 'utf8');
  } catch {
    return [];
  }
  return text.split(/\r?\n/).map(compileIgnorePattern).filter(Boolean);
}

export function isIgnored(relPath, matchers, isDir = false) {
  if (!matchers || matchers.length === 0) return false;
  const normalized = relPath.replace(/\\/g, '/');
  return matchers.some(match => match(normalized, isDir));
}

export function walkFiles(rootDir, maxBytes = 512 * 1024, ignoreMatchers = []) {
  const results = [];
  function visit(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        if (isIgnored(rel, ignoreMatchers, true)) continue;
        visit(full);
      } else if (entry.isFile()) {
        if (isIgnored(rel, ignoreMatchers, false)) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (!CODE_EXTS.has(ext) && !COPY_EXTS.has(ext)) continue;
        try {
          const st = fs.statSync(full);
          if (st.size <= maxBytes) results.push(full);
        } catch {
          // Skip unreadable files
        }
      }
    }
  }
  visit(rootDir);
  return results;
}

export function scanDirectory(targetDir, options = {}) {
  const start = performance.now();
  const absDir = path.resolve(targetDir);
  let stat;
  try {
    stat = fs.statSync(absDir);
  } catch {
    throw new Error(`Target path does not exist: ${absDir}`);
  }

  let files;
  let baseDir = absDir;
  if (stat.isFile()) {
    files = [absDir];
    baseDir = path.dirname(absDir);
  } else if (stat.isDirectory()) {
    const ignoreMatchers = options.ignore === false ? [] : loadIgnorePatterns(absDir);
    files = walkFiles(absDir, undefined, ignoreMatchers);
  } else {
    throw new Error(`Target path must be a file or directory: ${absDir}`);
  }

  const findings = [];

  for (const file of files) {
    const rel = path.relative(baseDir, file).replace(/\\/g, '/');
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    findings.push(...auditText(text, rel, options));
  }

  const durationMs = Number((performance.now() - start).toFixed(2));
  const blockers = findings.filter(f => f.severity === 'BLOCK');
  const warnings = findings.filter(f => f.severity === 'WARN');

  return {
    scannedFiles: files.length,
    durationMs,
    passed: blockers.length === 0 && (!options.strict || warnings.length === 0),
    blockers,
    warnings,
    findings,
  };
}

function toSarifLevel(severity) {
  return severity === 'BLOCK' ? 'error' : 'warning';
}

/**
 * Convert a `scanDirectory` report into SARIF 2.1.0 JSON for GitHub Code Scanning.
 * Zero external dependencies.
 */
export function toSarif(report, toolVersion = '1.2.1') {
  const ruleMap = new Map();
  const results = [];

  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.ruleId },
        defaultConfiguration: { level: toSarifLevel(f.severity) },
      });
    }
    results.push({
      ruleId: f.ruleId,
      level: toSarifLevel(f.severity),
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file.replace(/\\/g, '/') },
            region: {
              startLine: f.line,
            },
          },
        },
      ],
    });
  }

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'agent-ship-guard',
            version: toolVersion,
            informationUri: 'https://github.com/Richard-Ewing/agent-ship-guard',
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}
