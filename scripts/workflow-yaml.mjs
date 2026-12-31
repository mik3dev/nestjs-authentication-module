// Line/regex helpers for block-style GitHub workflow YAML (stdlib only, no YAML parser). Used by check-workflows.mjs.

export const SHA_PIN = /^[^@\s]+@[0-9a-f]{40}$/;
export const PUBLISH_CMDS = [
  /\b(?:npm|pnpm|yarn|bun)\b.*\bpublish\b/,
  /\bchangeset\s+publish\b/,
  /\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?release\b/,
];
export const NPM_CREDENTIAL = /NPM_TOKEN|NODE_AUTH_TOKEN|_authToken/;
const SECRETS_KEY = /^\s*(?:-\s+)?["']?secrets["']?\s*:/;
const OTHER_SECRET_EXPR = /\bsecrets\b(?!\.GITHUB_TOKEN\b)/;

/**
 * True when a line uses a secret other than `secrets.GITHUB_TOKEN`: inside a `${{ }}` expression (anywhere on
 * the line, trailing comment included: fail closed) or as a `secrets:` key (`secrets: inherit`). The bare word in
 * plain text (a comment, a step name, `dev:secrets`) is not a use.
 */
export function usesOtherSecret(line) {
  if (SECRETS_KEY.test(bare(line))) return true;
  return [...line.matchAll(/\$\{\{(.*?)\}\}/g)].some((m) => OTHER_SECRET_EXPR.test(m[1]));
}

export const USES_KEY = /(?:^|[\s{,-])["']?uses["']?\s*:\s*["']?([^\s"',}]+)/g;

/** Lines of the workflow with full-line comments removed. */
export function codeLines(text) {
  return text.split('\n').filter((l) => !/^\s*#/.test(l));
}

/** A line without `${{ ... }}` expressions and without a trailing comment. */
export function bare(line) {
  return line.replace(/\$\{\{.*?\}\}/g, '').replace(/\s+#.*$/, '');
}

export const BLOCK_SCALAR = /^[|>][-+0-9]*$/;
export const KEY_LINE = /^(\s*)((?:-\s+)*)(["']?[^\s"':#{[][^:#{[]*?["']?)\s*:(?:\s+(.*))?$/;

/**
 * Lines that hold YAML structure. Block-scalar bodies (`run: |`, `key: >-`) are text, not YAML,
 * so they are dropped here; the text checks still scan them.
 */
export function structureLines(lines) {
  const out = [];
  let scalarIndent = -1;
  for (const line of lines) {
    const indent = line.match(/^\s*/)[0].length;
    if (scalarIndent >= 0) {
      if (line.trim() === '' || indent > scalarIndent) continue;
      scalarIndent = -1;
    }
    out.push(line);
    const m = bare(line).match(KEY_LINE);
    if (m && BLOCK_SCALAR.test((m[4] ?? '').trim())) scalarIndent = m[1].length + m[2].length;
  }
  return out;
}

/**
 * Violations for flow-style YAML (a `{` / `[` node), which the line checks cannot read. Only nodes
 * count (a key's value, a sequence entry or a bare line that starts with `{` / `[`): a plain scalar
 * such as a `run:` command, or a block-scalar body, may hold brackets. `allowed` lists exact exceptions.
 */
export function flowStyle(lines, allowed = []) {
  return structureLines(lines)
    .filter((l) => {
      const b = bare(l);
      if (allowed.includes(b.trim())) return false;
      const m = b.match(KEY_LINE);
      const node = m ? (m[4] ?? '') : b.trim().replace(/^(?:-\s+)*/, '');
      return /^[{[]/.test(node.trim());
    })
    .map((l) => `flow-style YAML is not allowed (use block style): ${l.trim()}`);
}

/**
 * Violations for every `uses:` (quoted or not, anywhere) not pinned to a 40-hex commit SHA (local `./`
 * excepted), and for a `uses:` whose value is not on the same line (empty, folded or a block scalar).
 */
export function unpinnedUses(lines) {
  const out = [];
  for (const line of lines) {
    if (/["']?uses["']?\s*:\s*(?:[|>][-+0-9]*)?\s*$/.test(bare(line))) {
      out.push(`uses: value must be on the same line: ${line.trim()}`);
      continue;
    }
    for (const m of bare(line).matchAll(USES_KEY)) {
      if (m[1].startsWith('./')) continue;
      if (!SHA_PIN.test(m[1])) out.push(`action not pinned to a full commit SHA: ${m[1]}`);
    }
  }
  return out;
}

/** Normalized child lines of the block that starts at lines[start] (strictly deeper indent). */
export function children(lines, start) {
  const indent = lines[start].match(/^\s*/)[0].length;
  const out = [];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() === '') continue;
    if (l.match(/^\s*/)[0].length <= indent) break;
    out.push(l.trim().replace(/\s+/g, ' '));
  }
  return out;
}

/** Violations unless the `permissions:` block at the given line is exactly `expected`. */
export function permissionsExactly(lines, matcher, expected, label) {
  const idx = lines.findIndex((l) => matcher.test(l));
  if (idx === -1) return [`${label}: permissions block missing`];
  const got = children(lines, idx).sort().join('|');
  return got === [...expected].sort().join('|') ? [] : [`${label}: permissions must be exactly ${expected.join(', ')}`];
}

/** Normalized lines of the top-level `on:` block (comments dropped, whitespace collapsed). */
export function triggerBlock(lines) {
  const start = lines.findIndex((l) => /^on:/.test(l));
  if (start === -1) return null;
  const block = [lines[start].trim()];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() !== '' && !/^\s/.test(l)) break;
    if (l.trim() !== '') block.push(l.trim().replace(/\s+/g, ' '));
  }
  return block;
}

export const TOP_LEVEL_KEYS = ['name', 'on', 'permissions', 'concurrency', 'jobs'];

/** Violations for top-level keys outside name / on / permissions / concurrency / jobs (`env` and `defaults` reach every job). */
export function topLevelKeys(lines, label) {
  return lines
    .filter((l) => l.trim() !== '' && !/^\s/.test(l))
    .filter((l) => !TOP_LEVEL_KEYS.includes(bare(l).match(/^["']?([\w-]+)["']?\s*:/)?.[1]))
    .map((l) => `${label}: top-level key not allowed: ${l.trim()}`);
}

export const ID_TOKEN = /["']?id-token["']?\s*:/;

/**
 * Job blocks under the top-level `jobs:` key: name -> its lines (header first), null if the name repeats.
 * Any line under `jobs:` indented less than 4 that is not a job header is returned in `stray`.
 */
export function jobBlocks(lines) {
  const jobs = new Map();
  const stray = [];
  const start = lines.findIndex((l) => /^["']?jobs["']?\s*:\s*$/.test(bare(l)));
  if (start === -1) return { jobs, stray };
  let current = null;
  for (const l of lines.slice(start + 1)) {
    if (l.trim() === '') continue;
    if (!/^\s/.test(l)) break;
    const header = bare(l).match(/^ {2}["']?([A-Za-z_][\w-]*)["']?\s*:\s*$/);
    if (header) {
      current = header[1];
      jobs.set(current, jobs.has(current) ? null : [l]);
    } else if (l.match(/^\s*/)[0].length < 4) {
      stray.push(l.trim());
    } else if (current && jobs.get(current)) jobs.get(current).push(l);
  }
  return { jobs, stray };
}

/** The job's direct `key:` lines (4-space indent, quoted or not), trimmed, without a trailing comment. */
export function jobKeys(job, key) {
  const re = new RegExp(`^ {4}["']?${key}["']?\\s*:`);
  return job.filter((l) => re.test(l)).map((l) => l.trim().replace(/\s+#.*$/, '').replace(/^["']?(\w[\w-]*)["']?\s*:/, '$1:'));
}

/** Column of the line's first key, past any `- ` of a sequence entry. */
const keyColumn = (l) => l.match(/^\s*(?:-\s+)*/)[0].length;

const indentOf = (l) => l.match(/^\s*/)[0].length;
const isBlankOrComment = (l) => /^\s*(?:#|$)/.test(l);

/**
 * The lines of the step that holds lines[at]: from its `- ` line (the dash may stand alone, or carry
 * another key than `uses:`) up to the next line at that dash's indent or less. Null when the first
 * line above with a smaller indent than the key is not a dash.
 */
function stepAround(lines, at) {
  const column = keyColumn(lines[at]);
  let start = at;
  while (start >= 0 && (isBlankOrComment(lines[start]) || indentOf(lines[start]) >= column)) start -= 1;
  if (start < 0 || !/^\s*-(?:\s|$)/.test(lines[start])) return null;
  const dash = indentOf(lines[start]);
  const end = lines.findIndex((l, i) => i > start && !isBlankOrComment(l) && indentOf(l) <= dash);
  return lines.slice(start, end === -1 ? undefined : end);
}

/** True when `persist-credentials: false` is a direct input of the step's `with:`. */
function dropsCredentials(step, column) {
  const at = step.findIndex((l) => keyColumn(l) === column && /^(?:-\s+)?["']?with["']?:$/.test(bare(l).trim()));
  if (at === -1) return false;
  const rest = step.slice(at + 1).filter((l) => !isBlankOrComment(l));
  const end = rest.findIndex((l) => indentOf(l) <= column);
  const inputs = rest.slice(0, end === -1 ? undefined : end);
  return inputs.some((l) => indentOf(l) === indentOf(inputs[0]) && bare(l).trim() === 'persist-credentials: false');
}

/** Violations unless every `actions/checkout` step of the job sets `persist-credentials: false`. */
export function checkoutsWithoutCredentials(name, job) {
  const out = [];
  job.forEach((l, i) => {
    if (!/uses["']?\s*:\s*["']?actions\/checkout@/i.test(bare(l))) return;
    const step = stepAround(job, i);
    if (!step || !dropsCredentials(step, keyColumn(l))) {
      out.push(`${name} job: checkout must set persist-credentials: false`);
    }
  });
  return out;
}

export const PIN = '@[0-9a-f]{40}$';

/** A relative path without `..` segments (no absolute path, no escape from its base). */
export const safeRelative = (p) => /^[\w./-]+$/.test(p) && !p.startsWith('/') && !p.split('/').includes('..');

/** A `{ test }` matcher: `re` must match and its captured path must be a safe relative path. */
export function rooted(re) {
  return {
    test(value) {
      const m = re.exec(value);
      return m !== null && safeRelative(m.slice(1).find((g) => g !== undefined) ?? '');
    },
  };
}

export const STEP_KEY = /^["']?([\w-]+)["']?\s*:(?:\s+(.*))?$/;

/** A line's text without its indentation and trailing comment. */
export const strip = (l) => l.trim().replace(/\s+#.*$/, '');

/** Steps of a job as `{ keys: Map, with: Map, bad }`; `bad` marks anything the allowlist cannot read. */
export function parseSteps(job) {
  const start = job.findIndex((l) => /^ {4}["']?steps["']?\s*:\s*$/.test(l));
  if (start === -1) return null;
  const steps = [];
  let lastKey = null;
  for (const l of job.slice(start + 1)) {
    if (l.trim() === '') continue;
    const indent = l.match(/^\s*/)[0].length;
    if (indent <= 4) break;
    let text = strip(l);
    let depth = indent;
    if (indent === 6 && text.startsWith('- ')) {
      steps.push({ keys: new Map(), with: new Map(), bad: false });
      text = text.slice(2).trim();
      depth = 8;
    }
    const step = steps.at(-1);
    const m = text.match(STEP_KEY);
    if (!step || !m) {
      if (step) step.bad = true;
      else steps.push({ keys: new Map(), with: new Map(), bad: true });
      continue;
    }
    const [, key, value = ''] = m;
    if (depth === 8 && !step.keys.has(key)) {
      step.keys.set(key, value.trim());
      lastKey = key;
    } else if (depth === 10 && lastKey === 'with' && step.keys.get('with') === '' && !step.with.has(key)) {
      step.with.set(key, value.trim());
    } else step.bad = true;
  }
  return steps;
}

/**
 * True when a parsed step is exactly the allowed step (an optional `name:` aside): a `run` matching
 * `want.run`, or a `uses` matching `want.uses` with exactly the `want.with` inputs (none when absent)
 * and an `if` only when `want.if` allows it.
 */
export function stepAllowed(step, want) {
  if (step.bad) return false;
  const keys = [...step.keys.keys()].filter((k) => k !== 'name');
  if (want.run) return keys.length === 1 && keys[0] === 'run' && want.run.test(step.keys.get('run'));
  const expected = ['uses', ...(want.with ? ['with'] : []), ...(want.if ? ['if'] : [])].sort().join(',');
  if (keys.sort().join(',') !== expected || !want.uses.test(step.keys.get('uses'))) return false;
  if (want.if && !want.if.test(step.keys.get('if'))) return false;
  const names = Object.keys(want.with ?? {});
  if (want.with && step.keys.get('with') !== '') return false;
  return step.with.size === names.length && names.every((k) => step.with.has(k) && want.with[k].test(step.with.get(k)));
}

/** Violations for a job that has `container:` / `services:` or a runner other than `ubuntu-latest`. */
export function runnerViolations(name, job) {
  const out = [];
  if (jobKeys(job, 'container').length > 0 || jobKeys(job, 'services').length > 0) {
    out.push(`${name} job must not have container or services`);
  }
  if (jobKeys(job, 'runs-on').join() !== 'runs-on: ubuntu-latest') out.push(`${name} job must have runs-on: ubuntu-latest`);
  return out;
}

/** Violations for job keys outside `allowed` or repeated (so no container, services, env, strategy...). */
export function jobKeyAllowlist(name, job, allowed) {
  const out = [];
  const seen = new Set();
  for (const l of job.slice(1)) {
    if (l.match(/^\s*/)[0].length !== 4) continue;
    const m = strip(l).match(STEP_KEY);
    if (!m || !allowed.includes(m[1])) out.push(`${name} job: key not allowed: ${l.trim()}`);
    else if (seen.has(m[1])) out.push(`${name} job: duplicate key: ${m[1]}`);
    else seen.add(m[1]);
  }
  return out;
}

/** Violations unless the job's steps are exactly `wanted`, in order. */
export function stepsExactly(name, job, wanted, description) {
  const steps = parseSteps(job);
  return !steps || steps.length !== wanted.length || steps.some((st, i) => !stepAllowed(st, wanted[i]))
    ? [`${name} job steps must be exactly: ${description}`]
    : [];
}

/** Violations for every `uses:` that is local (`./`), since a local action can run anything. */
export function localUses(lines) {
  return lines.flatMap((l) => [...bare(l).matchAll(USES_KEY)].filter((m) => m[1].startsWith('./')).map((m) => `local action not allowed: ${m[1]}`));
}

/**
 * The prologue every dedicated workflow check shares: one `on:` key, only the allowed top-level keys, no
 * write-all / read-all, a top-level `permissions:` of exactly `contents: read`, and `blocks` permissions blocks
 * in all (`blocksWhat` names them in the message).
 */
export function commonChecks(lines, label, blocks, blocksWhat) {
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push(`${label} has a duplicate on: key`);
  out.push(...topLevelKeys(lines, label));
  if (lines.some((l) => /\b(?:write|read)-all\b/.test(l))) out.push(`${label} must not use write-all / read-all`);
  out.push(...permissionsExactly(lines, /^permissions:\s*$/, ['contents: read'], 'top-level'));
  if (lines.filter((l) => /^\s*["']?permissions["']?\s*:/.test(l)).length !== blocks) {
    out.push(`${label} must have exactly ${blocksWhat}`);
  }
  return out;
}
