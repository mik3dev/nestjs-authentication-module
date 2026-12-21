#!/usr/bin/env node
// Guards the release workflows: line/regex checks on block-style YAML (stdlib only, no YAML parser).
// Usage: node scripts/check-workflows.mjs
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SHA_PIN = /^[^@\s]+@[0-9a-f]{40}$/;
const PUBLISH_CMDS = [
  /\b(?:npm|pnpm|yarn|bun)\b.*\bpublish\b/,
  /\bchangeset\s+publish\b/,
  /\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?release\b/,
];
const NPM_CREDENTIAL = /NPM_TOKEN|NODE_AUTH_TOKEN|_authToken/;
const OTHER_SECRET = /secrets(?!\.GITHUB_TOKEN\b)/;
const USES_KEY = /(?:^|[\s{,-])["']?uses["']?\s*:\s*["']?([^\s"',}]+)/g;

/** Lines of the workflow with full-line comments removed. */
function codeLines(text) {
  return text.split('\n').filter((l) => !/^\s*#/.test(l));
}

/** A line without `${{ ... }}` expressions and without a trailing comment. */
function bare(line) {
  return line.replace(/\$\{\{.*?\}\}/g, '').replace(/\s+#.*$/, '');
}

const BLOCK_SCALAR = /^[|>][-+0-9]*$/;
const KEY_LINE = /^(\s*)((?:-\s+)*)(["']?[^\s"':#{[][^:#{[]*?["']?)\s*:(?:\s+(.*))?$/;

/**
 * Lines that hold YAML structure. Block-scalar bodies (`run: |`, `key: >-`) are text, not YAML,
 * so they are dropped here; the text checks still scan them.
 */
function structureLines(lines) {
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
function flowStyle(lines, allowed = []) {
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
function unpinnedUses(lines) {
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
function children(lines, start) {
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
function permissionsExactly(lines, matcher, expected, label) {
  const idx = lines.findIndex((l) => matcher.test(l));
  if (idx === -1) return [`${label}: permissions block missing`];
  const got = children(lines, idx).sort().join('|');
  return got === [...expected].sort().join('|') ? [] : [`${label}: permissions must be exactly ${expected.join(', ')}`];
}

/** Normalized lines of the top-level `on:` block (comments dropped, whitespace collapsed). */
function triggerBlock(lines) {
  const start = lines.findIndex((l) => /^on:/.test(l));
  if (start === -1) return null;
  const block = [lines[start].trim()];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() !== '' && !/^\s/.test(l)) break;
    if (l.trim() !== '') block.push(l.trim().replace(/\s+/g, ' '));
  }
  return block;
}

const TOP_LEVEL_KEYS = ['name', 'on', 'permissions', 'concurrency', 'jobs'];

/** Violations for top-level keys outside name / on / permissions / concurrency / jobs (`env` and `defaults` reach every job). */
function topLevelKeys(lines, label) {
  return lines
    .filter((l) => l.trim() !== '' && !/^\s/.test(l))
    .filter((l) => !TOP_LEVEL_KEYS.includes(bare(l).match(/^["']?([\w-]+)["']?\s*:/)?.[1]))
    .map((l) => `${label}: top-level key not allowed: ${l.trim()}`);
}

/** Violations for `.github/workflows/release-pr.yml` (empty = OK). */
export function checkReleasePr(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('release-pr has a duplicate on: key');
  out.push(...topLevelKeys(lines, 'release-pr'));
  const on = triggerBlock(lines);
  if (!on || on.join('|') !== 'on:|push:|branches: [main]') {
    out.push('release-pr must trigger only on push to branches: [main]');
  }
  out.push(...flowStyle(lines, ['branches: [main]']));
  if (lines.some((l) => /["']?id-token["']?\s*:/.test(l))) out.push('release-pr must not have an id-token permission');
  if (lines.some((l) => /^\s*(?:-\s+)?["']?publish["']?\s*:/.test(l))) {
    out.push('changesets/action must not have a publish input');
  }
  if (lines.some((l) => /\b(?:write|read)-all\b/.test(l))) out.push('release-pr must not use write-all / read-all');
  if (lines.some((l) => PUBLISH_CMDS.some((re) => re.test(bare(l))))) out.push('release-pr must not run a publish or release command');
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push('release-pr must not reference an npm credential');
  if (lines.some((l) => OTHER_SECRET.test(l))) out.push('release-pr may only use secrets.GITHUB_TOKEN');
  out.push(...permissionsExactly(lines, /^permissions:\s*$/, ['contents: read'], 'top-level'));
  const job = lines.findIndex((l) => /^ {2}version:\s*$/.test(l));
  if (job === -1) out.push('release-pr must have a version job');
  else {
    out.push(
      ...permissionsExactly(
        lines.slice(job),
        /^ {4}permissions:\s*$/,
        ['contents: write', 'pull-requests: write'],
        'version job',
      ),
    );
  }
  if (lines.filter((l) => /^\s*["']?permissions["']?\s*:/.test(l)).length !== 2) {
    out.push('release-pr must have exactly two permissions blocks (top-level and version job)');
  }
  out.push(...unpinnedUses(lines));
  for (const [name, job] of jobBlocks(lines).jobs) if (job) out.push(...runnerViolations(name, job));
  return out;
}

const PUBLISH_JOBS = ['gate', 'publish', 'tag'];
const MAIN_GUARDS = ["if: github.ref == 'refs/heads/main'", "if: ${{ github.ref == 'refs/heads/main' }}"];
const PUBLISH_SCRIPT = /publish\.mjs/;
const GATE_SCRIPT = /^\s*-\s+run:\s+node scripts\/publish\.mjs --(?:dry-run|pack-only)(?:\s|$)/;
const ID_TOKEN = /["']?id-token["']?\s*:/;
const PUBLISH_EXPECT = {
  gate: { perms: ['contents: read'], needs: null, artifact: 'actions/upload-artifact@' },
  publish: { perms: ['contents: read', 'id-token: write'], needs: 'needs: gate', artifact: 'actions/download-artifact@' },
  tag: { perms: ['contents: write'], needs: 'needs: publish', artifact: null },
};

/**
 * Job blocks under the top-level `jobs:` key: name -> its lines (header first), null if the name repeats.
 * Any line under `jobs:` indented less than 4 that is not a job header is returned in `stray`.
 */
function jobBlocks(lines) {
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
function jobKeys(job, key) {
  const re = new RegExp(`^ {4}["']?${key}["']?\\s*:`);
  return job.filter((l) => re.test(l)).map((l) => l.trim().replace(/\s+#.*$/, '').replace(/^["']?(\w[\w-]*)["']?\s*:/, '$1:'));
}

/** Violations unless every `actions/checkout` step of the job sets `persist-credentials: false`. */
function checkoutsWithoutCredentials(name, job) {
  const out = [];
  job.forEach((l, i) => {
    if (!/uses["']?\s*:\s*["']?actions\/checkout@/.test(bare(l))) return;
    const dash = l.indexOf('-');
    const step = [];
    for (const next of job.slice(i + 1)) {
      if (next.trim() === '') continue;
      if (next.match(/^\s*/)[0].length <= dash) break;
      step.push(bare(next).trim());
    }
    if (!step.includes('persist-credentials: false')) out.push(`${name} job: checkout must set persist-credentials: false`);
  });
  return out;
}

/** Violations for which `publish.mjs` mode / publish commands a job may run. */
function releaseCommands(name, job) {
  // `environment: npm-publish` reads like `npm ... publish`: job keys are not commands.
  const code = job.filter((l) => !/^ {4}["']?environment["']?\s*:/.test(l)).map(bare);
  const out = [];
  if (name === 'publish') {
    // Covered by the exact step allowlist (publishJobAllowlist).
  } else if (name === 'gate') {
    if (code.some((l) => PUBLISH_CMDS.some((re) => re.test(l)) || (PUBLISH_SCRIPT.test(l) && !GATE_SCRIPT.test(l)))) {
      out.push('gate job may run publish.mjs only with --dry-run or --pack-only, and no publish or release command');
    }
  } else if (code.some((l) => PUBLISH_SCRIPT.test(l) || PUBLISH_CMDS.some((re) => re.test(l)))) {
    out.push(`${name} job must not run a publish or release command`);
  }
  return out;
}

const PIN = '@[0-9a-f]{40}$';

/** A relative path without `..` segments (no absolute path, no escape from its base). */
const safeRelative = (p) => /^[\w./-]+$/.test(p) && !p.startsWith('/') && !p.split('/').includes('..');

/** A `{ test }` matcher: `re` must match and its captured path must be a safe relative path. */
function rooted(re) {
  return {
    test(value) {
      const m = re.exec(value);
      return m !== null && safeRelative(m.slice(1).find((g) => g !== undefined) ?? '');
    },
  };
}

/** The publish (id-token) job, exactly: these job keys and these five steps in this order, nothing else. */
const PUBLISH_JOB_KEYS = ['name', 'needs', 'if', 'runs-on', 'environment', 'permissions', 'steps'];
const PUBLISH_STEPS = [
  { uses: new RegExp(`^actions/checkout${PIN}`), with: { 'persist-credentials': /^false$/ } },
  {
    uses: new RegExp(`^actions/setup-node${PIN}`),
    with: { 'node-version': /^\d+(?:\.\d+){0,2}$/, 'package-manager-cache': /^false$/ },
  },
  {
    uses: new RegExp(`^actions/download-artifact${PIN}`),
    with: { name: /^[\w.-]+$/, path: rooted(/^(?:\$\{\{ runner\.temp \}\}\/)?(.+)$/) },
  },
  { run: /^npm --version$/ },
  { run: rooted(/^node scripts\/publish\.mjs --publish-dir (?:"\$(?:RUNNER_TEMP|\{RUNNER_TEMP\})\/([^"]+)"|(.+))$/) },
];
const STEP_KEY = /^["']?([\w-]+)["']?\s*:(?:\s+(.*))?$/;

/** A line's text without its indentation and trailing comment. */
const strip = (l) => l.trim().replace(/\s+#.*$/, '');

/** Steps of a job as `{ keys: Map, with: Map, bad }`; `bad` marks anything the allowlist cannot read. */
function parseSteps(job) {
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
function stepAllowed(step, want) {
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
function runnerViolations(name, job) {
  const out = [];
  if (jobKeys(job, 'container').length > 0 || jobKeys(job, 'services').length > 0) {
    out.push(`${name} job must not have container or services`);
  }
  if (jobKeys(job, 'runs-on').join() !== 'runs-on: ubuntu-latest') out.push(`${name} job must have runs-on: ubuntu-latest`);
  return out;
}

/** Violations for job keys outside `allowed` or repeated (so no container, services, env, strategy...). */
function jobKeyAllowlist(name, job, allowed) {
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
function stepsExactly(name, job, wanted, description) {
  const steps = parseSteps(job);
  return !steps || steps.length !== wanted.length || steps.some((st, i) => !stepAllowed(st, wanted[i]))
    ? [`${name} job steps must be exactly: ${description}`]
    : [];
}

/** Violations unless the publish job is exactly the allowlisted keys and steps (no env, no other uses or run). */
function publishJobAllowlist(job) {
  const out = jobKeyAllowlist('publish', job, PUBLISH_JOB_KEYS);
  out.push(
    ...stepsExactly(
      'publish',
      job,
      PUBLISH_STEPS,
      'checkout (persist-credentials: false), setup-node (node-version, package-manager-cache: false), ' +
        'download-artifact (name, path), run npm --version, run node scripts/publish.mjs --publish-dir <dir>',
    ),
  );
  return out;
}

/** Violations of one publish.yml job: exact permissions, needs, the main guard, checkouts, artifacts, commands. */
function checkPublishJob(name, job) {
  const out = [];
  const want = PUBLISH_EXPECT[name];
  out.push(...permissionsExactly(job, /^ {4}["']?permissions["']?\s*:\s*$/, want.perms, `${name} job`));
  const needs = jobKeys(job, 'needs');
  if (want.needs && (needs.length !== 1 || needs[0] !== want.needs)) out.push(`${name} job must have ${want.needs}`);
  const guard = jobKeys(job, 'if');
  const guarded = guard.length === 1 && MAIN_GUARDS.includes(guard[0]);
  if (name !== 'tag' ? !guarded : guard.length > 0 && !guarded) out.push(`${name} job must have ${MAIN_GUARDS[0]}`);
  if (want.artifact && !job.some((l) => bare(l).includes(`uses: ${want.artifact}`))) out.push(`${name} job must use ${want.artifact}`);
  out.push(...checkoutsWithoutCredentials(name, job), ...releaseCommands(name, job), ...runnerViolations(name, job));
  if (name === 'publish') out.push(...publishJobAllowlist(job));
  return out;
}

/** Violations for `.github/workflows/publish.yml` (empty = OK). */
export function checkPublish(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('publish has a duplicate on: key');
  out.push(...topLevelKeys(lines, 'publish'));
  const on = triggerBlock(lines);
  if (!on || on.join('|') !== 'on:|workflow_dispatch:') out.push('publish must trigger only on workflow_dispatch');
  out.push(...flowStyle(lines));
  if (lines.some((l) => /\b(?:write|read)-all\b/.test(l))) out.push('publish must not use write-all / read-all');
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push('publish must not reference an npm credential (OIDC only)');
  if (lines.some((l) => OTHER_SECRET.test(l))) out.push('publish may only use secrets.GITHUB_TOKEN');
  out.push(...permissionsExactly(lines, /^permissions:\s*$/, ['contents: read'], 'top-level'));
  if (lines.filter((l) => /^\s*["']?permissions["']?\s*:/.test(l)).length !== 4) {
    out.push('publish must have exactly four permissions blocks (top-level, gate, publish, tag)');
  }
  out.push(...unpinnedUses(lines));
  const { jobs, stray } = jobBlocks(lines);
  for (const l of stray) out.push(`unrecognised line under jobs: ${l}`);
  const names = [...jobs.keys()].sort().join(',');
  if (names !== [...PUBLISH_JOBS].sort().join(',') || [...jobs.values()].includes(null)) {
    return [...out, `publish must have exactly the jobs ${PUBLISH_JOBS.join(', ')}`];
  }
  for (const name of PUBLISH_JOBS) out.push(...checkPublishJob(name, jobs.get(name)));
  const env = jobKeys(jobs.get('publish'), 'environment');
  if (env.length !== 1 || env[0] !== 'environment: npm-publish') out.push('publish job must have environment: npm-publish');
  if (lines.filter((l) => ID_TOKEN.test(l)).length !== 1 || !jobs.get('publish').some((l) => ID_TOKEN.test(l))) {
    out.push('id-token may appear only once, in the publish job');
  }
  return out;
}

const DOCS_JOBS = ['build', 'deploy'];
const DEPLOY_GUARDS = [
  "if: github.event_name == 'push' && github.ref == 'refs/heads/main'",
  "if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
];
const DOCS_TRIGGERS = ['on:|pull_request:|push:|branches: [main]', 'on:|push:|branches: [main]|pull_request:'];
const PAGES_KEY = /^\s*["']?pages["']?\s*:/;

const DOCS_PUSH_IF = /^(?:github\.event_name == 'push'|github\.event_name == 'push' && github\.ref == 'refs\/heads\/main')$/;
const DOCS_BUILD_STEPS = [
  { uses: new RegExp(`^actions/checkout${PIN}`), with: { 'persist-credentials': /^false$/ } },
  { uses: new RegExp(`^pnpm/action-setup${PIN}`) },
  { uses: new RegExp(`^actions/setup-node${PIN}`), with: { 'node-version': /^\d+$/, cache: /^pnpm$/ } },
  { run: /^pnpm install --frozen-lockfile$/ },
  { run: /^pnpm run docs$/ },
  { uses: new RegExp(`^actions/upload-pages-artifact${PIN}`), if: DOCS_PUSH_IF, with: { path: /^docs-site$/ } },
];
const DOCS_DEPLOY_STEPS = [{ uses: new RegExp(`^actions/deploy-pages${PIN}`) }];

/** Violations for the `deploy` job of docs.yml: the only job with pages / id-token, deploy-pages only. */
function checkDocsDeploy(job) {
  const out = jobKeyAllowlist('deploy', job, ['name', 'needs', 'if', 'runs-on', 'environment', 'permissions', 'steps']);
  out.push(...permissionsExactly(job, /^ {4}["']?permissions["']?\s*:\s*$/, ['pages: write', 'id-token: write'], 'deploy job'));
  const needs = jobKeys(job, 'needs');
  if (needs.length !== 1 || needs[0] !== 'needs: build') out.push('deploy job must have needs: build');
  const guard = jobKeys(job, 'if');
  if (guard.length !== 1 || !DEPLOY_GUARDS.includes(guard[0])) out.push(`deploy job must have ${DEPLOY_GUARDS[0]}`);
  const env = jobKeys(job, 'environment');
  if (env.length !== 1 || env[0] !== 'environment: github-pages') out.push('deploy job must have environment: github-pages');
  out.push(...runnerViolations('deploy', job));
  out.push(...stepsExactly('deploy', job, DOCS_DEPLOY_STEPS, 'actions/deploy-pages only (no with, no run, no other action)'));
  return out;
}

/** Violations for the `build` job of docs.yml: contents: read only, exact steps, no pages / id-token / environment. */
function checkDocsBuild(job) {
  const out = jobKeyAllowlist('build', job, ['name', 'runs-on', 'permissions', 'steps']);
  out.push(...permissionsExactly(job, /^ {4}["']?permissions["']?\s*:\s*$/, ['contents: read'], 'build job'));
  out.push(...runnerViolations('build', job), ...checkoutsWithoutCredentials('build', job));
  out.push(
    ...stepsExactly(
      'build',
      job,
      DOCS_BUILD_STEPS,
      'checkout (persist-credentials: false), pnpm/action-setup, setup-node (node-version, cache: pnpm), ' +
        'run pnpm install --frozen-lockfile, run pnpm run docs, upload-pages-artifact (if push only, path: docs-site)',
    ),
  );
  return out;
}

/** Violations for `.github/workflows/docs.yml` (empty = OK). */
export function checkDocs(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('docs has a duplicate on: key');
  out.push(...topLevelKeys(lines, 'docs'));
  const on = triggerBlock(lines);
  if (!on || !DOCS_TRIGGERS.includes(on.join('|'))) out.push('docs must trigger only on pull_request and push to branches: [main]');
  out.push(...flowStyle(lines, ['branches: [main]']));
  if (lines.some((l) => /\b(?:write|read)-all\b/.test(l))) out.push('docs must not use write-all / read-all');
  if (lines.some((l) => PUBLISH_CMDS.some((re) => re.test(bare(l))))) out.push('docs must not run a publish or release command');
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push('docs must not reference an npm credential');
  if (lines.some((l) => OTHER_SECRET.test(l))) out.push('docs may only use secrets.GITHUB_TOKEN');
  out.push(...permissionsExactly(lines, /^permissions:\s*$/, ['contents: read'], 'top-level'));
  if (lines.filter((l) => /^\s*["']?permissions["']?\s*:/.test(l)).length !== 3) {
    out.push('docs must have exactly three permissions blocks (top-level, build, deploy)');
  }
  if (lines.filter((l) => PAGES_KEY.test(l)).length !== 1 || lines.filter((l) => ID_TOKEN.test(l)).length !== 1) {
    out.push('pages and id-token may appear only once each, in the deploy job');
  }
  out.push(...unpinnedUses(lines));
  const { jobs, stray } = jobBlocks(lines);
  for (const l of stray) out.push(`unrecognised line under jobs: ${l}`);
  if ([...jobs.keys()].sort().join(',') !== [...DOCS_JOBS].sort().join(',') || [...jobs.values()].includes(null)) {
    return [...out, `docs must have exactly the jobs ${DOCS_JOBS.join(', ')}`];
  }
  const build = jobs.get('build');
  const deploy = jobs.get('deploy');
  out.push(...checkDocsBuild(build), ...checkDocsDeploy(deploy), ...checkoutsWithoutCredentials('deploy', deploy));
  if (build.some((l) => ID_TOKEN.test(l) || PAGES_KEY.test(l))) out.push('build job must not have pages or id-token');
  if (!deploy.some((l) => ID_TOKEN.test(l)) || !deploy.some((l) => PAGES_KEY.test(l))) {
    out.push('pages and id-token may appear only once each, in the deploy job');
  }
  return out;
}

const CODEQL_PIN = (action) => new RegExp(`^github/codeql-action/${action}${PIN}`);
const CODEQL_STEPS = [
  { uses: new RegExp(`^actions/checkout${PIN}`), with: { 'persist-credentials': /^false$/ } },
  {
    uses: CODEQL_PIN('init'),
    with: { languages: /^javascript-typescript$/, 'build-mode': /^none$/ },
  },
  { uses: CODEQL_PIN('analyze') },
];
const CODEQL_CANCEL = ['cancel-in-progress: true', "cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}"];
const CODEQL_TRIGGER_GROUPS = ['pull_request:', 'push:|branches: [main]', 'schedule:|- cron: CRON'];
// Weekly: fixed minute (0-59) and hour (0-23), `*` day-of-month and month, one day-of-week (0-6).
const CRON_ENTRY = /^- cron: ["']?(?:[0-5]?\d) (?:[01]?\d|2[0-3]) \* \* [0-6]["']?$/;

/** All orderings of the three trigger groups, as normalized `on:` blocks. */
const CODEQL_TRIGGERS = (() => {
  const orders = [];
  const permute = (rest, acc) => {
    if (rest.length === 0) orders.push(`on:|${acc.join('|')}`);
    rest.forEach((g, i) => permute([...rest.slice(0, i), ...rest.slice(i + 1)], [...acc, g]));
  };
  permute(CODEQL_TRIGGER_GROUPS, []);
  return orders;
})();

/** The `on:` block with its single cron entry replaced by the `CRON` placeholder (null when malformed). */
function codeqlTriggerKey(lines) {
  const on = triggerBlock(lines);
  if (!on) return null;
  const crons = on.filter((l) => l.startsWith('- cron:'));
  if (crons.length !== 1 || !CRON_ENTRY.test(crons[0])) return null;
  return on.map((l) => (l.startsWith('- cron:') ? '- cron: CRON' : l)).join('|');
}

/** Violations for the `analyze` job of codeql.yml: exact keys, permissions and steps. */
function checkCodeqlAnalyze(job) {
  const out = jobKeyAllowlist('analyze', job, ['name', 'runs-on', 'timeout-minutes', 'permissions', 'steps']);
  out.push(
    ...permissionsExactly(job, /^ {4}["']?permissions["']?\s*:\s*$/, ['contents: read', 'security-events: write'], 'analyze job'),
  );
  out.push(...runnerViolations('analyze', job), ...checkoutsWithoutCredentials('analyze', job));
  out.push(
    ...stepsExactly(
      'analyze',
      job,
      CODEQL_STEPS,
      'checkout (persist-credentials: false), codeql-action/init (languages: javascript-typescript, build-mode: none), ' +
        'codeql-action/analyze (no inputs)',
    ),
  );
  return out;
}

/** Violations for `.github/workflows/codeql.yml` (empty = OK). */
export function checkCodeql(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('codeql has a duplicate on: key');
  out.push(...topLevelKeys(lines, 'codeql'));
  const key = codeqlTriggerKey(lines);
  if (key === null || !CODEQL_TRIGGERS.includes(key)) {
    out.push('codeql must trigger only on pull_request, push to branches: [main] and one weekly schedule (fixed minute and hour, * * day-of-week)');
  }
  out.push(...flowStyle(lines, ['branches: [main]']));
  const cc = lines.findIndex((l) => /^concurrency:\s*$/.test(l));
  const ccBody = cc === -1 ? [] : children(lines, cc).map((l) => l.replace(/\s+#.*$/, ''));
  if (
    ccBody.length !== 2 ||
    !ccBody.includes('group: codeql-${{ github.ref }}') ||
    !ccBody.some((l) => CODEQL_CANCEL.includes(l))
  ) {
    out.push('codeql must have concurrency: group: codeql-${{ github.ref }} and cancel-in-progress (off for main pushes)');
  }
  if (lines.some((l) => /\b(?:write|read)-all\b/.test(l))) out.push('codeql must not use write-all / read-all');
  if (lines.some((l) => PUBLISH_CMDS.some((re) => re.test(bare(l))))) out.push('codeql must not run a publish or release command');
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push('codeql must not reference an npm credential');
  if (lines.some((l) => OTHER_SECRET.test(l))) out.push('codeql may only use secrets.GITHUB_TOKEN');
  out.push(...permissionsExactly(lines, /^permissions:\s*$/, ['contents: read'], 'top-level'));
  if (lines.filter((l) => /^\s*["']?permissions["']?\s*:/.test(l)).length !== 2) {
    out.push('codeql must have exactly two permissions blocks (top-level and analyze job)');
  }
  if (lines.filter((l) => /["']?security-events["']?\s*:/.test(l)).length !== 1) {
    out.push('security-events may appear only once, in the analyze job');
  }
  out.push(...unpinnedUses(lines));
  const { jobs, stray } = jobBlocks(lines);
  for (const l of stray) out.push(`unrecognised line under jobs: ${l}`);
  if ([...jobs.keys()].join(',') !== 'analyze' || [...jobs.values()].includes(null)) {
    return [...out, 'codeql must have exactly the job analyze'];
  }
  const analyze = jobs.get('analyze');
  out.push(...checkCodeqlAnalyze(analyze));
  if (!analyze.some((l) => /["']?security-events["']?\s*:/.test(l))) out.push('security-events may appear only once, in the analyze job');
  return out;
}

/** The only job per workflow file that may hold an `id-token` permission. */
const ID_TOKEN_JOBS = { 'publish.yml': 'publish', 'docs.yml': 'deploy' };

/** Violations for an `id-token` outside the one allowed job of this file. */
function idTokenOutsideAllowed(lines, file) {
  const total = lines.filter((l) => ID_TOKEN.test(l)).length;
  const allowed = ID_TOKEN_JOBS[file];
  const inJob = allowed ? (jobBlocks(lines).jobs.get(allowed) ?? []).filter((l) => ID_TOKEN.test(l)).length : 0;
  return total > inJob ? [`${file}: id-token is allowed only in the ${allowed ?? 'publish / deploy'} job of publish.yml / docs.yml`] : [];
}

/** Violations for every `uses:` that is local (`./`), since a local action can run anything. */
function localUses(lines) {
  return lines.flatMap((l) => [...bare(l).matchAll(USES_KEY)].filter((m) => m[1].startsWith('./')).map((m) => `local action not allowed: ${m[1]}`));
}

/**
 * Baseline for EVERY workflow file (ci.yml and any future one), on top of its own checks: full-SHA pins and no
 * local actions, a top-level `permissions:` block, `id-token` only in publish.yml `publish` / docs.yml `deploy`,
 * no publish / release command outside publish.yml, no npm credential and no secret but GITHUB_TOKEN.
 */
export function checkBaseline(text, file) {
  const lines = codeLines(text);
  const out = [...unpinnedUses(lines), ...localUses(lines), ...idTokenOutsideAllowed(lines, file)];
  if (!lines.some((l) => /^permissions:/.test(l))) out.push(`${file}: top-level permissions block missing`);
  if (file !== 'publish.yml' && lines.some((l) => PUBLISH_CMDS.some((re) => re.test(bare(l))))) {
    out.push(`${file}: only publish.yml may run a publish or release command`);
  }
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push(`${file}: must not reference an npm credential`);
  if (lines.some((l) => OTHER_SECRET.test(l))) out.push(`${file}: may only use secrets.GITHUB_TOKEN`);
  return out;
}

function main() {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', '.github', 'workflows');
  const targets = [
    ['release-pr.yml', checkReleasePr],
    ['publish.yml', checkPublish],
    ['docs.yml', checkDocs],
    ['codeql.yml', checkCodeql],
  ];
  let failed = false;
  for (const file of readdirSync(dir).filter((f) => /\.ya?ml$/.test(f)).sort()) {
    for (const v of checkBaseline(readFileSync(join(dir, file), 'utf8'), file)) {
      console.error(`${file}: ${v}`);
      failed = true;
    }
  }
  for (const [file, check] of targets) {
    const path = join(dir, file);
    if (!existsSync(path)) {
      console.error(`${file}: missing`);
      failed = true;
      continue;
    }
    for (const v of check(readFileSync(path, 'utf8'))) {
      console.error(`${file}: ${v}`);
      failed = true;
    }
  }
  return failed ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main());
