#!/usr/bin/env node
// Guards the release workflows: line/regex checks on block-style YAML (stdlib only, no YAML parser).
// Usage: node scripts/check-workflows.mjs
import { existsSync, readFileSync } from 'node:fs';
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

/** Violations for `.github/workflows/release-pr.yml` (empty = OK). */
export function checkReleasePr(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('release-pr has a duplicate on: key');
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
  return out;
}

const PUBLISH_JOBS = ['gate', 'publish', 'tag'];
const MAIN_GUARDS = ["if: github.ref == 'refs/heads/main'", "if: ${{ github.ref == 'refs/heads/main' }}"];
const PUBLISH_SCRIPT = /publish\.mjs/;
const GATE_SCRIPT = /^\s*-\s+run:\s+node scripts\/publish\.mjs --(?:dry-run|pack-only)(?:\s|$)/;
const PUBLISH_DIR_RUN = /^\s*-\s+run:\s+node scripts\/publish\.mjs --publish-dir\s+\S/;
const INSTALL_OR_BUILD = [
  /\b(?:pnpm|npm|yarn|bun)\s+(?:i|install|ci|add)\b/,
  /\b(?:pnpm|npm|yarn|bun)\s+(?:run\s+)?build\b/,
  /\bpnpm\s+-r\b/,
  /\bnpx\b|\bpnpx\b|\bpnpm\s+(?:dlx|exec)\b/,
  /pnpm\/action-setup@/,
];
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
    if (code.filter((l) => PUBLISH_DIR_RUN.test(l)).length !== 1) out.push('publish job must run node scripts/publish.mjs --publish-dir <dir> once');
    if (code.some((l) => !PUBLISH_DIR_RUN.test(l) && (PUBLISH_SCRIPT.test(l) || PUBLISH_CMDS.some((re) => re.test(l))))) {
      out.push('publish job may publish only through node scripts/publish.mjs --publish-dir');
    }
    if (code.some((l) => INSTALL_OR_BUILD.some((re) => re.test(l)))) out.push('publish job must not install, build or set up pnpm');
    if (code.some((l) => /^\s*["']?cache["']?\s*:/.test(l))) out.push('publish job must not use a cache');
  } else if (name === 'gate') {
    if (code.some((l) => PUBLISH_CMDS.some((re) => re.test(l)) || (PUBLISH_SCRIPT.test(l) && !GATE_SCRIPT.test(l)))) {
      out.push('gate job may run publish.mjs only with --dry-run or --pack-only, and no publish or release command');
    }
  } else if (code.some((l) => PUBLISH_SCRIPT.test(l) || PUBLISH_CMDS.some((re) => re.test(l)))) {
    out.push(`${name} job must not run a publish or release command`);
  }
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
  out.push(...checkoutsWithoutCredentials(name, job), ...releaseCommands(name, job));
  return out;
}

/** Violations for `.github/workflows/publish.yml` (empty = OK). */
export function checkPublish(text) {
  const lines = codeLines(text);
  const out = [];
  if (lines.filter((l) => /^["']?on["']?\s*:/.test(l)).length > 1) out.push('publish has a duplicate on: key');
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

function main() {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', '.github', 'workflows');
  const targets = [
    ['release-pr.yml', checkReleasePr],
    ['publish.yml', checkPublish],
  ];
  let failed = false;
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
