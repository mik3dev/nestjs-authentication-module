#!/usr/bin/env node
// Guards the release workflows: line/regex checks on block-style YAML (stdlib only, no YAML parser).
// A regression lint, not a security fence (docs/RELEASING.md "The real fences").
// Usage: node scripts/check-workflows.mjs
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkCodeql, checkDocs } from './check-workflows-docs.mjs';
import { checkBaseline } from './workflow-baseline.mjs';
import {
  bare,
  checkoutsWithoutCredentials,
  codeLines,
  commonChecks,
  flowStyle,
  ID_TOKEN,
  jobBlocks,
  jobKeyAllowlist,
  jobKeys,
  parseSteps,
  permissionsExactly,
  PIN,
  PUBLISH_CMDS,
  rooted,
  runnerViolations,
  stepsExactly,
  triggerBlock,
} from './workflow-yaml.mjs';

export { checkBaseline, checkCodeql, checkDocs };

/**
 * The version job of release-pr.yml, exactly. changesets/action v2 input names (`version-script`, `pr-title`,
 * `commit-message`; the v1 names make the action fail), no `publish-script`, no `github-token` (it defaults to
 * github.token) and no `env:`. No persisted git credentials (the action pushes through the GitHub API) and no
 * dependency cache (the job holds a write token).
 */
const RELEASE_PR_TITLE = /^(?:"[\w ():.-]+"|'[\w ():.-]+'|[\w(][\w ():.-]*)$/;
const RELEASE_PR_STEPS = [
  { uses: new RegExp(`^actions/checkout${PIN}`), with: { 'persist-credentials': /^false$/ } },
  { uses: new RegExp(`^pnpm/action-setup${PIN}`) },
  { uses: new RegExp(`^actions/setup-node${PIN}`), with: { 'node-version': /^\d+$/, 'package-manager-cache': /^false$/ } },
  { run: /^pnpm install --frozen-lockfile$/ },
  {
    uses: new RegExp(`^changesets/action${PIN}`),
    with: { 'version-script': /^pnpm version-packages$/, 'pr-title': RELEASE_PR_TITLE, 'commit-message': RELEASE_PR_TITLE },
  },
];
const PUBLISH_INPUT = /^\s*(?:-\s+)?["']?publish(?:-script)?["']?\s*:/;

/** Violations for `.github/workflows/release-pr.yml` (empty = OK). */
export function checkReleasePr(text) {
  const lines = codeLines(text);
  const out = [...checkBaseline(text, 'release-pr.yml')];
  out.push(...commonChecks(lines, 'release-pr', 2, 'two permissions blocks (top-level and version job)'));
  const on = triggerBlock(lines);
  if (!on || on.join('|') !== 'on:|push:|branches: [main]') out.push('release-pr must trigger only on push to branches: [main]');
  out.push(...flowStyle(lines, ['branches: [main]']));
  if (lines.some((l) => PUBLISH_INPUT.test(bare(l)))) out.push('changesets/action must not have a publish or publish-script input');
  const { jobs } = jobBlocks(lines);
  const job = jobs.get('version');
  if ([...jobs.keys()].join(',') !== 'version' || !job) return [...out, 'release-pr must have exactly the job version'];
  out.push(...permissionsExactly(job, /^ {4}permissions:\s*$/, ['contents: write', 'pull-requests: write'], 'version job'));
  out.push(...jobKeyAllowlist('version', job, ['name', 'runs-on', 'permissions', 'steps']), ...runnerViolations('version', job));
  out.push(
    ...stepsExactly(
      'version',
      job,
      RELEASE_PR_STEPS,
      'checkout (persist-credentials: false), pnpm/action-setup, setup-node (node-version, package-manager-cache: false), ' +
        'run pnpm install --frozen-lockfile, changesets/action (version-script: pnpm version-packages, pr-title, commit-message)',
    ),
  );
  return out;
}

const PUBLISH_JOBS = ['gate', 'publish', 'tag'];
const MAIN_GUARDS = ["if: github.ref == 'refs/heads/main'", "if: ${{ github.ref == 'refs/heads/main' }}"];
const PUBLISH_SCRIPT = /publish\.mjs/;
/** A gate `run:` step (named or not, the value quoted or not) running publish.mjs in a safe mode. */
const GATE_RUN = /^\s*(?:-\s+)?run:\s+(.+?)\s*$/;
const GATE_SCRIPT = /^node scripts\/publish\.mjs (?:--dry-run|--pack-only \S.*)$/;
const GATE_REQUIRED_RUNS = ['node scripts/check-workflows.mjs', 'node scripts/check-docs-hygiene.mjs'];
const GATE_CACHE = [/^\s+["']?cache["']?\s*:/, /^\s+["']?package-manager-cache["']?\s*:\s*true\b/, /uses["']?\s*:\s*["']?actions\/cache(?:\/\w+)?@/];
const PUBLISH_EXPECT = {
  gate: { perms: ['contents: read'], needs: null, artifact: 'actions/upload-artifact@' },
  publish: { perms: ['contents: read', 'id-token: write'], needs: 'needs: gate', artifact: 'actions/download-artifact@' },
  tag: { perms: ['contents: write'], needs: 'needs: publish', artifact: null },
};

/** A `run:` value without one pair of matching outer quotes. */
const unquote = (v) => (/^(["']).*\1$/.test(v) ? v.slice(1, -1) : v);

/** True for a gate line that is a `run:` step running publish.mjs with --dry-run or --pack-only <dir>. */
function safeGateScript(line) {
  const m = line.match(GATE_RUN);
  return m !== null && GATE_SCRIPT.test(unquote(m[1]));
}

/** Violations for the gate job: publish.mjs modes, no dependency cache, the required check steps. */
function gateViolations(code) {
  const out = [];
  if (code.some((l) => PUBLISH_CMDS.some((re) => re.test(l)) || (PUBLISH_SCRIPT.test(l) && !safeGateScript(l)))) {
    out.push('gate job may run publish.mjs only as a run: step with --dry-run or --pack-only <dir>, and no publish or release command');
  }
  if (code.some((l) => GATE_CACHE.some((re) => re.test(l)))) out.push('gate job must not restore a dependency cache (no cache input, no actions/cache)');
  for (const cmd of GATE_REQUIRED_RUNS) {
    if (!code.some((l) => unquote(l.match(GATE_RUN)?.[1] ?? '') === cmd)) out.push(`gate job must run ${cmd}`);
  }
  return out;
}

/** Violations for which `publish.mjs` mode / publish commands a job may run. */
function releaseCommands(name, job) {
  // `environment: npm-publish` reads like `npm ... publish`: job keys are not commands.
  const code = job.filter((l) => !/^ {4}["']?environment["']?\s*:/.test(l)).map(bare);
  if (name === 'publish') return []; // covered by the exact step allowlist (publishJobAllowlist)
  if (name === 'gate') return gateViolations(code);
  return code.some((l) => PUBLISH_SCRIPT.test(l) || PUBLISH_CMDS.some((re) => re.test(l))) ? [`${name} job must not run a publish or release command`] : [];
}

const DOWNLOAD_PATH = /^(?:\$\{\{ runner\.temp \}\}\/)?(.+)$/;
const PUBLISH_DIR = /^node scripts\/publish\.mjs --publish-dir (?:"\$(?:RUNNER_TEMP|\{RUNNER_TEMP\})\/([^"]+)"|(.+))$/;

/** The publish (id-token) job, exactly: these job keys and these five steps in this order, nothing else. */
const PUBLISH_JOB_KEYS = ['name', 'needs', 'if', 'runs-on', 'environment', 'permissions', 'steps'];
const PUBLISH_STEPS = [
  { uses: new RegExp(`^actions/checkout${PIN}`), with: { 'persist-credentials': /^false$/ } },
  {
    uses: new RegExp(`^actions/setup-node${PIN}`),
    with: { 'node-version': /^\d+(?:\.\d+){0,2}$/, 'package-manager-cache': /^false$/ },
  },
  { uses: new RegExp(`^actions/download-artifact${PIN}`), with: { name: /^[\w.-]+$/, path: rooted(DOWNLOAD_PATH) } },
  { run: /^npm --version$/ },
  { run: rooted(PUBLISH_DIR) },
];

/** `temp:<rel>` or `cwd:<rel>`: where a download `path` / a `--publish-dir` points. */
function downloadTarget(path) {
  const m = path.match(DOWNLOAD_PATH);
  return `${path.startsWith('${{ runner.temp }}/') ? 'temp' : 'cwd'}:${m[1]}`;
}
function publishDirTarget(run) {
  const m = run.match(PUBLISH_DIR);
  return m[1] !== undefined ? `temp:${m[1]}` : `cwd:${m[2]}`;
}

/** Violations unless the publish job is exactly the allowlisted keys and steps (no env, no other uses or run). */
function publishJobAllowlist(job) {
  const out = jobKeyAllowlist('publish', job, PUBLISH_JOB_KEYS);
  const steps = stepsExactly(
    'publish',
    job,
    PUBLISH_STEPS,
    'checkout (persist-credentials: false), setup-node (node-version, package-manager-cache: false), ' +
      'download-artifact (name, path), run npm --version, run node scripts/publish.mjs --publish-dir <dir>',
  );
  out.push(...steps);
  if (steps.length === 0) {
    const parsed = parseSteps(job);
    if (downloadTarget(parsed[2].with.get('path')) !== publishDirTarget(parsed[4].keys.get('run'))) {
      out.push('publish job: --publish-dir must be the download-artifact path');
    }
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
  out.push(...checkoutsWithoutCredentials(name, job), ...releaseCommands(name, job), ...runnerViolations(name, job));
  if (name === 'publish') out.push(...publishJobAllowlist(job));
  return out;
}

/** Violations for `.github/workflows/publish.yml` (empty = OK). */
export function checkPublish(text) {
  const lines = codeLines(text);
  const out = [...checkBaseline(text, 'publish.yml')];
  out.push(...commonChecks(lines, 'publish', 4, 'four permissions blocks (top-level, gate, publish, tag)'));
  const on = triggerBlock(lines);
  if (!on || on.join('|') !== 'on:|workflow_dispatch:') out.push('publish must trigger only on workflow_dispatch');
  out.push(...flowStyle(lines));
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

const DEDICATED = {
  'release-pr.yml': checkReleasePr,
  'publish.yml': checkPublish,
  'docs.yml': checkDocs,
  'codeql.yml': checkCodeql,
};

/** Every workflow file gets its dedicated check (baseline included) or the baseline alone; each violation once. */
function main() {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', '.github', 'workflows');
  let failed = false;
  for (const file of Object.keys(DEDICATED).filter((f) => !existsSync(join(dir, f)))) {
    console.error(`${file}: missing`);
    failed = true;
  }
  for (const file of readdirSync(dir).filter((f) => /\.ya?ml$/.test(f)).sort()) {
    const text = readFileSync(join(dir, file), 'utf8');
    const violations = DEDICATED[file] ? DEDICATED[file](text) : checkBaseline(text, file);
    for (const v of new Set(violations)) {
      console.error(`${file}: ${v}`);
      failed = true;
    }
  }
  return failed ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(main());
