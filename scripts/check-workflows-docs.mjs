// docs.yml and codeql.yml checks of scripts/check-workflows.mjs (exact jobs, keys, permissions and steps).
import {
  checkoutsWithoutCredentials,
  children,
  codeLines,
  commonChecks,
  flowStyle,
  ID_TOKEN,
  jobBlocks,
  jobKeyAllowlist,
  jobKeys,
  permissionsExactly,
  PIN,
  runnerViolations,
  stepsExactly,
  triggerBlock,
} from './workflow-yaml.mjs';
import { checkBaseline } from './workflow-baseline.mjs';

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
  const out = [...checkBaseline(text, 'docs.yml'), ...commonChecks(lines, 'docs', 3, 'three permissions blocks (top-level, build, deploy)')];
  const on = triggerBlock(lines);
  if (!on || !DOCS_TRIGGERS.includes(on.join('|'))) out.push('docs must trigger only on pull_request and push to branches: [main]');
  out.push(...flowStyle(lines, ['branches: [main]']));
  if (lines.filter((l) => PAGES_KEY.test(l)).length !== 1 || lines.filter((l) => ID_TOKEN.test(l)).length !== 1) {
    out.push('pages and id-token may appear only once each, in the deploy job');
  }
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
  const out = [...checkBaseline(text, 'codeql.yml'), ...commonChecks(lines, 'codeql', 2, 'two permissions blocks (top-level and analyze job)')];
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
  if (lines.filter((l) => /["']?security-events["']?\s*:/.test(l)).length !== 1) {
    out.push('security-events may appear only once, in the analyze job');
  }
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
