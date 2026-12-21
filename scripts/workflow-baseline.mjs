// Baseline checks of scripts/check-workflows.mjs, run on EVERY workflow file (the dedicated checks include it).
import { bare, codeLines, ID_TOKEN, jobBlocks, localUses, NPM_CREDENTIAL, PUBLISH_CMDS, unpinnedUses, usesOtherSecret } from './workflow-yaml.mjs';

/** The only job per workflow file that may hold an `id-token` permission. */
const ID_TOKEN_JOBS = { 'publish.yml': 'publish', 'docs.yml': 'deploy' };
/** The publish.mjs modes only publish.yml may run (`--dry-run` is fine anywhere: no network, nothing packed). */
const RELEASE_SCRIPT_MODES = /publish\.mjs\b.*--(?:publish-dir|pack-only)\b/;

/** Violations for an `id-token` outside the one allowed job of this file. */
function idTokenOutsideAllowed(lines, file) {
  const total = lines.filter((l) => ID_TOKEN.test(l)).length;
  const allowed = ID_TOKEN_JOBS[file];
  const inJob = allowed ? (jobBlocks(lines).jobs.get(allowed) ?? []).filter((l) => ID_TOKEN.test(l)).length : 0;
  return total > inJob ? [`id-token is allowed only in the ${allowed ?? 'publish / deploy'} job of publish.yml / docs.yml`] : [];
}

/**
 * Baseline for EVERY workflow file (ci.yml and any future one): full-SHA pins and no local actions, a top-level
 * `permissions:` block, `id-token` only in publish.yml `publish` / docs.yml `deploy`, no publish / release
 * command (nor `publish.mjs --publish-dir` / `--pack-only`) outside publish.yml, no npm credential and no secret
 * but GITHUB_TOKEN. Messages carry no file name (the caller prefixes it).
 */
export function checkBaseline(text, file) {
  const lines = codeLines(text);
  const out = [...unpinnedUses(lines), ...localUses(lines), ...idTokenOutsideAllowed(lines, file)];
  if (!lines.some((l) => /^permissions:/.test(l))) out.push('top-level permissions block missing');
  const release = (l) => PUBLISH_CMDS.some((re) => re.test(bare(l))) || RELEASE_SCRIPT_MODES.test(bare(l));
  if (file !== 'publish.yml' && lines.some(release)) out.push('only publish.yml may run a publish or release command');
  if (lines.some((l) => NPM_CREDENTIAL.test(l))) out.push('must not reference an npm credential');
  if (lines.some(usesOtherSecret)) out.push('may only use secrets.GITHUB_TOKEN');
  return out;
}
