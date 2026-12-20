// Fails if a built entry imports a bare package that is not a dependency or peer.
// Guards against runtime imports that only resolve thanks to devDependencies.
import { existsSync, readFileSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { basename, extname, join, normalize, relative, resolve } from 'node:path';

const pkgDir = process.argv[2] ?? '.';
const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));
const peers = Object.keys(pkg.peerDependencies ?? {});
// An optional peer (peerDependenciesMeta.optional, and declared in peerDependencies) may be
// missing at runtime, so it is allowed only as a dynamic import() the code can catch.
const optionalPeers = new Set(
  peers.filter(name => pkg.peerDependenciesMeta?.[name]?.optional === true),
);
const allowed = new Set([
  ...Object.keys(pkg.dependencies ?? {}),
  ...peers.filter(name => !optionalPeers.has(name)),
]);
// Optional peers an entry owns: only that entry (and chunks reached from it) may import
// them statically; everywhere else they are allowed as dynamic import() only.
const OWNERS = {
  envelope: '@mik3dev/auth-envelope',
  password: '@mik3dev/auth-password',
};
const builtins = new Set(builtinModules);
// `from "x"` / `from"x"` (minified), side-effect `import "x"` / `import"x"`, require() and
// import() (also with a space before the parenthesis).
const specifier = /(from\s*|import\s*\(\s*|require\s*\(\s*|import\s*)["']([^"'.][^"']*)["']/g;
// A template-literal specifier cannot be checked statically: refuse it.
const templateSpecifier = /(?:import|require)\s*\(\s*`/;

const packageName = id => (id.startsWith('@') ? id.split('/').slice(0, 2) : id.split('/').slice(0, 1)).join('/');

// Every .mjs / .cjs file under ./dist/ (any subdirectory depth) the exports map points at;
// "./package.json", type declarations and other non-dist targets are ignored.
const collectTargets = (node, out) => {
  if (typeof node === 'string') {
    if (/^\.\/dist\/(?:[^/]+\/)*[^/]+\.(mjs|cjs)$/.test(node)) out.add(node.slice(2));
  } else if (node !== null && typeof node === 'object') {
    for (const value of Object.values(node)) collectTargets(value, out);
  }
  return out;
};
const entryFiles = [...collectTargets(pkg.exports ?? {}, new Set())];
if (entryFiles.length === 0) entryFiles.push('dist/index.mjs', 'dist/index.cjs');

const distDir = resolve(pkgDir, 'dist');
const relativeSpecifier = /(?:from\s*|import\s*\(\s*|require\s*\(\s*|import\s*)["'](\.\.?\/[^"']*)["']/g;

const offenders = [];
for (const entryFile of entryFiles) {
  const entry = basename(entryFile, extname(entryFile));
  const owned = OWNERS[entry];
  const seen = new Set();
  const queue = [resolve(pkgDir, entryFile)];
  while (queue.length > 0) {
    const abs = queue.pop();
    if (seen.has(abs)) continue;
    seen.add(abs);
    const file = normalize(relative(pkgDir, abs));
    const code = readFileSync(abs, 'utf8');
    if (templateSpecifier.test(code)) offenders.push(`${file} (entry ${entry}): template-literal import/require specifier`);
    for (const [, how, id] of code.matchAll(specifier)) {
      if (id.startsWith('node:') || builtins.has(id)) continue;
      const name = packageName(id);
      if (allowed.has(name)) continue;
      if (optionalPeers.has(name) && (/^import\s*\(/.test(how) || name === owned)) continue;
      offenders.push(`${file} (entry ${entry}): ${id}${optionalPeers.has(name) ? ' (optional peer: dynamic import() only)' : ''}`);
    }
    for (const [, id] of code.matchAll(relativeSpecifier)) {
      const target = resolve(join(abs, '..'), id);
      // Fail closed: a chunk we cannot read (or one outside dist) is not checked, so report it.
      if (relative(distDir, target).startsWith('..') || !existsSync(target)) {
        offenders.push(`${file}: missing relative import ${id}`);
        continue;
      }
      queue.push(target);
    }
  }
}

if (offenders.length > 0) {
  console.error(`Undeclared runtime imports:\n  ${offenders.join('\n  ')}`);
  process.exit(1);
}
console.log('dist imports: all declared');
