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
// Optional peers an entry owns, from package.json "x-dist-import-owners" ({ entry: peer }):
// only that entry (and chunks reached from it) may import its peer, statically or dynamically;
// every other entry may not import it at all. Other optional peers stay dynamic-import()-only.
const ownersField = pkg['x-dist-import-owners'];
const invalidOwners = () => {
  console.error('x-dist-import-owners must map entry names to optional peers');
  process.exit(1);
};
if (ownersField !== undefined && (ownersField === null || typeof ownersField !== 'object' || Array.isArray(ownersField))) invalidOwners();
const OWNERS = new Map(Object.entries(ownersField ?? {}));
for (const peer of OWNERS.values()) if (typeof peer !== 'string' || !optionalPeers.has(peer)) invalidOwners();
const ownerOf = new Map([...OWNERS].map(([entry, peer]) => [peer, entry]));
const builtins = new Set(builtinModules);
// `from "x"` / `from"x"` (minified), side-effect `import "x"` / `import"x"`, require() and
// import() (also with a space before the parenthesis).
const specifier = /(from\s*|import\s*\(\s*|require\s*\(\s*|import\s*)["']([^"'.][^"']*)["']/g;
// Specifiers that cannot be checked statically are refused: import() / require() whose argument
// is not a quoted literal (template literal, variable, expression), also a member require
// (module.require(x), process.mainModule.require(x)), createRequire, require used as a value
// (aliased, passed, .call / .apply / .bind), and eval() / Function() / new Function(), which can
// build any of those from a string. A member import (obj.import()) or an identifier merely ending
// in "require" / "eval" / "Function" (myrequire, medieval, isFunction) is not flagged.
const unchecked = [
  /(?<![\w$.])import\s*\((?!\s*["'])/,
  /(?<![\w$])require\s*\((?!\s*["'])/,
  /(?<![\w$])eval\s*\(/,
  /(?<![\w$])Function\s*\(/,
  /(?<![\w$.])createRequire\b/,
  /(?<![\w$.])require\s*\.\s*(?:call|apply|bind)\b/,
  /[=,(:?]\s*require\s*[;,)}\]]/,
];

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
  const owned = OWNERS.get(entry);
  const seen = new Set();
  const queue = [resolve(pkgDir, entryFile)];
  while (queue.length > 0) {
    const abs = queue.pop();
    if (seen.has(abs)) continue;
    seen.add(abs);
    const file = normalize(relative(pkgDir, abs));
    const code = readFileSync(abs, 'utf8');
    if (unchecked.some(re => re.test(code))) offenders.push(`${file} (entry ${entry}): import/require specifier that cannot be checked statically`);
    for (const [, how, id] of code.matchAll(specifier)) {
      if (id.startsWith('node:') || builtins.has(id)) continue;
      const name = packageName(id);
      if (allowed.has(name) || name === owned) continue;
      if (ownerOf.has(name)) {
        offenders.push(`${file} (entry ${entry}): ${id} (owned by entry ${ownerOf.get(name)})`);
        continue;
      }
      if (optionalPeers.has(name) && /^import\s*\(/.test(how)) continue;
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
