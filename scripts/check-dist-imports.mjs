// Fails if a built entry imports a bare package that is not a dependency or peer.
// Guards against runtime imports that only resolve thanks to devDependencies.
import { readFileSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { join } from 'node:path';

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
const builtins = new Set(builtinModules);
// `from "x"` / `from"x"` (minified), side-effect `import "x"` / `import"x"`, require() and
// import() (also with a space before the parenthesis).
const specifier = /(from\s*|import\s*\(\s*|require\s*\(\s*|import\s*)["']([^"'.][^"']*)["']/g;
// A template-literal specifier cannot be checked statically: refuse it.
const templateSpecifier = /(?:import|require)\s*\(\s*`/;

const packageName = id => (id.startsWith('@') ? id.split('/').slice(0, 2) : id.split('/').slice(0, 1)).join('/');

const offenders = [];
for (const file of ['dist/index.mjs', 'dist/index.cjs']) {
  const code = readFileSync(join(pkgDir, file), 'utf8');
  if (templateSpecifier.test(code)) offenders.push(`${file}: template-literal import/require specifier`);
  for (const [, how, id] of code.matchAll(specifier)) {
    if (id.startsWith('node:') || builtins.has(id)) continue;
    const name = packageName(id);
    if (allowed.has(name)) continue;
    if (optionalPeers.has(name) && /^import\s*\(/.test(how)) continue;
    offenders.push(`${file}: ${id}${optionalPeers.has(name) ? ' (optional peer: dynamic import() only)' : ''}`);
  }
}

if (offenders.length > 0) {
  console.error(`Undeclared runtime imports:\n  ${offenders.join('\n  ')}`);
  process.exit(1);
}
console.log('dist imports: all declared');
