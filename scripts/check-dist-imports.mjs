// Fails if a built entry imports a bare package that is not a dependency or peer.
// Guards against runtime imports that only resolve thanks to devDependencies.
import { readFileSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { join } from 'node:path';

const pkgDir = process.argv[2] ?? '.';
const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));
const allowed = new Set([
  ...Object.keys(pkg.dependencies ?? {}),
  ...Object.keys(pkg.peerDependencies ?? {}),
]);
const builtins = new Set(builtinModules);
const specifier = /(?:from\s+|require\(\s*|import\(\s*)["']([^"'.][^"']*)["']/g;

const packageName = id => (id.startsWith('@') ? id.split('/').slice(0, 2) : id.split('/').slice(0, 1)).join('/');

const offenders = [];
for (const file of ['dist/index.mjs', 'dist/index.cjs']) {
  const code = readFileSync(join(pkgDir, file), 'utf8');
  for (const [, id] of code.matchAll(specifier)) {
    if (id.startsWith('node:') || builtins.has(id)) continue;
    if (!allowed.has(packageName(id))) offenders.push(`${file}: ${id}`);
  }
}

if (offenders.length > 0) {
  console.error(`Undeclared runtime imports:\n  ${offenders.join('\n  ')}`);
  process.exit(1);
}
console.log('dist imports: all declared');
