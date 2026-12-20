import { defineConfig } from 'tsdown';

export default defineConfig({
  // One entry per subpath (`.`, `./envelope`, `./password`); a new subpath is one more line here.
  entry: {
    index: 'src/index.ts',
    envelope: 'src/envelope/index.ts',
    password: 'src/password/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  platform: 'node',
  target: 'node22',
  sourcemap: true,
  clean: true,
  // tsconfig `paths` points at the sibling packages' source for typecheck/tests; never bundle them.
  deps: { neverBundle: ['@mik3dev/auth-crypto', '@mik3dev/auth-envelope', '@mik3dev/auth-password'] },
});
