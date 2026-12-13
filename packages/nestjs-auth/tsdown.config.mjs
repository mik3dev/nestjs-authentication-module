import { defineConfig } from 'tsdown';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  platform: 'node',
  target: 'node22',
  sourcemap: true,
  clean: true,
  // tsconfig `paths` points at auth-crypto's source for typecheck/tests; never bundle it.
  deps: { neverBundle: ['@mik3dev/auth-crypto'] },
});
