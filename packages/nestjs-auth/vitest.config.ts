import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // SWC (unlike esbuild) emits decorator metadata, which Nest DI relies on.
  plugins: [swc.vite({ module: { type: 'es6' } })],
  resolve: {
    // Same mapping as tsconfig `paths`: tests run against auth-crypto's source.
    alias: {
      '@mik3dev/auth-crypto': fileURLToPath(new URL('../auth-crypto/src/index.ts', import.meta.url)),
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.spec.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.spec.ts', 'src/**/index.ts', 'src/__fixtures__/**'],
      // Project rule: >= 80 % on every metric.
      thresholds: { lines: 80, branches: 80, functions: 80, statements: 80 },
    },
  },
});
