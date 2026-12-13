import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // SWC (unlike esbuild) emits decorator metadata, which Nest DI relies on.
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    environment: 'node',
    include: ['src/**/*.spec.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.spec.ts', 'src/**/index.ts', 'src/__fixtures__/**'],
      // Baseline from 0.1.x; raised to 80 in phase 7.
      thresholds: { lines: 65, branches: 50, functions: 70, statements: 65 },
    },
  },
});
