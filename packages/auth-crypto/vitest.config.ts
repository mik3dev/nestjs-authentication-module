import { defineConfig } from 'vitest/config';

export default defineConfig({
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
