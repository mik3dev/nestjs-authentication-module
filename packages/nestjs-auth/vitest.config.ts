import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';
import { argon2Supported } from './src/__fixtures__/argon2.ts';
import { envelopeSupported } from './src/__fixtures__/envelope.ts';

const source = (pkg: string) =>
  fileURLToPath(new URL(`../${pkg}/src/index.ts`, import.meta.url));

// Below Node 24.7 (/ OpenSSL 3.5 for envelope) these specs skip, so their code must not count.
const unsupported = [
  ...(envelopeSupported() ? [] : ['src/envelope/**']),
  ...(argon2Supported() ? [] : ['src/password/**']),
];

export default defineConfig({
  // SWC (unlike esbuild) emits decorator metadata, which Nest DI relies on.
  plugins: [swc.vite({ module: { type: 'es6' } })],
  resolve: {
    // Same mapping as tsconfig `paths`: tests run against the sibling packages' source.
    alias: {
      '@mik3dev/auth-crypto': source('auth-crypto'),
      '@mik3dev/auth-envelope': source('auth-envelope'),
      '@mik3dev/auth-password': source('auth-password'),
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.spec.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.spec.ts', 'src/**/index.ts', 'src/__fixtures__/**', ...unsupported],
      // Project rule: >= 80 % on every metric.
      thresholds: { lines: 80, branches: 80, functions: 80, statements: 80 },
    },
  },
});
