// pnpm --filter auth-server dev:secrets [path]: writes .env.local once; prints only the path.
// A custom [path] must be git-ignored too (only examples/**/.env.local* is): it holds the KEK.
import { resolve } from 'node:path';
import { writeDevSecrets } from '../src/dev-secrets.ts';

const file = resolve(process.argv[2] ?? '.env.local');
const written = await writeDevSecrets(file);
console.log(written ? `wrote ${file}` : `kept existing ${file}`);
