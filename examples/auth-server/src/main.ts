import { existsSync } from 'node:fs';
import { serve } from './server.js';

if (existsSync('.env.local')) process.loadEnvFile('.env.local');
await serve(process.env);
