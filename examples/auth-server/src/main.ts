import { existsSync } from 'node:fs';
import { loadAuthServerConfig } from './config.js';
import { createApp } from './create-app.js';

if (existsSync('.env.local')) process.loadEnvFile('.env.local');
const config = loadAuthServerConfig(process.env);
const app = await createApp(config, { env: process.env });
await app.listen(config.port);
