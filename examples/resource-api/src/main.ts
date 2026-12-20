import { loadResourceApiConfig } from './config.js';
import { createApp } from './create-app.js';

const config = loadResourceApiConfig(process.env);
const app = await createApp(config);
await app.listen(config.port);
