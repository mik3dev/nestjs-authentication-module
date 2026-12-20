import { loadResourceApiConfig } from './config.js';
import { createApp } from './create-app.js';

const config = loadResourceApiConfig(process.env);
const app = await createApp(config);
app.enableShutdownHooks();
await app.listen(config.port);
