// Entry point for `auth-server/storage/pg-revocation`: what resource-api shares with the issuer.
export { migrate } from './pg/migrate.js';
export { PgTokenRevocationStore } from './pg/pg-token-revocation.store.js';
