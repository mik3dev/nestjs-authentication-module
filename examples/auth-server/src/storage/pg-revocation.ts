// Entry point for `auth-server/storage/pg-revocation`: what resource-api shares with the issuer.
// Read-only use: resource-api connects as the reader role and never migrates (the issuer does).
export { PgTokenRevocationStore } from './pg/pg-token-revocation.store.js';
