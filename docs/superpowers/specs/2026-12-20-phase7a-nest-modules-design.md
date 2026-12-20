# Phase 7a: `EnvelopeModule` and `PasswordModule` for NestJS

Status: implemented (2026-12-20). Parent: `docs/specs/2026-12-13-revamp-design.md` §9 phase 7. Phase 7 is split: **7a** Nest modules (this doc), **7b** example app + e2e of every flow, **7c** docs + release tooling (Changesets, Trusted Publishing) without publishing.

## 1. Intent

Show the library integrated into a real NestJS project with all its features. Today a Nest app wires `auth-password` and `auth-envelope` by hand (call the factories, open sealed values inside an async factory). 7a gives both a Nest-native form: injectable modules that compose with the existing `AuthenticationModule.registerAsync`, so the 7b example is clean and idiomatic.

## 2. Goals / non-goals / anti-goals

Goals:
- `EnvelopeModule.register / registerAsync({ keks })` providing an `Envelope`.
- `PasswordModule.register / registerAsync(options)` providing a password service (hasher, optional policy and HIBP).
- Sealed secrets opened at boot by injecting the envelope into other modules' factories (`inject: [ENVELOPE]`). No change to `AuthenticationModule` / `AuthenticationClientModule` option shapes.
- Each piece optional: an app using only JWT never loads argon2 or ML-KEM, and keeps Node >= 22.12.0.

Non-goals:
- Modules accepting sealed values directly (option A of the brainstorm). Still possible later without breaking anything.
- User management, login controllers or user stores (the app owns these; the 7b example shows one).
- TOTP / OTP / passkeys (post-v1 roadmap).

Anti-goals:
- A new DI provider holding opened plaintext (signing keys, peppers) after boot, or plaintext in errors / logs (see §7.2 for what the existing issuer already keeps).
- Forcing `@mik3dev/auth-password` or `@mik3dev/auth-envelope` (and their Node >= 24.7.0 floor) on users who don't import their subpath.

## 3. Constraints

- Peer ranges `@nestjs/common` / `@nestjs/core` `^11.0.0 || ^12.0.0`, CJS (Nest 11) and ESM (Nest 12); both compat apps must cover the new modules.
- Same module conventions as today: `global: true`, one registration per app (`single-registration.ts`), `registerAsync` resolves options into one provider (the user's factory runs once), options validated at boot, errors never contain secrets or option values, unknown option keys rejected.
- `nestjs-auth` root entry keeps its current deps (`@mik3dev/auth-crypto` + Nest peers) and Node floor.

## 4. Approaches considered

- **A. Modules accept sealed values** (`keys: [{ privateKey: { sealed, context } }]` + `envelope` option): shortest for users, but changes `AuthenticationModule` options, pulls `auth-envelope` into the core and duplicates validation. Rejected for now.
- **B. Docs + an `openSecrets` helper** inside `useFactory`: no module change, minimal Nest help. Rejected: every app re-wires it.
- **C. Injectable modules (chosen by the user).** `EnvelopeModule` and `PasswordModule`, composed through `registerAsync({ inject })`. Idiomatic, additive, each part optional.

## 5. Design

### 5.1 Packaging

- Two new subpath entries in `@mik3dev/nestjs-auth`:
  - `@mik3dev/nestjs-auth/envelope` → `EnvelopeModule`, `ENVELOPE`, `InjectEnvelope`, types.
  - `@mik3dev/nestjs-auth/password` → `PasswordModule`, `PasswordService`, `InjectPasswordService` (or class-token injection, see 5.3), types.
- `@mik3dev/auth-envelope` and `@mik3dev/auth-password` become **optional peers** (`peerDependenciesMeta.optional`), each statically imported **only** by its subpath entry. The root entry imports neither.
- Build: tsdown multi-entry (`index`, `envelope`, `password`), ESM + CJS each, exports map with `import`/`require` + types per subpath. `auth-envelope` / `auth-password` are `neverBundle` (external).
- `scripts/check-dist-imports.mjs` learns entries: it checks every built entry; an optional peer may be imported statically only by the entry that owns it (`envelope` → `@mik3dev/auth-envelope`, `password` → `@mik3dev/auth-password`), and still only dynamically from the root entry. `publint` + `attw` cover the subpaths.
- Dev resolution like auth-crypto today: tsconfig `paths` + Vitest alias to source.

### 5.2 `EnvelopeModule`

```ts
EnvelopeModule.register({ keks: [...] })
EnvelopeModule.registerAsync({ imports?, inject?, useFactory: (...deps) => EnvelopeOptions | Promise<EnvelopeOptions> })
```
- Provides `ENVELOPE` (exported Symbol token) = the frozen `Envelope` from `createEnvelope(options)`; `@InjectEnvelope()` is `@Inject(ENVELOPE)`.
- `global: true`, single registration. Options are passed straight to `createEnvelope`, which already validates (constant `invalid envelope options`) and gates the runtime; the module adds no second validation, only the "options must be an object" check `registerAsync` needs.
- `registerAsync` also takes `zeroSecrets?: boolean` (default `true`): after `createEnvelope` copies the KEKs, every Buffer / Uint8Array `key` / `secretKey` of the factory result is zeroed, also on boot failure. `false` leaves the factory result untouched (use it, or return a fresh copy, for a `ConfigService` / `useValue` / cached buffer). Non-boolean fails boot with `invalid envelope options` before the factory runs. Strings are never zeroed.
- Composition with the issuer (the documented pattern):
```ts
AuthenticationModule.registerAsync({
  inject: [ENVELOPE],
  useFactory: async (envelope: Envelope) => {
    const key = await envelope.open(process.env.SIGNING_KEY_SEALED!, 'boot:signing-key:main');
    try { return { issuer, audience, keys: [{ privateKey: key.toString('utf8') }] }; }
    finally { key.fill(0); }
  },
})
```
  Since all modules are global, `inject: [ENVELOPE]` works without `imports`. Nest resolves the `ENVELOPE` provider before the issuer's options factory (normal DI ordering); a missing `EnvelopeModule` fails boot with Nest's own unresolved-dependency error.

### 5.3 `PasswordModule`

```ts
PasswordModule.register({ hasher?: PasswordHasherOptions, policy?: PasswordPolicyOptions, breachCheck?: false | HibpOptions })
PasswordModule.registerAsync({ imports?, inject?, useFactory })
```
- Provides `PasswordService` (class token, injectable by type; also exported). Methods:
  - `hash(password)`, `verify(hash, password)`, `needsRehash(hash)`, `verifyDummy(password)` — delegate to the hasher.
  - `check(password)` → `PasswordCheckResult` from `checkPassword(password, policy)`, with the HIBP `BreachChecker` plugged into the policy when `breachCheck` is set.
  - `verifyAndRehash(hash, password)` → `{ ok: boolean; newHash?: string }`: verify, and when ok and `needsRehash`, return a fresh hash for the app to store (the common login path; the app persists it).
- `breachCheck`: default **off** (no network call unless asked); `{}` enables HIBP with its defaults (fail-open); options pass through to `hibpBreachChecker`.
- Peppers through `registerAsync` + `inject: [ENVELOPE]`: open the sealed pepper inside the factory and return the opened buffer in `hasher.peppers` **without zeroing it** (zeroing in the factory's `finally` runs before the hasher copies it, so the app would hash with an all-zero pepper). After `createPasswordHasher` has copied them, the module zeroes (best effort) every Buffer / Uint8Array `peppers[i].secret` in the factory's result. `register()` never mutates caller input. Defense in depth: `createPasswordHasher` rejects an all-zero pepper secret. (Builder ruling during 7a Task 3.)
- `registerAsync` also takes `zeroSecrets?: boolean` (default `true`): `false` skips the pepper zeroing above and leaves the factory result untouched; non-boolean fails boot with `invalid password module options` before the factory runs.
- Policy options are snapshotted at boot and validated with one `checkPassword` call without the breach checker (no network); `breachCheck` builds its `hibpBreachChecker` once at boot.
- `global: true`, single registration. Validation is delegated to the `auth-password` factories (constant messages); the module rejects unknown top-level keys (`hasher`, `policy`, `breachCheck` only), own properties only, like the rest of the codebase.
- The resolved options object (which holds the pepper) is not kept as a provider after the service is built (anti-goal: plaintext reachable from DI). `registerAsync` resolves options inside the same factory that builds the service.

### 5.4 Errors and logging

- No new messages carry values. Boot errors come from the underlying factories (`invalid envelope options`, auth-password option errors) or Nest DI.
- No logging added.

## 6. Testing

- Unit specs per module (register / registerAsync, single registration, unknown keys, injection by token / class, no plaintext provider left in the container).
- Integration spec: one Nest app with `EnvelopeModule` + `PasswordModule` + `AuthenticationModule.registerAsync` opening a sealed Ed25519 key and a sealed pepper, issuing a session, hashing / verifying a password.
- `tests/compat-nest11` (CJS) and `tests/compat-nest12` (ESM) gain the subpath imports, run on Node >= 24.7.0 (the compat jobs on Node 22 keep using only the root entry; the floor job keeps 22.12.0 for the root entry).
- `check:package` for the subpaths (publint, attw, dist imports).

## 7. Calls made after the builder check (author's calls, check while reading)

1. **Node 22 job.** The envelope / password specs skip below Node 24.7.0 with the same probe-based `describe.skipIf` the auth-crypto ML-DSA specs use. `vitest.config.ts` excludes `src/envelope/**` and `src/password/**` from coverage when the runtime is below 24.7.0, so the 80% thresholds still hold on Node 22. On Node >= 24.7 they count.
2. **Plaintext in DI.** The anti-goal is narrowed to "no **new** provider holding opened plaintext". `EnvelopeModule` keeps only the `Envelope`. `PasswordModule` does not keep its resolved options as a provider; the hasher holds its own pepper copy, which it needs. The issuer's `AUTH_MODULE_OPTIONS` (and its key store) already keep the private key it signs with. That is pre-existing and unavoidable, the key must stay in memory to sign. 7a documents it and does not change the core. A JS string key cannot be zeroed; the README says so.
3. **Peer versions.** `@mik3dev/auth-envelope` and `@mik3dev/auth-password` go in `peerDependencies` as `workspace:^`, which pnpm rewrites to `^<version>` at publish, so `^1.0.0-alpha.x` style ranges include prereleases. They are marked optional in `peerDependenciesMeta`, and added to `devDependencies` as `workspace:*` so build, tests and `check-dist-imports` resolve them. The compat apps add both as injected deps.
4. **Dist-import check.** One invocation per package. The entry→allowed-optional-peer map lives in the script, keyed by entry basename (`envelope` → `@mik3dev/auth-envelope`, `password` → `@mik3dev/auth-password`). The script follows each entry's relative imports, shared chunks included, so a chunk reachable from `index` may import neither peer statically. Runtime proof: the Node 22.12.0 floor compat apps import only the root entry with the two peers not installed.
5. **Injection contracts.**
   - Injection: `ENVELOPE` (Symbol) + `@InjectEnvelope()` for the envelope; `PasswordService` by class token only, no extra decorator.
   - `verifyAndRehash(hash, password)` returns `{ ok: false }` on a mismatch, and `{ ok: true, newHash }` only when ok **and** `needsRehash`, otherwise `{ ok: true }`. It never calls `verifyDummy`: the unknown-user timing path is the app's job, and the 7b example shows it.
   - `check(password)` returns the raw `PasswordCheckResult` unchanged.
6. **Async options shape.** It mirrors `AuthModuleAsyncOptions` (`imports`, `inject`, `useFactory`). There is no `useClass` / `useExisting`, the same as the existing modules.

## 8. Left to the builder

- Exact file layout under `packages/nestjs-auth/src/envelope/` and `src/password/`.
- Whether `PasswordService` also exposes `generatePassword` / `generatePassphrase` passthroughs (builder's call; cheap, useful for the example).
- The compat-test split by Node version (how CI runs the subpath part on 24.x only).
- README section per module and CLAUDE.md updates.
