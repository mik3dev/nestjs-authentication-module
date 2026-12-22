// Tracked smoke: every entry the skill documents resolves from this package (so tsc always has an input,
// even before any skill snippet is extracted into src/).
import { AuthenticationModule } from '@mik3dev/nestjs-auth';
import { EnvelopeModule } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';
import { createEnvelope } from '@mik3dev/auth-envelope';
import { createPasswordHasher } from '@mik3dev/auth-password';

export const entrypoints = [AuthenticationModule, EnvelopeModule, PasswordModule, createEnvelope, createPasswordHasher];
