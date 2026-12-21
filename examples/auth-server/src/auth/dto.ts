import { Transform } from 'class-transformer';
import { IsEmail, IsString, MaxLength } from 'class-validator';

// Trims before @IsEmail, so " A@X.com " passes. The handler gets the trimmed value too (the
// ValidationPipe returns the transformed instance); the repository does the real normalization
// (trim + lowercase) anyway. Strings only.
const trim = ({ value }: { value: unknown }): unknown => (typeof value === 'string' ? value.trim() : value);

export class CredentialsDto {
  @Transform(trim) @IsEmail() @MaxLength(254) email!: string;
  // MaxLength counts UTF-16 units; the hasher's 1024 UTF-8 byte cap still applies after NFKC.
  // No minimum here: signup's policy decides, login must not reveal it.
  @IsString() @MaxLength(1024) password!: string;
}

export class RefreshDto {
  @IsString() @MaxLength(128) refreshToken!: string;
}
