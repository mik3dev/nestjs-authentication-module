import { IsEmail, IsString, MaxLength } from 'class-validator';

export class CredentialsDto {
  @IsEmail() @MaxLength(254) email!: string;
  // MaxLength counts UTF-16 units; the hasher's 1024 UTF-8 byte cap still applies after NFKC.
  // No minimum here: signup's policy decides, login must not reveal it.
  @IsString() @MaxLength(1024) password!: string;
}

export class RefreshDto {
  @IsString() @MaxLength(128) refreshToken!: string;
}
