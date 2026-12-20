import { type DynamicModule, Module } from '@nestjs/common';
import { AuthenticationClientModule, type TokenRevocationStore } from '@mik3dev/nestjs-auth';
import type { ResourceApiConfig } from './config.js';
import { EventsGateway } from './events/events.gateway.js';
import { NotesController } from './notes/notes.controller.js';

@Module({})
export class AppModule {
  static forRoot(config: ResourceApiConfig, revocationStore?: TokenRevocationStore): DynamicModule {
    return {
      module: AppModule,
      imports: [
        AuthenticationClientModule.registerAsync({
          useFactory: () => ({
            jwksUrl: config.jwksUrl,
            // http JWKS only under the explicit dev flag (config already enforces https otherwise).
            allowInsecureJwksUrl: config.devInsecureJwks,
            issuer: config.issuer,
            audience: config.audience,
            ...(revocationStore === undefined ? {} : { revocationStore }),
          }),
        }),
      ],
      controllers: [NotesController],
      providers: [EventsGateway],
    };
  }
}
