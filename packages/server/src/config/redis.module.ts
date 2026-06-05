import { Global, Module, OnModuleDestroy, Inject, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import Redis from 'ioredis';

export const REDIS_CLIENT = 'REDIS_CLIENT';

const logger = new Logger('RedisModule');

@Global()
@Module({
  providers: [
    {
      provide: REDIS_CLIENT,
      useFactory: (configService: ConfigService) => {
        const host = configService.get<string>('app.redis.host', 'localhost');
        const port = configService.get<number>('app.redis.port', 6379);
        const password = configService.get<string | undefined>('app.redis.password', undefined);
        const tlsEnabled = configService.get<boolean>('app.redis.tls', false);
        const connectTimeout = configService.get<number>('app.redis.connectTimeout', 5000);

        const client = new Redis({
          host,
          port,
          ...(password && { password }),
          ...(tlsEnabled && { tls: {} }),
          connectTimeout,
          maxRetriesPerRequest: 3,
          retryStrategy: (times) => {
            if (times > 10) {
              logger.error('Redis: max reconnection attempts reached, giving up');
              return null;
            }
            const delay = Math.min(times * 200, 5000);
            logger.warn(`Redis: reconnecting in ${delay}ms (attempt ${times})`);
            return delay;
          },
          enableReadyCheck: true,
          lazyConnect: false,
        });

        client.on('connect', () => logger.log('Redis connected'));
        client.on('ready', () => logger.log('Redis ready'));
        client.on('error', (err) => logger.error(`Redis error: ${err.message}`));
        client.on('close', () => logger.warn('Redis connection closed'));
        client.on('reconnecting', () => logger.warn('Redis reconnecting...'));

        return client;
      },
      inject: [ConfigService],
    },
  ],
  exports: [REDIS_CLIENT],
})
export class RedisModule implements OnModuleDestroy {
  constructor(
    private readonly configService: ConfigService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {}

  async onModuleDestroy() {
    await this.redis.quit();
    logger.log('Redis connection closed gracefully');
  }
}
