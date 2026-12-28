import { PrismaClient } from '@prisma/client';

// A small app with a handful of users needs only a few database connections.
// Prisma opens many more by default, and every open connection takes memory on
// the Postgres server. Cap it unless the connection string already sets a limit.
export function withConnectionLimit(raw: string | undefined, limit = process.env.DB_CONNECTION_LIMIT || '5'): string | undefined {
  const url = (raw || '').trim();
  if (!/^postgres(ql)?:\/\//.test(url) || /[?&]connection_limit=/.test(url)) return undefined;
  return `${url}${url.includes('?') ? '&' : '?'}connection_limit=${limit}`;
}

const url = withConnectionLimit(process.env.DATABASE_URL);

export const prisma = new PrismaClient({
  log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  ...(url ? { datasources: { db: { url } } } : {})
});

export type { PrismaClient };
