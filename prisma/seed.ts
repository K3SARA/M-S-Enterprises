// No default accounts are seeded. When the database has no users, the app's
// login page asks for the administrator account to be created (first-run setup).
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

async function main() {
  const userCount = await prisma.user.count();
  if (userCount === 0) {
    console.log('[Seed] No users yet. Open the app to create the administrator account.');
  } else {
    console.log('[Seed] Users already present in database. No actions taken.');
  }
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
