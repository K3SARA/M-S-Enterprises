// Builds prisma/template.db: an EMPTY SQLite database with the current schema.
// The desktop installer ships this file and copies it into the user's data folder
// on first launch. It must never contain test data or user accounts; on first launch
// the app asks for the administrator account to be created.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const root = path.join(__dirname, '..');
const templatePath = path.join(root, 'prisma', 'template.db');
const prismaCli = path.join(root, 'node_modules', 'prisma', 'build', 'index.js');

for (const file of [templatePath, `${templatePath}-journal`]) {
  if (fs.existsSync(file)) fs.unlinkSync(file);
}

const schema = fs.readFileSync(path.join(root, 'prisma', 'schema.prisma'), 'utf8');
if (!/provider\s*=\s*"sqlite"/.test(schema)) {
  console.error('[Template DB] prisma/schema.prisma is not set to sqlite. Run scripts/prepare-prisma.js without a PostgreSQL DATABASE_URL first.');
  process.exit(1);
}

console.log('[Template DB] Creating empty database at prisma/template.db ...');
execFileSync(process.execPath, [prismaCli, 'db', 'push', '--skip-generate'], {
  cwd: root,
  stdio: 'inherit',
  // Relative SQLite paths resolve from the schema's folder (prisma/)
  env: { ...process.env, DATABASE_URL: 'file:./template.db' }
});

if (!fs.existsSync(templatePath)) {
  console.error('[Template DB] prisma db push did not create the file.');
  process.exit(1);
}
console.log(`[Template DB] Done (${fs.statSync(templatePath).size} bytes, no data).`);
