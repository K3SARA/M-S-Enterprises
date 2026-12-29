import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import compression from 'compression';
import * as path from 'path';
import * as fs from 'fs';
import { prisma } from './prisma';
import { Prisma } from '@prisma/client';
import {
  hashPassword,
  verifyPassword,
  isPasswordHashed,
  preparePasswordForStorage,
  signToken,
  verifyToken,
  passwordFingerprint,
  loginLockedFor,
  recordLoginFailure,
  clearLoginFailures,
  stripPasswords
} from './auth';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      authUser?: { id: string; role: string; username: string; fullName: string };
    }
  }
}

const app = express();
const PORT = process.env.PORT || 4812;
const HOST = process.env.HOST || '0.0.0.0';

app.use(cors({ origin: '*' }));
// Gzip responses: smaller pages and data on the rep's mobile connection, and less
// network traffic on the host. The live-update stream must never be buffered.
app.use(compression({
  filter: (req, res) => {
    if (req.path === '/api/events/stream') return false;
    return compression.filter(req, res);
  }
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// Request logging in dev
app.use((req, _res, next) => {
  // Path only: query strings can carry the live-sync token
  console.log(`[API] ${req.method} ${req.path}`);
  next();
});

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ============================================================================
// SECURITY: strip password fields from every API response, require a valid
// login token on every API route, and restrict admin-only areas.
// ============================================================================
app.use('/api', (req: Request, res: Response, next: NextFunction) => {
  // The backup file must keep password hashes so a restore can log users back in
  if (req.path === '/backup/export') return next();
  const originalJson = res.json.bind(res);
  res.json = ((body: any) => {
    stripPasswords(body);
    return originalJson(body);
  }) as any;
  next();
});

// Reachable without logging in
const PUBLIC_API_PATHS = new Set([
  '/health',
  '/auth/login',
  '/auth/setup-status',
  '/auth/setup',
  '/events/version'
]);

// What each non-admin role may call. Admins may call everything. Anything not listed here is
// refused, so a rep's or supplier's login cannot change products, stock, prices, payroll or
// reports even by calling the server directly. Keep in step with the rep and supplier apps.
const SEG = '[^/]+';
const roleRule = (method: string, pattern: string) => ({ method, re: new RegExp(`^${pattern}$`) });
const ROLE_ACCESS: Record<string, { method: string; re: RegExp }[]> = {
  REP: [
    // Reading what the rep app shows
    roleRule('GET', '/customers'),
    roleRule('GET', `/customers/${SEG}/pre-orders`),
    roleRule('GET', `/customers/${SEG}/returnable-products`),
    roleRule('GET', `/customers/${SEG}/unpaid-bills`),
    roleRule('GET', `/customers/${SEG}/payments`),
    roleRule('GET', '/lorries'),
    roleRule('GET', `/lorries/${SEG}/route-status`),
    roleRule('GET', `/lorries/${SEG}/current-loading`),
    roleRule('GET', '/lorries/transfers'),
    roleRule('GET', '/orders'),
    roleRule('GET', `/orders/${SEG}`),
    roleRule('GET', '/products'),
    roleRule('GET', `/products/scan/${SEG}`),
    roleRule('GET', '/rep/attendance/today'),
    roleRule('GET', '/rep/salary-slip/current'),
    roleRule('GET', '/reps/my-targets'),
    roleRule('GET', '/routes'),
    roleRule('GET', `/routes/${SEG}/optimized`),
    roleRule('GET', '/settings'),
    roleRule('GET', '/events/stream'),
    // Field work: bills, collections, new customers, pre-orders, attendance, GPS, lorry swaps
    roleRule('POST', `/lorries/${SEG}/bills`),
    roleRule('POST', '/orders'),
    roleRule('POST', `/customers/${SEG}/payments`),
    roleRule('POST', `/customers/${SEG}/verify-credit-override`),
    roleRule('POST', '/customers'),
    roleRule('PUT', `/customers/${SEG}`),
    roleRule('POST', '/pre-orders'),
    roleRule('POST', '/rep/attendance/check-in'),
    roleRule('POST', '/rep/attendance/check-out'),
    roleRule('POST', `/lorries/${SEG}/location`),
    roleRule('POST', '/lorries/transfer-stock')
  ],
  SUPPLIER: [
    roleRule('GET', '/supplier-portal/dashboard'),
    roleRule('GET', '/supplier-portal/suppliers'),
    roleRule('POST', '/supplier-portal/dispatch'),
    roleRule('GET', '/analytics/distributor-performance'),
    roleRule('POST', '/products'),
    roleRule('GET', '/settings'),
    roleRule('GET', '/events/stream')
  ]
};

function roleMayCall(role: string, method: string, p: string): boolean {
  if (role === 'ADMIN') return true;
  const rules = ROLE_ACCESS[role];
  if (!rules) return false;
  const m = method === 'HEAD' ? 'GET' : method;
  return rules.some(r => r.method === m && r.re.test(p));
}

app.use('/api', async (req: Request, res: Response, next: NextFunction) => {
  if (req.method === 'OPTIONS' || PUBLIC_API_PATHS.has(req.path)) return next();

  const header = String(req.headers.authorization || '');
  let token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  // EventSource cannot send headers, so the live-sync stream passes the token in the URL
  if (!token && req.path === '/events/stream' && typeof req.query.token === 'string') {
    token = req.query.token;
  }

  const payload = verifyToken(token);
  if (!payload) {
    return res.status(401).json({ error: 'Your session has expired. Please log in again.', code: 'AUTH_REQUIRED' });
  }

  try {
    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: { id: true, role: true, status: true, username: true, fullName: true, password: true }
    });
    // Rejects deleted or deactivated users, and tokens issued before a password change
    if (!user || user.status !== 'ACTIVE' || passwordFingerprint(user.password) !== payload.pwf) {
      return res.status(401).json({ error: 'Your session has expired. Please log in again.', code: 'AUTH_REQUIRED' });
    }

    req.authUser = { id: user.id, role: user.role, username: user.username, fullName: user.fullName };

    if (!roleMayCall(user.role, req.method, req.path)) {
      return res.status(403).json({ error: 'Your account is not allowed to do this. Ask an administrator.', code: 'FORBIDDEN' });
    }
    next();
  } catch (err) {
    next(err);
  }
});

// ============================================================================
// REAL-TIME LIVE SYNC (SSE + VERSION CHECK FOR MOBILE .APK & WEB CLIENTS)
// ============================================================================
let liveDataVersion = 1;
let lastMutationTimestamp = new Date().toISOString();
const sseClients = new Set<Response>();

function resolveMutationScope(reqPath: string): string {
  if (reqPath.includes('/lorries')) return 'lorries';
  if (reqPath.includes('/products')) return 'products';
  if (reqPath.includes('/customers')) return 'customers';
  if (reqPath.includes('/orders')) return 'orders';
  if (reqPath.includes('/routes')) return 'routes';
  if (reqPath.includes('/settings')) return 'settings';
  if (reqPath.includes('/hr')) return 'hr';
  if (reqPath.includes('/pre-orders')) return 'pre-orders';
  if (reqPath.includes('/cheques')) return 'cheques';
  return 'general';
}

function broadcastDataChange(scope: string, method: string, pathUrl: string) {
  liveDataVersion += 1;
  lastMutationTimestamp = new Date().toISOString();
  const payload = JSON.stringify({
    version: liveDataVersion,
    scope,
    method,
    path: pathUrl,
    timestamp: lastMutationTimestamp
  });
  for (const client of sseClients) {
    try {
      client.write(`event: data-updated\ndata: ${payload}\n\n`);
    } catch {
      sseClients.delete(client);
    }
  }
}

setInterval(() => {
  for (const client of sseClients) {
    try {
      client.write(': ping\n\n');
    } catch {
      sseClients.delete(client);
    }
  }
}, 25000);

app.get('/api/events/version', (_req, res) => {
  res.json({ version: liveDataVersion, timestamp: lastMutationTimestamp });
});

app.get('/api/events/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') {
    res.flushHeaders();
  }

  sseClients.add(res);
  res.write(
    `event: connected\ndata: ${JSON.stringify({ version: liveDataVersion, timestamp: lastMutationTimestamp })}\n\n`
  );

  req.on('close', () => {
    sseClients.delete(res);
  });
});

// Broadcast data-updated events automatically after any successful mutating API call
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const p = req.path || '';
    const isIgnored =
      p.startsWith('/auth/') ||
      p.startsWith('/events') ||
      p.includes('/gps') ||
      p.includes('/location');
    if (!isIgnored) {
      res.on('finish', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          broadcastDataChange(resolveMutationScope(p), req.method, p);
        }
      });
    }
  }
  next();
});

// System Settings Helper & Defaults
// The desktop app passes SETTINGS_FILE pointing into its user-data folder, because the
// packaged app directory (app.asar) is read-only and writes there would be lost.
const SETTINGS_FILE = process.env.SETTINGS_FILE || path.join(__dirname, '../settings.json');

const defaultSettings = {
  companyName: 'M&S Enterprises',
  tagline: 'Wholesale Distribution & Fleet Console',
  phone: '0773669913 / 0707077551',
  email: 'msenterprises@gmail.com',
  address: '115/1A1, Udumulla Road, Himbutana, Angoda',
  registrationNumber: '',
  invoiceFooterNote: 'Goods received in fresh & satisfactory condition. Thank you for your business!',
  defaultCurrency: 'LKR',
  defaultCreditLimit: 50000,
  lowStockThreshold: 10,
  adminCreditPasscode: '',
  maxCreditDays: 30,
  // Extra discount (in %) a rep may give on top of the customer's own discount, without an admin override
  maxRepExtraDiscountPercent: 0
};

// Settings live in the database (AppSetting row 'system') so they survive restarts on hosts that
// wipe their files, such as Render's free plan. The settings file is still written as a copy, and is
// used when the database has no settings table yet (e.g. an older desktop database).
const SETTINGS_DB_KEY = 'system';
let settingsCache: any | null = null;

async function loadSettingsFromDatabase() {
  try {
    const row = await prisma.appSetting.findUnique({ where: { key: SETTINGS_DB_KEY } });
    if (row) {
      settingsCache = JSON.parse(row.value);
      console.log('[Settings] Loaded from the database.');
    } else {
      // First start with this version: copy the current settings into the database
      const fromFile = getSettings();
      await prisma.appSetting.create({ data: { key: SETTINGS_DB_KEY, value: JSON.stringify(fromFile) } });
      settingsCache = fromFile;
      console.log('[Settings] Copied into the database.');
    }
  } catch (err: any) {
    console.error('[Settings] Database not available for settings, using the settings file:', err?.message || err);
  }
}

function getSettings() {
  if (settingsCache) return { ...defaultSettings, ...settingsCache };
  try {
    if (fs.existsSync(SETTINGS_FILE)) {
      const data = fs.readFileSync(SETTINGS_FILE, 'utf-8');
      return { ...defaultSettings, ...JSON.parse(data) };
    }
  } catch (err) {
    console.error('Error reading settings file:', err);
  }
  return defaultSettings;
}

async function saveSettings(settings: any) {
  settingsCache = { ...settings };
  try {
    const value = JSON.stringify(settings);
    await prisma.appSetting.upsert({
      where: { key: SETTINGS_DB_KEY },
      create: { key: SETTINGS_DB_KEY, value },
      update: { value }
    });
  } catch (err: any) {
    console.error('[Settings] Could not save settings to the database:', err?.message || err);
  }
  try {
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2), 'utf-8');
  } catch (err) {
    console.error('Error writing settings file:', err);
  }
}

// Helper: Calculate Customer Credit Risk, Average Days to Pay & Aging
function computeCustomerCreditRisk(
  customer: { id: string; creditLimit?: number | null; outstandingBalance?: number | null },
  customerOrders: any[],
  settings: any
) {
  const maxAllowedDays = typeof settings.maxCreditDays === 'number' && settings.maxCreditDays > 0 ? settings.maxCreditDays : 30;
  const now = Date.now();
  const ONE_DAY_MS = 1000 * 60 * 60 * 24;

  let current = 0;
  let days16to30 = 0;
  let days31to60 = 0;
  let over60 = 0;
  let oldestUnpaidDays = 0;
  let unpaidBillsCount = 0;

  // Track days to pay for settled bills to calculate DSO turnaround
  const paymentDaysList: number[] = [];

  for (const order of customerOrders) {
    if (order.status === 'CANCELLED') continue;

    const orderTime = new Date(order.createdAt).getTime();
    const daysOpen = Math.max(0, Math.floor((now - orderTime) / ONE_DAY_MS));

    const bal = typeof order.balanceAmount === 'number' && order.balanceAmount > 0
      ? order.balanceAmount
      : Math.max(0, (order.netTotal || 0) - (order.paidAmount || 0));

    const isPaid = order.paymentStatus === 'PAID' || bal <= 0;

    if (!isPaid) {
      unpaidBillsCount++;
      if (daysOpen > oldestUnpaidDays) {
        oldestUnpaidDays = daysOpen;
      }

      if (daysOpen <= 15) {
        current += bal;
      } else if (daysOpen <= 30) {
        days16to30 += bal;
      } else if (daysOpen <= 60) {
        days31to60 += bal;
      } else {
        over60 += bal;
      }
    } else {
      // Settled order turnaround
      if (order.allocations && order.allocations.length > 0) {
        let latestAllocTime = orderTime;
        for (const alloc of order.allocations) {
          const aTime = new Date(alloc.createdAt || (alloc.payment && alloc.payment.createdAt) || order.createdAt).getTime();
          if (aTime > latestAllocTime) latestAllocTime = aTime;
        }
        const payDays = Math.max(0, Math.round((latestAllocTime - orderTime) / ONE_DAY_MS));
        paymentDaysList.push(payDays);
      } else {
        // Paid immediately upon invoice issuance
        paymentDaysList.push(0);
      }
    }
  }

  current = Math.round(current * 100) / 100;
  days16to30 = Math.round(days16to30 * 100) / 100;
  days31to60 = Math.round(days31to60 * 100) / 100;
  over60 = Math.round(over60 * 100) / 100;
  const totalOverdue = Math.round((days31to60 + over60) * 100) / 100;

  let averageDaysToPay: number | null = null;
  if (paymentDaysList.length > 0) {
    const sum = paymentDaysList.reduce((a, b) => a + b, 0);
    averageDaysToPay = Math.round((sum / paymentDaysList.length) * 10) / 10;
  }

  const outstanding = typeof customer.outstandingBalance === 'number' ? customer.outstandingBalance : 0;
  const creditLimit = typeof customer.creditLimit === 'number' ? customer.creditLimit : 0;

  const isOverdueStop = oldestUnpaidDays > maxAllowedDays;
  const isLimitStop = creditLimit > 0 && outstanding > creditLimit;
  const isCreditBlocked = isOverdueStop || isLimitStop;

  let blockReason: string | null = null;
  if (isOverdueStop && isLimitStop) {
    blockReason = `Bills ${oldestUnpaidDays} days overdue (> ${maxAllowedDays}d limit) & credit limit exceeded`;
  } else if (isOverdueStop) {
    blockReason = `Bills overdue for ${oldestUnpaidDays} days (exceeds ${maxAllowedDays}-day credit terms)`;
  } else if (isLimitStop) {
    blockReason = `Outstanding balance (Rs. ${outstanding.toLocaleString()}) exceeds credit limit (Rs. ${creditLimit.toLocaleString()})`;
  }

  let reliability: 'EXCELLENT' | 'GOOD' | 'MODERATE' | 'HIGH_RISK' = 'EXCELLENT';
  let reliabilityLabel = 'Prompt Payer';

  if (isCreditBlocked || totalOverdue > 0 || (averageDaysToPay !== null && averageDaysToPay > 45)) {
    reliability = 'HIGH_RISK';
    reliabilityLabel = oldestUnpaidDays > 0 ? `${oldestUnpaidDays}d Overdue` : 'High Risk';
  } else if ((averageDaysToPay !== null && averageDaysToPay > 30) || oldestUnpaidDays > 15) {
    reliability = 'MODERATE';
    reliabilityLabel = 'Moderate Risk';
  } else if ((averageDaysToPay !== null && averageDaysToPay > 14) || oldestUnpaidDays > 0) {
    reliability = 'GOOD';
    reliabilityLabel = 'Good Standing';
  } else {
    reliability = 'EXCELLENT';
    reliabilityLabel = 'Prompt Payer';
  }

  return {
    averageDaysToPay,
    reliability,
    reliabilityLabel,
    aging: {
      current,
      days16to30,
      days31to60,
      over60,
      totalOverdue,
      oldestUnpaidDays,
      unpaidBillsCount
    },
    isCreditBlocked,
    blockReason,
    maxCreditDays: maxAllowedDays
  };
}

// Passcode verification helper: checks master PIN (default 8888) or any active ADMIN user password
// The factory PIN is public knowledge (it is printed in the app), so it never authorises anything.
const FACTORY_MASTER_PIN = '8888';

// Checks an admin override (credit stop, price limits). Accepts the master PIN set in Settings
// or any active admin's password. Wrong guesses are limited per user (rateKey), like logins, so
// a short PIN cannot be found by trying numbers.
async function verifyAdminCreditPasscode(
  passcode: string | undefined,
  rateKey?: string
): Promise<{ authorized: boolean; authorizedBy?: string; name?: string; lockedSeconds?: number }> {
  if (!passcode || typeof passcode !== 'string') {
    return { authorized: false };
  }
  const clean = passcode.trim();
  if (!clean) return { authorized: false };

  const limiterKey = rateKey ? `override:${rateKey}` : null;
  if (limiterKey) {
    const locked = loginLockedFor(limiterKey);
    // loginLockedFor gives whole minutes
    if (locked > 0) return { authorized: false, lockedSeconds: locked * 60 };
  }

  const settings = getSettings();
  const masterPin = String(settings.adminCreditPasscode || '').trim();

  if (masterPin && masterPin !== FACTORY_MASTER_PIN && clean === masterPin) {
    if (limiterKey) clearLoginFailures(limiterKey);
    return { authorized: true, authorizedBy: 'MASTER_PIN', name: 'Master PIN Override' };
  }

  // Passwords are hashed, so compare against each active admin
  const admins = await prisma.user.findMany({
    where: { role: 'ADMIN', status: 'ACTIVE' },
    select: { fullName: true, username: true, password: true }
  });
  for (const adminUser of admins) {
    if (await verifyPassword(clean, adminUser.password)) {
      if (limiterKey) clearLoginFailures(limiterKey);
      return { authorized: true, authorizedBy: 'ADMIN_USER', name: adminUser.fullName || adminUser.username };
    }
  }

  if (limiterKey) recordLoginFailure(limiterKey);
  return { authorized: false };
}

// Auto-generate unique Employee sequence numbers (EMP-001, EMP-002...)
// Business calendar date (YYYYMMDD) in Sri Lanka time, so document numbers roll over
// at local midnight regardless of the server's own time zone (Railway runs in UTC).
const BUSINESS_TIME_ZONE = 'Asia/Colombo';
function businessDateStr(date: Date = new Date()): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: BUSINESS_TIME_ZONE,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  })
    .format(date)
    .replace(/-/g, '');
}

// First and last moment of a calendar month in Sri Lanka time (month is 1-12). Payroll, commission,
// attendance and advances use this, so a bill made at 2 AM on the 1st belongs to the new month even
// though the server's clock (UTC) still shows the previous day.
function businessMonthRange(year: number, month: number): { start: Date; end: Date } {
  const mStr = String(month).padStart(2, '0');
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  return {
    start: new Date(`${year}-${mStr}-01T00:00:00.000+05:30`),
    end: new Date(`${year}-${mStr}-${String(lastDay).padStart(2, '0')}T23:59:59.999+05:30`)
  };
}
// The current (or given) year and month (1-12) in Sri Lanka time
function businessYearMonth(date: Date = new Date()): { year: number; month: number } {
  const d = businessDateStr(date);
  return { year: parseInt(d.slice(0, 4), 10), month: parseInt(d.slice(4, 6), 10) };
}
// Sri Lanka calendar date as YYYY-MM-DD
function lkDateDash(date: Date = new Date()): string {
  const d = businessDateStr(date);
  return `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}`;
}
// Start / end of a day, and start of a month, in Sri Lanka time
function lkDayStart(date: Date = new Date()): Date {
  return new Date(`${lkDateDash(date)}T00:00:00.000+05:30`);
}
function lkDayEnd(date: Date = new Date()): Date {
  return new Date(`${lkDateDash(date)}T23:59:59.999+05:30`);
}
function lkMonthStart(date: Date = new Date()): Date {
  const { year, month } = businessYearMonth(date);
  return businessMonthRange(year, month).start;
}

// The month after the given one
function nextMonthOf(year: number, month: number): { year: number; month: number } {
  return month === 12 ? { year: year + 1, month: 1 } : { year, month: month + 1 };
}

// Next document number for a prefix, e.g. ("ORD-20261203-", 4) -> "ORD-20261203-0007".
// Uses the highest existing sequence (not a row count), so deleted or cancelled records
// and records made on other devices can never cause a duplicate number.
// Pass the transaction client when called inside prisma.$transaction.
async function nextSequenceNumber(
  client: any,
  model: string,
  field: string,
  prefix: string,
  width: number
): Promise<string> {
  const rows: any[] = await client[model].findMany({
    where: { [field]: { startsWith: prefix } },
    select: { [field]: true }
  });
  let maxSeq = 0;
  for (const row of rows) {
    const match = String(row[field]).slice(prefix.length).match(/^(\d+)$/);
    if (match) {
      const seq = parseInt(match[1], 10);
      if (seq > maxSeq) maxSeq = seq;
    }
  }
  return `${prefix}${String(maxSeq + 1).padStart(width, '0')}`;
}

// Selling limits for staff who are not admins. Returns a plain-language list of what breaks them:
//  - a price below the list price (or the quantity-break price for that quantity)
//  - more free units than the product's promotion gives
//  - a total discount above the customer's own discount plus the extra allowed in Settings
//  - a return credited above the list price
// Admins are not limited. A limit can be passed with an admin override PIN.
async function findPricingViolations(
  client: any,
  opts: {
    customer: { discountPercentage?: number | null };
    items: { productId: string; quantity: number; freeQuantity: number; unitPrice: number }[];
    returns: { productId: string; unitPrice: number }[];
    gross: number;
    totalDiscount: number;
  }
): Promise<string[]> {
  const ids = Array.from(new Set([...opts.items.map(i => i.productId), ...opts.returns.map(r => r.productId)]));
  if (ids.length === 0) return [];
  const products = await client.product.findMany({ where: { id: { in: ids } }, include: { priceTiers: true } });
  const byId = new Map<string, any>(products.map((p: any) => [p.id, p]));
  const problems: string[] = [];

  for (const item of opts.items) {
    const p = byId.get(item.productId);
    if (!p) continue;
    let listPrice = Number(p.unitPrice) || 0;
    const tiers = [...(p.priceTiers || [])].sort((a: any, b: any) => b.minQty - a.minQty);
    const tier = tiers.find((t: any) => item.quantity >= t.minQty);
    if (tier) listPrice = Number(tier.unitPrice) || listPrice;
    if (item.quantity > 0 && item.unitPrice < listPrice - 0.005) {
      problems.push(`"${p.name}" at Rs. ${item.unitPrice.toFixed(2)} (price is Rs. ${listPrice.toFixed(2)})`);
    }
    const buy = p.freeRatioBuy || 0;
    const get = p.freeRatioGet || 0;
    const allowedFree = buy > 0 && get > 0 ? Math.floor(item.quantity / buy) * get : 0;
    if (item.freeQuantity > allowedFree) {
      problems.push(`${item.freeQuantity} free "${p.name}" (promotion gives ${allowedFree})`);
    }
  }

  const settings = getSettings();
  const extra = Number(settings.maxRepExtraDiscountPercent) || 0;
  const allowedPercent = Math.max(0, (Number(opts.customer.discountPercentage) || 0) + extra);
  const allowedDiscount = round2((opts.gross * allowedPercent) / 100);
  if (opts.totalDiscount > allowedDiscount + 0.01) {
    const givenPercent = opts.gross > 0 ? (opts.totalDiscount / opts.gross) * 100 : 0;
    problems.push(`discount of Rs. ${opts.totalDiscount.toFixed(2)} (${givenPercent.toFixed(1)}%; allowed ${allowedPercent}%)`);
  }

  for (const r of opts.returns) {
    const p = byId.get(r.productId);
    if (p && r.unitPrice > (Number(p.unitPrice) || 0) + 0.005) {
      problems.push(`return of "${p.name}" credited at Rs. ${r.unitPrice.toFixed(2)} (price is Rs. ${Number(p.unitPrice).toFixed(2)})`);
    }
  }
  return problems;
}

// Applies the selling limits to a bill made by someone who is not an admin. Offline bills are
// saved and flagged (the goods were already handed over); others need an admin override PIN.
async function enforcePricingLimits(
  client: any,
  req: Request,
  opts: Parameters<typeof findPricingViolations>[1] & { isOfflineSync: boolean; reviewReasons: string[] }
): Promise<string | null> {
  if (req.authUser?.role === 'ADMIN') return null;
  const problems = await findPricingViolations(client, opts);
  if (problems.length === 0) return null;
  if (opts.isOfflineSync) {
    opts.reviewReasons.push(`outside selling limits: ${problems.join('; ')}`);
    return null;
  }
  const auth = await verifyAdminCreditPasscode(req.body.adminOverridePasscode, req.authUser?.id);
  if (auth.authorized) {
    return `[Price override authorized by ${auth.name}: ${problems.join('; ')}]`;
  }
  if (auth.lockedSeconds) {
    throw new Error(`PRICE CHECK: Too many wrong PIN attempts. Try again in ${Math.ceil(auth.lockedSeconds / 60)} minute(s).`);
  }
  throw new Error(`PRICE CHECK: This bill is outside the selling limits: ${problems.join('; ')}. An admin PIN is needed to approve it, or bill at the normal price.`);
}

// Marks an offline bill that was saved despite a problem; see /api/orders/needs-review
const NEEDS_REVIEW_TAG = '[NEEDS REVIEW:';
// On a collection receipt: the day sheet whose expected cash includes it
const DAY_CASH_TAG = 'DAYCASH:';
// On a settled day sheet: less cash was handed over than expected
const CASH_SHORT_TAG = '[CASH SHORT:';

// Money is kept to whole cents. Without this, percentage discounts leave fractions such as
// Rs 0.004 unpaid on a bill the customer paid in full, and that bill later trips the credit stop.
function round2(value: number): number {
  const n = Number(value);
  if (!isFinite(n)) return 0;
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

// Runs one request at a time per key (e.g. one payslip per employee and month), so a double tap
// or a retried request waits for the first one and then sees what it did. The app runs as a
// single server, so an in-memory queue is enough.
const keyedLocks = new Map<string, Promise<void>>();
async function withKeyLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = keyedLocks.get(key) || Promise.resolve();
  let release!: () => void;
  const mine = new Promise<void>(resolve => (release = resolve));
  const tail = previous.then(() => mine);
  keyedLocks.set(key, tail);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (keyedLocks.get(key) === tail) keyedLocks.delete(key);
  }
}

// True when this user is the only active administrator left
async function isLastActiveAdmin(userId: string): Promise<boolean> {
  const others = await prisma.user.count({ where: { role: 'ADMIN', status: 'ACTIVE', id: { not: userId } } });
  return others === 0;
}

// Route middleware: requests with the same key run one after another (held until the response is sent)
function oneAtATime(keyOf: (req: Request) => string) {
  return (req: Request, res: Response, next: NextFunction) => {
    withKeyLock(keyOf(req), () => new Promise<void>(resolve => {
      res.once('finish', resolve);
      res.once('close', resolve);
      next();
    })).catch(next);
  };
}

// A whole number that is zero or more (quantities typed by people)
function wholeQty(value: any): number {
  const n = parseInt(value, 10);
  return isFinite(n) && n > 0 ? n : 0;
}

// Payment status and remaining balance for a bill, ignoring sub-cent differences.
function billPaymentState(netTotal: number, paidAmount: number): { balance: number; status: 'PAID' | 'PARTIAL' | 'UNPAID' } {
  const balance = Math.max(0, round2(netTotal - paidAmount));
  if (balance < 0.01) return { balance: 0, status: 'PAID' };
  return { balance, status: paidAmount > 0 ? 'PARTIAL' : 'UNPAID' };
}

// What is still owed on a bill (balanceAmount, or netTotal - paid on older rows).
function billDue(order: { balanceAmount: number; netTotal: number; paidAmount: number | null }): number {
  const due = order.balanceAmount > 0 ? order.balanceAmount : Math.max(0, order.netTotal - (order.paidAmount || 0));
  return round2(due) < 0.01 ? 0 : round2(due);
}

// A fingerprint of a bill's sold lines, used to tell a re-sent copy of the same bill
// apart from a different bill that happens to reuse a paper bill number.
// Returned lines count too, so two bills with the same sales but different returns differ.
function billItemsSignature(items: any[] | undefined, returns?: any[]): string {
  const sold = (Array.isArray(items) ? items : [])
    .map((i: any) => ({
      productId: String(i.productId),
      qty: parseInt(i.quantity, 10) || 0,
      free: parseInt(i.freeQuantity, 10) || 0
    }))
    .filter(i => i.qty > 0 || i.free > 0)
    .map(i => `${i.productId}:${i.qty}:${i.free}`)
    .sort()
    .join('|');
  const back = (Array.isArray(returns) ? returns : [])
    .map((r: any) => ({
      productId: String(r.productId),
      qty: parseInt(r.quantity, 10) || 0,
      type: r.returnType === 'RESALE' ? 'R' : 'D'
    }))
    .filter(r => r.qty > 0)
    .map(r => `${r.productId}:${r.qty}:${r.type}`)
    .sort()
    .join('|');
  return back ? `${sold}#${back}` : sold;
}

// Finds an earlier copy of the same bill: same paper bill number, customer, lorry (or counter)
// and the same sold lines. A paper bill number on its own is not unique: books restart and
// several reps use the same numbers, so it must never hide a different bill.
async function findDuplicateBill(
  client: any,
  opts: { paperBillNumber: string; customerId: string | null; lorryId: string | null; items: any[] | undefined; returnItems?: any[] },
  include: any
) {
  const candidates = await client.order.findMany({
    where: {
      paperBillNumber: opts.paperBillNumber,
      lorryId: opts.lorryId,
      ...(opts.customerId ? { customerId: opts.customerId } : {}),
      status: { not: 'CANCELLED' }
    },
    include: { ...include, items: include.items || true, returns: include.returns || true },
    orderBy: { createdAt: 'desc' }
  });
  const wanted = billItemsSignature(opts.items, opts.returnItems);
  return candidates.find((o: any) => billItemsSignature(o.items, o.returns) === wanted) || null;
}

async function generateNextEmployeeNumber(): Promise<string> {
  return nextSequenceNumber(prisma, 'employee', 'employeeNumber', 'EMP-', 3);
}

// Auto-detect and sync sales reps and lorry drivers from fleet into staff directory
async function syncFleetAndRepsToEmployees() {
  try {
    const [reps, lorries] = await Promise.all([
      prisma.user.findMany({
        where: { role: { in: ['REP', 'rep'] } },
        include: { lorry: true }
      }),
      prisma.lorry.findMany()
    ]);

    // 1. Sync Sales Reps into Employee directory
    for (const rep of reps) {
      const trimmedRepName = rep.fullName.trim();
      const callingName = rep.username?.trim() || trimmedRepName.split(' ')[0];
      const repPhone = rep.phone?.trim() || null;
      const expectedStatus = rep.status === 'ACTIVE' ? 'ACTIVE' : 'INACTIVE';

      // 1. Try finding employee by linked userId
      let emp = await prisma.employee.findFirst({
        where: { userId: rep.id }
      });

      // 2. If not found by userId, try matching unlinked employee by fullName or callingName (case-insensitive)
      if (!emp) {
        const allEmps = await prisma.employee.findMany();
        emp = allEmps.find(e =>
          !e.userId && (
            e.fullName.trim().toLowerCase() === trimmedRepName.toLowerCase() ||
            (e.callingName && e.callingName.trim().toLowerCase() === rep.username.trim().toLowerCase())
          )
        ) || null;
      }

      if (!emp) {
        const employeeNumber = await generateNextEmployeeNumber();
        await prisma.employee.create({
          data: {
            employeeNumber,
            fullName: trimmedRepName,
            callingName,
            phone: repPhone || '077 000 0000',
            designation: 'Sales Representative',
            department: 'SALES_FLEET',
            employmentType: 'FULL_TIME',
            basicSalary: 45000,
            allowances: 5000,
            otHourlyRate: 350,
            commissionRate: 1.5,
            userId: rep.id,
            lorryId: rep.lorryId || null,
            status: expectedStatus,
            joinDate: rep.createdAt || new Date()
          }
        });
      } else {
        const updateData: any = {};
        if (emp.userId !== rep.id) updateData.userId = rep.id;
        if (emp.fullName !== trimmedRepName) updateData.fullName = trimmedRepName;
        if (callingName && emp.callingName !== callingName) updateData.callingName = callingName;
        if (repPhone && emp.phone !== repPhone) updateData.phone = repPhone;
        if (emp.lorryId !== (rep.lorryId || null)) updateData.lorryId = rep.lorryId || null;
        if (emp.status !== expectedStatus) updateData.status = expectedStatus;

        if (Object.keys(updateData).length > 0) {
          await prisma.employee.update({
            where: { id: emp.id },
            data: updateData
          });
        }
      }
    }

    // 2. Sync Lorry Drivers into Employee directory
    for (const lorry of lorries) {
      if (!lorry.driverName || lorry.driverName.trim() === '') continue;

      const trimmedDriverName = lorry.driverName.trim();
      const callingName = trimmedDriverName.split(' ')[0];
      const driverPhone = lorry.driverPhone?.trim() || null;
      const expectedStatus = lorry.status === 'ACTIVE' ? 'ACTIVE' : 'INACTIVE';

      // Match the driver by name only. Matching "whoever is linked to this lorry" used to
      // rename the old driver's record when the driver changed, so the new driver took over
      // the old one's salary, bank details, attendance and payslips.
      const driverCandidates = await prisma.employee.findMany({
        where: { userId: null, designation: { contains: 'Driver' } }
      });
      let emp = driverCandidates.find(e => e.fullName.trim().toLowerCase() === trimmedDriverName.toLowerCase()) || null;

      // Anyone else still linked to this lorry as its driver is no longer driving it.
      const oldDrivers = driverCandidates.filter(e => e.lorryId === lorry.id && (!emp || e.id !== emp.id));
      for (const old of oldDrivers) {
        await prisma.employee.update({ where: { id: old.id }, data: { lorryId: null } });
      }

      if (!emp) {
        const employeeNumber = await generateNextEmployeeNumber();
        await prisma.employee.create({
          data: {
            employeeNumber,
            fullName: trimmedDriverName,
            callingName,
            phone: driverPhone || '077 000 0000',
            designation: 'Lorry Driver',
            department: 'SALES_FLEET',
            employmentType: 'FULL_TIME',
            basicSalary: 40000,
            dailyRate: 1500,
            otHourlyRate: 350,
            allowances: 4000,
            commissionRate: 0.5,
            lorryId: lorry.id,
            status: expectedStatus,
            joinDate: lorry.createdAt || new Date()
          }
        });
      } else {
        const updateData: any = {};
        if (emp.lorryId !== lorry.id) updateData.lorryId = lorry.id;
        if (driverPhone && emp.phone !== driverPhone) {
          updateData.phone = driverPhone;
        }
        // Never bring back someone the admin has let go.
        if (emp.status !== 'TERMINATED' && emp.status !== expectedStatus) updateData.status = expectedStatus;

        if (Object.keys(updateData).length > 0) {
          await prisma.employee.update({
            where: { id: emp.id },
            data: updateData
          });
        }
      }
    }
  } catch (err) {
    console.error('[Sync Fleet & Reps Error]', err);
  }
}

// ========================================================
// 0. AUTHENTICATION & USER MANAGEMENT (ADMIN & ROUTE REPS)
// ========================================================

// First-run setup: is there anyone to log in as yet?
app.get('/api/auth/setup-status', async (_req: Request, res: Response) => {
  try {
    const userCount = await prisma.user.count();
    return res.json({ needsSetup: userCount === 0 });
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// First-run setup: create the first administrator. Only works while there are no users at all,
// so it can never be used to add an account to a system that is already set up.
app.post('/api/auth/setup', async (req: Request, res: Response) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '').trim();
    const fullName = String(req.body?.fullName || '').trim();

    if (!username || !fullName) {
      return res.status(400).json({ error: 'Full name and username are required.' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters.' });
    }

    const hashed = await hashPassword(password);
    const created = await prisma.$transaction(async (tx) => {
      if ((await tx.user.count()) > 0) return null;
      return tx.user.create({
        data: { username, password: hashed, fullName, role: 'ADMIN', status: 'ACTIVE' }
      });
    });

    if (!created) {
      return res.status(409).json({ error: 'Setup is already complete. Please log in.' });
    }

    console.log(`[System Init] Administrator account "${username}" created.`);
    return res.status(201).json({
      token: signToken(created),
      user: {
        id: created.id,
        username: created.username,
        fullName: created.fullName,
        role: created.role,
        phone: created.phone,
        lorryId: null,
        supplierId: null,
        supplier: null,
        lorry: null
      }
    });
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// Login endpoint (separates Admin vs Rep by role)
app.post('/api/auth/login', async (req: Request, res: Response) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    const cleanUsername = String(username).trim();
    const cleanPassword = String(password).trim();

    const limitKey = `${req.ip || 'unknown'}|${cleanUsername.toLowerCase()}`;
    const lockedMinutes = loginLockedFor(limitKey);
    if (lockedMinutes > 0) {
      return res.status(429).json({
        error: `Too many failed attempts. Try again in ${lockedMinutes} minute${lockedMinutes === 1 ? '' : 's'}.`
      });
    }

    let user = await prisma.user.findFirst({
      where: {
        username: { equals: cleanUsername },
        status: 'ACTIVE'
      },
      include: {
        lorry: {
          include: {
            route: true
          }
        },
        supplier: true
      }
    });

    if (!user || !(await verifyPassword(cleanPassword, user.password))) {
      recordLoginFailure(limitKey);
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    clearLoginFailures(limitKey);

    // Upgrade a legacy plain-text password to a hash on first successful login
    if (!isPasswordHashed(user.password)) {
      const hashed = await hashPassword(cleanPassword);
      await prisma.user.update({ where: { id: user.id }, data: { password: hashed } });
      user = { ...user, password: hashed };
    }

    return res.json({
      token: signToken(user),
      user: {
        id: user.id,
        username: user.username,
        fullName: user.fullName,
        role: user.role, // 'ADMIN' | 'REP' | 'SUPPLIER'
        phone: user.phone,
        lorryId: user.lorryId,
        supplierId: user.supplierId,
        supplier: user.supplier ? {
          id: user.supplier.id,
          code: user.supplier.code,
          name: user.supplier.name,
          phone: user.supplier.phone,
          email: user.supplier.email,
          outstandingBalance: user.supplier.outstandingBalance
        } : null,
        lorry: user.lorry ? {
          id: user.lorry.id,
          vehicleNumber: user.lorry.vehicleNumber,
          driverName: user.lorry.driverName,
          routeId: user.lorry.routeId,
          routeName: user.lorry.route?.name || 'Assigned Route',
          routeCode: user.lorry.route?.code || ''
        } : null
      }
    });
  } catch (err: any) {
    console.error('[API Auth] Login error:', err);
    return res.status(500).json({ error: 'Authentication failed' });
  }
});

// List users (for admin management) with performance targets & progress
app.get('/api/users', async (_req: Request, res: Response) => {
  try {
    const users = await prisma.user.findMany({
      include: {
        supplier: true,
        lorry: {
          include: {
            route: true
          }
        }
      },
      orderBy: { createdAt: 'asc' }
    });

    const now = new Date();
    const startOfMonth = lkMonthStart(now);

    // Compute month-to-date sales progress for sales reps
    const enhancedUsers = await Promise.all(
      users.map(async (u) => {
        let actualSalesThisMonth = 0;
        if (u.role === 'REP' && u.lorryId) {
          const salesAgg = await prisma.order.aggregate({
            _sum: { netTotal: true },
            where: {
              lorryId: u.lorryId,
              createdAt: { gte: startOfMonth }
            }
          });
          actualSalesThisMonth = salesAgg._sum.netTotal || 0;
        }

        const monthlyTarget = u.monthlyTarget || 0;
        const achievementPercentage =
          monthlyTarget > 0 ? Math.round((actualSalesThisMonth / monthlyTarget) * 100) : 0;

        return {
          ...u,
          actualSalesThisMonth,
          achievementPercentage
        };
      })
    );

    return res.json(enhancedUsers);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// Create new user (admin adds reps or admins with targets)
app.post('/api/users', async (req: Request, res: Response) => {
  try {
    const { username, password, fullName, role, phone, lorryId, supplierId, monthlyTarget, dailyTarget, targetNewClients } = req.body;
    if (!username || !password || !fullName) {
      return res.status(400).json({ error: 'Username, password and full name required' });
    }

    const existing = await prisma.user.findUnique({
      where: { username: String(username).trim() }
    });
    if (existing) {
      return res.status(400).json({ error: 'Username already taken' });
    }

    const validRole = role === 'ADMIN' ? 'ADMIN' : (role === 'SUPPLIER' ? 'SUPPLIER' : 'REP');

    const user = await prisma.user.create({
      data: {
        username: String(username).trim(),
        password: await hashPassword(String(password).trim()),
        fullName: String(fullName).trim(),
        role: validRole,
        phone: phone ? String(phone).trim() : null,
        lorryId: lorryId || null,
        supplierId: supplierId || null,
        status: 'ACTIVE',
        monthlyTarget: monthlyTarget ? Number(monthlyTarget) : 0,
        dailyTarget: dailyTarget ? Number(dailyTarget) : 0,
        targetNewClients: targetNewClients ? Number(targetNewClients) : 0
      },
      include: {
        supplier: true,
        lorry: {
          include: {
            route: true
          }
        }
      }
    });

    if (user.role === 'REP') {
      await syncFleetAndRepsToEmployees();
    }

    return res.status(201).json(user);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// Update user / reset password / update sales targets
app.put('/api/users/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { password, fullName, role, phone, lorryId, supplierId, status, monthlyTarget, dailyTarget, targetNewClients } = req.body;

    const data: any = {};
    if (password) data.password = await hashPassword(String(password).trim());
    if (fullName) data.fullName = String(fullName).trim();
    if (role) data.role = role === 'ADMIN' ? 'ADMIN' : (role === 'SUPPLIER' ? 'SUPPLIER' : 'REP');
    if (phone !== undefined) data.phone = phone ? String(phone).trim() : null;
    if (lorryId !== undefined) data.lorryId = lorryId || null;
    if (supplierId !== undefined) data.supplierId = supplierId || null;
    if (status) data.status = status;
    if (monthlyTarget !== undefined) data.monthlyTarget = Number(monthlyTarget) || 0;
    if (dailyTarget !== undefined) data.dailyTarget = Number(dailyTarget) || 0;
    if (targetNewClients !== undefined) data.targetNewClients = Number(targetNewClients) || 0;

    // The last active admin cannot be demoted or switched off: nobody could log in to fix it
    const target = await prisma.user.findUnique({ where: { id } });
    const losesAdmin = target?.role === 'ADMIN' && target.status === 'ACTIVE' &&
      ((data.role && data.role !== 'ADMIN') || (data.status && data.status !== 'ACTIVE'));
    if (losesAdmin && await isLastActiveAdmin(id)) {
      return res.status(400).json({ error: 'This is the only active administrator. Make another user an administrator first.' });
    }

    const updated = await prisma.user.update({
      where: { id },
      data,
      include: {
        supplier: true,
        lorry: {
          include: {
            route: true
          }
        }
      }
    });

    await syncFleetAndRepsToEmployees();

    return res.json(updated);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// Delete or deactivate user
app.delete('/api/users/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const user = await prisma.user.findUnique({ where: { id } });
    if (!user) {
      return res.json({ success: true, message: 'User already removed or does not exist' });
    }
    if (user.role === 'ADMIN' && user.status === 'ACTIVE' && await isLastActiveAdmin(id)) {
      return res.status(400).json({ error: 'This is the only active administrator and cannot be removed. Make another user an administrator first.' });
    }

    try {
      await prisma.user.delete({ where: { id } });
      await prisma.employee.updateMany({
        where: { userId: id },
        data: { status: 'INACTIVE', userId: null }
      });
    } catch {
      await prisma.user.update({
        where: { id },
        data: { status: 'INACTIVE', lorryId: null }
      });
      await prisma.employee.updateMany({
        where: { userId: id },
        data: { status: 'INACTIVE' }
      });
    }

    await syncFleetAndRepsToEmployees();

    return res.json({ success: true });
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// ========================================================
// SUPPLIER EXECUTIVE PORTAL API (TIER 1 ENTERPRISE)
// ========================================================

// 1. Supplier Dashboard Overview
// A supplier login may only see and send stock for its own supplier. Admins may pick any.
// Returns the supplier id to use, or null after sending an error.
async function supplierScopeFor(req: Request, res: Response, requested: any): Promise<string | null | undefined> {
  if (req.authUser?.role !== 'SUPPLIER') return requested ? String(requested) : undefined;
  const me = await prisma.user.findUnique({ where: { id: req.authUser.id }, select: { supplierId: true } });
  if (!me?.supplierId) {
    res.status(403).json({ error: 'This supplier login is not linked to a supplier. Ask an administrator.' });
    return null;
  }
  return me.supplierId;
}

app.get('/api/supplier-portal/dashboard', async (req: Request, res: Response) => {
  try {
    const supplierId = await supplierScopeFor(req, res, req.query.supplierId);
    if (supplierId === null) return;

    let targetSupplier: any = null;
    if (supplierId && typeof supplierId === 'string') {
      targetSupplier = await prisma.supplier.findUnique({
        where: { id: supplierId }
      });
    }

    if (!targetSupplier && req.authUser?.role !== 'SUPPLIER') {
      targetSupplier = await prisma.supplier.findFirst({
        orderBy: { createdAt: 'asc' }
      });
    }

    if (!targetSupplier) {
      return res.json({
        supplier: null,
        stats: {
          totalProducts: 0,
          totalWarehouseStock: 0,
          totalFloatingStock: 0,
          lowStockCount: 0,
          todaySales: 0,
          monthSales: 0,
          allTimeSales: 0,
          outstandingBalance: 0
        },
        products: [],
        lorries: [],
        recentDispatches: [],
        topSelling: []
      });
    }

    // 1. All products for this supplier
    const products = await prisma.product.findMany({
      where: { supplierId: targetSupplier.id },
      orderBy: { name: 'asc' }
    });

    const productIds = products.map(p => p.id);

    // Stock totals
    const totalWarehouseStock = products.reduce((acc, p) => acc + (p.currentStock || 0), 0);
    const lowStockCount = products.filter(p => p.currentStock <= p.minStockAlert).length;

    // 2. Lorry floating stock for supplier's products
    let totalFloatingStock = 0;
    const lorryStocks = productIds.length > 0 ? await prisma.lorryStock.findMany({
      where: { productId: { in: productIds } },
      include: {
        lorry: {
          include: {
            route: true
          }
        },
        product: true
      }
    }) : [];

    totalFloatingStock = lorryStocks.reduce((acc, s) => acc + (s.quantity || 0) + (s.freeQuantity || 0), 0);

    // Group floating stock by lorry
    const lorryStockMap = new Map<string, { lorry: any; itemsCount: number; unitsCount: number }>();
    lorryStocks.forEach(ls => {
      if (!ls.lorry) return;
      const existing = lorryStockMap.get(ls.lorry.id) || {
        lorry: {
          id: ls.lorry.id,
          vehicleNumber: ls.lorry.vehicleNumber,
          driverName: ls.lorry.driverName,
          driverPhone: ls.lorry.driverPhone,
          route: ls.lorry.route?.name || 'Assigned Route',
          currentLatitude: ls.lorry.currentLatitude,
          currentLongitude: ls.lorry.currentLongitude,
          speed: ls.lorry.speed,
          heading: ls.lorry.heading,
          lastLocationUpdate: ls.lorry.lastLocationUpdate
        },
        itemsCount: 0,
        unitsCount: 0
      };
      existing.itemsCount += 1;
      existing.unitsCount += (ls.quantity || 0) + (ls.freeQuantity || 0);
      lorryStockMap.set(ls.lorry.id, existing);
    });

    // 3. Sales statistics for supplier products
    const now = new Date();
    const startOfToday = lkDayStart(now);
    const startOfMonth = lkMonthStart(now);

    let todaySales = 0;
    let monthSales = 0;
    let allTimeSales = 0;
    let topSelling: any[] = [];

    if (productIds.length > 0) {
      const allOrderItems = await prisma.orderItem.findMany({
        where: {
          productId: { in: productIds },
          order: { status: { not: 'CANCELLED' } }
        },
        include: {
          order: {
            select: {
              createdAt: true,
              deliveredAt: true
            }
          },
          product: {
            select: {
              name: true,
              sku: true
            }
          }
        }
      });

      const productSalesMap = new Map<string, { name: string; sku: string; unitsSold: number; totalRevenue: number }>();

      allOrderItems.forEach(item => {
        const itemRevenue = item.lineTotal || (item.quantity * item.unitPrice);
        allTimeSales += itemRevenue;

        const orderDate = new Date(item.order.deliveredAt || item.order.createdAt);
        if (orderDate >= startOfToday) {
          todaySales += itemRevenue;
        }
        if (orderDate >= startOfMonth) {
          monthSales += itemRevenue;
        }

        const pData = productSalesMap.get(item.productId) || {
          name: item.product.name,
          sku: item.product.sku,
          unitsSold: 0,
          totalRevenue: 0
        };
        pData.unitsSold += item.quantity;
        pData.totalRevenue += itemRevenue;
        productSalesMap.set(item.productId, pData);
      });

      topSelling = Array.from(productSalesMap.values())
        .sort((a, b) => b.totalRevenue - a.totalRevenue)
        .slice(0, 5);
    }

    // 4. All active fleet lorries (with live GPS)
    const activeLorries = await prisma.lorry.findMany({
      where: { status: 'ACTIVE' },
      include: { route: true }
    });

    const fleetLorries = activeLorries.map(l => {
      const supplierStockOnBoard = lorryStockMap.get(l.id)?.unitsCount || 0;
      return {
        id: l.id,
        vehicleNumber: l.vehicleNumber,
        driverName: l.driverName,
        driverPhone: l.driverPhone,
        routeName: l.route?.name || 'Unassigned Route',
        routeCode: l.route?.code || '',
        currentLatitude: l.currentLatitude,
        currentLongitude: l.currentLongitude,
        speed: l.speed,
        heading: l.heading,
        lastLocationUpdate: l.lastLocationUpdate,
        supplierUnitsOnBoard: supplierStockOnBoard
      };
    });

    // 5. Recent dispatches / Purchase Orders from supplier
    const recentDispatches = await prisma.purchaseOrder.findMany({
      where: { supplierId: targetSupplier.id },
      orderBy: { date: 'desc' },
      take: 6,
      include: {
        items: {
          include: { product: true }
        }
      }
    });

    return res.json({
      supplier: {
        id: targetSupplier.id,
        code: targetSupplier.code,
        name: targetSupplier.name,
        contactPerson: targetSupplier.contactPerson,
        phone: targetSupplier.phone,
        email: targetSupplier.email,
        city: targetSupplier.city,
        paymentTerms: targetSupplier.paymentTerms,
        outstandingBalance: targetSupplier.outstandingBalance || 0
      },
      stats: {
        totalProducts: products.length,
        totalWarehouseStock,
        totalFloatingStock,
        lowStockCount,
        todaySales: Math.round(todaySales),
        monthSales: Math.round(monthSales),
        allTimeSales: Math.round(allTimeSales),
        outstandingBalance: targetSupplier.outstandingBalance || 0
      },
      products: products.map(p => ({
        id: p.id,
        sku: p.sku,
        name: p.name,
        category: p.category,
        unit: p.unit,
        unitPrice: p.unitPrice,
        costPrice: p.costPrice,
        currentStock: p.currentStock,
        freeStock: p.freeStock,
        damageStock: p.damageStock,
        minStockAlert: p.minStockAlert,
        freeRatioBuy: p.freeRatioBuy,
        freeRatioGet: p.freeRatioGet
      })),
      lorries: fleetLorries,
      recentDispatches,
      topSelling
    });
  } catch (err: any) {
    console.error('[API Supplier Portal] Dashboard error:', err);
    return res.status(500).json({ error: err.message || 'Failed to load supplier dashboard' });
  }
});

// 2. Supplier Dispatches New Stock to Distributor Warehouse (PO / Dispatch)
app.post('/api/supplier-portal/dispatch', oneAtATime(() => 'supplier-portal-dispatch'), async (req: Request, res: Response) => {
  try {
    const { items, notes, supplierInvoiceNumber } = req.body;
    const supplierId = await supplierScopeFor(req, res, req.body.supplierId);
    if (supplierId === null) return;
    if (!supplierId || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'supplierId and at least one item are required' });
    }

    const supplier = await prisma.supplier.findUnique({ where: { id: supplierId } });
    if (!supplier) {
      return res.status(404).json({ error: 'Supplier not found' });
    }

    let subtotal = 0;
    const poItemsData: any[] = [];
    for (const item of items) {
      const qty = Number(item?.quantity) || 0;
      const freeQty = Number(item?.freeQuantity) || 0;
      const cost = Number(item?.costPrice) || 0;
      if (!item?.productId) return res.status(400).json({ error: 'Every line needs a product.' });
      if (qty < 0 || freeQty < 0 || cost < 0) return res.status(400).json({ error: 'Quantities and prices cannot be negative.' });
      if (qty + freeQty <= 0) return res.status(400).json({ error: 'Every line needs a quantity.' });
      const lineTotal = qty * cost;
      subtotal += lineTotal;
      poItemsData.push({ productId: String(item.productId), quantity: qty, freeQuantity: freeQty, costPrice: cost, lineTotal });
    }

    const newPO = await prisma.$transaction(async (tx: any) => {
      const orderNumber = await nextSequenceNumber(tx, 'purchaseOrder', 'orderNumber', `SUP-DISP-${businessDateStr()}-`, 4);
      const po = await tx.purchaseOrder.create({
        data: {
          orderNumber,
          supplierInvoiceNumber: supplierInvoiceNumber ? String(supplierInvoiceNumber).trim() : null,
          supplierId,
          status: 'RECEIVED',
          paymentStatus: subtotal > 0 ? 'UNPAID' : 'PAID',
          paymentMethod: 'BANK_TRANSFER',
          date: new Date(),
          subtotal,
          totalAmount: subtotal,
          paidAmount: 0,
          notes: notes ? String(notes).trim() : 'Dispatched via Supplier Portal',
          receivedAt: new Date(),
          items: { create: poItemsData }
        },
        include: { items: { include: { product: true } } }
      });

      // Update warehouse stock & log stock movement
      for (const item of poItemsData) {
        await tx.product.update({
          where: { id: item.productId },
          data: {
            currentStock: { increment: item.quantity },
            freeStock: { increment: item.freeQuantity },
            // A supplier login must not change the cost price used for profit; only an admin can.
            costPrice: item.costPrice > 0 && req.authUser?.role !== 'SUPPLIER' ? item.costPrice : undefined
          }
        });
        if (item.quantity > 0) {
          await tx.stockMovement.create({
            data: { productId: item.productId, type: 'INBOUND', quantity: item.quantity, isFreeIssue: false, referenceId: po.id, notes: `Supplier Portal Dispatch: ${orderNumber}` }
          });
        }
        if (item.freeQuantity > 0) {
          await tx.stockMovement.create({
            data: { productId: item.productId, type: 'INBOUND', quantity: item.freeQuantity, isFreeIssue: true, referenceId: po.id, notes: `Supplier Portal Free Issue: ${orderNumber}` }
          });
        }
      }

      await tx.supplier.update({
        where: { id: supplierId },
        data: { outstandingBalance: { increment: subtotal } }
      });
      return po;
    });

    return res.status(201).json(newPO);
  } catch (err: any) {
    console.error('[API Supplier Portal] Dispatch creation error:', err);
    return res.status(500).json({ error: err.message || 'Failed to dispatch stock' });
  }
});

// 3. List All Suppliers
app.get('/api/supplier-portal/suppliers', async (req: Request, res: Response) => {
  try {
    const ownId = await supplierScopeFor(req, res, undefined);
    if (ownId === null) return;
    const suppliers = await prisma.supplier.findMany({
      where: ownId ? { id: ownId } : undefined,
      orderBy: { name: 'asc' },
      include: {
        _count: {
          select: {
            products: true,
            purchaseOrders: true
          }
        }
      }
    });
    return res.json(suppliers);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// Live Target & Achieved Progress for Mobile Sales Rep
app.get('/api/reps/my-targets', async (req: Request, res: Response) => {
  try {
    const { lorryId } = req.query;
    // A rep sees only their own figures; an admin may look up anyone.
    const userId = req.authUser && req.authUser.role !== 'ADMIN' ? req.authUser.id : req.query.userId;

    let targetUser: any = null;
    if (userId && typeof userId === 'string') {
      targetUser = await prisma.user.findUnique({
        where: { id: userId },
        include: { lorry: { include: { route: true } } }
      });
    }

    // Fallback if userId not provided or not found: find active REP user
    if (!targetUser) {
      targetUser = await prisma.user.findFirst({
        where: { role: 'REP', status: 'ACTIVE' },
        include: { lorry: { include: { route: true } } }
      });
    }

    // Final fallback to any user
    if (!targetUser) {
      targetUser = await prisma.user.findFirst({
        include: { lorry: { include: { route: true } } }
      });
    }

    const effectiveLorryId = (lorryId as string) || targetUser?.lorryId || null;

    const now = new Date();
    const startOfDay = lkDayStart(now);
    const startOfMonth = lkMonthStart(now);

    const orderWhereToday: any = {
      status: { not: 'CANCELLED' },
      createdAt: { gte: startOfDay }
    };

    const orderWhereMonth: any = {
      status: { not: 'CANCELLED' },
      createdAt: { gte: startOfMonth }
    };

    if (effectiveLorryId) {
      orderWhereToday.lorryId = effectiveLorryId;
      orderWhereMonth.lorryId = effectiveLorryId;
    }

    const todayAgg = await prisma.order.aggregate({
      _sum: { netTotal: true },
      _count: { id: true },
      where: orderWhereToday
    });
    const achievedToday = todayAgg._sum.netTotal || 0;
    const todayBillsCount = todayAgg._count.id || 0;

    const monthAgg = await prisma.order.aggregate({
      _sum: { netTotal: true },
      _count: { id: true },
      where: orderWhereMonth
    });
    const achievedMonth = monthAgg._sum.netTotal || 0;
    const monthBillsCount = monthAgg._count.id || 0;

    const dailyTarget = targetUser?.dailyTarget || 20000;
    const monthlyTarget = targetUser?.monthlyTarget || 500000;
    const targetNewClients = targetUser?.targetNewClients || 5;

    const dailyPercentage = dailyTarget > 0 ? Math.round((achievedToday / dailyTarget) * 100) : 0;
    const monthlyPercentage = monthlyTarget > 0 ? Math.round((achievedMonth / monthlyTarget) * 100) : 0;
    const dailyRemaining = Math.max(0, dailyTarget - achievedToday);
    const monthlyRemaining = Math.max(0, monthlyTarget - achievedMonth);

    return res.json({
      dailyTarget,
      monthlyTarget,
      targetNewClients,
      achievedToday,
      achievedMonth,
      todayBillsCount,
      monthBillsCount,
      dailyPercentage,
      monthlyPercentage,
      dailyRemaining,
      monthlyRemaining,
      repName: targetUser?.fullName || 'Sales Rep',
      lorryVehicle: targetUser?.lorry?.vehicleNumber || null,
      routeName: targetUser?.lorry?.route?.name || null
    });
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
});

// ========================================================
// 0.1B SALES REP FIELD ATTENDANCE & AUTOMATIC PAYROLL
// ========================================================

// Finds the HR employee record for a sales rep user.
// Only a definite match counts: the employee linked to this user, the non-driver employee
// assigned to this lorry, or an unlinked employee with exactly the user's full name.
// It never falls back to "any sales rep" and never invents an employee, because attendance
// marked on the wrong person, or on a made-up one, flows straight into payroll.
// With allowSync, a rep who has no HR record yet gets one from the staff sync (the same
// record the HR screen creates for every rep user), and the lookup is retried.
async function getOrLinkRepEmployee(userId?: string, lorryId?: string, opts: { allowSync?: boolean } = {}): Promise<any> {
  const find = async () => {
    if (userId) {
      const byUser = await prisma.employee.findFirst({ where: { userId } });
      if (byUser) return byUser;
    }
    if (lorryId) {
      const byLorry = await prisma.employee.findFirst({
        where: { lorryId, NOT: { designation: { contains: 'Driver' } }, status: 'ACTIVE' }
      });
      if (byLorry) return byLorry;
    }
    if (userId) {
      const user = await prisma.user.findUnique({ where: { id: userId } });
      if (user && user.fullName?.trim()) {
        const byName = await prisma.employee.findFirst({
          where: { userId: null, fullName: user.fullName.trim() }
        });
        if (byName) {
          return prisma.employee.update({
            where: { id: byName.id },
            data: { userId: user.id, lorryId: user.lorryId || byName.lorryId }
          });
        }
      }
    }
    return null;
  };

  let employee = await find();
  if (!employee && opts.allowSync) {
    await syncFleetAndRepsToEmployees();
    employee = await find();
  }
  return employee;
}

// Finds the HR employee record for a lorry's driver: the driver assigned to this lorry,
// or a driver with exactly the lorry's driver name. Never "any driver", never invented.
async function getOrLinkDriverEmployee(lorryId?: string, opts: { allowSync?: boolean } = {}): Promise<any> {
  if (!lorryId) return null;
  const find = async () => {
    const lorry = await prisma.lorry.findUnique({ where: { id: lorryId } });
    if (!lorry) return null;
    // The lorry's current driver name comes first, so a driver who has moved on is not
    // marked present just because their old record still points at this lorry.
    if (lorry.driverName?.trim()) {
      const wanted = lorry.driverName.trim().toLowerCase();
      const drivers = await prisma.employee.findMany({
        where: { designation: { contains: 'Driver' }, status: 'ACTIVE' }
      });
      const byName = drivers.find(e => e.fullName.trim().toLowerCase() === wanted);
      if (byName) {
        return byName.lorryId === lorry.id
          ? byName
          : prisma.employee.update({ where: { id: byName.id }, data: { lorryId: lorry.id } });
      }
      return null;
    }
    return prisma.employee.findFirst({
      where: { lorryId: lorry.id, designation: { contains: 'Driver' }, status: 'ACTIVE' }
    });
  };

  let employee = await find();
  if (!employee && opts.allowSync) {
    await syncFleetAndRepsToEmployees();
    employee = await find();
  }
  return employee;
}

// Marks the rep and the driver present for today when a bill is entered.
// Runs after the bill is saved, outside its database transaction, so a problem here can
// never block or slow a sale. Employees are only matched, never guessed or created.
async function autoMarkFieldStaffPresent(userId: string | undefined, lorryId: string | undefined, orderNumber: string) {
  try {
    const { startOfDay, endOfDay, timeStr } = getSriLankaNow();
    const staff = [
      await getOrLinkRepEmployee(userId, lorryId),
      await getOrLinkDriverEmployee(lorryId)
    ];
    const seen = new Set<string>();
    for (const emp of staff) {
      if (!emp || seen.has(emp.id)) continue;
      seen.add(emp.id);
      const existing = await prisma.attendance.findFirst({
        where: { employeeId: emp.id, date: { gte: startOfDay, lte: endOfDay } }
      });
      if (existing && existing.checkInTime) continue;
      if (existing) {
        await prisma.attendance.update({
          where: { id: existing.id },
          data: { status: 'PRESENT', checkInTime: timeStr }
        });
      } else {
        await prisma.attendance.create({
          data: {
            employeeId: emp.id,
            date: startOfDay,
            status: 'PRESENT',
            checkInTime: timeStr,
            notes: `Auto-verified PRESENT via bill #${orderNumber}`
          }
        });
      }
    }
  } catch (err) {
    console.warn('[HR Attendance Auto-Verification Warning]', err);
  }
}

/**
 * Returns current date & time in Sri Lanka (Asia/Colombo, UTC+05:30)
 * regardless of the host server's OS timezone (e.g. UTC on cloud servers).
 */
function getSriLankaNow() {
  const now = new Date();
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Colombo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  }).formatToParts(now);
  const get = (t: string) => parts.find(p => p.type === t)?.value || '00';
  const hh = get('hour') === '24' ? '00' : get('hour');
  const mm = get('minute');
  const dateStr = `${get('year')}-${get('month')}-${get('day')}`;
  const timeStr = `${hh}:${mm}`;
  const startOfDay = new Date(`${dateStr}T00:00:00.000+05:30`);
  const endOfDay = new Date(`${dateStr}T23:59:59.999+05:30`);
  return { now, dateStr, timeStr, startOfDay, endOfDay };
}

// 1. GET Rep Attendance Status for Today
app.get('/api/rep/attendance/today', async (req: Request, res: Response) => {
  try {
    const { lorryId } = req.query;
    // A rep sees only their own figures; an admin may look up anyone.
    const userId = req.authUser && req.authUser.role !== 'ADMIN' ? req.authUser.id : req.query.userId;
    const employee = await getOrLinkRepEmployee(userId as string, lorryId as string, { allowSync: true });
    if (!employee) {
      return res.status(404).json({ error: 'No staff (HR) record is linked to this user. Ask the admin to add or link it in HR > Employees.' });
    }

    const { startOfDay, endOfDay } = getSriLankaNow();

    const attendance = await prisma.attendance.findFirst({
      where: {
        employeeId: employee.id,
        date: { gte: startOfDay, lte: endOfDay }
      }
    });

    const isCheckedIn = Boolean(attendance && attendance.checkInTime);
    const isCheckedOut = Boolean(attendance && attendance.checkOutTime);

    // Also fetch driver's status for this lorry
    let driverEmployee = null;
    let driverAttendance = null;
    const effectiveLorryId = (lorryId as string) || employee.lorryId;
    if (effectiveLorryId) {
      try {
        driverEmployee = await getOrLinkDriverEmployee(effectiveLorryId);
        if (driverEmployee) {
          driverAttendance = await prisma.attendance.findFirst({
            where: {
              employeeId: driverEmployee.id,
              date: { gte: startOfDay, lte: endOfDay }
            }
          });
        }
      } catch (drvErr) {
        console.warn('Driver attendance fetch warning:', drvErr);
      }
    }

    res.json({
      employee,
      attendance,
      isCheckedIn,
      checkInTime: attendance?.checkInTime || null,
      isCheckedOut,
      checkOutTime: attendance?.checkOutTime || null,
      dutyHours: attendance?.dutyHours || 0,
      otHours: attendance?.otHours || 0,
      status: attendance?.status || 'ABSENT',
      driverEmployee,
      driverAttendance
    });
  } catch (err: any) {
    console.error('Error fetching today rep attendance:', err);
    res.status(500).json({ error: err.message || 'Failed to fetch attendance status' });
  }
});

// 2. POST Rep Check-In (Morning Route Departure)
app.post('/api/rep/attendance/check-in', async (req: Request, res: Response) => {
  try {
    const { lorryId, latitude, longitude, notes } = req.body;
    // A rep can only mark their own attendance; an admin may mark it for anyone.
    const userId = req.authUser && req.authUser.role !== 'ADMIN' ? req.authUser.id : req.body.userId;
    const employee = await getOrLinkRepEmployee(userId, lorryId, { allowSync: true });
    if (!employee) {
      return res.status(404).json({ error: 'No staff (HR) record is linked to this user. Ask the admin to add or link it in HR > Employees.' });
    }

    const { startOfDay, endOfDay, timeStr: checkInTime } = getSriLankaNow();

    // Check if attendance already exists for today
    let attendance = await prisma.attendance.findFirst({
      where: {
        employeeId: employee.id,
        date: { gte: startOfDay, lte: endOfDay }
      }
    });

    if (attendance) {
      if (attendance.checkInTime) {
        return res.json({
          success: true,
          message: `Already checked in at ${attendance.checkInTime}.`,
          attendance,
          employee
        });
      }
      attendance = await prisma.attendance.update({
        where: { id: attendance.id },
        data: {
          status: 'PRESENT',
          checkInTime,
          checkInLatitude: typeof latitude === 'number' ? latitude : null,
          checkInLongitude: typeof longitude === 'number' ? longitude : null,
          notes: notes ? String(notes).trim() : attendance.notes
        }
      });
    } else {
      attendance = await prisma.attendance.create({
        data: {
          employeeId: employee.id,
          date: startOfDay,
          status: 'PRESENT',
          checkInTime,
          checkInLatitude: typeof latitude === 'number' ? latitude : null,
          checkInLongitude: typeof longitude === 'number' ? longitude : null,
          notes: notes ? String(notes).trim() : 'Mobile Rep Route Check-In'
        }
      });
    }

    // Auto-check in Driver for this lorry if exists
    let driverEmployee = null;
    let driverAttendance = null;
    const effectiveLorryId = lorryId || employee.lorryId;
    if (effectiveLorryId) {
      try {
        driverEmployee = await getOrLinkDriverEmployee(effectiveLorryId);
        if (driverEmployee) {
          const existingDrv = await prisma.attendance.findFirst({
            where: {
              employeeId: driverEmployee.id,
              date: { gte: startOfDay, lte: endOfDay }
            }
          });
          if (existingDrv) {
            driverAttendance = await prisma.attendance.update({
              where: { id: existingDrv.id },
              data: {
                status: 'PRESENT',
                checkInTime: existingDrv.checkInTime || checkInTime,
                checkInLatitude: typeof latitude === 'number' ? latitude : existingDrv.checkInLatitude,
                checkInLongitude: typeof longitude === 'number' ? longitude : existingDrv.checkInLongitude
              }
            });
          } else {
            driverAttendance = await prisma.attendance.create({
              data: {
                employeeId: driverEmployee.id,
                date: startOfDay,
                status: 'PRESENT',
                checkInTime,
                checkInLatitude: typeof latitude === 'number' ? latitude : null,
                checkInLongitude: typeof longitude === 'number' ? longitude : null,
                notes: `Route crew check-in with Rep ${employee.fullName}`
              }
            });
          }
        }
      } catch (drvErr) {
        console.warn('Driver check-in warning:', drvErr);
      }
    }

    res.json({
      success: true,
      message: `Checked in successfully at ${checkInTime}. Attendance marked as PRESENT for route crew.`,
      attendance,
      employee,
      driverEmployee,
      driverAttendance
    });
  } catch (err: any) {
    console.error('Error during rep check-in:', err);
    res.status(500).json({ error: err.message || 'Failed to check in' });
  }
});

// 3. POST Rep Check-Out (Evening Shift End / Route Settlement)
app.post('/api/rep/attendance/check-out', async (req: Request, res: Response) => {
  try {
    const { lorryId, latitude, longitude, notes } = req.body;
    // A rep can only mark their own attendance; an admin may mark it for anyone.
    const userId = req.authUser && req.authUser.role !== 'ADMIN' ? req.authUser.id : req.body.userId;
    const employee = await getOrLinkRepEmployee(userId, lorryId, { allowSync: true });
    if (!employee) {
      return res.status(404).json({ error: 'No staff (HR) record is linked to this user. Ask the admin to add or link it in HR > Employees.' });
    }

    const { startOfDay, endOfDay, timeStr: checkOutTime } = getSriLankaNow();

    let attendance = await prisma.attendance.findFirst({
      where: {
        employeeId: employee.id,
        date: { gte: startOfDay, lte: endOfDay }
      }
    });

    const effectiveCheckIn = attendance?.checkInTime || '08:00';
    const [inH, inM] = effectiveCheckIn.split(':').map(Number);
    const [outH, outM] = checkOutTime.split(':').map(Number);
    const inTotalMins = (inH * 60) + (inM || 0);
    const outTotalMins = (outH * 60) + (outM || 0);

    const durationMins = Math.max(0, outTotalMins - inTotalMins);
    const dutyHours = Math.round((durationMins / 60) * 10) / 10;
    const otHours = Math.max(0, Math.round((dutyHours - 8.0) * 10) / 10);

    if (attendance) {
      attendance = await prisma.attendance.update({
        where: { id: attendance.id },
        data: {
          checkOutTime,
          checkOutLatitude: typeof latitude === 'number' ? latitude : null,
          checkOutLongitude: typeof longitude === 'number' ? longitude : null,
          dutyHours,
          otHours,
          notes: notes ? `${attendance.notes ? `${attendance.notes} | ` : ''}${notes}` : attendance.notes
        }
      });
    } else {
      attendance = await prisma.attendance.create({
        data: {
          employeeId: employee.id,
          date: startOfDay,
          status: 'PRESENT',
          checkInTime: effectiveCheckIn,
          checkOutTime,
          checkOutLatitude: typeof latitude === 'number' ? latitude : null,
          checkOutLongitude: typeof longitude === 'number' ? longitude : null,
          dutyHours,
          otHours,
          notes: notes ? String(notes).trim() : 'Auto-created on Check-Out'
        }
      });
    }

    // Also check out driver
    const effectiveLorryId = lorryId || employee.lorryId;
    if (effectiveLorryId) {
      try {
        const drvEmployee = await getOrLinkDriverEmployee(effectiveLorryId);
        if (drvEmployee) {
          const drvAtt = await prisma.attendance.findFirst({
            where: {
              employeeId: drvEmployee.id,
              date: { gte: startOfDay, lte: endOfDay }
            }
          });
          if (drvAtt) {
            await prisma.attendance.update({
              where: { id: drvAtt.id },
              data: {
                checkOutTime,
                checkOutLatitude: typeof latitude === 'number' ? latitude : null,
                checkOutLongitude: typeof longitude === 'number' ? longitude : null,
                dutyHours,
                otHours
              }
            });
          }
        }
      } catch (drvErr) {
        console.warn('Driver check-out warning:', drvErr);
      }
    }

    res.json({
      success: true,
      message: `Checked out successfully at ${checkOutTime}. (${dutyHours} hrs worked • ${otHours} hrs OT).`,
      attendance,
      dutyHours,
      otHours,
      employee
    });
  } catch (err: any) {
    console.error('Error during rep check-out:', err);
    res.status(500).json({ error: err.message || 'Failed to check out' });
  }
});

// 4. GET Live Salary Slip & Payroll Preview for Rep
app.get('/api/rep/salary-slip/current', async (req: Request, res: Response) => {
  try {
    const { lorryId, month: qMonth, year: qYear, role } = req.query;
    // A rep sees only their own figures; an admin may look up anyone.
    const userId = req.authUser && req.authUser.role !== 'ADMIN' ? req.authUser.id : req.query.userId;
    let employee: any;
    if (role === 'DRIVER') {
      employee = await getOrLinkDriverEmployee(lorryId as string, { allowSync: true });
    } else {
      employee = await getOrLinkRepEmployee(userId as string, lorryId as string, { allowSync: true });
    }
    if (!employee) {
      return res.status(404).json({ error: 'No staff (HR) record is linked to this user. Ask the admin to add or link it in HR > Employees.' });
    }

    const nowLk = businessYearMonth();
    const month = qMonth ? parseInt(qMonth as string, 10) : nowLk.month;
    const year = qYear ? parseInt(qYear as string, 10) : nowLk.year;

    const { start: startOfMonth, end: endOfMonth } = businessMonthRange(year, month);

    // 1. Attendance aggregation
    const attendances = await prisma.attendance.findMany({
      where: {
        employeeId: employee.id,
        date: { gte: startOfMonth, lte: endOfMonth }
      },
      orderBy: { date: 'asc' }
    });

    const presentDays = attendances.filter(a => a.status === 'PRESENT').length;
    const halfDays = attendances.filter(a => a.status === 'HALF_DAY').length;
    const workedDays = presentDays + (halfDays * 0.5);
    const absentDays = attendances.filter(a => a.status === 'ABSENT').length;
    const leaveDays = attendances.filter(a => a.status === 'LEAVE').length;
    const totalDutyHours = attendances.reduce((acc, a) => acc + (a.dutyHours || 0), 0);
    const totalOtHours = attendances.reduce((acc, a) => acc + (a.otHours || 0), 0);

    // 2. Base salary & OT
    let basicSalary = employee.basicSalary || (role === 'DRIVER' ? 40000 : 45000);
    if (employee.employmentType === 'DAILY_WAGE' && employee.dailyRate > 0) {
      basicSalary = employee.dailyRate * workedDays;
    }
    const otRate = employee.otHourlyRate || (role === 'DRIVER' ? 300 : 350);
    const otAmount = Math.round(totalOtHours * otRate);
    const allowances = employee.allowances || 0;

    // 3. Sales Commission / Trip calculation
    const effectiveLorryId = employee.lorryId || (lorryId as string) || null;
    let monthlySalesTotal = 0;
    let salesCommission = 0;
    const commissionRate = employee.commissionRate || (role === 'DRIVER' ? 0 : 1.5);

    if (effectiveLorryId && commissionRate > 0) {
      const deliveredOrders = await prisma.order.findMany({
        where: {
          lorryId: effectiveLorryId,
          status: { not: 'CANCELLED' },
          createdAt: { gte: startOfMonth, lte: endOfMonth }
        },
        select: { netTotal: true }
      });
      monthlySalesTotal = deliveredOrders.reduce((acc, o) => acc + o.netTotal, 0);
      salesCommission = Math.round((monthlySalesTotal * commissionRate) / 100);
    }

    const performanceBonus = 0;
    const grossEarnings = basicSalary + otAmount + allowances + salesCommission + performanceBonus;

    // 4. Advances deduction
    const pendingAdvances = await prisma.salaryAdvance.findMany({
      where: {
        employeeId: employee.id,
        status: 'PENDING',
        date: { lte: endOfMonth }
      }
    });
    const advancesDeducted = pendingAdvances.reduce((acc, a) => acc + a.amount, 0);

    // 5. Unpaid Absence Deduction (No-Pay)
    // Standard working days per month = 26 days
    const standardWorkingDays = 26;
    const dailyBasicRate = basicSalary > 0
      ? Math.round((basicSalary / standardWorkingDays) * 100) / 100
      : (employee.dailyRate || 0);

    const totalUnpaidAbsences = absentDays + (halfDays * 0.5);
    const absentDeduction = employee.employmentType === 'FULL_TIME'
      ? Math.round(totalUnpaidAbsences * dailyBasicRate)
      : 0;

    // 6. EPF/ETF statutory deduction
    const epfDeduction = employee.employmentType === 'FULL_TIME' ? Math.round(basicSalary * 0.08) : 0;
    const employerEpf = employee.employmentType === 'FULL_TIME' ? Math.round(basicSalary * 0.12) : 0;
    const employerEtf = employee.employmentType === 'FULL_TIME' ? Math.round(basicSalary * 0.03) : 0;

    const otherDeductions = 0;
    const totalDeductions = advancesDeducted + epfDeduction + absentDeduction + otherDeductions;
    const netPayable = Math.max(0, grossEarnings - totalDeductions);

    // Check if formal payslip already generated
    const existingPayroll = await prisma.payroll.findFirst({
      where: { employeeId: employee.id, month, year }
    });

    res.json({
      employee,
      period: { month, year },
      attendanceMetrics: {
        workedDays,
        presentDays,
        halfDays,
        absentDays,
        leaveDays,
        totalDutyHours,
        totalOtHours,
        records: attendances
      },
      earnings: {
        basicSalary,
        otAmount,
        otRate,
        allowances,
        monthlySalesTotal,
        commissionRate,
        salesCommission,
        performanceBonus,
        grossEarnings
      },
      deductions: {
        advancesDeducted,
        pendingAdvances,
        epfDeduction,
        employerEpf,
        employerEtf,
        absentDeduction,
        dailyBasicRate,
        otherDeductions,
        totalDeductions
      },
      netPayable,
      isFinalized: Boolean(existingPayroll),
      payrollRecord: existingPayroll
    });
  } catch (err: any) {
    console.error('Error generating rep salary slip:', err);
    res.status(500).json({ error: err.message || 'Failed to generate salary slip' });
  }
});

// ========================================================
// 0.2 BACKUP & DATA MIGRATION ENGINE (CLOUD -> OFFLINE DESKTOP)
// ========================================================

// 1. Export complete system snapshot as JSON
// Backups hold every table and every field, so a restore brings back everything: stock, free
// stock, price tiers, return credit, bottles, cheque status, purchases, supplier payments, pre-orders,
// bank, transfers and history. Only the GPS trail is left out (it is very large and not needed).
const BACKUP_SKIPPED_MODELS = new Set(['LorryLocationHistory', 'AppSetting']);

function prismaModels() {
  return Prisma.dmmf.datamodel.models;
}
function modelDelegateName(modelName: string): string {
  return modelName.charAt(0).toLowerCase() + modelName.slice(1);
}
// Tables in an order where every table comes after the tables it points to
function backupModelOrder(): string[] {
  const models = prismaModels().filter(m => !BACKUP_SKIPPED_MODELS.has(m.name));
  const names = new Set(models.map(m => m.name));
  const deps = new Map<string, string[]>(models.map(m => [
    m.name,
    m.fields
      .filter(fl => fl.kind === 'object' && (fl.relationFromFields || []).length > 0 && fl.type !== m.name && names.has(fl.type))
      .map(fl => fl.type)
  ]));
  const ordered: string[] = [];
  const visiting = new Set<string>();
  const visit = (name: string) => {
    if (ordered.includes(name) || visiting.has(name)) return;
    visiting.add(name);
    for (const d of deps.get(name) || []) visit(d);
    visiting.delete(name);
    ordered.push(name);
  };
  for (const m of models) visit(m.name);
  return ordered;
}
// The stored fields of a backed-up row, converted for the database (dates from text)
function backupRowData(modelName: string, row: any, omit: string[] = []): any {
  const model = prismaModels().find(m => m.name === modelName);
  const data: any = {};
  if (!model || !row || typeof row !== 'object') return data;
  for (const fl of model.fields) {
    if (fl.kind !== 'scalar' && fl.kind !== 'enum') continue;
    if (omit.includes(fl.name) || row[fl.name] === undefined) continue;
    const v = row[fl.name];
    data[fl.name] = fl.type === 'DateTime' && v !== null ? new Date(v) : v;
  }
  return data;
}

app.get('/api/backup/export', async (_req: Request, res: Response) => {
  try {
    const tables: Record<string, any[]> = {};
    const counts: Record<string, number> = {};
    for (const name of backupModelOrder()) {
      const rows = await (prisma as any)[modelDelegateName(name)].findMany();
      tables[name] = rows;
      counts[name] = rows.length;
    }

    const backupPayload = {
      version: '2.0.0',
      system: 'M&S Enterprises Management System',
      exportedAt: new Date().toISOString(),
      counts,
      data: {
        settings: getSettings(),
        tables
      }
    };

    const filename = `distributor_backup_${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}.json`;
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Type', 'application/json');
    return res.json(backupPayload);
  } catch (err: any) {
    console.error('[Backup Export Error]', err);
    return res.status(500).json({ error: 'Failed to generate backup: ' + err.message });
  }
});

// 2. Ingest and restore JSON snapshot into local database
// Old backup files (version 1) kept some tables nested inside others; turn them into plain tables
function backupTablesFromLegacy(data: any): Record<string, any[]> {
  const arr = (v: any) => (Array.isArray(v) ? v : []);
  const t: Record<string, any[]> = {
    Route: arr(data.routes),
    Lorry: arr(data.lorries),
    User: arr(data.users),
    Supplier: arr(data.suppliers),
    Product: arr(data.products),
    LorryStock: arr(data.lorryStocks),
    Customer: arr(data.customers),
    LorryLoading: arr(data.loadings),
    LorryLoadingItem: arr(data.loadings).flatMap((l: any) => arr(l.items).map((i: any) => ({ ...i, loadingId: l.id }))),
    Order: arr(data.orders),
    OrderItem: arr(data.orders).flatMap((o: any) => arr(o.items).map((i: any) => ({ ...i, orderId: o.id }))),
    OrderReturn: arr(data.orders).flatMap((o: any) => arr(o.returns).map((r: any) => ({ ...r, orderId: o.id }))),
    CustomerPayment: arr(data.customerPayments),
    BillPaymentAllocation: arr(data.billPaymentAllocations),
    Expense: arr(data.expenses),
    Recipe: arr(data.recipes),
    RecipeItem: arr(data.recipes).flatMap((r: any) => arr(r.items).map((i: any) => ({ ...i, recipeId: r.id }))),
    ProductionRun: arr(data.productionRuns),
    ProductionRunItem: arr(data.productionRuns).flatMap((p: any) => arr(p.items).map((i: any) => ({ ...i, productionRunId: p.id }))),
    Employee: arr(data.employees),
    Attendance: arr(data.attendances),
    SalaryAdvance: arr(data.salaryAdvances),
    Payroll: arr(data.payrolls)
  };
  return t;
}

app.post('/api/backup/import', async (req: Request, res: Response) => {
  try {
    const backup = req.body;
    const data = backup?.data || backup;
    if (!data || typeof data !== 'object') {
      return res.status(400).json({ error: 'Invalid backup format: missing "data" node.' });
    }
    const tables: Record<string, any[]> = data.tables && typeof data.tables === 'object'
      ? data.tables
      : backupTablesFromLegacy(data);

    const importedCounts: Record<string, number> = {};
    // All or nothing: if any row fails, the database is left exactly as it was
    await prisma.$transaction(async (tx) => {
      const db = tx as any;
      for (const name of backupModelOrder()) {
        const rows = Array.isArray(tables[name]) ? tables[name] : [];
        if (rows.length === 0) continue;
        const delegate = db[modelDelegateName(name)];
        for (const row of rows) {
          if (name === 'User') {
            // Users are matched by username; passwords are stored hashed
            const userData = backupRowData('User', row, ['id', 'username', 'password']);
            const password = await preparePasswordForStorage(String(row.password));
            await delegate.upsert({
              where: { username: row.username },
              update: { ...userData, password },
              create: { ...userData, id: row.id, username: row.username, password }
            });
            continue;
          }
          let where: any = { id: row.id };
          if (name === 'LorryStock') where = { lorryId_productId: { lorryId: row.lorryId, productId: row.productId } };
          if (name === 'Attendance') where = { employeeId_date: { employeeId: row.employeeId, date: new Date(row.date) } };
          if (name === 'ProductPriceTier') where = { productId_minQty: { productId: row.productId, minQty: row.minQty } };
          await delegate.upsert({
            where,
            update: backupRowData(name, row, ['id']),
            create: backupRowData(name, row)
          });
        }
        importedCounts[name] = rows.length;
      }
    }, { timeout: 15 * 60 * 1000, maxWait: 60 * 1000 });

    // Settings last, only once the data is safely in
    if (data.settings) {
      await saveSettings({ ...getSettings(), ...data.settings });
    }
    // Older backups have no saved cost on their bill lines
    await fillMissingSavedCosts();

    return res.json({
      success: true,
      message: 'Backup restored. Everything in the file is back in the database.',
      importedCounts
    });
  } catch (err: any) {
    console.error('[Backup Import Error]', err);
    return res.status(500).json({ error: 'Failed to restore backup. Nothing was changed. Details: ' + err.message });
  }
});

// Purge all transactional/master data and retain only default admin account
app.post('/api/database/wipe-all', async (req: Request, res: Response) => {
  try {
    const resetSettings = Boolean(req.body?.resetSettings);
    // Keep the admin who is doing the reset, so they can log straight back in
    // (no default password is ever recreated).
    const keepAdminId = req.authUser?.id;
    if (!keepAdminId) {
      return res.status(401).json({ error: 'Please log in again.', code: 'AUTH_REQUIRED' });
    }

    await prisma.$transaction(async (tx) => {
      // Detach the kept admin from lorries/suppliers that are about to be deleted
      await tx.user.update({ where: { id: keepAdminId }, data: { lorryId: null, supplierId: null } });
      await tx.billPaymentAllocation.deleteMany();
      await tx.customerPayment.deleteMany();
      await tx.customerBottleTransaction.deleteMany();
      await tx.orderReturn.deleteMany();
      await tx.orderItem.deleteMany();
      await tx.order.deleteMany();
      await tx.preOrderItem.deleteMany();
      await tx.preOrder.deleteMany();
      await tx.customerVisit.deleteMany();
      await tx.lorryStockTransferItem.deleteMany();
      await tx.lorryStockTransfer.deleteMany();
      await tx.lorryLoadingItem.deleteMany();
      await tx.lorryLoading.deleteMany();
      await tx.lorryLocationHistory.deleteMany();
      await tx.lorryStock.deleteMany();
      await tx.supplierPayment.deleteMany();
      await tx.purchaseOrderItem.deleteMany();
      await tx.purchaseOrder.deleteMany();
      await tx.productionRunItem.deleteMany();
      await tx.productionRun.deleteMany();
      await tx.recipeItem.deleteMany();
      await tx.recipe.deleteMany();
      await tx.stockMovement.deleteMany();
      await tx.productPriceTier.deleteMany();
      await tx.product.deleteMany();
      await tx.customer.deleteMany();
      await tx.supplier.deleteMany();
      await tx.bankTransaction.deleteMany();
      await tx.bankAccount.deleteMany();
      await tx.payroll.deleteMany();
      await tx.salaryAdvance.deleteMany();
      await tx.attendance.deleteMany();
      await tx.expense.deleteMany();
      await tx.employee.deleteMany();
      await tx.user.deleteMany({ where: { id: { not: keepAdminId } } });
      await tx.lorry.deleteMany();
      await tx.route.deleteMany();
    });

    if (resetSettings) {
      await saveSettings(defaultSettings);
    }

    return res.json({
      success: true,
      message: resetSettings
        ? `All data and system settings wiped. Your admin account (${req.authUser?.username}) was kept.`
        : `All database records purged successfully. Your admin account (${req.authUser?.username}) was kept.`
    });
  } catch (err: any) {
    console.error('[Database Wipe Error]', err);
    return res.status(500).json({ error: 'Failed to wipe database: ' + err.message });
  }
});

// ========================================================
// 1. INVENTORY & WAREHOUSE MANAGEMENT
// ========================================================

// List all products
app.get('/api/products', async (req: Request, res: Response) => {
  try {
    const { lowStock, search, isRawMaterial } = req.query;
    const where: any = {};

    if (search && typeof search === 'string') {
      where.OR = [
        { name: { contains: search } },
        { sku: { contains: search } },
        { barcode: { contains: search } } as any,
        { category: { contains: search } }
      ];
    }

    if (isRawMaterial !== undefined && isRawMaterial !== 'ALL') {
      where.isRawMaterial = isRawMaterial === 'true';
    }

    const products = await prisma.product.findMany({
      where,
      include: {
        supplier: true,
        lorryStocks: {
          include: { lorry: true }
        },
        priceTiers: {
          orderBy: { minQty: 'desc' }
        }
      },
      orderBy: { name: 'asc' }
    });

    if (lowStock === 'true') {
      const filtered = products.filter(p => p.currentStock <= p.minStockAlert);
      return res.json(filtered);
    }

    res.json(products);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// --------------------------------------------------------
// 1.1 CAMERA BARCODE & QR CODE SCAN LOOKUP
// --------------------------------------------------------
app.get('/api/products/scan/:code', async (req: Request, res: Response) => {
  try {
    const rawCode = decodeURIComponent(req.params.code).trim();
    const { lorryId } = req.query;

    if (!rawCode) {
      return res.status(400).json({ error: 'Barcode or SKU code is required.' });
    }

    // Exact lookup by barcode, sku, or id
    let product: any = await (prisma.product as any).findFirst({
      where: {
        OR: [
          { sku: rawCode },
          { barcode: rawCode },
          { id: rawCode },
          { sku: { equals: rawCode.toUpperCase() } }
        ]
      },
      include: {
        supplier: true,
        lorryStocks: lorryId ? { where: { lorryId: lorryId as string } } : true,
        priceTiers: {
          orderBy: { minQty: 'desc' }
        }
      }
    });

    // Fallback: case-insensitive partial match
    if (!product) {
      product = await (prisma.product as any).findFirst({
        where: {
          OR: [
            { sku: { contains: rawCode } },
            { barcode: { contains: rawCode } }
          ]
        },
        include: {
          supplier: true,
          lorryStocks: lorryId ? { where: { lorryId: lorryId as string } } : true,
          priceTiers: {
            orderBy: { minQty: 'desc' }
          }
        }
      });
    }

    if (!product) {
      return res.status(404).json({
        found: false,
        code: rawCode,
        message: `No product found matching barcode or SKU "${rawCode}".`
      });
    }

    let lorryStock = 0;
    let lorryFreeStock = 0;
    if (lorryId && Array.isArray(product.lorryStocks) && product.lorryStocks.length > 0) {
      lorryStock = product.lorryStocks[0].quantity;
      lorryFreeStock = product.lorryStocks[0].freeQuantity || 0;
    }

    return res.json({
      found: true,
      product,
      lorryStock,
      lorryFreeStock
    });
  } catch (error: any) {
    console.error('[API Scan] Error scanning barcode:', error);
    return res.status(500).json({ error: error.message });
  }
});

// Create product
app.post('/api/products', async (req: Request, res: Response) => {
  try {
    const { sku, barcode, name, category, unit, unitPrice, costPrice, currentStock, freeStock, minStockAlert, freeRatioBuy, freeRatioGet, isRawMaterial, isReturnableBottle, bottlesPerUnit, bottleDepositFee, supplierId, priceTiers } = req.body;

    if (!sku || !name) {
      return res.status(400).json({ error: 'SKU and Name are required.' });
    }

    const isRaw = Boolean(isRawMaterial);

    if (!isRaw && (unitPrice === undefined || unitPrice === null || unitPrice === '')) {
      return res.status(400).json({ error: 'Selling Unit Price is required for finished goods.' });
    }

    const initialCurrentStock = parseInt(currentStock || 0, 10);
    const initialFreeStock = parseInt(freeStock || 0, 10);

    const validTiers = Array.isArray(priceTiers)
      ? priceTiers
          .map((t: any) => ({ minQty: parseInt(t.minQty, 10), unitPrice: parseFloat(t.unitPrice) }))
          .filter((t: any) => t.minQty > 1 && t.unitPrice > 0)
      : [];

    const product = await (prisma.product as any).create({
      data: {
        sku: sku.trim().toUpperCase(),
        barcode: barcode?.trim() || null,
        name: name.trim(),
        category: category?.trim() || (isRaw ? 'Raw Materials' : 'General'),
        unit: unit?.trim() || (isRaw ? 'Kg' : 'Unit'),
        unitPrice: isRaw ? (unitPrice ? parseFloat(unitPrice) : 0) : parseFloat(unitPrice),
        costPrice: parseFloat(costPrice || 0),
        currentStock: initialCurrentStock,
        freeStock: initialFreeStock,
        minStockAlert: parseInt(minStockAlert || 10, 10),
        freeRatioBuy: isRaw ? 0 : (freeRatioBuy ? parseInt(freeRatioBuy, 10) : 0),
        freeRatioGet: isRaw ? 0 : (freeRatioGet ? parseInt(freeRatioGet, 10) : 0),
        isRawMaterial: isRaw,
        isReturnableBottle: Boolean(isReturnableBottle),
        bottlesPerUnit: bottlesPerUnit ? Math.max(1, parseInt(bottlesPerUnit, 10)) : 1,
        bottleDepositFee: bottleDepositFee !== undefined && bottleDepositFee !== '' ? parseFloat(bottleDepositFee) : 120.0,
        supplierId: supplierId || null,
        priceTiers: validTiers.length > 0 ? { create: validTiers } : undefined
      },
      include: {
        supplier: true,
        priceTiers: {
          orderBy: { minQty: 'desc' }
        }
      }
    });

    if (initialCurrentStock > 0) {
      await prisma.stockMovement.create({
        data: {
          productId: product.id,
          type: 'INBOUND',
          quantity: initialCurrentStock,
          isFreeIssue: false,
          notes: isRaw ? 'Initial raw material intake stock' : 'Initial warehouse intake stock'
        }
      });
    }

    if (initialFreeStock > 0) {
      await prisma.stockMovement.create({
        data: {
          productId: product.id,
          type: 'INBOUND',
          quantity: initialFreeStock,
          isFreeIssue: true,
          notes: 'Initial promotional free issue stock intake (Cost: Rs. 0.00)'
        }
      });
    }

    res.status(201).json(product);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Update product
app.put('/api/products/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { sku, barcode, name, category, unit, unitPrice, costPrice, minStockAlert, freeRatioBuy, freeRatioGet, isRawMaterial, isReturnableBottle, bottlesPerUnit, bottleDepositFee, supplierId, priceTiers } = req.body;
    const isRaw = isRawMaterial !== undefined ? Boolean(isRawMaterial) : undefined;

    const updated = await prisma.$transaction(async (tx) => {
    if (priceTiers !== undefined && Array.isArray(priceTiers)) {
      const validTiers = priceTiers
        .map((t: any) => ({ minQty: parseInt(t.minQty, 10), unitPrice: parseFloat(t.unitPrice) }))
        .filter((t: any) => t.minQty > 1 && t.unitPrice > 0);

      await tx.productPriceTier.deleteMany({ where: { productId: id } });
      if (validTiers.length > 0) {
        await tx.productPriceTier.createMany({
          data: validTiers.map(t => ({ productId: id, minQty: t.minQty, unitPrice: t.unitPrice }))
        });
      }
    }

    return (tx.product as any).update({
      where: { id },
      data: {
        sku: sku?.trim().toUpperCase(),
        barcode: barcode !== undefined ? (barcode?.trim() || null) : undefined,
        name: name?.trim(),
        category: category?.trim(),
        unit: unit?.trim(),
        unitPrice: isRaw ? 0 : (unitPrice !== undefined ? parseFloat(unitPrice) : undefined),
        costPrice: costPrice !== undefined ? parseFloat(costPrice) : undefined,
        // Free stock is not changed here: the edit form may hold an old number. Use stock adjust.
        minStockAlert: minStockAlert !== undefined ? parseInt(minStockAlert, 10) : undefined,
        freeRatioBuy: isRaw ? 0 : (freeRatioBuy !== undefined ? parseInt(freeRatioBuy, 10) : undefined),
        freeRatioGet: isRaw ? 0 : (freeRatioGet !== undefined ? parseInt(freeRatioGet, 10) : undefined),
        isRawMaterial: isRaw,
        isReturnableBottle: isReturnableBottle !== undefined ? Boolean(isReturnableBottle) : undefined,
        bottlesPerUnit: bottlesPerUnit !== undefined ? Math.max(1, parseInt(bottlesPerUnit, 10)) : undefined,
        bottleDepositFee: bottleDepositFee !== undefined && bottleDepositFee !== '' ? parseFloat(bottleDepositFee) : undefined,
        supplierId: supplierId !== undefined ? (supplierId || null) : undefined
      },
      include: {
        supplier: true,
        priceTiers: {
          orderBy: { minQty: 'desc' }
        }
      }
    });
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Bulk import products from CSV
app.post('/api/products/bulk-import', async (req: Request, res: Response) => {
  try {
    const { products, stockMode = 'OVERWRITE' } = req.body;
    if (!Array.isArray(products) || products.length === 0) {
      return res.status(400).json({ error: 'Products array is required and cannot be empty.' });
    }

    let createdCount = 0;
    let updatedCount = 0;
    const errors: string[] = [];

    await prisma.$transaction(async (tx) => {
      for (let i = 0; i < products.length; i++) {
        const item = products[i];
        const rowNum = i + 1;
        const sku = String(item.sku || '').trim().toUpperCase();
        const name = String(item.name || '').trim();

        if (!sku) {
          errors.push(`Row ${rowNum}: SKU is missing.`);
          continue;
        }
        if (!name) {
          errors.push(`Row ${rowNum} (${sku}): Name is missing.`);
          continue;
        }

        const barcode = item.barcode ? String(item.barcode).trim() : null;
        const category = String(item.category || 'General').trim();
        const unit = String(item.unit || 'Unit').trim();
        const costPrice = parseFloat(item.costPrice || 0) || 0;
        const unitPrice = parseFloat(item.unitPrice || 0) || 0;
        const currentStock = parseInt(item.currentStock || 0, 10) || 0;
        const freeStock = parseInt(item.freeStock || 0, 10) || 0;
        const minStockAlert = parseInt(item.minStockAlert || 10, 10) || 10;
        const freeRatioBuy = parseInt(item.freeRatioBuy || 0, 10) || 0;
        const freeRatioGet = parseInt(item.freeRatioGet || 0, 10) || 0;
        const isRawMaterial = Boolean(item.isRawMaterial);

        let parsedTiers: Array<{ minQty: number; unitPrice: number }> = [];
        if (Array.isArray(item.priceTiers)) {
          parsedTiers = item.priceTiers
            .map((t: any) => ({ minQty: parseInt(t.minQty, 10), unitPrice: parseFloat(t.unitPrice) }))
            .filter((t: any) => t.minQty > 1 && t.unitPrice > 0);
        } else if (typeof item.priceTiers === 'string' && item.priceTiers.trim()) {
          const tokens = item.priceTiers.split(/[|,;]+/).map((s: string) => s.trim()).filter(Boolean);
          for (const token of tokens) {
            const parts = token.split(/[:=\->]+/).map((s: string) => s.trim());
            if (parts.length >= 2) {
              const minQ = parseInt(parts[0], 10);
              const uP = parseFloat(parts[1]);
              if (minQ > 1 && uP > 0) {
                parsedTiers.push({ minQty: minQ, unitPrice: uP });
              }
            }
          }
        }

        // Deduplicate tiers by minQty (latest wins) to avoid unique constraint errors
        if (parsedTiers.length > 0) {
          const tierMap = new Map<number, number>();
          parsedTiers.forEach(t => tierMap.set(t.minQty, t.unitPrice));
          parsedTiers = Array.from(tierMap.entries())
            .map(([minQty, unitPrice]) => ({ minQty, unitPrice }))
            .sort((a, b) => a.minQty - b.minQty);
        }

        const existing = await tx.product.findUnique({
          where: { sku }
        });

        if (existing) {
          let newCurrentStock = existing.currentStock;
          let newFreeStock = existing.freeStock;

          if (!item.skipStockUpdate) {
            if (stockMode === 'INCREMENT') {
              newCurrentStock = existing.currentStock + currentStock;
              newFreeStock = existing.freeStock + freeStock;
            } else {
              // OVERWRITE: set to specified stock in CSV
              newCurrentStock = currentStock;
              newFreeStock = freeStock;
            }
          }

          const stockDiff = newCurrentStock - existing.currentStock;
          const freeDiff = newFreeStock - existing.freeStock;

          await tx.product.update({
            where: { id: existing.id },
            data: {
              name,
              barcode: barcode !== null ? barcode : existing.barcode,
              category: item.category ? category : existing.category,
              unit: item.unit ? unit : existing.unit,
              costPrice: costPrice > 0 ? costPrice : existing.costPrice,
              unitPrice: unitPrice > 0 ? unitPrice : existing.unitPrice,
              currentStock: newCurrentStock,
              freeStock: newFreeStock,
              minStockAlert: item.minStockAlert !== undefined ? minStockAlert : existing.minStockAlert,
              // Columns missing from the file keep their current values (promotions are not wiped)
              freeRatioBuy: item.freeRatioBuy !== undefined && item.freeRatioBuy !== '' ? freeRatioBuy : existing.freeRatioBuy,
              freeRatioGet: item.freeRatioGet !== undefined && item.freeRatioGet !== '' ? freeRatioGet : existing.freeRatioGet,
              isRawMaterial: item.isRawMaterial !== undefined && item.isRawMaterial !== '' ? isRawMaterial : existing.isRawMaterial
            }
          });

          if (parsedTiers.length > 0) {
            await tx.productPriceTier.deleteMany({ where: { productId: existing.id } });
            await tx.productPriceTier.createMany({
              data: parsedTiers.map(t => ({ productId: existing.id, minQty: t.minQty, unitPrice: t.unitPrice }))
            });
          }

          if (stockDiff !== 0) {
            await tx.stockMovement.create({
              data: {
                productId: existing.id,
                type: stockDiff > 0 ? 'INBOUND' : 'ADJUSTMENT',
                quantity: stockDiff,
                isFreeIssue: false,
                notes: `Bulk CSV Import (${stockMode}): ${stockDiff > 0 ? '+' : ''}${stockDiff} units`
              }
            });
          }

          if (freeDiff !== 0) {
            await tx.stockMovement.create({
              data: {
                productId: existing.id,
                type: freeDiff > 0 ? 'INBOUND' : 'ADJUSTMENT',
                quantity: freeDiff,
                isFreeIssue: true,
                notes: `Bulk CSV Import Free Issue (${stockMode}): ${freeDiff > 0 ? '+' : ''}${freeDiff} units`
              }
            });
          }

          updatedCount++;
        } else {
          // Create new product
          const created = await tx.product.create({
            data: {
              sku,
              barcode,
              name,
              category,
              unit,
              costPrice,
              unitPrice,
              currentStock,
              freeStock,
              minStockAlert,
              freeRatioBuy,
              freeRatioGet,
              isRawMaterial
            }
          });

          if (parsedTiers.length > 0) {
            await tx.productPriceTier.createMany({
              data: parsedTiers.map(t => ({ productId: created.id, minQty: t.minQty, unitPrice: t.unitPrice }))
            });
          }

          if (currentStock > 0) {
            await tx.stockMovement.create({
              data: {
                productId: created.id,
                type: 'INBOUND',
                quantity: currentStock,
                isFreeIssue: false,
                notes: 'Initial Bulk CSV Import Stock'
              }
            });
          }

          if (freeStock > 0) {
            await tx.stockMovement.create({
              data: {
                productId: created.id,
                type: 'INBOUND',
                quantity: freeStock,
                isFreeIssue: true,
                notes: 'Initial Bulk CSV Import Free Stock'
              }
            });
          }

          createdCount++;
        }
      }
    // A long product list takes more than the default 5 seconds on a hosted database
    }, { timeout: 5 * 60 * 1000, maxWait: 30 * 1000 });

    res.json({
      success: true,
      created: createdCount,
      updated: updatedCount,
      errors,
      message: `Successfully processed ${createdCount + updatedCount} products (${createdCount} added, ${updatedCount} updated).`
    });
  } catch (error: any) {
    console.error('Bulk product import error:', error);
    res.status(400).json({ error: error.message || 'Failed to process bulk product import.' });
  }
});

// Inbound Stock / Adjustment (Supplier Bulk Inward / Physical Count)
app.post('/api/products/:id/stock-adjust', async (req: Request, res: Response) => {
  const { id } = req.params;
  const { quantity, type, notes, referenceId, isFreeIssue } = req.body;
  const isFree = Boolean(isFreeIssue);

  try {
    const parsedQty = parseInt(quantity, 10);
    if (isNaN(parsedQty) || parsedQty === 0) {
      return res.status(400).json({ error: 'Valid non-zero quantity is required.' });
    }

    const updatedProduct = await prisma.$transaction(async (tx) => {
      const product = await tx.product.update({
        where: { id },
        data: isFree
          ? { freeStock: { increment: parsedQty } }
          : { currentStock: { increment: parsedQty } }
      });

      if (isFree && product.freeStock < 0) {
        throw new Error('Adjustment would result in negative free issue inventory.');
      } else if (!isFree && product.currentStock < 0) {
        throw new Error('Adjustment would result in negative warehouse inventory.');
      }

      await tx.stockMovement.create({
        data: {
          productId: id,
          type: type || 'INBOUND',
          quantity: parsedQty,
          isFreeIssue: isFree,
          referenceId: referenceId?.trim() || null,
          notes: notes?.trim() || (isFree ? 'Free issue stock adjustment (Cost: Rs. 0.00)' : null)
        }
      });

      return product;
    });

    res.json(updatedProduct);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Delete product
app.delete('/api/products/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const existing = await prisma.product.findUnique({ where: { id } });
    if (!existing) {
      return res.json({ message: 'Product already removed or does not exist.' });
    }

    const orderItemsCount = await prisma.orderItem.count({ where: { productId: id } });
    if (orderItemsCount > 0) {
      return res.status(400).json({ error: 'Cannot delete product with existing order history.' });
    }

    await prisma.product.delete({ where: { id } });
    res.json({ message: 'Product deleted successfully.' });
  } catch (error: any) {
    if (error.code === 'P2025') {
      return res.json({ message: 'Product already removed or does not exist.' });
    }
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 1.5. SUPPLIERS & PROCUREMENT (WAREHOUSE INBOUND STOCK)
// ========================================================

// List all suppliers
app.get('/api/suppliers', async (req: Request, res: Response) => {
  try {
    const { search } = req.query;
    const where: any = {};
    if (search && typeof search === 'string') {
      where.OR = [
        { name: { contains: search } },
        { code: { contains: search } },
        { contactPerson: { contains: search } },
        { phone: { contains: search } }
      ];
    }

    const suppliers = await prisma.supplier.findMany({
      where,
      include: {
        _count: {
          select: { products: true, purchaseOrders: true }
        }
      },
      orderBy: { name: 'asc' }
    });
    res.json(suppliers);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get single supplier with products & past purchase orders
app.get('/api/suppliers/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const supplier = await prisma.supplier.findUniqueOrThrow({
      where: { id },
      include: {
        products: true,
        purchaseOrders: {
          include: {
            items: { include: { product: true } }
          },
          orderBy: { date: 'desc' },
          take: 25
        }
      }
    });
    res.json(supplier);
  } catch (error: any) {
    res.status(404).json({ error: 'Supplier not found.' });
  }
});

// Create supplier
app.post('/api/suppliers', async (req: Request, res: Response) => {
  try {
    const { code, name, contactPerson, phone, email, address, city, paymentTerms } = req.body;
    if (!name || !phone) {
      return res.status(400).json({ error: 'Supplier name and contact phone are required.' });
    }

    let supplierCode = code?.trim()?.toUpperCase();
    if (!supplierCode) {
      supplierCode = await nextSequenceNumber(prisma, 'supplier', 'code', 'SUP-', 3);
    }

    const supplier = await prisma.supplier.create({
      data: {
        code: supplierCode,
        name: name.trim(),
        contactPerson: contactPerson?.trim() || null,
        phone: phone.trim(),
        email: email?.trim() || null,
        address: address?.trim() || null,
        city: city?.trim() || 'Colombo',
        paymentTerms: paymentTerms?.trim() || 'NET 30',
        outstandingBalance: 0.0
      }
    });

    res.json(supplier);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Update supplier
app.put('/api/suppliers/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { name, contactPerson, phone, email, address, city, paymentTerms } = req.body;

    const updated = await prisma.supplier.update({
      where: { id },
      data: {
        name: name?.trim(),
        contactPerson: contactPerson?.trim() || null,
        phone: phone?.trim(),
        email: email?.trim() || null,
        address: address?.trim() || null,
        city: city?.trim(),
        paymentTerms: paymentTerms?.trim()
      }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Record supplier payment (settles outstanding balance owed). Paid against unpaid GRNs, oldest first.
app.post('/api/suppliers/:id/payments', oneAtATime(req => `supplier:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { amount, paymentMethod, notes } = req.body;
    const payAmount = round2(parseFloat(amount));

    if (isNaN(payAmount) || payAmount <= 0) {
      return res.status(400).json({ error: 'Valid positive payment amount required.' });
    }

    const supplier = await prisma.supplier.findUniqueOrThrow({ where: { id } });
    // The same payment sent twice (double click, slow network) is recorded once
    const repeat = await prisma.supplierPayment.findFirst({
      where: { supplierId: id, amount: payAmount, createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) } },
      orderBy: { createdAt: 'desc' }
    });
    if (repeat) {
      return res.status(400).json({ error: `This looks like a repeat of payment ${repeat.paymentNumber} (Rs. ${payAmount.toFixed(2)}), saved a moment ago. Nothing was added. If it really is a second payment, wait 2 minutes and try again.` });
    }
    const owed = round2(supplier.outstandingBalance || 0);
    if (payAmount > owed + 0.009) {
      return res.status(400).json({ error: `That is more than you owe ${supplier.name} (Rs. ${owed.toFixed(2)}).` });
    }
    const paidBy = req.authUser?.id
      ? (await prisma.user.findUnique({ where: { id: req.authUser.id } }))?.fullName || null
      : null;

    const result = await prisma.$transaction(async (tx) => {
      let remaining = payAmount;
      const allocations: { purchaseOrderId: string; orderNumber: string; amount: number }[] = [];
      const openGrns = await tx.purchaseOrder.findMany({
        where: { supplierId: id, paymentStatus: { in: ['UNPAID', 'PARTIAL'] }, status: { not: 'CANCELLED' } },
        orderBy: { date: 'asc' }
      });
      for (const po of openGrns) {
        if (remaining <= 0) break;
        const due = round2(po.totalAmount - (po.paidAmount || 0));
        if (due <= 0) continue;
        const apply = round2(Math.min(due, remaining));
        remaining = round2(remaining - apply);
        const newPaid = round2((po.paidAmount || 0) + apply);
        await tx.purchaseOrder.update({
          where: { id: po.id },
          data: { paidAmount: newPaid, paymentStatus: billPaymentState(po.totalAmount, newPaid).status }
        });
        allocations.push({ purchaseOrderId: po.id, orderNumber: po.orderNumber, amount: apply });
      }

      const payment = await tx.supplierPayment.create({
        data: {
          paymentNumber: await nextSequenceNumber(tx, 'supplierPayment', 'paymentNumber', `SPAY-${businessDateStr()}-`, 4),
          supplierId: id,
          amount: payAmount,
          paymentMethod: paymentMethod || 'BANK_TRANSFER',
          notes: notes?.trim() || null,
          allocations: JSON.stringify(allocations),
          paidBy
        }
      });
      const updated = await tx.supplier.update({
        where: { id },
        data: { outstandingBalance: round2(owed - payAmount) }
      });
      return { payment, supplier: updated };
    });

    res.json({
      message: `Payment of ${payAmount} recorded for ${supplier.name} (${result.payment.paymentNumber}).`,
      supplier: result.supplier,
      payment: result.payment
    });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Payments made to a supplier, newest first
app.get('/api/suppliers/:id/payments', async (req: Request, res: Response) => {
  try {
    const payments = await prisma.supplierPayment.findMany({
      where: { supplierId: req.params.id },
      orderBy: { createdAt: 'desc' }
    });
    res.json(payments);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Undo a supplier payment: the GRNs and the amount owed go back to how they were
app.delete('/api/supplier-payments/:id', async (req: Request, res: Response) => {
  try {
    const payment = await prisma.supplierPayment.findUnique({ where: { id: req.params.id } });
    if (!payment) return res.status(404).json({ error: 'Payment not found.' });
    await withKeyLock(`supplier:${payment.supplierId}`, () => prisma.$transaction(async (tx) => {
      let allocations: { purchaseOrderId: string; amount: number }[] = [];
      try { allocations = JSON.parse(payment.allocations || '[]'); } catch { allocations = []; }
      for (const a of allocations) {
        const po = await tx.purchaseOrder.findUnique({ where: { id: a.purchaseOrderId } });
        if (!po) continue;
        const newPaid = round2(Math.max(0, (po.paidAmount || 0) - a.amount));
        await tx.purchaseOrder.update({
          where: { id: po.id },
          data: { paidAmount: newPaid, paymentStatus: billPaymentState(po.totalAmount, newPaid).status }
        });
      }
      await tx.supplier.update({
        where: { id: payment.supplierId },
        data: { outstandingBalance: { increment: payment.amount } }
      });
      await tx.supplierPayment.delete({ where: { id: payment.id } });
    }));
    res.json({ message: `Payment ${payment.paymentNumber} undone. Rs. ${payment.amount.toFixed(2)} is owed to the supplier again.` });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Delete supplier
app.delete('/api/suppliers/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const existing = await prisma.supplier.findUnique({ where: { id } });
    if (!existing) {
      return res.json({ message: 'Supplier already removed or does not exist.' });
    }

    const poCount = await prisma.purchaseOrder.count({ where: { supplierId: id } });
    if (poCount > 0) {
      return res.status(400).json({ error: 'Cannot delete supplier with linked purchase orders.' });
    }

    // Unlink any products referencing this supplier before deletion
    await prisma.product.updateMany({
      where: { supplierId: id },
      data: { supplierId: null }
    });

    await prisma.supplier.delete({ where: { id } });
    res.json({ message: 'Supplier deleted successfully.' });
  } catch (error: any) {
    if (error.code === 'P2025') {
      return res.json({ message: 'Supplier already removed or does not exist.' });
    }
    res.status(400).json({ error: error.message });
  }
});

// List Inbound Goods Receipts / Purchase Orders
app.get('/api/purchase-orders', async (req: Request, res: Response) => {
  try {
    const { supplierId, from, to } = req.query;
    const where: any = {};

    if (supplierId && typeof supplierId === 'string' && supplierId !== 'ALL') {
      where.supplierId = supplierId;
    }
    if (from || to) {
      where.date = {
        gte: from ? new Date(from as string) : undefined,
        lte: to ? new Date(to as string) : undefined
      };
    }

    const orders = await prisma.purchaseOrder.findMany({
      where,
      include: {
        supplier: true,
        items: {
          include: { product: true }
        }
      },
      orderBy: { date: 'desc' }
    });

    res.json(orders);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Create Inbound Goods Received Note (GRN) - DIRECTLY WIRED WITH WAREHOUSE STOCK
app.post('/api/purchase-orders', oneAtATime(req => `supplier:${req.body?.supplierId}`), async (req: Request, res: Response) => {
  try {
    const {
      supplierId,
      supplierInvoiceNumber,
      date,
      paymentStatus,
      paymentMethod,
      paidAmount,
      notes,
      items
    } = req.body;

    if (!supplierId || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'Supplier and at least one received item are required.' });
    }

    const result = await prisma.$transaction(async (tx) => {
      const supplier = await tx.supplier.findUniqueOrThrow({ where: { id: supplierId } });

      let subtotal = 0;
      const validItems = [];

      for (const item of items) {
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;
        const cost = parseFloat(item.costPrice);

        if (qty <= 0 && freeQty <= 0) continue;
        if (isNaN(cost) || cost < 0) continue;

        // Line total strictly charges for purchased units. Free issue units have Cost = Rs. 0.00
        const lineTotal = qty * cost;
        subtotal += lineTotal;

        validItems.push({
          productId: item.productId,
          quantity: qty,
          freeQuantity: freeQty,
          costPrice: cost,
          lineTotal
        });
      }

      if (validItems.length === 0) {
        throw new Error('Please specify valid product quantities and unit costs.');
      }

      // The same supplier invoice must not be received twice (that would double the stock and the debt)
      const invoiceNo = (supplierInvoiceNumber || '').trim();
      if (invoiceNo) {
        const sameInvoice = (await tx.purchaseOrder.findMany({
          where: { supplierId, supplierInvoiceNumber: { not: null }, status: { not: 'CANCELLED' } },
          select: { orderNumber: true, supplierInvoiceNumber: true }
        })).find(po => (po.supplierInvoiceNumber || '').trim().toLowerCase() === invoiceNo.toLowerCase());
        if (sameInvoice) {
          throw new Error(`Supplier invoice ${invoiceNo} from ${supplier.name} is already entered as ${sameInvoice.orderNumber}. Nothing was added.`);
        }
      } else {
        // No invoice number: refuse an identical GRN for the same supplier within 2 minutes (double tap)
        const signature = validItems.map(i => `${i.productId}:${i.quantity}:${i.freeQuantity}:${i.costPrice}`).sort().join('|');
        const recent = await tx.purchaseOrder.findMany({
          where: { supplierId, supplierInvoiceNumber: null, createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) } },
          include: { items: true }
        });
        const twin = recent.find(po => po.items.map(i => `${i.productId}:${i.quantity}:${i.freeQuantity}:${i.costPrice}`).sort().join('|') === signature);
        if (twin) {
          throw new Error(`This looks like a repeat of ${twin.orderNumber}, saved a moment ago. Nothing was added. Add the supplier invoice number if it really is a second delivery.`);
        }
      }

      const totalAmount = round2(subtotal);
      const requestedPaid = paidAmount !== undefined && paidAmount !== null && paidAmount !== ''
        ? parseFloat(paidAmount)
        : (paymentStatus === 'PAID' ? totalAmount : 0);
      const actualPaid = round2(Math.min(totalAmount, Math.max(0, Number(requestedPaid) || 0)));
      // The status always matches the money: never "PAID" with nothing paid
      const actualPaymentStatus = billPaymentState(totalAmount, actualPaid).status;

      // Auto-generate PO / GRN number
      const dateStr = businessDateStr();
      const orderNumber = await nextSequenceNumber(tx, 'purchaseOrder', 'orderNumber', `GRN-${dateStr}-`, 4);

      // 1. Create Purchase Order / GRN
      const createdPO = await tx.purchaseOrder.create({
        data: {
          orderNumber,
          supplierInvoiceNumber: supplierInvoiceNumber?.trim() || null,
          supplierId,
          status: 'RECEIVED',
          paymentStatus: actualPaymentStatus,
          paymentMethod: paymentMethod || 'BANK_TRANSFER',
          date: date ? new Date(date) : new Date(),
          subtotal,
          taxAmount: 0.0,
          totalAmount,
          paidAmount: actualPaid,
          notes: notes?.trim() || null,
          receivedAt: new Date(),
          items: {
            create: validItems
          }
        },
        include: {
          supplier: true,
          items: { include: { product: true } }
        }
      });

      // 2. WIRE WITH WAREHOUSE STOCK FOR EACH ITEM:
      for (const item of validItems) {
        // Increment warehouse central paid stock & free issue stock, update cost price
        await tx.product.update({
          where: { id: item.productId },
          data: {
            currentStock: { increment: item.quantity },
            freeStock: { increment: item.freeQuantity },
            // Only bought units set the cost. A free-only line (or a cost of 0) must not make
            // the product look free, or every later sale would show its full price as profit.
            costPrice: item.quantity > 0 && item.costPrice > 0 ? item.costPrice : undefined,
            supplierId: supplier.id
          }
        });

        // Record Inbound Regular Stock Movement
        if (item.quantity > 0) {
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'INBOUND',
              quantity: item.quantity,
              isFreeIssue: false,
              referenceId: createdPO.orderNumber,
              notes: `Inbound GRN from ${supplier.name}${supplierInvoiceNumber ? ` (Inv #${supplierInvoiceNumber})` : ''}`
            }
          });
        }

        // Record Inbound Free Issue Movement (Cost: Rs. 0.00)
        if (item.freeQuantity > 0) {
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'INBOUND',
              quantity: item.freeQuantity,
              isFreeIssue: true,
              referenceId: createdPO.orderNumber,
              notes: `Supplier promotional free issue from ${supplier.name} (Cost: Rs. 0.00)`
            }
          });
        }
      }

      // 3. If unpaid balance, update supplier outstanding payable balance
      const unpaidBalance = totalAmount - actualPaid;
      if (unpaidBalance > 0) {
        await tx.supplier.update({
          where: { id: supplier.id },
          data: {
            outstandingBalance: { increment: unpaidBalance }
          }
        });
      }

      return createdPO;
    });

    res.json(result);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 2. ROUTES & FLEET (3 LORRIES ON 3 ROUTES)
// ========================================================

// List routes
app.get('/api/routes', async (_req: Request, res: Response) => {
  try {
    const routes = await prisma.route.findMany({
      include: {
        lorries: true,
        _count: { select: { customers: true, orders: true } }
      },
      orderBy: { code: 'asc' }
    });
    res.json(routes);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Create/Update Route
app.post('/api/routes', async (req: Request, res: Response) => {
  try {
    const { code, name, description } = req.body;
    if (!code || !name) {
      return res.status(400).json({ error: 'Route code and name are required.' });
    }

    const route = await prisma.route.upsert({
      where: { code: code.trim().toUpperCase() },
      update: { name: name.trim(), description: description?.trim() },
      create: {
        code: code.trim().toUpperCase(),
        name: name.trim(),
        description: description?.trim()
      }
    });
    res.json(route);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// HAVERSINE DISTANCE HELPER (Kilometers)
// ========================================================
function calculateDistanceKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371; // Earth's mean radius in km
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLon = ((lon2 - lon1) * Math.PI) / 180;
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos((lat1 * Math.PI) / 180) *
      Math.cos((lat2 * Math.PI) / 180) *
      Math.sin(dLon / 2) *
      Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

// --------------------------------------------------------
// 2.1 AI / HEURISTIC ROUTE OPTIMIZER & SEQUENCER (TSP)
// --------------------------------------------------------
app.get('/api/routes/:id/optimized', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { lorryId, currentLatitude, currentLongitude } = req.query;

    const route = await prisma.route.findUnique({
      where: { id },
      include: {
        customers: true,
        lorries: true
      }
    });

    if (!route) {
      return res.status(404).json({ error: 'Route not found.' });
    }

    // Default depot Himbutana, Angoda M&S Enterprises
    const DEPOT_COORDS = { lat: 6.9271, lng: 79.9298, name: 'M&S Enterprises Angoda Depot' };

    let startLat = DEPOT_COORDS.lat;
    let startLng = DEPOT_COORDS.lng;

    if (currentLatitude && currentLongitude) {
      const pLat = parseFloat(currentLatitude as string);
      const pLng = parseFloat(currentLongitude as string);
      if (!isNaN(pLat) && !isNaN(pLng)) {
        startLat = pLat;
        startLng = pLng;
      }
    } else if (lorryId) {
      const lorry = await prisma.lorry.findUnique({ where: { id: lorryId as string } });
      if (lorry && lorry.currentLatitude != null && lorry.currentLongitude != null) {
        startLat = lorry.currentLatitude;
        startLng = lorry.currentLongitude;
      }
    }

    const todayStart = lkDayStart();

    const customerIds = route.customers.map(c => c.id);

    const [todayVisits, todayOrders, allCustomerOrders] = await Promise.all([
      prisma.customerVisit.findMany({
        where: {
          customerId: { in: customerIds },
          date: { gte: todayStart }
        }
      }),
      prisma.order.findMany({
        where: {
          customerId: { in: customerIds },
          createdAt: { gte: todayStart },
          status: { not: 'CANCELLED' }
        }
      }),
      prisma.order.findMany({
        where: {
          customerId: { in: customerIds },
          status: { not: 'CANCELLED' }
        },
        select: {
          id: true,
          customerId: true,
          status: true,
          paymentStatus: true,
          paymentMethod: true,
          netTotal: true,
          paidAmount: true,
          balanceAmount: true,
          createdAt: true,
          allocations: { select: { createdAt: true } }
        }
      })
    ]);

    const ordersByCust = new Map<string, any[]>();
    for (const ord of allCustomerOrders) {
      let list = ordersByCust.get(ord.customerId);
      if (!list) {
        list = [];
        ordersByCust.set(ord.customerId, list);
      }
      list.push(ord);
    }

    const currentSettings = getSettings();
    const enrichedRouteCustomers = route.customers.map(c => ({
      ...c,
      creditRisk: computeCustomerCreditRisk(c, ordersByCust.get(c.id) || [], currentSettings)
    }));

    const visitedMap = new Map<string, any>();
    todayVisits.forEach(v => visitedMap.set(v.customerId, v));

    const orderMap = new Map<string, number>();
    todayOrders.forEach(o => {
      orderMap.set(o.customerId, (orderMap.get(o.customerId) || 0) + o.netTotal);
    });

    // Separate mapped and unmapped customers
    const validCustomers = enrichedRouteCustomers.filter(c => c.latitude != null && c.longitude != null);
    const unmappedCustomers = enrichedRouteCustomers.filter(c => c.latitude == null || c.longitude == null);

    // Calculate baseline unoptimized distance (original order in database)
    let unoptimizedDistanceKm = 0;
    if (validCustomers.length > 0) {
      let prevLat = startLat;
      let prevLng = startLng;
      for (const c of validCustomers) {
        unoptimizedDistanceKm += calculateDistanceKm(prevLat, prevLng, c.latitude!, c.longitude!);
        prevLat = c.latitude!;
        prevLng = c.longitude!;
      }
    }

    // TSP Optimization: Nearest Neighbor + 2-Opt refinement
    let orderedCustomers: typeof validCustomers = [];
    if (validCustomers.length <= 2) {
      orderedCustomers = [...validCustomers];
    } else {
      // 1. Nearest Neighbor heuristic
      const remaining = [...validCustomers];
      let curLat = startLat;
      let curLng = startLng;

      while (remaining.length > 0) {
        let nearestIdx = 0;
        let nearestDist = Infinity;
        for (let i = 0; i < remaining.length; i++) {
          const d = calculateDistanceKm(curLat, curLng, remaining[i].latitude!, remaining[i].longitude!);
          if (d < nearestDist) {
            nearestDist = d;
            nearestIdx = i;
          }
        }
        const [nextStop] = remaining.splice(nearestIdx, 1);
        orderedCustomers.push(nextStop);
        curLat = nextStop.latitude!;
        curLng = nextStop.longitude!;
      }

      // 2. 2-Opt local search improvement
      let improved = true;
      let iterations = 0;
      const maxIter = 50;

      while (improved && iterations < maxIter) {
        improved = false;
        iterations++;
        for (let i = 0; i < orderedCustomers.length - 1; i++) {
          for (let k = i + 1; k < orderedCustomers.length; k++) {
            const p1 = i === 0 ? { lat: startLat, lng: startLng } : { lat: orderedCustomers[i - 1].latitude!, lng: orderedCustomers[i - 1].longitude! };
            const p2 = { lat: orderedCustomers[i].latitude!, lng: orderedCustomers[i].longitude! };
            const p3 = { lat: orderedCustomers[k].latitude!, lng: orderedCustomers[k].longitude! };
            const p4 = k + 1 < orderedCustomers.length ? { lat: orderedCustomers[k + 1].latitude!, lng: orderedCustomers[k + 1].longitude! } : null;

            const currentD = calculateDistanceKm(p1.lat, p1.lng, p2.lat, p2.lng) + (p4 ? calculateDistanceKm(p3.lat, p3.lng, p4.lat, p4.lng) : 0);
            const newD = calculateDistanceKm(p1.lat, p1.lng, p3.lat, p3.lng) + (p4 ? calculateDistanceKm(p2.lat, p2.lng, p4.lat, p4.lng) : 0);

            if (newD < currentD - 0.01) {
              // 2-opt swap
              const reversed = orderedCustomers.slice(i, k + 1).reverse();
              orderedCustomers.splice(i, reversed.length, ...reversed);
              improved = true;
              break;
            }
          }
          if (improved) break;
        }
      }
    }

    // Append unmapped customers at the end
    const allStops = [...orderedCustomers, ...unmappedCustomers];

    let runningDistKm = 0;
    let prevStopLat = startLat;
    let prevStopLng = startLng;
    let foundNext = false;

    const stops = allStops.map((cust, idx) => {
      const hasCoords = cust.latitude != null && cust.longitude != null;
      const legDist = hasCoords ? calculateDistanceKm(prevStopLat, prevStopLng, cust.latitude!, cust.longitude!) : 0;
      if (hasCoords) {
        runningDistKm += legDist;
        prevStopLat = cust.latitude!;
        prevStopLng = cust.longitude!;
      }

      const distFromCurrent = hasCoords ? calculateDistanceKm(startLat, startLng, cust.latitude!, cust.longitude!) : 999;
      const isWithinGeofence = distFromCurrent <= 0.075; // 75 meters

      const visit = visitedMap.get(cust.id) || null;
      const orderTotal = orderMap.get(cust.id) || 0;
      const isVisited = !!visit || orderTotal > 0;

      let status: 'VISITED' | 'NEXT' | 'PENDING' = 'PENDING';
      if (isVisited) {
        status = 'VISITED';
      } else if (!foundNext) {
        status = 'NEXT';
        foundNext = true;
      }

      // Est drive time: 30 km/h average + 10 mins service time
      const estDriveTimeMins = Math.round((legDist / 30) * 60);

      return {
        sequence: idx + 1,
        customer: cust,
        distanceFromPrevKm: parseFloat(legDist.toFixed(2)),
        estimatedDriveTimeMinutes: estDriveTimeMins,
        status,
        isWithinGeofence,
        distanceFromCurrentKm: parseFloat(distFromCurrent.toFixed(2)),
        todayVisit: visit,
        todayOrderTotal: orderTotal
      };
    });

    const optimizedDist = parseFloat(runningDistKm.toFixed(2));
    const unoptDist = parseFloat(unoptimizedDistanceKm.toFixed(2));
    const savedDist = Math.max(0, parseFloat((unoptDist - optimizedDist).toFixed(2)));
    const savedPct = unoptDist > 0 ? Math.round((savedDist / unoptDist) * 100) : 0;

    const nextStop = stops.find(s => s.status === 'NEXT') || null;
    const visitedCount = stops.filter(s => s.status === 'VISITED').length;

    return res.json({
      routeId: route.id,
      routeCode: route.code,
      routeName: route.name,
      totalDistanceKm: optimizedDist,
      totalEstimatedTimeMinutes: Math.round((optimizedDist / 30) * 60) + stops.length * 10,
      unoptimizedDistanceKm: unoptDist,
      savedDistanceKm: savedDist,
      savedPercentage: savedPct,
      stops,
      nextStop,
      visitedCount,
      totalCount: stops.length
    });
  } catch (error: any) {
    console.error('[API Route Optimize] Error:', error);
    return res.status(500).json({ error: error.message });
  }
});

// --------------------------------------------------------
// 2.2 GEOFENCE CHECK-IN (ANTI-FRAUD VISIT VERIFICATION)
// --------------------------------------------------------
app.post('/api/routes/geofence-checkin', async (req: Request, res: Response) => {
  try {
    const { customerId, lorryId, currentLatitude, currentLongitude, userId, notes, forceManual } = req.body;
    if (!customerId) {
      return res.status(400).json({ error: 'Customer ID is required.' });
    }

    const customer = await prisma.customer.findUnique({
      where: { id: customerId }
    });
    if (!customer) {
      return res.status(404).json({ error: 'Customer not found.' });
    }

    const now = new Date();
    const todayStart = lkDayStart();

    let distanceMeters: number | null = null;
    let isWithinGeofence = false;

    if (currentLatitude != null && currentLongitude != null && customer.latitude != null && customer.longitude != null) {
      const distKm = calculateDistanceKm(
        parseFloat(currentLatitude),
        parseFloat(currentLongitude),
        customer.latitude,
        customer.longitude
      );
      distanceMeters = Math.round(distKm * 1000);
      isWithinGeofence = distanceMeters <= 75;
    }

    const status = isWithinGeofence ? 'VERIFIED' : forceManual ? 'MANUAL' : 'OUT_OF_RANGE';

    if (!isWithinGeofence && !forceManual) {
      return res.status(400).json({
        success: false,
        verified: false,
        distanceMeters,
        message: `Lorry is ${distanceMeters ?? 'unknown'}m away from ${customer.name}. You must be within 75m to auto-verify, or confirm manual visit.`
      });
    }

    let visit = await prisma.customerVisit.findFirst({
      where: {
        customerId,
        lorryId: lorryId || undefined,
        date: { gte: todayStart }
      }
    });

    if (!visit) {
      visit = await prisma.customerVisit.create({
        data: {
          customerId,
          lorryId: lorryId || '',
          userId: userId || null,
          date: now,
          checkInTime: now,
          distanceMeters,
          status: status === 'OUT_OF_RANGE' ? 'MANUAL' : status,
          notes: notes || (isWithinGeofence ? `Geofence verified (${distanceMeters}m)` : `Manual visit logged (${distanceMeters}m away)`)
        }
      });
    } else {
      const durationMins = Math.max(1, Math.round((now.getTime() - new Date(visit.checkInTime).getTime()) / 60000));
      visit = await prisma.customerVisit.update({
        where: { id: visit.id },
        data: {
          checkOutTime: now,
          durationMinutes: durationMins,
          distanceMeters: distanceMeters ?? visit.distanceMeters,
          status: isWithinGeofence ? 'VERIFIED' : visit.status,
          notes: notes || visit.notes
        }
      });
    }

    return res.json({
      success: true,
      verified: isWithinGeofence,
      distanceMeters,
      visit
    });
  } catch (error: any) {
    console.error('[API Checkin] Error:', error);
    return res.status(500).json({ error: error.message });
  }
});

// --------------------------------------------------------
// 2.3 LORRY ROUTE STATUS & SKIPPED SHOPS AUDIT
// --------------------------------------------------------
app.get('/api/lorries/:id/route-status', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const lorry = await prisma.lorry.findUnique({
      where: { id },
      include: { route: true }
    });

    if (!lorry) {
      return res.status(404).json({ error: 'Lorry not found.' });
    }

    if (!lorry.routeId) {
      return res.json({
        lorryId: id,
        vehicleNumber: lorry.vehicleNumber,
        driverName: lorry.driverName,
        route: null,
        totalCustomers: 0,
        visitedCount: 0,
        unvisitedCount: 0,
        isComplete: true,
        visitedCustomers: [],
        unvisitedCustomers: []
      });
    }

    const todayStart = lkDayStart();

    const customers = await prisma.customer.findMany({
      where: { routeId: lorry.routeId },
      orderBy: { name: 'asc' }
    });

    const visits = await prisma.customerVisit.findMany({
      where: {
        lorryId: id,
        date: { gte: todayStart }
      }
    });

    const orders = await prisma.order.findMany({
      where: {
        lorryId: id,
        createdAt: { gte: todayStart },
        status: { not: 'CANCELLED' }
      }
    });

    const visitedCustomerIds = new Set([
      ...visits.map(v => v.customerId),
      ...orders.map(o => o.customerId)
    ]);

    const visitedList: any[] = [];
    const unvisitedList: any[] = [];

    customers.forEach(cust => {
      const isVisited = visitedCustomerIds.has(cust.id);
      const custVisit = visits.find(v => v.customerId === cust.id);
      const custOrder = orders.find(o => o.customerId === cust.id);

      const item = {
        id: cust.id,
        name: cust.name,
        companyName: cust.companyName,
        phone: cust.phone,
        deliveryAddress: cust.deliveryAddress,
        city: cust.city,
        latitude: cust.latitude,
        longitude: cust.longitude,
        outstandingBalance: cust.outstandingBalance,
        isVisited,
        visitTime: custVisit?.checkInTime ? custVisit.checkInTime.toISOString() : null,
        durationMinutes: custVisit?.durationMinutes ?? null,
        visitStatus: custVisit?.status || (custOrder ? 'VERIFIED' : 'PENDING'),
        orderPlaced: !!custOrder,
        orderTotal: custOrder?.netTotal || 0
      };

      if (isVisited) {
        visitedList.push(item);
      } else {
        unvisitedList.push(item);
      }
    });

    return res.json({
      lorryId: id,
      vehicleNumber: lorry.vehicleNumber,
      driverName: lorry.driverName,
      route: lorry.route,
      totalCustomers: customers.length,
      visitedCount: visitedList.length,
      unvisitedCount: unvisitedList.length,
      isComplete: unvisitedList.length === 0,
      visitedCustomers: visitedList,
      unvisitedCustomers: unvisitedList
    });
  } catch (error: any) {
    console.error('[API Route Status] Error:', error);
    return res.status(500).json({ error: error.message });
  }
});

// List 3 Lorries with real-time floating stock & active morning loading
app.get('/api/lorries', async (_req: Request, res: Response) => {
  try {
    const lorries = await prisma.lorry.findMany({
      include: {
        route: true,
        lorryStocks: {
          include: { product: true }
        },
        loadings: {
          orderBy: { date: 'desc' },
          take: 1,
          include: {
            items: { include: { product: true } }
          }
        }
      },
      orderBy: { vehicleNumber: 'asc' }
    });
    res.json(lorries);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get single lorry details
app.get('/api/lorries/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const lorry = await prisma.lorry.findUniqueOrThrow({
      where: { id },
      include: {
        route: true,
        lorryStocks: {
          include: { product: true }
        },
        loadings: {
          orderBy: { date: 'desc' },
          take: 5,
          include: {
            items: { include: { product: true } }
          }
        }
      }
    });
    res.json(lorry);
  } catch (error: any) {
    res.status(404).json({ error: 'Lorry not found' });
  }
});

// Create a new Lorry
app.post('/api/lorries', async (req: Request, res: Response) => {
  try {
    const { vehicleNumber, driverName, driverPhone, routeId, status } = req.body;
    if (!vehicleNumber || !driverName) {
      return res.status(400).json({ error: 'Vehicle number and Driver name are required.' });
    }

    const lorry = await prisma.lorry.create({
      data: {
        vehicleNumber: vehicleNumber.trim().toUpperCase(),
        driverName: driverName.trim(),
        driverPhone: driverPhone?.trim() || null,
        routeId: routeId || null,
        status: status || 'ACTIVE'
      },
      include: { route: true }
    });

    await syncFleetAndRepsToEmployees();

    res.json(lorry);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Update Lorry details (driver name, vehicle plate number, route, phone, status)
app.put('/api/lorries/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { vehicleNumber, driverName, driverPhone, routeId, status } = req.body;

    const data: any = {};
    if (vehicleNumber !== undefined && vehicleNumber.trim() !== '') {
      data.vehicleNumber = vehicleNumber.trim().toUpperCase();
    }
    if (driverName !== undefined && driverName.trim() !== '') {
      data.driverName = driverName.trim();
    }
    if (driverPhone !== undefined) {
      data.driverPhone = driverPhone ? String(driverPhone).trim() : null;
    }
    if (routeId !== undefined) {
      data.routeId = routeId || null;
    }
    if (status !== undefined) {
      data.status = status;
    }

    const updated = await prisma.lorry.update({
      where: { id },
      data,
      include: {
        route: true,
        lorryStocks: { include: { product: true } }
      }
    });

    await syncFleetAndRepsToEmployees();

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 2.1 REAL-TIME DRIVER GPS LOCATION TRACKING & FLEET MAP
// ========================================================

// Trail points: skip near-identical points from a parked lorry, and delete old ones.
const TRAIL_MIN_MOVE_METERS = 20;
const TRAIL_HEARTBEAT_MS = 5 * 60 * 1000;
const TRAIL_KEEP_DAYS = Math.max(7, Number(process.env.GPS_HISTORY_DAYS) || 90);
const lastTrailPoint = new Map<string, { lat: number; lng: number; at: number }>();

async function pruneOldTrailPoints() {
  try {
    const cutoff = new Date(Date.now() - TRAIL_KEEP_DAYS * 24 * 60 * 60 * 1000);
    const { count } = await prisma.lorryLocationHistory.deleteMany({ where: { recordedAt: { lt: cutoff } } });
    if (count > 0) console.log(`[GPS] Deleted ${count} trail points older than ${TRAIL_KEEP_DAYS} days.`);
  } catch (err) {
    console.warn('[GPS] Could not delete old trail points:', err);
  }
}
setInterval(pruneOldTrailPoints, 24 * 60 * 60 * 1000);

// Real-time GPS location update from driver/rep handheld mobile device
app.post('/api/lorries/:id/location', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { latitude, longitude, speed, heading, battery, userId } = req.body;

    // Guard: Verify that the user broadcasting GPS is a registered Sales Rep (role === 'REP')
    // Office Administrators or desktop users must NEVER broadcast their office location as a lorry position!
    if (userId) {
      const pingUser = await prisma.user.findUnique({
        where: { id: userId },
        select: { role: true, fullName: true }
      });
      if (pingUser && pingUser.role === 'ADMIN') {
        console.warn(`[API Location] Ignored GPS ping from Admin account "${pingUser.fullName}". Admin office locations cannot overwrite lorry coordinates.`);
        return res.status(200).json({
          ignored: true,
          message: 'Office Administrator locations cannot broadcast lorry positions.'
        });
      }
    }

    const lat = parseFloat(latitude);
    const lng = parseFloat(longitude);

    if (isNaN(lat) || isNaN(lng)) {
      return res.status(400).json({ error: 'Valid numerical latitude and longitude are required.' });
    }

    const now = new Date();

    // 1. Update Lorry's real-time live position
    const updatedLorry = await prisma.lorry.update({
      where: { id },
      data: {
        currentLatitude: lat,
        currentLongitude: lng,
        speed: speed !== undefined && speed !== null && !isNaN(parseFloat(speed)) ? parseFloat(speed) : null,
        heading: heading !== undefined && heading !== null && !isNaN(parseFloat(heading)) ? parseFloat(heading) : null,
        lastLocationUpdate: now
      },
      include: { route: true }
    });

    // 2. Append breadcrumb to historical location log. A parked lorry sends the
    // same spot over and over, so only keep a point when it has moved, or as a
    // heartbeat every few minutes. That keeps the table (and the bill) small.
    const lastSaved = lastTrailPoint.get(id);
    const movedMeters = lastSaved ? calculateDistanceKm(lat, lng, lastSaved.lat, lastSaved.lng) * 1000 : Infinity;
    const sinceLastMs = lastSaved ? now.getTime() - lastSaved.at : Infinity;
    if (movedMeters >= TRAIL_MIN_MOVE_METERS || sinceLastMs >= TRAIL_HEARTBEAT_MS) {
      await prisma.lorryLocationHistory.create({
        data: {
          lorryId: id,
          userId: userId || null,
          latitude: lat,
          longitude: lng,
          speed: speed !== undefined && speed !== null && !isNaN(parseFloat(speed)) ? parseFloat(speed) : null,
          heading: heading !== undefined && heading !== null && !isNaN(parseFloat(heading)) ? parseFloat(heading) : null,
          battery: battery !== undefined && battery !== null && !isNaN(parseFloat(battery)) ? parseFloat(battery) : null,
          recordedAt: now
        }
      });
      lastTrailPoint.set(id, { lat, lng, at: now.getTime() });
    }

    // 3. Automatic Geofence Store Visit Verification (50-75m radius)
    let autoVisitedShop: string | null = null;
    try {
      if (updatedLorry.routeId) {
        const routeCustomers = await prisma.customer.findMany({
          where: {
            routeId: updatedLorry.routeId,
            latitude: { not: null },
            longitude: { not: null }
          },
          select: { id: true, name: true, latitude: true, longitude: true }
        });

        const startOfToday = lkDayStart();

        for (const customer of routeCustomers) {
          if (customer.latitude != null && customer.longitude != null) {
            const distKm = calculateDistanceKm(lat, lng, customer.latitude, customer.longitude);
            const distMeters = Math.round(distKm * 1000);

            if (distMeters <= 75) {
              const existingVisit = await prisma.customerVisit.findFirst({
                where: {
                  customerId: customer.id,
                  lorryId: id,
                  date: { gte: startOfToday }
                }
              });

              if (!existingVisit) {
                await prisma.customerVisit.create({
                  data: {
                    customerId: customer.id,
                    lorryId: id,
                    userId: userId || null,
                    date: now,
                    checkInTime: now,
                    distanceMeters: distMeters,
                    status: 'VERIFIED',
                    notes: `Auto-verified within ${distMeters}m geofence`
                  }
                });
                autoVisitedShop = customer.name;
              } else {
                const durationMins = Math.max(1, Math.round((now.getTime() - new Date(existingVisit.checkInTime).getTime()) / 60000));
                await prisma.customerVisit.update({
                  where: { id: existingVisit.id },
                  data: {
                    checkOutTime: now,
                    durationMinutes: durationMins,
                    distanceMeters: Math.min(existingVisit.distanceMeters ?? distMeters, distMeters)
                  }
                });
              }
            }
          }
        }
      }
    } catch (geoErr) {
      console.warn('[Geofence Location Ping] Verification warning:', geoErr);
    }

    return res.json({
      success: true,
      lorryId: id,
      lastLocationUpdate: now,
      vehicleNumber: updatedLorry.vehicleNumber,
      driverName: updatedLorry.driverName,
      autoVisitedShop
    });
  } catch (error: any) {
    console.error('[API Location] Error recording driver location:', error);
    return res.status(500).json({ error: error.message });
  }
});

// Retrieve driver historical breadcrumb trail (polyline) for a specific date
app.get('/api/lorries/:id/trail', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { date } = req.query;

    let startDate: Date;
    let endDate: Date;

    if (date && typeof date === 'string') {
      startDate = new Date(`${date}T00:00:00.000+05:30`);
      endDate = new Date(`${date}T23:59:59.999+05:30`);
    } else {
      // Default to last 24 hours
      endDate = new Date();
      startDate = new Date(Date.now() - 24 * 60 * 60 * 1000);
    }

    const trail = await prisma.lorryLocationHistory.findMany({
      where: {
        lorryId: id,
        recordedAt: {
          gte: startDate,
          lte: endDate
        }
      },
      orderBy: { recordedAt: 'asc' },
      take: 5000 // safe guard (a full day at one point per 30s is under 3,000)
    });

    return res.json(trail);
  } catch (error: any) {
    console.error('[API Location] Error fetching driver trail:', error);
    return res.status(500).json({ error: error.message });
  }
});

// Comprehensive Fleet & Route Map overview endpoint
app.get('/api/map/fleet', async (req: Request, res: Response) => {
  try {
    const { routeId } = req.query;
    const now = new Date();
    const startOfToday = lkDayStart(now);

    // 1. Fetch lorries
    const lorryWhere: any = { status: 'ACTIVE' };
    if (routeId && typeof routeId === 'string' && routeId !== 'ALL') {
      lorryWhere.routeId = routeId;
    }

    const lorries = await prisma.lorry.findMany({
      where: lorryWhere,
      include: {
        route: true,
        loadings: {
          where: { status: { in: ['LOADED', 'IN_TRANSIT'] } },
          orderBy: { date: 'desc' },
          take: 1,
          include: {
            items: {
              include: { product: true }
            }
          }
        },
        orders: {
          where: {
            createdAt: { gte: startOfToday },
            status: { not: 'CANCELLED' }
          },
          select: {
            id: true,
            netTotal: true
          }
        }
      }
    });

    // 2. Fetch customers
    const customerWhere: any = {};
    if (routeId && typeof routeId === 'string' && routeId !== 'ALL') {
      customerWhere.routeId = routeId;
    }

    const customers = await prisma.customer.findMany({
      where: customerWhere,
      include: {
        route: true,
        orders: {
          orderBy: { createdAt: 'desc' },
          take: 1,
          select: { createdAt: true }
        },
        _count: {
          select: { orders: true }
        }
      },
      orderBy: { name: 'asc' }
    });

    // 3. Fetch routes
    const routes = await prisma.route.findMany({
      orderBy: { code: 'asc' }
    });

    // Process Lorries with online calculation and today metrics
    const mappedLorries = lorries.map(l => {
      let isOnline = false;
      let minutesSinceLastPing: number | null = null;

      if (l.lastLocationUpdate) {
        const diffMs = now.getTime() - new Date(l.lastLocationUpdate).getTime();
        minutesSinceLastPing = Math.round(diffMs / (1000 * 60));
        // Consider driver online if pinged within the last 5 minutes
        isOnline = minutesSinceLastPing <= 5;
      }

      const todaySales = l.orders.reduce((sum, o) => sum + (o.netTotal || 0), 0);
      const todayBillsCount = l.orders.length;
      const currentLoading = l.loadings.length > 0 ? l.loadings[0] : null;

      const { orders, ...lorryData } = l;
      return {
        ...lorryData,
        isOnline,
        minutesSinceLastPing,
        todaySales,
        todayBillsCount,
        currentLoading
      };
    });

    const mappedCustomers = customers.map(c => ({
      ...c,
      lastOrderDate: c.orders.length > 0 ? c.orders[0].createdAt : null,
      totalOrdersCount: c._count.orders
    }));

    const totalActiveLorries = mappedLorries.length;
    const onlineLorriesCount = mappedLorries.filter(l => l.isOnline).length;
    const totalPinnedCustomers = mappedCustomers.filter(c => c.latitude !== null && c.longitude !== null).length;
    const unpinnedCustomersCount = mappedCustomers.length - totalPinnedCustomers;
    const todayTotalSales = mappedLorries.reduce((sum, l) => sum + (l.todaySales || 0), 0);

    return res.json({
      lorries: mappedLorries,
      customers: mappedCustomers,
      routes,
      stats: {
        totalActiveLorries,
        onlineLorriesCount,
        totalPinnedCustomers,
        unpinnedCustomersCount,
        todayTotalSales
      }
    });
  } catch (error: any) {
    console.error('[API Map] Error loading fleet data:', error);
    return res.status(500).json({ error: error.message });
  }
});

// ========================================================
// 3. MORNING LORRY LOADING (WAREHOUSE -> LORRY TRANSFER)
// ========================================================
// Every morning, items are loaded from warehouse into the lorry.
// Warehouse stock is reduced immediately.
app.post('/api/lorries/:id/load', async (req: Request, res: Response) => {
  const { id: lorryId } = req.params;
  const { items, notes } = req.body;
  // items: [{ productId: string, quantity: number, freeQuantity?: number }]

  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'At least one item is required for morning lorry loading.' });
  }

  // Merge repeated product lines into one line per product
  const lines = new Map<string, { qty: number; freeQty: number }>();
  for (const item of items) {
    const qty = Math.max(0, parseInt(item.quantity, 10) || 0);
    const freeQty = Math.max(0, parseInt(item.freeQuantity, 10) || 0);
    if (qty <= 0 && freeQty <= 0) continue;
    const cur = lines.get(item.productId) || { qty: 0, freeQty: 0 };
    lines.set(item.productId, { qty: cur.qty + qty, freeQty: cur.freeQty + freeQty });
  }
  if (lines.size === 0) {
    return res.status(400).json({ error: 'All loading quantities are zero.' });
  }
  const incomingSignature = billItemsSignature(
    Array.from(lines.entries()).map(([productId, l]) => ({ productId, quantity: l.qty, freeQuantity: l.freeQty }))
  );

  const sheetInclude = {
    lorry: { include: { route: true } },
    items: { include: { product: true } }
  };

  try {
    const loadingSession = await prisma.$transaction(async (tx) => {
      const lorry = await tx.lorry.findUniqueOrThrow({
        where: { id: lorryId },
        include: { route: true }
      });

      // One open day sheet per lorry. A sheet left open from an earlier day must be settled
      // first: otherwise that day's settlement would reset the lorry's stock and wipe out the
      // new load. A second load on the same day (a top-up) is added to that day's sheet.
      const openSheet = await tx.lorryLoading.findFirst({
        where: { lorryId, status: { in: ['LOADED', 'IN_TRANSIT'] } },
        orderBy: { date: 'desc' }
      });
      const todayStr = businessDateStr();
      if (openSheet && businessDateStr(openSheet.date) !== todayStr) {
        const d = businessDateStr(openSheet.date);
        throw new Error(
          `Lorry ${lorry.vehicleNumber} still has an open day sheet ${openSheet.loadingNumber} from ` +
          `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}. Complete its day-end settlement first, then load the lorry.`
        );
      }

      // The same load sent twice (double tap, retry on a weak connection) within two minutes
      // is recognised from what was just loaded onto this sheet, and is not loaded again.
      if (openSheet) {
        const recent = await tx.stockMovement.findMany({
          where: {
            type: 'LORRY_LOAD',
            referenceId: openSheet.loadingNumber,
            createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) }
          }
        });
        if (recent.length > 0) {
          // Compare with the latest load only: the newest rows, as many as this load would write
          const rowsThisLoadWrites = Array.from(lines.values()).reduce((n, l) => n + (l.qty > 0 ? 1 : 0) + (l.freeQty > 0 ? 1 : 0), 0);
          const lastBatch = [...recent]
            .sort((x, y) => new Date(y.createdAt).getTime() - new Date(x.createdAt).getTime())
            .slice(0, rowsThisLoadWrites);
          const recentLines = new Map<string, { quantity: number; freeQuantity: number }>();
          for (const m of lastBatch) {
            const cur = recentLines.get(m.productId) || { quantity: 0, freeQuantity: 0 };
            if (m.isFreeIssue) cur.freeQuantity += -m.quantity; else cur.quantity += -m.quantity;
            recentLines.set(m.productId, cur);
          }
          const recentSignature = billItemsSignature(
            Array.from(recentLines.entries()).map(([productId, l]) => ({ productId, ...l }))
          );
          if (recentSignature === incomingSignature) {
            console.log(`[Idempotency] Same load for lorry ${lorry.vehicleNumber} within 2 minutes; not loading again.`);
            return tx.lorryLoading.findUniqueOrThrow({ where: { id: openSheet.id }, include: sheetInclude });
          }
        }
      }

      // Check warehouse stock availability
      for (const [productId, l] of lines) {
        const product = await tx.product.findUniqueOrThrow({ where: { id: productId } });
        if (l.qty > 0 && product.currentStock < l.qty) {
          throw new Error(`Insufficient warehouse regular stock for "${product.name}". Available: ${product.currentStock} ${product.unit}, requested: ${l.qty}`);
        }
        if (l.freeQty > 0 && product.freeStock < l.freeQty) {
          throw new Error(`Insufficient warehouse free issue stock for "${product.name}". Available: ${product.freeStock} ${product.unit}, requested: ${l.freeQty}`);
        }
      }

      // Today's open sheet (top-up), or a new one (e.g. LOAD-20261030-001)
      const sheet = openSheet
        ? await tx.lorryLoading.findUniqueOrThrow({ where: { id: openSheet.id }, include: { items: true } })
        : await tx.lorryLoading.create({
            data: {
              loadingNumber: await nextSequenceNumber(tx, 'lorryLoading', 'loadingNumber', `LOAD-${todayStr}-`, 3),
              lorryId,
              routeId: lorry.routeId,
              status: 'LOADED',
              notes: notes?.trim() || `Morning dispatch for route ${lorry.route?.name || 'Assigned Route'}`
            },
            include: { items: true }
          });
      const loadingNumber = sheet.loadingNumber;
      const isTopUp = Boolean(openSheet);

      let totalLoadedUnits = 0;

      // Transfer stock from warehouse to lorry
      for (const [productId, l] of lines) {
        const { qty, freeQty } = l;
        totalLoadedUnits += qty + freeQty;

        // 1. Deduct Warehouse Stock
        await tx.product.update({
          where: { id: productId },
          data: {
            currentStock: qty > 0 ? { decrement: qty } : undefined,
            freeStock: freeQty > 0 ? { decrement: freeQty } : undefined
          }
        });

        // 2. Record Warehouse Outward Movement
        if (qty > 0) {
          await tx.stockMovement.create({
            data: {
              productId,
              type: 'LORRY_LOAD',
              quantity: -qty,
              isFreeIssue: false,
              referenceId: loadingNumber,
              notes: `${isTopUp ? 'Top-up loaded' : 'Loaded'} into Lorry ${lorry.vehicleNumber} (${lorry.driverName})`
            }
          });
        }

        if (freeQty > 0) {
          await tx.stockMovement.create({
            data: {
              productId,
              type: 'LORRY_LOAD',
              quantity: -freeQty,
              isFreeIssue: true,
              referenceId: loadingNumber,
              notes: `Free issue stock ${isTopUp ? 'top-up ' : ''}loaded into Lorry ${lorry.vehicleNumber} (${lorry.driverName})`
            }
          });
        }

        // 3. Increment Lorry Floating Stock
        await tx.lorryStock.upsert({
          where: { lorryId_productId: { lorryId, productId } },
          update: {
            quantity: { increment: qty },
            freeQuantity: { increment: freeQty }
          },
          create: { lorryId, productId, quantity: qty, freeQuantity: freeQty }
        });

        // 4. Record on the day sheet
        const existingLine = sheet.items.find(li => li.productId === productId);
        if (existingLine) {
          await tx.lorryLoadingItem.update({
            where: { id: existingLine.id },
            data: {
              loadedQty: { increment: qty },
              loadedFreeQty: { increment: freeQty }
            }
          });
        } else {
          await tx.lorryLoadingItem.create({
            data: {
              loadingId: sheet.id,
              productId,
              loadedQty: qty,
              loadedFreeQty: freeQty,
              soldQty: 0,
              freeQty: 0,
              returnedQty: 0,
              returnedFreeQty: 0,
              discrepancyQty: 0
            }
          });
        }
      }

      // Update total units count
      return await tx.lorryLoading.update({
        where: { id: sheet.id },
        data: { totalLoadedItems: { increment: totalLoadedUnits } },
        include: sheetInclude
      });
    });

    res.status(201).json(loadingSession);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// UNLOAD STOCK FROM LORRY BACK TO CENTRAL WAREHOUSE
// (e.g. during morning loading when returning leftover or wrong stock)
// ========================================================
app.post('/api/lorries/:id/unload', oneAtATime(req => `lorry-unload:${req.params.id}`), async (req: Request, res: Response) => {
  const { id: lorryId } = req.params;
  const { notes } = req.body;
  // items: [{ productId: string, quantity: number, freeQuantity?: number }]

  if (!Array.isArray(req.body.items) || req.body.items.length === 0) {
    return res.status(400).json({ error: 'At least one item is required for lorry unloading.' });
  }
  // One line per product, so the same product listed twice cannot take more than the lorry has
  const merged = new Map<string, { productId: string; quantity: number; freeQuantity: number }>();
  for (const i of req.body.items) {
    if (!i?.productId) continue;
    const cur = merged.get(i.productId) || { productId: i.productId, quantity: 0, freeQuantity: 0 };
    cur.quantity += wholeQty(i.quantity);
    cur.freeQuantity += wholeQty(i.freeQuantity);
    merged.set(i.productId, cur);
  }
  const items = Array.from(merged.values());

  try {
    const result = await prisma.$transaction(async (tx) => {
      const lorry = await tx.lorry.findUniqueOrThrow({
        where: { id: lorryId },
        include: { route: true }
      });

      // Verify lorry stock availability for all requested items
      for (const item of items) {
        const qty = item.quantity;
        const freeQty = item.freeQuantity;
        if (qty <= 0 && freeQty <= 0) continue;

        const lorryStock = await tx.lorryStock.findUnique({
          where: {
            lorryId_productId: {
              lorryId,
              productId: item.productId
            }
          },
          include: { product: true }
        });

        const product = lorryStock?.product || await tx.product.findUniqueOrThrow({ where: { id: item.productId } });
        const availRegular = lorryStock?.quantity || 0;
        const availFree = lorryStock?.freeQuantity || 0;

        if (qty > 0 && availRegular < qty) {
          throw new Error(`Cannot unload ${qty} units of "${product.name}". Only ${availRegular} regular units available in Lorry ${lorry.vehicleNumber}.`);
        }
        if (freeQty > 0 && availFree < freeQty) {
          throw new Error(`Cannot unload ${freeQty} free units of "${product.name}". Only ${availFree} free units available in Lorry ${lorry.vehicleNumber}.`);
        }
      }

      // Check for active loading sheet for this lorry today
      const activeLoading = await tx.lorryLoading.findFirst({
        where: {
          lorryId,
          status: { in: ['LOADED', 'IN_TRANSIT'] }
        },
        orderBy: { date: 'desc' },
        include: { items: true }
      });

      let totalUnloadedUnits = 0;

      for (const item of items) {
        const qty = item.quantity;
        const freeQty = item.freeQuantity;
        if (qty <= 0 && freeQty <= 0) continue;

        totalUnloadedUnits += (qty + freeQty);

        // 1. Decrement Lorry Stock (checked again after, in case a bill used the stock meanwhile)
        const afterUnload = await tx.lorryStock.update({
          where: {
            lorryId_productId: {
              lorryId,
              productId: item.productId
            }
          },
          data: {
            quantity: qty > 0 ? { decrement: qty } : undefined,
            freeQuantity: freeQty > 0 ? { decrement: freeQty } : undefined
          }
        });
        if (afterUnload.quantity < 0 || afterUnload.freeQuantity < 0) {
          throw new Error(`Lorry ${lorry.vehicleNumber} no longer has that much stock to unload. Refresh and try again.`);
        }

        // 2. Increment Central Warehouse Stock
        await tx.product.update({
          where: { id: item.productId },
          data: {
            currentStock: qty > 0 ? { increment: qty } : undefined,
            freeStock: freeQty > 0 ? { increment: freeQty } : undefined
          }
        });

        // 3. Record Warehouse Inward StockMovement
        const referenceId = activeLoading?.loadingNumber || `UNLOAD-${Date.now().toString().slice(-6)}`;
        if (qty > 0) {
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'LORRY_UNLOAD',
              quantity: qty,
              isFreeIssue: false,
              referenceId,
              notes: notes?.trim() || `Unloaded from Lorry ${lorry.vehicleNumber} (${lorry.driverName}) back to Central Warehouse`
            }
          });
        }

        if (freeQty > 0) {
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'LORRY_UNLOAD',
              quantity: freeQty,
              isFreeIssue: true,
              referenceId,
              notes: notes?.trim() || `Free issue stock unloaded from Lorry ${lorry.vehicleNumber} back to Central Warehouse`
            }
          });
        }

        // 4. If active loading exists, adjust lorryLoadingItem loaded counts
        if (activeLoading) {
          const loadingItem = activeLoading.items.find(li => li.productId === item.productId);
          if (loadingItem) {
            await tx.lorryLoadingItem.update({
              where: { id: loadingItem.id },
              data: {
                // Not clamped at 0: unloading customer returns collected on the trip can take
                // this below the morning load, and settlement adds those returns back in
                loadedQty: loadingItem.loadedQty - qty,
                loadedFreeQty: Math.max(0, (loadingItem.loadedFreeQty || 0) - freeQty)
              }
            });
          }
        }
      }

      // If active loading exists, adjust totalLoadedItems
      if (activeLoading) {
        await tx.lorryLoading.update({
          where: { id: activeLoading.id },
          data: {
            totalLoadedItems: Math.max(0, activeLoading.totalLoadedItems - totalUnloadedUnits)
          }
        });
      }

      return {
        success: true,
        totalUnloadedItems: totalUnloadedUnits,
        message: `Successfully unloaded ${totalUnloadedUnits} units from Lorry ${lorry.vehicleNumber} back to Central Warehouse.`
      };
    });

    res.json(result);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Get current active loading sheet for a lorry
app.get('/api/lorries/:id/current-loading', async (req: Request, res: Response) => {
  try {
    const { id: lorryId } = req.params;
    const activeLoading = await prisma.lorryLoading.findFirst({
      where: {
        lorryId,
        status: { in: ['LOADED', 'IN_TRANSIT'] }
      },
      orderBy: { date: 'desc' },
      include: {
        lorry: { include: { route: true } },
        items: { include: { product: true } },
        expenses: true
      }
    });

    if (!activeLoading) return res.json(null);

    // Good returns collected from customers during this trip are on the lorry too
    const collected = await goodReturnsCollectedOnTrip(prisma, activeLoading);
    res.json({
      ...activeLoading,
      items: activeLoading.items.map(item => ({ ...item, customerReturnQty: collected.get(item.productId) || 0 }))
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Good-condition customer returns collected by a lorry during one trip (loading sheet),
// per product. These goods ride back on the lorry and are counted at settlement.
async function goodReturnsCollectedOnTrip(client: any, loading: { lorryId: string; date: Date; settledAt?: Date | null }): Promise<Map<string, number>> {
  const rows: { productId: string; quantity: number }[] = await client.orderReturn.findMany({
    where: {
      returnType: 'RESALE',
      order: {
        lorryId: loading.lorryId,
        status: { not: 'CANCELLED' },
        createdAt: { gte: loading.date, ...(loading.settledAt ? { lte: loading.settledAt } : {}) }
      }
    },
    select: { productId: true, quantity: true }
  });
  const totals = new Map<string, number>();
  for (const r of rows) totals.set(r.productId, (totals.get(r.productId) || 0) + (r.quantity || 0));
  return totals;
}

// ========================================================
// EMPTY BOTTLE EXCHANGE & FEE CALCULATION HELPERS
// ========================================================
function parseBottleExchange(bottleExchange: any) {
  if (!bottleExchange || typeof bottleExchange !== 'object') {
    return {
      hasActivity: false,
      deliveredBottles: 0,
      returnedGoodBottles: 0,
      damagedBottles: 0,
      missingCharged: 0,
      missingRetained: 0,
      ratePerBottle: 120.0,
      bottleChargeAmount: 0.0,
    };
  }

  const deliveredBottles = Math.max(0, parseInt(bottleExchange.deliveredBottles, 10) || 0);
  const returnedGoodBottles = Math.max(0, parseInt(bottleExchange.returnedGoodBottles, 10) || 0);
  const damagedBottles = Math.max(0, parseInt(bottleExchange.damagedBottles, 10) || 0);
  const missingInput = Math.max(0, parseInt(bottleExchange.missingBottles, 10) || 0);
  const chargeMissing = Boolean(bottleExchange.chargeMissing);
  const ratePerBottle =
    bottleExchange.bottleDepositRate !== undefined && parseFloat(bottleExchange.bottleDepositRate) > 0
      ? parseFloat(bottleExchange.bottleDepositRate)
      : 120.0;

  const missingCharged = chargeMissing ? missingInput : 0;
  const missingRetained = chargeMissing ? 0 : missingInput;
  const bottleChargeAmount = (damagedBottles + missingCharged) * ratePerBottle;

  const hasActivity =
    deliveredBottles > 0 ||
    returnedGoodBottles > 0 ||
    damagedBottles > 0 ||
    missingInput > 0;

  return {
    hasActivity,
    deliveredBottles,
    returnedGoodBottles,
    damagedBottles,
    missingCharged,
    missingRetained,
    ratePerBottle,
    bottleChargeAmount,
  };
}

// The bottle charge rate comes from the products. Staff who are not admins cannot charge less
// per damaged or missing bottle than the product's own rate.
async function bottleExchangeFor(client: any, req: Request) {
  const ex = parseBottleExchange(req.body.bottleExchange);
  if (req.authUser?.role === 'ADMIN' || ex.damagedBottles + ex.missingCharged <= 0) return ex;
  const bottleProducts = await client.product.findMany({ where: { isReturnableBottle: true }, select: { bottleDepositFee: true } });
  const listRate = bottleProducts.length > 0
    ? Math.max(...bottleProducts.map((p: any) => Number(p.bottleDepositFee) || 0))
    : 120;
  if (listRate > 0 && ex.ratePerBottle < listRate) {
    ex.ratePerBottle = listRate;
    ex.bottleChargeAmount = round2((ex.damagedBottles + ex.missingCharged) * listRate);
  }
  return ex;
}

async function applyBottleExchangeTx(
  tx: any,
  customer: any,
  parsed: ReturnType<typeof parseBottleExchange>,
  orderId: string,
  lorryId: string | null,
  userId: string | null
) {
  if (!parsed.hasActivity) return;

  let newBalance = customer.emptyBottleBalance || 0;
  if (customer.code !== 'WALK-IN') {
    // Net change = Delivered Fulls - Good Empties Returned - Damaged Empties Paid - Missing Bottles Paid
    const netDelta =
      parsed.deliveredBottles -
      parsed.returnedGoodBottles -
      parsed.damagedBottles -
      parsed.missingCharged;
    newBalance = Math.max(0, (customer.emptyBottleBalance || 0) + netDelta);

    await tx.customer.update({
      where: { id: customer.id },
      data: { emptyBottleBalance: newBalance },
    });
  }

  await tx.customerBottleTransaction.create({
    data: {
      customerId: customer.id,
      orderId,
      lorryId: lorryId || null,
      userId: userId || null,
      type: parsed.damagedBottles > 0 && parsed.deliveredBottles === 0 ? 'DAMAGE_CHARGE' : 'ORDER_DELIVERY',
      deliveredFulls: parsed.deliveredBottles,
      returnedGood: parsed.returnedGoodBottles,
      damagedBottles: parsed.damagedBottles,
      missingCharged: parsed.missingCharged,
      missingRetained: parsed.missingRetained,
      ratePerBottle: parsed.ratePerBottle,
      totalFeeCharged: parsed.bottleChargeAmount,
      balanceAfter: newBalance,
      notes:
        parsed.bottleChargeAmount > 0
          ? `Charged Rs. ${parsed.bottleChargeAmount.toFixed(2)} (${parsed.damagedBottles} damaged, ${parsed.missingCharged} missing @ Rs. ${parsed.ratePerBottle})`
          : 'Bottle exchange recorded',
    },
  });
}

// ========================================================
// 4. EVENING OFFICE BILL ENTRY (DRIVER PAPER BILLS -> SYSTEM)
// ========================================================
// Office manager receives physical bills from driver and enters them.
// Stock is deducted from the LORRY's floating stock (not warehouse).
app.post('/api/lorries/:id/bills', oneAtATime(req => `customer:${req.body?.customerId || 'walk-in'}`), async (req: Request, res: Response) => {
  const { id: lorryId } = req.params;
  const {
    paperBillNumber,
    customerId,
    items,
    returnItems,
    paymentMethod, // CASH, CREDIT, CHEQUE
    cashReceived,
    notes,
    chequeNumber,
    bankName,
    chequeDate,
    settlePreviousBills, // optional array: [{ orderId: string, amount: number, paymentMethod?: string }]
    latitude,
    longitude
  } = req.body;

  if (!customerId || ((!Array.isArray(items) || items.length === 0) && (!Array.isArray(returnItems) || returnItems.length === 0))) {
    return res.status(400).json({ error: 'Customer and at least one bill item or return item are required.' });
  }

  // 1. Idempotency Check: the same bill sent again (offline sync retry, double tap) has the same
  // paper bill number, customer, lorry and sold lines. A reused paper bill number on a
  // different bill is a new sale and must be saved.
  const cleanPaperBill = typeof paperBillNumber === 'string' && paperBillNumber.trim().length > 0 ? paperBillNumber.trim() : null;
  const lorryBillInclude = {
    customer: true,
    lorry: true,
    items: { include: { product: true } },
    returns: { include: { product: true } }
  };
  if (cleanPaperBill) {
    try {
      const existingOrder = await findDuplicateBill(prisma, { paperBillNumber: cleanPaperBill, customerId, lorryId, items, returnItems }, lorryBillInclude);
      if (existingOrder) {
        console.log(`[Idempotency] Bill with paperBillNumber "${cleanPaperBill}" already exists (${existingOrder.orderNumber}). Returning existing order.`);
        return res.json(existingOrder);
      }
    } catch (e) {
      console.warn('[Idempotency] Failed initial paperBillNumber check', e);
    }
  }

  // 2. Rapid Duplicate Protection: prevent identical duplicate bills within 20 seconds
  try {
    const twentySecsAgo = new Date(Date.now() - 20000);
    const recentOrders = await prisma.order.findMany({
      where: {
        customerId,
        lorryId,
        status: { not: 'CANCELLED' },
        createdAt: { gte: twentySecsAgo }
      },
      include: {
        customer: true,
        lorry: true,
        items: { include: { product: true } },
        returns: { include: { product: true } }
      },
      orderBy: { createdAt: 'desc' }
    });

    if (recentOrders.length > 0) {
      const incomingSignature = billItemsSignature(items, returnItems);
      for (const ro of recentOrders) {
        // Only an identical bill (same products and quantities) counts as a duplicate
        if (billItemsSignature(ro.items, ro.returns) === incomingSignature) {
          console.log(`[Idempotency] Rapid duplicate bill detected within 20s for customer ${customerId} on lorry ${lorryId}. Returning existing order ${ro.orderNumber}.`);
          return res.json(ro);
        }
      }
    }
  } catch (e) {
    console.warn('[Idempotency] Failed rapid duplicate check', e);
  }

  try {
    const isOfflineSync = req.body.offlineSync === true;
    const reviewReasons: string[] = [];
    const orderResult = await prisma.$transaction(async (tx) => {
      // Internal transaction idempotency safeguard
      if (cleanPaperBill) {
        const existingInTx = await findDuplicateBill(tx, { paperBillNumber: cleanPaperBill, customerId, lorryId, items, returnItems }, lorryBillInclude);
        if (existingInTx) {
          console.log(`[Idempotency TX] Existing order found: ${existingInTx.orderNumber}`);
          return existingInTx;
        }
      }

      const lorry = await tx.lorry.findUniqueOrThrow({
        where: { id: lorryId },
        include: { route: true }
      });

      const customer = await tx.customer.findUniqueOrThrow({ where: { id: customerId } });

      // Find current active loading sheet for this lorry
      let activeLoading = await tx.lorryLoading.findFirst({
        where: {
          lorryId,
          status: { in: ['LOADED', 'IN_TRANSIT'] }
        },
        orderBy: { date: 'desc' },
        include: { items: true }
      });

      let subtotal = 0;
      let totalItemDiscounts = 0;
      const orderItemsToCreate = [];

      // Validate Lorry floating inventory
      for (const item of (Array.isArray(items) ? items : [])) {
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;
        if (qty <= 0 && freeQty <= 0) continue;

        const totalNeeded = qty + freeQty;

        const lorryStock = await tx.lorryStock.findUnique({
          where: {
            lorryId_productId: {
              lorryId,
              productId: item.productId
            }
          },
          include: { product: true }
        });

        const product = lorryStock?.product || await tx.product.findUniqueOrThrow({ where: { id: item.productId } });
        const availableRegular = lorryStock?.quantity || 0;
        const availableFree = lorryStock?.freeQuantity || 0;
        const totalAvailable = availableRegular + availableFree;

        if (totalAvailable < totalNeeded) {
          const shortMsg = `Insufficient stock on Lorry ${lorry.vehicleNumber} for "${product.name}". Available in lorry: ${availableRegular} regular + ${availableFree} free (${totalAvailable} total), bill requires: ${qty} sold + ${freeQty} free (${totalNeeded} total)`;
          // An offline bill: the goods were already handed over, so the sale is recorded and
          // flagged. The lorry's stock goes below zero until the missing load is entered.
          if (!isOfflineSync) throw new Error(shortMsg);
          reviewReasons.push(`lorry showed only ${totalAvailable} of "${product.name}" but ${totalNeeded} were billed`);
        }

        const itemUnitPrice = item.unitPrice !== undefined && !isNaN(parseFloat(item.unitPrice)) && parseFloat(item.unitPrice) >= 0
          ? parseFloat(item.unitPrice)
          : product.unitPrice;

        const itemDiscountPercent = item.discountPercent !== undefined && !isNaN(parseFloat(item.discountPercent)) && parseFloat(item.discountPercent) >= 0
          ? parseFloat(item.discountPercent)
          : 0;

        let itemDiscountAmount = item.discountAmount !== undefined && !isNaN(parseFloat(item.discountAmount)) && parseFloat(item.discountAmount) >= 0
          ? parseFloat(item.discountAmount)
          : 0;

        const rawItemGross = round2(itemUnitPrice * qty);
        if (itemDiscountPercent > 0 && itemDiscountAmount === 0) {
          itemDiscountAmount = (rawItemGross * itemDiscountPercent) / 100;
        }
        itemDiscountAmount = round2(Math.min(itemDiscountAmount, rawItemGross));

        const lineTotal = round2(Math.max(0, rawItemGross - itemDiscountAmount));
        subtotal += rawItemGross;
        totalItemDiscounts += itemDiscountAmount;

        orderItemsToCreate.push({
          productId: product.id,
          quantity: qty,
          freeQuantity: freeQty,
          unitPrice: itemUnitPrice,
          discountPercent: itemDiscountPercent,
          discountAmount: itemDiscountAmount,
          lineTotal,
          // Today's cost is kept on the line, so a later cost change does not change this sale's profit
          unitCost: product.costPrice || 0
        });

        // 1. Deduct from Lorry Floating Stock:
        // Free issue units deduct from freeQuantity bucket first; remainder deducts from regular stock
        const deductFromFree = Math.min(Math.max(0, availableFree), freeQty);
        const freeRemainder = freeQty - deductFromFree;
        const deductFromRegular = qty + freeRemainder;

        await tx.lorryStock.upsert({
          where: {
            lorryId_productId: {
              lorryId,
              productId: item.productId
            }
          },
          update: {
            quantity: deductFromRegular > 0 ? { decrement: deductFromRegular } : undefined,
            freeQuantity: deductFromFree > 0 ? { decrement: deductFromFree } : undefined
          },
          // Only reached for a flagged offline bill of a product the lorry had no record of
          create: { lorryId, productId: item.productId, quantity: -deductFromRegular, freeQuantity: 0 }
        });

        // 2. Update active loading sheet sold & free quantities if exists
        if (activeLoading) {
          const loadingItem = activeLoading.items.find(li => li.productId === item.productId);
          if (loadingItem) {
            await tx.lorryLoadingItem.update({
              where: { id: loadingItem.id },
              data: {
                soldQty: { increment: qty },
                freeQty: { increment: freeQty }
              }
            });
          }
        }
      }

      // Process Returns & Damages
      let returnAmount = 0;
      const orderReturnsToCreate: any[] = [];
      if (Array.isArray(returnItems) && returnItems.length > 0) {
        for (const ret of returnItems) {
          const retQty = parseInt(ret.quantity, 10) || 0;
          if (retQty <= 0) continue;

          const retProduct = await tx.product.findUniqueOrThrow({ where: { id: ret.productId } });

          // STRICT CHECK: Customer must have purchased this product in a completed bill
          if (customer && customer.code !== 'WALK-IN') {
            const purchasedRecord = await tx.orderItem.findFirst({
              where: {
                productId: ret.productId,
                order: {
                  customerId: customer.id,
                  status: { not: 'CANCELLED' }
                }
              }
            });
            if (!purchasedRecord) {
              const noPurchaseMsg = `Cannot return "${retProduct.name}": ${customer.name} has no completed purchase bill records for this product.`;
              // An offline bill already happened in the shop: save it and let an admin check it
              if (!isOfflineSync) throw new Error(noPurchaseMsg);
              reviewReasons.push(`return of "${retProduct.name}", which ${customer.name} has no bill for`);
            }
          }
          const retUnitPrice = ret.unitPrice !== undefined && !isNaN(parseFloat(ret.unitPrice)) && parseFloat(ret.unitPrice) >= 0
            ? parseFloat(ret.unitPrice)
            : retProduct.unitPrice;
          const lineTotal = round2(retQty * retUnitPrice);
          returnAmount += lineTotal;
          const returnType = ret.returnType === 'RESALE' ? 'RESALE' : 'DAMAGE';

          orderReturnsToCreate.push({
            productId: retProduct.id,
            quantity: retQty,
            unitPrice: retUnitPrice,
            total: lineTotal,
            returnType,
            reason: ret.reason?.trim() || (returnType === 'DAMAGE' ? 'Market return / Damaged / Expired' : 'Good condition return'),
            unitCost: retProduct.costPrice || 0
          });

          if (returnType === 'RESALE' && activeLoading) {
            // Good returns are collected by the lorry and stay on it: they can be sold again on
            // the route, and they reach the warehouse only when the lorry is unloaded or settled.
            await tx.lorryStock.upsert({
              where: { lorryId_productId: { lorryId, productId: retProduct.id } },
              update: { quantity: { increment: retQty } },
              create: { lorryId, productId: retProduct.id, quantity: retQty, freeQuantity: 0 }
            });
            // Make sure the product is on today's day sheet, so it is counted at settlement
            if (!activeLoading.items.some(li => li.productId === retProduct.id)) {
              const newLine = await tx.lorryLoadingItem.create({
                data: { loadingId: activeLoading.id, productId: retProduct.id, loadedQty: 0, loadedFreeQty: 0 }
              });
              activeLoading.items.push(newLine);
            }
          } else if (returnType === 'RESALE') {
            // No open trip for this lorry: the goods are already back at the warehouse
            await tx.product.update({
              where: { id: retProduct.id },
              data: { currentStock: { increment: retQty } }
            });
            await tx.stockMovement.create({
              data: {
                productId: retProduct.id,
                type: 'RETURN',
                quantity: retQty,
                isFreeIssue: false,
                referenceId: paperBillNumber?.trim() || null,
                notes: `Customer return in good condition (Bill #${paperBillNumber || 'Lorry'}; lorry had no open trip)`
              }
            });
          } else {
            // Damaged/Expired items tracked in damageStock - never mixed into sellable stock
            await tx.product.update({
              where: { id: retProduct.id },
              data: { damageStock: { increment: retQty } }
            });
            await tx.stockMovement.create({
              data: {
                productId: retProduct.id,
                type: 'DAMAGE_RETURN',
                quantity: retQty,
                isFreeIssue: false,
                referenceId: paperBillNumber?.trim() || null,
                notes: `Customer return - Damaged/Expired (Bill #${paperBillNumber || 'Lorry'}: ${ret.reason || 'Damage'})`
              }
            });
          }
        }
      }

      // Calculations: allow custom discountAmount/discountPercentage or fall back to customer profile discount
      const reqDiscountAmount = req.body.discountAmount !== undefined ? parseFloat(req.body.discountAmount) : null;
      const reqDiscountPercent = req.body.discountPercentage !== undefined ? parseFloat(req.body.discountPercentage) : null;

      const subtotalAfterItemDiscounts = Math.max(0, subtotal - totalItemDiscounts);
      let billDiscountAmount = 0;
      let finalDiscountPercentage = 0;

      if (reqDiscountAmount !== null && !isNaN(reqDiscountAmount) && reqDiscountAmount >= 0) {
        billDiscountAmount = round2(reqDiscountAmount);
        finalDiscountPercentage = subtotalAfterItemDiscounts > 0 ? (billDiscountAmount / subtotalAfterItemDiscounts) * 100 : 0;
      } else if (reqDiscountPercent !== null && !isNaN(reqDiscountPercent) && reqDiscountPercent >= 0) {
        finalDiscountPercentage = reqDiscountPercent;
        billDiscountAmount = round2((subtotalAfterItemDiscounts * reqDiscountPercent) / 100);
      } else {
        finalDiscountPercentage = customer.discountPercentage || 0;
        billDiscountAmount = round2((subtotalAfterItemDiscounts * finalDiscountPercentage) / 100);
      }

      const totalDiscountAmount = round2(totalItemDiscounts + billDiscountAmount);

      const reqAppliedCredit = req.body.appliedCreditAmount !== undefined ? parseFloat(req.body.appliedCreditAmount) : 0;
      const customerReturnCredit = customer.returnCreditBalance || 0;
      const appliedCreditAmount = round2(Math.min(Math.max(0, reqAppliedCredit || 0), customerReturnCredit));

      const bottleEx = await bottleExchangeFor(tx, req);

      subtotal = round2(subtotal);
      returnAmount = round2(returnAmount);
      const netBeforeCredit = round2(Math.max(0, subtotal - totalDiscountAmount - returnAmount));
      const netTotal = round2(Math.max(0, netBeforeCredit - appliedCreditAmount) + bottleEx.bottleChargeAmount);

      const isCheque = paymentMethod === 'CHEQUE';
      // Cash handed back as change is not part of the sale, so the amount paid is capped at the bill total
      const tenderedAmount = isCheque
        ? netTotal
        : round2(parseFloat(cashReceived !== undefined && cashReceived !== '' ? cashReceived : (paymentMethod === 'CASH' ? netTotal : 0)) || 0);
      const paidAmount = round2(Math.min(Math.max(0, tenderedAmount), netTotal));
      const { balance: balanceAmount, status: paymentStatus } = billPaymentState(netTotal, paidAmount);

      // Enforce Hard Credit Stop if this is a credit invoice (unpaid balance)
      let orderNotes = notes?.trim() || `Driver: ${lorry.driverName} (${lorry.vehicleNumber})`;
      const priceOverrideTag = await enforcePricingLimits(tx, req, {
        customer,
        items: orderItemsToCreate,
        returns: orderReturnsToCreate,
        gross: subtotal,
        totalDiscount: totalDiscountAmount,
        isOfflineSync,
        reviewReasons
      });
      if (priceOverrideTag) orderNotes = `${orderNotes} | ${priceOverrideTag}`;
      if (balanceAmount > 0 || paymentMethod === 'CREDIT') {
        const unpaidCustomerOrders = await tx.order.findMany({
          where: {
            customerId,
            paymentStatus: { in: ['UNPAID', 'PARTIAL'] },
            status: { not: 'CANCELLED' }
          },
          select: {
            createdAt: true,
            netTotal: true,
            paidAmount: true,
            balanceAmount: true
          }
        });

        const sysSettings = getSettings();
        const maxAllowedDays = typeof sysSettings.maxCreditDays === 'number' && sysSettings.maxCreditDays > 0 ? sysSettings.maxCreditDays : 30;
        const nowMs = Date.now();
        const ONE_DAY_MS = 1000 * 60 * 60 * 24;
        let oldestDays = 0;
        for (const uOrder of unpaidCustomerOrders) {
          // A bill with nothing left to pay (e.g. a leftover fraction of a cent) is not overdue
          if (billDue(uOrder) <= 0) continue;
          const dOpen = Math.max(0, Math.floor((nowMs - new Date(uOrder.createdAt).getTime()) / ONE_DAY_MS));
          if (dOpen > oldestDays) oldestDays = dOpen;
        }

        const isOverdue = oldestDays > maxAllowedDays;
        const isExceedLimit = (customer.creditLimit || 0) > 0 && ((customer.outstandingBalance || 0) + balanceAmount) > (customer.creditLimit || 0);

        if (isOverdue || isExceedLimit) {
          const { adminOverridePasscode } = req.body;
          const authCheck = await verifyAdminCreditPasscode(adminOverridePasscode, req.authUser?.id);
          if (!authCheck.authorized && isOfflineSync) {
            // An offline bill: the goods were already handed over on credit, so record it and flag it
            reviewReasons.push(isOverdue
              ? `credit sale while the customer has bills ${oldestDays} days overdue (terms: ${maxAllowedDays} days)`
              : `credit sale takes the customer over the credit limit (Rs. ${(customer.creditLimit || 0).toLocaleString()})`);
          } else if (!authCheck.authorized) {
            const reason = isOverdue
              ? `Customer has unpaid bills ${oldestDays} days overdue (allowed credit terms: ${maxAllowedDays} days).`
              : `Customer outstanding balance will exceed credit limit (Rs. ${(customer.creditLimit || 0).toLocaleString()}).`;
            throw new Error(`HARD CREDIT STOP: ${reason} Admin Passcode is required to authorize credit sale. Or switch payment to CASH/CHEQUE.`);
          }
          if (authCheck.authorized) {
            const authTag = `[Credit Override Authorized by ${authCheck.name}]`;
            orderNotes = orderNotes ? `${orderNotes} | ${authTag}` : authTag;
          }
        }
      }

      // Order number
      const todayStr = businessDateStr();
      const isPureReturn = orderItemsToCreate.length === 0 && returnAmount > 0;
      const isExchangeOrder = Boolean(req.body.isExchangeOrder) || ((Array.isArray(items) && items.length > 0) && (Array.isArray(returnItems) && returnItems.length > 0));
      const orderPrefix = isPureReturn ? 'RET' : (isExchangeOrder ? 'EXC' : 'ORD');
      const orderNumber = await nextSequenceNumber(tx, 'order', 'orderNumber', `${orderPrefix}-${todayStr}-`, 4);

      // 3. Create Order
      const newOrder = await tx.order.create({
        data: {
          orderNumber,
          paperBillNumber: paperBillNumber?.trim() || null,
          customerId,
          lorryId,
          routeId: lorry.routeId || customer.routeId || null,
          status: 'DELIVERED',
          paymentStatus,
          paymentMethod: paymentMethod || 'CASH',
          chequeNumber: isCheque ? (chequeNumber?.trim() || null) : null,
          bankName: isCheque ? (bankName?.trim() || null) : null,
          chequeDate: isCheque && chequeDate ? new Date(chequeDate) : (isCheque ? new Date() : null),
          subtotal,
          discountPercentage: finalDiscountPercentage,
          discountAmount: totalDiscountAmount,
          taxAmount: 0.0,
          returnAmount,
          appliedCreditAmount,
          isExchangeOrder,
          deliveredBottles: bottleEx.deliveredBottles,
          returnedGoodBottles: bottleEx.returnedGoodBottles,
          damagedBottles: bottleEx.damagedBottles,
          missingBottles: bottleEx.missingCharged,
          retainedBottles: bottleEx.missingRetained,
          bottleChargeAmount: bottleEx.bottleChargeAmount,
          netTotal,
          cashReceived: isCheque ? 0 : paidAmount,
          paidAmount,
          balanceAmount,
          notes: reviewReasons.length > 0
            ? `${orderNotes} | ${NEEDS_REVIEW_TAG} Offline bill: ${reviewReasons.join('; ')}]`
            : orderNotes,
          dispatchedAt: new Date(),
          deliveredAt: new Date(),
          latitude: latitude !== undefined && latitude !== null && !isNaN(parseFloat(latitude)) ? parseFloat(latitude) : (customer.latitude || null),
          longitude: longitude !== undefined && longitude !== null && !isNaN(parseFloat(longitude)) ? parseFloat(longitude) : (customer.longitude || null),
          items: {
            create: orderItemsToCreate
          },
          returns: {
            create: orderReturnsToCreate
          }
        } as any,
        include: {
          customer: true,
          lorry: { include: { route: true } },
          route: true,
          items: { include: { product: true } },
          returns: { include: { product: true } }
        }
      });

      // 3.05 Apply Empty Bottle Ledger Transaction
      await applyBottleExchangeTx(tx, customer, bottleEx, newOrder.id, lorryId, req.body.userId || null);

      // 3.1 If paid by Cheque, record a CustomerPayment so Cheque Management can track & clear it
      if (isCheque && netTotal > 0) {
        const startOfToday = lkDayStart();
        const endOfToday = lkDayEnd();
        const rcptNum = await nextSequenceNumber(tx, 'customerPayment', 'receiptNumber', `RCPT-${todayStr}-`, 4);

        const chqPayment = await tx.customerPayment.create({
          data: {
            receiptNumber: rcptNum,
            customerId,
            amount: netTotal,
            paymentMethod: 'CHEQUE',
            chequeNumber: chequeNumber?.trim() || `CHQ-${newOrder.orderNumber}`,
            bankName: bankName?.trim() || null,
            chequeDate: chequeDate ? new Date(chequeDate) : new Date(),
            chequeStatus: 'PENDING',
            notes: `Rep Cheque Payment for ${newOrder.orderNumber}`,
            collectedBy: lorry.driverName || 'Rep',
            lorryId
          } as any
        });

        await tx.billPaymentAllocation.create({
          data: {
            paymentId: chqPayment.id,
            orderId: newOrder.id,
            amount: netTotal,
            notes: `Cheque #${chequeNumber?.trim() || 'N/A'} for bill ${newOrder.orderNumber}`
          }
        });
      }

      // 4. Update Customer Return Credit Balance for Next Bill & Outstanding Due
      if (appliedCreditAmount > 0) {
        await tx.customer.update({
          where: { id: customerId },
          data: { returnCreditBalance: { decrement: appliedCreditAmount } }
        });
      }

      // Returns worth more than this bill's goods leave a surplus for the customer. On a
      // return-only bill the surplus first pays off the customer's oldest unpaid bills; only
      // what is left becomes return credit for a later bill. (Before, a return-only bill did
      // both with the full amount, crediting the customer twice.)
      const billGross = Math.max(0, subtotal - totalDiscountAmount);
      let surplusReturnCredit = round2(Math.max(0, returnAmount - billGross));

      const creditAmount = balanceAmount;
      if (creditAmount > 0) {
        await tx.customer.update({
          where: { id: customerId },
          data: { outstandingBalance: { increment: creditAmount } }
        });
      } else if (isPureReturn && surplusReturnCredit > 0 && (customer.outstandingBalance || 0) > 0) {
        let remCredit = Math.min(customer.outstandingBalance || 0, surplusReturnCredit);
        let knockedOff = 0;
        const unpaidOrders = await tx.order.findMany({
          where: {
            customerId,
            paymentStatus: { in: ['UNPAID', 'PARTIAL'] },
            status: { not: 'CANCELLED' }
          },
          orderBy: { createdAt: 'asc' }
        });

        for (const uOrd of unpaidOrders) {
          if (remCredit <= 0) break;
          const due = billDue(uOrd);
          if (due <= 0) continue;
          const applyAmt = round2(Math.min(remCredit, due));
          const newPaid = round2((uOrd.paidAmount || 0) + applyAmt);
          const state = billPaymentState(uOrd.netTotal, newPaid);

          await tx.order.update({
            where: { id: uOrd.id },
            data: {
              paidAmount: newPaid,
              balanceAmount: state.balance,
              paymentStatus: state.status
            }
          });
          remCredit = round2(remCredit - applyAmt);
          knockedOff = round2(knockedOff + applyAmt);
        }

        if (knockedOff > 0) {
          await tx.customer.update({
            where: { id: customerId },
            data: { outstandingBalance: { decrement: knockedOff } }
          });
          surplusReturnCredit = round2(surplusReturnCredit - knockedOff);
        }
      }

      if (surplusReturnCredit > 0) {
        await tx.customer.update({
          where: { id: customerId },
          data: { returnCreditBalance: { increment: surplusReturnCredit } }
        });
      }

      // 5. Process Previous Bill Clearance (Bill-to-Bill Knock-off collected on this delivery visit)
      let totalPreviousBillCollected = 0;
      let totalPreviousBillCashCollected = 0;
      const settledReceipts: any[] = [];

      if (Array.isArray(settlePreviousBills) && settlePreviousBills.length > 0) {
        const startOfToday = lkDayStart();
        const endOfToday = lkDayEnd();

        for (const prevBill of settlePreviousBills) {
          const prevPayAmount = parseFloat(prevBill.amount);
          if (isNaN(prevPayAmount) || prevPayAmount <= 0) continue;

          const targetOrder = await tx.order.findUnique({
            where: { id: prevBill.orderId }
          });
          // Only this customer's own bills can be settled here
          if (!targetOrder || targetOrder.customerId !== customerId || targetOrder.status === 'CANCELLED') continue;

          const currentPaid = targetOrder.paidAmount || 0;
          const currentBal = billDue(targetOrder);
          const applyAmt = round2(Math.min(prevPayAmount, currentBal));
          if (applyAmt <= 0) continue;

          const rcptNum: string = await nextSequenceNumber(tx, 'customerPayment', 'receiptNumber', `RCPT-${todayStr}-`, 4);

          const prevMethod = prevBill.paymentMethod || 'CASH';

          // Create payment receipt for previous bill clearance
          const paymentReceipt: any = await tx.customerPayment.create({
            data: {
              receiptNumber: rcptNum,
              customerId,
              amount: applyAmt,
              paymentMethod: prevMethod,
              // Paid with the same cheque as this bill: keep its details, so it can be found,
              // deposited and (if it bounces) reversed together with the bill's cheque
              ...(prevMethod === 'CHEQUE' ? {
                chequeNumber: chequeNumber?.trim() || `CHQ-${orderNumber}`,
                bankName: bankName?.trim() || null,
                chequeDate: chequeDate ? new Date(chequeDate) : null
              } : {}),
              notes: `Cleared Previous Bill ${targetOrder.orderNumber} during Delivery ${orderNumber}`,
              collectedBy: lorry.driverName || 'Driver',
              lorryId
            }
          });

          // Create allocation link
          await tx.billPaymentAllocation.create({
            data: {
              paymentId: paymentReceipt.id,
              orderId: targetOrder.id,
              amount: applyAmt,
              notes: `Delivery knock-off on ${orderNumber}`
            }
          });

          // Update previous order paid amount and balance
          const updatedPaid = round2(currentPaid + applyAmt);
          const { balance: updatedBal, status: updatedStatus } = billPaymentState(targetOrder.netTotal, updatedPaid);

          await tx.order.update({
            where: { id: targetOrder.id },
            data: {
              paidAmount: updatedPaid,
              balanceAmount: updatedBal,
              cashReceived: prevMethod === 'CASH' ? updatedPaid : targetOrder.cashReceived,
              paymentStatus: updatedStatus
            }
          });

          // Decrement customer outstanding balance for cleared previous bill
          await tx.customer.update({
            where: { id: customerId },
            data: { outstandingBalance: { decrement: applyAmt } }
          });

          if (prevMethod === 'CASH') {
            totalPreviousBillCashCollected += applyAmt;
          }
          totalPreviousBillCollected += applyAmt;
          settledReceipts.push(paymentReceipt);
        }
      }

      // 6. Update Loading sheet cumulative stats (Current bill cash + previous bill collected cash)
      // Note: Only physical cash increments cashCollected so day-end physical cash handover reconciles accurately
      const currentBillCash = isCheque ? 0 : paidAmount;
      const totalCashFromVisit = currentBillCash + totalPreviousBillCashCollected;
      if (activeLoading) {
        await tx.lorryLoading.update({
          where: { id: activeLoading.id },
          data: {
            totalSoldItems: { increment: orderItemsToCreate.reduce((a, b) => a + b.quantity, 0) },
            totalFreeItems: { increment: orderItemsToCreate.reduce((a, b) => a + (b.freeQuantity || 0), 0) },
            totalSalesAmount: { increment: netTotal },
            cashCollected: { increment: totalCashFromVisit },
            creditGiven: { increment: creditAmount > 0 ? creditAmount : 0 }
          }
        });
      }

      // 7. Auto-verify Store Visit on bill completion
      try {
        const startOfToday = lkDayStart();
        const existingVisit = await tx.customerVisit.findFirst({
          where: {
            customerId,
            lorryId,
            date: { gte: startOfToday }
          }
        });

        if (existingVisit) {
          await tx.customerVisit.update({
            where: { id: existingVisit.id },
            data: {
              orderId: newOrder.id,
              status: 'VERIFIED',
              notes: existingVisit.notes ? `${existingVisit.notes} | Billed ${newOrder.orderNumber}` : `Billed ${newOrder.orderNumber}`
            }
          });
        } else {
          await tx.customerVisit.create({
            data: {
              customerId,
              lorryId,
              date: new Date(),
              checkInTime: new Date(),
              checkOutTime: new Date(),
              durationMinutes: 5,
              status: 'VERIFIED',
              orderId: newOrder.id,
              notes: `Order created: ${newOrder.orderNumber}`
            }
          });
        }
      } catch (visitErr) {
        console.warn('[Visit Verify] Note:', visitErr);
      }


      // Auto-fulfill linked pre-orders if specified
      if (Array.isArray(req.body.fulfilledPreOrderIds) && req.body.fulfilledPreOrderIds.length > 0) {
        try {
          await tx.preOrder.updateMany({
            where: { id: { in: req.body.fulfilledPreOrderIds } },
            data: {
              status: 'FULFILLED',
              fulfilledOrderId: newOrder.id,
              fulfilledAt: new Date()
            }
          });
        } catch (poErr) {
          console.warn('[PreOrder Fulfill in Lorry Bill] Note:', poErr);
        }
      }

      return {
        ...newOrder,
        previousBillsSettled: settledReceipts,
        totalPreviousBillCollected
      };
    });

    res.status(201).json(orderResult);
    // Attendance is marked after the sale is saved, so it can never block or slow the bill
    void autoMarkFieldStaffPresent(req.body.userId, lorryId, orderResult.orderNumber);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 5. DAY-END LORRY SETTLEMENT & UNSOLD RETURN TO WAREHOUSE
// ========================================================
// Reconcile loaded vs sold vs returned.
// Any returned unsold stock is credited back to Main Warehouse stock.
app.post('/api/lorries/:id/settle', async (req: Request, res: Response) => {
  const { id: lorryId } = req.params;
  const { loadingId, returns, cashHandover, notes } = req.body;
  // returns: [{ productId: string, returnedQty: number }]

  try {
    const settlementSummary = await prisma.$transaction(async (tx) => {
      const lorry = await tx.lorry.findUniqueOrThrow({
        where: { id: lorryId },
        include: { route: true }
      });

      const loading = await tx.lorryLoading.findUniqueOrThrow({
        where: { id: loadingId },
        include: { items: { include: { product: true } } }
      });
      if (loading.lorryId !== lorryId) {
        throw new Error('This loading sheet belongs to a different lorry.');
      }

      // Claim the sheet first. Only one request can move it out of LOADED/IN_TRANSIT, so a
      // double tap or a retried request can never put the returned stock back twice.
      const claimed = await tx.lorryLoading.updateMany({
        where: { id: loadingId, status: { in: ['LOADED', 'IN_TRANSIT'] } },
        data: { status: 'SETTLED' }
      });
      if (claimed.count === 0) {
        throw new Error(`Loading sheet ${loading.loadingNumber} is already settled. Nothing was changed.`);
      }

      // Good customer returns collected during this trip are also on the lorry
      const collectedReturns = await goodReturnsCollectedOnTrip(tx, loading);

      let totalReturned = 0;
      let totalReturnedFree = 0;
      const settledProductIds = new Set<string>();

      // One line per product: a product listed twice is counted once, as the sum of its lines
      const mergedReturns = new Map<string, { productId: string; returnedQty: number; returnedFreeQty: number }>();
      for (const r of Array.isArray(returns) ? returns : []) {
        if (!r?.productId) continue;
        const cur = mergedReturns.get(r.productId) || { productId: r.productId, returnedQty: 0, returnedFreeQty: 0 };
        cur.returnedQty += Math.max(0, parseInt(r.returnedQty, 10) || 0);
        cur.returnedFreeQty += Math.max(0, parseInt(r.returnedFreeQty, 10) || 0);
        mergedReturns.set(r.productId, cur);
      }

      // Process each returned product
      for (const ret of mergedReturns.values()) {
        if (!ret?.productId) continue;
        // A count cannot be below zero; a mistyped minus would otherwise be saved as a negative return
        const returnQty = Math.max(0, parseInt(String(ret.returnedQty), 10) || 0);
        const returnFreeQty = Math.max(0, parseInt(String(ret.returnedFreeQty), 10) || 0);

        totalReturned += Math.max(0, returnQty);
        totalReturnedFree += Math.max(0, returnFreeQty);

        // 1. Credit back to Main Warehouse (Regular and Free Issue separately)
        if (returnQty > 0 || returnFreeQty > 0) {
          await tx.product.update({
            where: { id: ret.productId },
            data: {
              currentStock: returnQty > 0 ? { increment: returnQty } : undefined,
              freeStock: returnFreeQty > 0 ? { increment: returnFreeQty } : undefined
            }
          });

          if (returnQty > 0) {
            await tx.stockMovement.create({
              data: {
                productId: ret.productId,
                type: 'LORRY_RETURN',
                quantity: returnQty,
                isFreeIssue: false,
                referenceId: loading.loadingNumber,
                notes: `Unsold regular stock returned from Lorry ${lorry.vehicleNumber}`
              }
            });
          }

          if (returnFreeQty > 0) {
            await tx.stockMovement.create({
              data: {
                productId: ret.productId,
                type: 'LORRY_RETURN',
                quantity: returnFreeQty,
                isFreeIssue: true,
                referenceId: loading.loadingNumber,
                notes: `Unsold free issue stock returned from Lorry ${lorry.vehicleNumber} (Cost: Rs. 0.00)`
              }
            });
          }
        }

        // 2. Update loading item line (returned + calculate discrepancy)
        const itemLine = loading.items.find(i => i.productId === ret.productId);
        if (itemLine) {
          const totalDispatched = itemLine.soldQty + (itemLine.freeQty || 0);
          const totalLoaded = itemLine.loadedQty + (itemLine.loadedFreeQty || 0);
          const collected = collectedReturns.get(ret.productId) || 0;
          const discrepancy = totalLoaded + collected - (totalDispatched + returnQty + returnFreeQty);
          await tx.lorryLoadingItem.update({
            where: { id: itemLine.id },
            data: {
              returnedQty: returnQty,
              returnedFreeQty: returnFreeQty,
              discrepancyQty: discrepancy
            }
          });
        }

        // 3. Clear Lorry Floating Stock for settled products
        settledProductIds.add(ret.productId);
        await tx.lorryStock.upsert({
          where: {
            lorryId_productId: {
              lorryId,
              productId: ret.productId
            }
          },
          update: { quantity: 0, freeQuantity: 0 },
          create: {
            lorryId,
            productId: ret.productId,
            quantity: 0,
            freeQuantity: 0
          }
        });
      }

      // Anything else still on the lorry (not on the day sheet, e.g. from a transfer) is unloaded
      // too, so no stock is left stranded on a lorry after its day is closed
      const extraNotes: string[] = [];
      const leftovers = await tx.lorryStock.findMany({
        where: { lorryId, NOT: { AND: [{ quantity: 0 }, { freeQuantity: 0 }] } },
        include: { product: true }
      });
      for (const ls of leftovers) {
        if (settledProductIds.has(ls.productId)) continue;
        const qty = Math.max(0, ls.quantity);
        const freeQty = Math.max(0, ls.freeQuantity || 0);
        if (qty > 0 || freeQty > 0) {
          await tx.product.update({
            where: { id: ls.productId },
            data: {
              currentStock: qty > 0 ? { increment: qty } : undefined,
              freeStock: freeQty > 0 ? { increment: freeQty } : undefined
            }
          });
          for (const [amount, isFree] of [[qty, false], [freeQty, true]] as [number, boolean][]) {
            if (amount <= 0) continue;
            await tx.stockMovement.create({
              data: {
                productId: ls.productId,
                type: 'LORRY_RETURN',
                quantity: amount,
                isFreeIssue: isFree,
                referenceId: loading.loadingNumber,
                notes: `Left on Lorry ${lorry.vehicleNumber} (not on the day sheet), unloaded at settlement`
              }
            });
          }
          extraNotes.push(`${qty + freeQty} x ${ls.product.name}`);
        }
        await tx.lorryStock.update({ where: { id: ls.id }, data: { quantity: 0, freeQuantity: 0 } });
      }

      // Day-end cash: the expected figure is kept, and any shortage is written on the sheet and
      // shown to the admin, instead of being overwritten by what was handed over
      // Only cash spent from the lorry's takings; bank or cheque payments did not come out of it
      const routeExpenses = await tx.expense.aggregate({ where: { loadingId, paymentMethod: 'CASH' }, _sum: { amount: true } });
      const sheetNow = await tx.lorryLoading.findUniqueOrThrow({ where: { id: loadingId } });
      const expectedCash = round2(Math.max(0, (sheetNow.cashCollected || 0) - (routeExpenses._sum.amount || 0)));
      const handedOver = cashHandover !== undefined && cashHandover !== null && cashHandover !== ''
        ? round2(parseFloat(cashHandover) || 0)
        : null;
      const sheetNotes: string[] = [notes?.trim() || loading.notes || ''];
      if (handedOver !== null) {
        const diff = round2(handedOver - expectedCash);
        if (diff < -0.009) {
          sheetNotes.push(`${CASH_SHORT_TAG} Rs. ${(-diff).toFixed(2)} (expected Rs. ${expectedCash.toFixed(2)}, handed over Rs. ${handedOver.toFixed(2)})]`);
        } else {
          sheetNotes.push(`[Day-end cash: expected Rs. ${expectedCash.toFixed(2)}, handed over Rs. ${handedOver.toFixed(2)}${diff > 0.009 ? `, over by Rs. ${diff.toFixed(2)}` : ''}]`);
        }
      }
      if (extraNotes.length > 0) {
        sheetNotes.push(`[Unloaded at settlement (not on the day sheet): ${extraNotes.join(', ')}]`);
      }

      // Mark Loading Sheet as SETTLED
      const settledLoading = await tx.lorryLoading.update({
        where: { id: loadingId },
        data: {
          status: 'SETTLED',
          settledAt: new Date(),
          totalReturnedItems: totalReturned + totalReturnedFree,
          notes: sheetNotes.filter(Boolean).join(' | ') || null
        },
        include: {
          lorry: { include: { route: true } },
          items: { include: { product: true } }
        }
      });

      return settledLoading;
    });

    res.json(settlementSummary);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 5.5 LORRY-TO-LORRY STOCK TRANSFERS & MUTUAL EXCHANGES
// ========================================================

// List recent transfers
app.get('/api/lorries/transfers', async (req: Request, res: Response) => {
  try {
    const { lorryId, limit } = req.query;
    const where: any = {};
    if (lorryId && typeof lorryId === 'string') {
      where.OR = [{ fromLorryId: lorryId }, { toLorryId: lorryId }];
    }

    const transfers = await prisma.lorryStockTransfer.findMany({
      where,
      orderBy: { transferredAt: 'desc' },
      take: limit ? parseInt(limit as string, 10) : 50,
      include: {
        items: true
      }
    });

    const lorryIds = Array.from(new Set(transfers.flatMap(t => [t.fromLorryId, t.toLorryId])));
    const productIds = Array.from(new Set(transfers.flatMap(t => t.items.map(i => i.productId))));

    const [lorries, products] = await Promise.all([
      prisma.lorry.findMany({
        where: { id: { in: lorryIds } },
        select: { id: true, vehicleNumber: true, driverName: true }
      }),
      prisma.product.findMany({
        where: { id: { in: productIds } },
        select: { id: true, name: true, sku: true, unit: true, unitPrice: true }
      })
    ]);

    const lorryMap = new Map(lorries.map(l => [l.id, l]));
    const productMap = new Map(products.map(p => [p.id, p]));

    const enriched = transfers.map(t => ({
      ...t,
      fromLorry: lorryMap.get(t.fromLorryId) || { id: t.fromLorryId, vehicleNumber: 'Unknown', driverName: 'N/A' },
      toLorry: lorryMap.get(t.toLorryId) || { id: t.toLorryId, vehicleNumber: 'Unknown', driverName: 'N/A' },
      items: t.items.map(item => ({
        ...item,
        product: productMap.get(item.productId) || { id: item.productId, name: 'Unknown', sku: '', unit: 'Unit', unitPrice: 0 }
      }))
    }));

    res.json(enriched);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Execute Lorry-to-Lorry Stock Transfer or Mutual Exchange
app.post('/api/lorries/transfer-stock', oneAtATime(req => `lorry-transfer:${[String(req.body?.fromLorryId), String(req.body?.toLorryId)].sort().join('|')}`), async (req: Request, res: Response) => {
  const { fromLorryId, toLorryId, items, exchangeItems, notes } = req.body;

  if (!fromLorryId || !toLorryId) {
    return res.status(400).json({ error: 'Both Source and Destination lorries are required.' });
  }

  if (fromLorryId === toLorryId) {
    return res.status(400).json({ error: 'Cannot transfer items to the same lorry.' });
  }

  const allLines = [...(Array.isArray(items) ? items : []), ...(Array.isArray(exchangeItems) ? exchangeItems : [])];
  if (allLines.some((i: any) => !i?.productId || (parseInt(i.quantity, 10) || 0) < 0 || (parseInt(i.freeQuantity, 10) || 0) < 0)) {
    return res.status(400).json({ error: 'Every line needs a product, and quantities cannot be below zero.' });
  }
  // One line per product, so the same product listed twice cannot take more than the lorry has
  const mergeLines = (list: any): any[] => {
    const byProduct = new Map<string, { productId: string; quantity: number; freeQuantity: number }>();
    for (const i of Array.isArray(list) ? list : []) {
      const cur = byProduct.get(i.productId) || { productId: i.productId, quantity: 0, freeQuantity: 0 };
      cur.quantity += wholeQty(i.quantity);
      cur.freeQuantity += wholeQty(i.freeQuantity);
      byProduct.set(i.productId, cur);
    }
    return Array.from(byProduct.values()).filter(l => l.quantity > 0 || l.freeQuantity > 0);
  };
  const forwardItems = mergeLines(items);
  const reverseItems = mergeLines(exchangeItems);

  if (forwardItems.length === 0 && reverseItems.length === 0) {
    return res.status(400).json({ error: 'At least one item must be selected for transfer or exchange.' });
  }

  try {
    // The same transfer sent again (a retry on a weak signal, or a double tap) within two
    // minutes is not moved a second time: the first one is returned instead.
    const sig = (lines: any[], dir: string) => lines.map(l => `${dir}:${l.productId}:${l.quantity}:${l.freeQuantity}`);
    const wantedSig = [...sig(forwardItems, 'F'), ...sig(reverseItems, 'R')].sort().join('|');
    const recentTransfers = await prisma.lorryStockTransfer.findMany({
      where: { fromLorryId, toLorryId, createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) } },
      include: { items: true },
      orderBy: { createdAt: 'desc' }
    });
    const repeat = recentTransfers.find(t =>
      [...sig(t.items.filter(i => i.direction !== 'REVERSE'), 'F'), ...sig(t.items.filter(i => i.direction === 'REVERSE'), 'R')].sort().join('|') === wantedSig
    );
    if (repeat) {
      return res.json({
        success: true,
        transferNumber: repeat.transferNumber,
        transferId: repeat.id,
        forwardCount: forwardItems.length,
        reverseCount: reverseItems.length,
        duplicate: true
      });
    }

    const result = await prisma.$transaction(async (tx) => {
      const [fromLorry, toLorry] = await Promise.all([
        tx.lorry.findUniqueOrThrow({ where: { id: fromLorryId }, include: { lorryStocks: true } }),
        tx.lorry.findUniqueOrThrow({ where: { id: toLorryId }, include: { lorryStocks: true } })
      ]);

      const fromStockMap = new Map(fromLorry.lorryStocks.map(s => [s.productId, s]));
      const toStockMap = new Map(toLorry.lorryStocks.map(s => [s.productId, s]));

      // 1. Verify forward stock (From -> To)
      for (const item of forwardItems) {
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;
        const available = fromStockMap.get(item.productId);
        const availQty = available?.quantity || 0;
        const availFreeQty = available?.freeQuantity || 0;

        const prod = await tx.product.findUnique({ where: { id: item.productId } });
        const prodName = prod?.name || 'Selected product';

        if (qty > availQty) {
          throw new Error(`Lorry ${fromLorry.vehicleNumber} only has ${availQty} units of "${prodName}" available (requested ${qty}).`);
        }
        if (freeQty > availFreeQty) {
          throw new Error(`Lorry ${fromLorry.vehicleNumber} only has ${availFreeQty} free units of "${prodName}" available (requested ${freeQty}).`);
        }
      }

      // 2. Verify reverse stock (To -> From Exchange)
      for (const item of reverseItems) {
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;
        const available = toStockMap.get(item.productId);
        const availQty = available?.quantity || 0;
        const availFreeQty = available?.freeQuantity || 0;

        const prod = await tx.product.findUnique({ where: { id: item.productId } });
        const prodName = prod?.name || 'Selected product';

        if (qty > availQty) {
          throw new Error(`Lorry ${toLorry.vehicleNumber} only has ${availQty} units of "${prodName}" available (requested ${qty}).`);
        }
        if (freeQty > availFreeQty) {
          throw new Error(`Lorry ${toLorry.vehicleNumber} only has ${availFreeQty} free units of "${prodName}" available (requested ${freeQty}).`);
        }
      }

      // Generate Transfer Number (e.g. TRF-20261120-001)
      const dateStr = businessDateStr();
      const transferNumber = await nextSequenceNumber(tx, 'lorryStockTransfer', 'transferNumber', `TRF-${dateStr}-`, 3);

      // Create Transfer Header Record
      const transfer = await tx.lorryStockTransfer.create({
        data: {
          transferNumber,
          fromLorryId,
          toLorryId,
          notes: notes?.trim() || null,
          transferredAt: new Date()
        }
      });

      // Find active daily loadings
      const [fromOpenSheet, toOpenSheet] = await Promise.all([
        tx.lorryLoading.findFirst({
          where: { lorryId: fromLorryId, status: { in: ['LOADED', 'IN_TRANSIT'] } },
          orderBy: { createdAt: 'desc' }
        }),
        tx.lorryLoading.findFirst({
          where: { lorryId: toLorryId, status: { in: ['LOADED', 'IN_TRANSIT'] } },
          orderBy: { createdAt: 'desc' }
        })
      ]);
      // A lorry receiving stock without an open day sheet gets one, so the stock is counted
      // and settled at day end instead of sitting on the lorry unnoticed
      const openSheetFor = async (lorry: any) => tx.lorryLoading.create({
        data: {
          loadingNumber: await nextSequenceNumber(tx, 'lorryLoading', 'loadingNumber', `LOAD-${businessDateStr()}-`, 3),
          lorryId: lorry.id,
          routeId: lorry.routeId,
          status: 'LOADED',
          notes: `Opened by stock transfer ${transferNumber}`
        }
      });
      const toLoading = toOpenSheet || (forwardItems.length > 0 ? await openSheetFor(toLorry) : null);
      const fromLoading = fromOpenSheet || (reverseItems.length > 0 ? await openSheetFor(fromLorry) : null);

      // 3. Apply Forward Transfers (fromLorry -> toLorry)
      for (const item of forwardItems) {
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;

        // Decrement From Lorry
        await tx.lorryStock.update({
          where: { lorryId_productId: { lorryId: fromLorryId, productId: item.productId } },
          data: {
            quantity: { decrement: qty },
            freeQuantity: { decrement: freeQty }
          }
        });

        // Increment To Lorry
        await tx.lorryStock.upsert({
          where: { lorryId_productId: { lorryId: toLorryId, productId: item.productId } },
          update: {
            quantity: { increment: qty },
            freeQuantity: { increment: freeQty }
          },
          create: {
            lorryId: toLorryId,
            productId: item.productId,
            quantity: qty,
            freeQuantity: freeQty
          }
        });

        // Record Transfer Item
        await tx.lorryStockTransferItem.create({
          data: {
            transferId: transfer.id,
            productId: item.productId,
            direction: 'FORWARD',
            quantity: qty,
            freeQuantity: freeQty
          }
        });

        // Record Stock Movements
        if (qty > 0) {
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'LORRY_TRANSFER',
              quantity: -qty,
              isFreeIssue: false,
              referenceId: transferNumber,
              notes: `Transferred from ${fromLorry.vehicleNumber} to ${toLorry.vehicleNumber}`
            }
          });
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'LORRY_TRANSFER',
              quantity: qty,
              isFreeIssue: false,
              referenceId: transferNumber,
              notes: `Received by ${toLorry.vehicleNumber} from ${fromLorry.vehicleNumber}`
            }
          });
        }

        // Adjust active loadings so evening settlement balances
        if (toLoading) {
          const existing = await tx.lorryLoadingItem.findFirst({
            where: { loadingId: toLoading.id, productId: item.productId }
          });
          if (existing) {
            await tx.lorryLoadingItem.update({
              where: { id: existing.id },
              data: { loadedQty: { increment: qty }, loadedFreeQty: { increment: freeQty } }
            });
          } else {
            await tx.lorryLoadingItem.create({
              data: {
                loadingId: toLoading.id,
                productId: item.productId,
                loadedQty: qty,
                loadedFreeQty: freeQty,
                soldQty: 0,
                freeQty: 0,
                returnedQty: 0,
                returnedFreeQty: 0,
                discrepancyQty: 0
              }
            });
          }
        }

        if (fromLoading) {
          // Not clamped at 0: stock leaving may include customer returns collected on the trip,
          // which settlement adds back in
          const existing = await tx.lorryLoadingItem.findFirst({
            where: { loadingId: fromLoading.id, productId: item.productId }
          });
          if (existing) {
            await tx.lorryLoadingItem.update({
              where: { id: existing.id },
              data: {
                loadedQty: existing.loadedQty - qty,
                loadedFreeQty: Math.max(0, (existing.loadedFreeQty || 0) - freeQty)
              }
            });
          } else {
            await tx.lorryLoadingItem.create({
              data: { loadingId: fromLoading.id, productId: item.productId, loadedQty: -qty, loadedFreeQty: 0, soldQty: 0, freeQty: 0, returnedQty: 0, returnedFreeQty: 0, discrepancyQty: 0 }
            });
          }
        }
      }

      // 4. Apply Reverse Exchange Transfers (toLorry -> fromLorry)
      for (const item of reverseItems) {
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;

        // Decrement To Lorry
        await tx.lorryStock.update({
          where: { lorryId_productId: { lorryId: toLorryId, productId: item.productId } },
          data: {
            quantity: { decrement: qty },
            freeQuantity: { decrement: freeQty }
          }
        });

        // Increment From Lorry
        await tx.lorryStock.upsert({
          where: { lorryId_productId: { lorryId: fromLorryId, productId: item.productId } },
          update: {
            quantity: { increment: qty },
            freeQuantity: { increment: freeQty }
          },
          create: {
            lorryId: fromLorryId,
            productId: item.productId,
            quantity: qty,
            freeQuantity: freeQty
          }
        });

        // Record Transfer Item
        await tx.lorryStockTransferItem.create({
          data: {
            transferId: transfer.id,
            productId: item.productId,
            direction: 'REVERSE',
            quantity: qty,
            freeQuantity: freeQty
          }
        });

        // Record Stock Movements
        if (qty > 0) {
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'LORRY_TRANSFER',
              quantity: -qty,
              isFreeIssue: false,
              referenceId: transferNumber,
              notes: `Exchange item sent from ${toLorry.vehicleNumber} to ${fromLorry.vehicleNumber}`
            }
          });
          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'LORRY_TRANSFER',
              quantity: qty,
              isFreeIssue: false,
              referenceId: transferNumber,
              notes: `Exchange item received by ${fromLorry.vehicleNumber} from ${toLorry.vehicleNumber}`
            }
          });
        }

        // Adjust active loadings
        if (fromLoading) {
          const existing = await tx.lorryLoadingItem.findFirst({
            where: { loadingId: fromLoading.id, productId: item.productId }
          });
          if (existing) {
            await tx.lorryLoadingItem.update({
              where: { id: existing.id },
              data: { loadedQty: { increment: qty }, loadedFreeQty: { increment: freeQty } }
            });
          } else {
            await tx.lorryLoadingItem.create({
              data: {
                loadingId: fromLoading.id,
                productId: item.productId,
                loadedQty: qty,
                loadedFreeQty: freeQty,
                soldQty: 0,
                freeQty: 0,
                returnedQty: 0,
                returnedFreeQty: 0,
                discrepancyQty: 0
              }
            });
          }
        }

        if (toLoading) {
          // Not clamped at 0: stock leaving may include customer returns collected on the trip,
          // which settlement adds back in
          const existing = await tx.lorryLoadingItem.findFirst({
            where: { loadingId: toLoading.id, productId: item.productId }
          });
          if (existing) {
            await tx.lorryLoadingItem.update({
              where: { id: existing.id },
              data: {
                loadedQty: existing.loadedQty - qty,
                loadedFreeQty: Math.max(0, (existing.loadedFreeQty || 0) - freeQty)
              }
            });
          } else {
            await tx.lorryLoadingItem.create({
              data: { loadingId: toLoading.id, productId: item.productId, loadedQty: -qty, loadedFreeQty: 0, soldQty: 0, freeQty: 0, returnedQty: 0, returnedFreeQty: 0, discrepancyQty: 0 }
            });
          }
        }
      }

      return {
        success: true,
        transferNumber,
        transferId: transfer.id,
        forwardCount: forwardItems.length,
        reverseCount: reverseItems.length
      };
    });

    res.json(result);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 6. CUSTOMER & CLIENT DIRECTORY
// ========================================================

// List customers
app.get('/api/customers', async (req: Request, res: Response) => {
  try {
    const { search, routeId } = req.query;
    const where: any = {};

    if (search && typeof search === 'string') {
      where.OR = [
        { name: { contains: search } },
        { code: { contains: search } },
        { phone: { contains: search } },
        { companyName: { contains: search } }
      ];
    }

    if (routeId && typeof routeId === 'string' && routeId !== 'ALL') {
      where.routeId = routeId;
    }

    const customers = await prisma.customer.findMany({
      where,
      include: {
        route: true,
        _count: { select: { orders: true, payments: true } }
      },
      orderBy: { name: 'asc' }
    });

    if (customers.length === 0) {
      return res.json([]);
    }

    const customerIds = customers.map(c => c.id);
    const customerOrders = await prisma.order.findMany({
      where: { customerId: { in: customerIds }, status: { not: 'CANCELLED' } },
      select: {
        id: true,
        customerId: true,
        status: true,
        paymentStatus: true,
        paymentMethod: true,
        netTotal: true,
        paidAmount: true,
        balanceAmount: true,
        createdAt: true,
        allocations: {
          select: {
            createdAt: true
          }
        }
      }
    });

    const ordersByCust = new Map<string, any[]>();
    for (const ord of customerOrders) {
      let list = ordersByCust.get(ord.customerId);
      if (!list) {
        list = [];
        ordersByCust.set(ord.customerId, list);
      }
      list.push(ord);
    }

    const currentSettings = getSettings();
    const enriched = customers.map(c => ({
      ...c,
      creditRisk: computeCustomerCreditRisk(c, ordersByCust.get(c.id) || [], currentSettings)
    }));

    res.json(enriched);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get single customer details with full credit risk and aging
app.get('/api/customers/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const customer = await prisma.customer.findUnique({
      where: { id },
      include: {
        route: true,
        _count: { select: { orders: true, payments: true } }
      }
    });

    if (!customer) {
      return res.status(404).json({ error: 'Customer not found' });
    }

    const customerOrders = await prisma.order.findMany({
      where: { customerId: id, status: { not: 'CANCELLED' } },
      select: {
        id: true,
        customerId: true,
        status: true,
        paymentStatus: true,
        paymentMethod: true,
        netTotal: true,
        paidAmount: true,
        balanceAmount: true,
        createdAt: true,
        allocations: {
          select: {
            createdAt: true
          }
        }
      }
    });

    const currentSettings = getSettings();
    const creditRisk = computeCustomerCreditRisk(customer, customerOrders, currentSettings);

    res.json({
      ...customer,
      creditRisk
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Verify Admin Passcode / PIN for Credit Stop Override
app.post('/api/customers/:id/verify-credit-override', async (req: Request, res: Response) => {
  try {
    const { passcode } = req.body;
    const result = await verifyAdminCreditPasscode(passcode, req.authUser?.id);
    if (result.lockedSeconds) {
      return res.status(429).json({
        authorized: false,
        error: `Too many wrong PIN attempts. Try again in ${Math.ceil(result.lockedSeconds / 60)} minute(s).`
      });
    }
    if (!result.authorized) {
      return res.status(403).json({
        authorized: false,
        error: 'Invalid Admin PIN or Password. Credit override rejected.'
      });
    }

    res.json({
      authorized: true,
      authorizedBy: result.authorizedBy,
      name: result.name
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Create customer
app.post('/api/customers', async (req: Request, res: Response) => {
  try {
    const { name, companyName, phone, deliveryAddress, city, routeId, pricingTier, discountPercentage, creditLimit, latitude, longitude } = req.body;

    if (!name || !phone || !deliveryAddress) {
      return res.status(400).json({ error: 'Name, Phone, and Delivery Address are required.' });
    }

    const code = await nextSequenceNumber(prisma, 'customer', 'code', 'CUST-', 3);

    // Only an admin sets a customer's price tier, discount and credit limit. A customer added
    // by a rep starts on standard terms with the default credit limit from Settings.
    const isAdmin = req.authUser?.role === 'ADMIN';
    const defaultCreditLimit = Number(getSettings().defaultCreditLimit) || 50000;

    const customer = await prisma.customer.create({
      data: {
        code,
        name: name.trim(),
        companyName: companyName?.trim() || null,
        phone: phone.trim(),
        deliveryAddress: deliveryAddress.trim(),
        city: city?.trim() || 'Local',
        routeId: routeId || null,
        pricingTier: isAdmin ? (pricingTier || 'STANDARD') : 'STANDARD',
        discountPercentage: isAdmin ? (parseFloat(discountPercentage || 0) || 0) : 0,
        creditLimit: isAdmin && creditLimit !== undefined && creditLimit !== null && creditLimit !== '' && !isNaN(parseFloat(creditLimit))
          ? parseFloat(creditLimit)
          : defaultCreditLimit,
        latitude: latitude !== undefined && latitude !== null && !isNaN(parseFloat(latitude)) ? parseFloat(latitude) : null,
        longitude: longitude !== undefined && longitude !== null && !isNaN(parseFloat(longitude)) ? parseFloat(longitude) : null
      },
      include: { route: true }
    });

    res.status(201).json(customer);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Update customer
app.put('/api/customers/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { name, companyName, phone, deliveryAddress, city, routeId, latitude, longitude } = req.body;
    // Money terms and the balance owed are changed by an admin only; a rep can update contact
    // details and location. (The balance owed normally changes only through bills and receipts.)
    const isAdmin = req.authUser?.role === 'ADMIN';
    const { pricingTier, discountPercentage, creditLimit, outstandingBalance } = isAdmin ? req.body : ({} as any);

    const updated = await prisma.customer.update({
      where: { id },
      data: {
        name: name?.trim(),
        companyName: companyName?.trim(),
        phone: phone?.trim(),
        deliveryAddress: deliveryAddress?.trim(),
        city: city?.trim(),
        routeId: routeId !== undefined ? routeId : undefined,
        pricingTier,
        discountPercentage: discountPercentage !== undefined ? parseFloat(discountPercentage) : undefined,
        creditLimit: creditLimit !== undefined ? parseFloat(creditLimit) : undefined,
        outstandingBalance: outstandingBalance !== undefined ? parseFloat(outstandingBalance) : undefined,
        latitude: latitude !== undefined ? (latitude !== null && !isNaN(parseFloat(latitude)) ? parseFloat(latitude) : null) : undefined,
        longitude: longitude !== undefined ? (longitude !== null && !isNaN(parseFloat(longitude)) ? parseFloat(longitude) : null) : undefined
      },
      include: { route: true }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Customer order history
app.get('/api/customers/:id/orders', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const orders = await prisma.order.findMany({
      where: { customerId: id },
      include: {
        lorry: true,
        route: true,
        items: { include: { product: true } },
        returns: { include: { product: true } }
      },
      orderBy: { createdAt: 'desc' }
    });
    res.json(orders);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get unpaid / partially paid bills for a customer (for Bill-to-Bill knock-off)
app.get('/api/customers/:id/unpaid-bills', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const unpaidOrders = await prisma.order.findMany({
      where: {
        customerId: id,
        paymentStatus: { in: ['UNPAID', 'PARTIAL'] },
        status: { not: 'CANCELLED' }
      },
      include: {
        lorry: true,
        route: true,
        items: { include: { product: true } },
        returns: { include: { product: true } },
        allocations: {
          include: { payment: true },
          orderBy: { createdAt: 'desc' }
        }
      },
      orderBy: { createdAt: 'asc' } // Oldest first (FIFO)
    });

    const now = new Date().getTime();
    const formatted = unpaidOrders.map(order => {
      // Dynamic balance calculation if balanceAmount wasn't explicitly populated
      const computedBalance = order.balanceAmount > 0
        ? order.balanceAmount
        : Math.max(0, order.netTotal - (order.paidAmount || 0));
      const daysOpen = Math.floor((now - new Date(order.createdAt).getTime()) / (1000 * 60 * 60 * 24));

      return {
        ...order,
        balanceAmount: computedBalance,
        daysOpen
      };
    });

    res.json(formatted);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get returnable products for a customer (strictly from completed sales bills)
app.get('/api/customers/:id/returnable-products', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;

    // 1. Fetch completed sales bills for this customer (not cancelled, has items)
    const orders = await prisma.order.findMany({
      where: {
        customerId: id,
        status: { not: 'CANCELLED' },
        items: { some: {} }
      },
      include: {
        items: {
          include: {
            product: true
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    // 2. Fetch all returns previously recorded for this customer
    const allCustomerReturns = await prisma.orderReturn.findMany({
      where: {
        order: {
          customerId: id,
          status: { not: 'CANCELLED' }
        }
      }
    });

    // Sum returned quantities per product
    const returnedQtyMap = new Map<string, number>();
    for (const ret of allCustomerReturns) {
      const cur = returnedQtyMap.get(ret.productId) || 0;
      returnedQtyMap.set(ret.productId, cur + ret.quantity);
    }

    // Map of productId -> aggregated info
    const productMap = new Map<string, {
      productId: string;
      product: any;
      latestUnitPrice: number;
      totalPurchasedQty: number;
      totalReturnedQty: number;
      maxReturnableQty: number;
      bills: {
        orderId: string;
        orderNumber: string;
        paperBillNumber: string | null;
        date: string;
        quantity: number;
        freeQuantity: number;
        unitPrice: number;
      }[];
    }>();

    for (const order of orders) {
      for (const item of order.items) {
        if (!item.product) continue;
        const pId = item.productId;
        const existing = productMap.get(pId);
        const billEntry = {
          orderId: order.id,
          orderNumber: order.orderNumber,
          paperBillNumber: order.paperBillNumber || null,
          date: (order.deliveredAt || order.createdAt).toISOString(),
          quantity: item.quantity,
          freeQuantity: item.freeQuantity || 0,
          unitPrice: item.unitPrice
        };

        if (!existing) {
          productMap.set(pId, {
            productId: pId,
            product: item.product,
            latestUnitPrice: item.unitPrice,
            totalPurchasedQty: item.quantity,
            totalReturnedQty: 0,
            maxReturnableQty: 0,
            bills: [billEntry]
          });
        } else {
          existing.totalPurchasedQty += item.quantity;
          existing.bills.push(billEntry);
        }
      }
    }

    const result: any[] = [];
    for (const [pId, entry] of productMap.entries()) {
      const retQty = returnedQtyMap.get(pId) || 0;
      entry.totalReturnedQty = retQty;
      entry.maxReturnableQty = Math.max(0, entry.totalPurchasedQty - retQty);
      result.push(entry);
    }

    // Sort: items with available returnable qty first, then alphabetically
    result.sort((a, b) => {
      if (a.maxReturnableQty > 0 && b.maxReturnableQty === 0) return -1;
      if (a.maxReturnableQty === 0 && b.maxReturnableQty > 0) return 1;
      return a.product.name.localeCompare(b.product.name);
    });

    res.json(result);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Record customer payment (settles credit balance owed with bill-to-bill knock-off)
app.post('/api/customers/:id/payments', oneAtATime(req => `customer:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const {
      amount,
      paymentMethod,
      chequeNumber,
      bankName,
      chequeDate,
      reference,
      notes,
      collectedBy,
      lorryId,
      allocations, // optional array of { orderId: string, amount: number }
      clientRef // optional unique id from the device, so a retried request is not recorded twice
    } = req.body;

    const payAmount = round2(parseFloat(amount));
    if (isNaN(payAmount) || payAmount <= 0) {
      return res.status(400).json({ error: 'Valid positive payment amount required.' });
    }

    const customer = await prisma.customer.findUniqueOrThrow({
      where: { id },
      include: { route: true }
    });

    // Idempotency: if this device already delivered this exact collection (e.g. the first
    // response was lost on a weak mobile connection), return the original receipt.
    const cleanClientRef = typeof clientRef === 'string' && clientRef.trim() ? `SYNC:${clientRef.trim()}` : null;
    if (cleanClientRef) {
      const alreadyRecorded = await prisma.customerPayment.findFirst({
        where: { customerId: id, reference: { contains: cleanClientRef } },
        include: { customer: true, lorry: true }
      });
      if (alreadyRecorded) {
        return res.status(200).json({
          message: `Payment already recorded. Receipt: ${alreadyRecorded.receiptNumber}.`,
          payment: alreadyRecorded,
          allocations: [],
          customer: alreadyRecorded.customer,
          duplicate: true
        });
      }
    }
    // Cash collected by a lorry is handed over at that lorry's day-end settlement, so it is added
    // to the open day sheet's expected cash. The tag lets a void take it off again.
    const isCash = (paymentMethod || 'CASH') === 'CASH';
    const dayCashSheet = isCash && lorryId
      ? await prisma.lorryLoading.findFirst({
          where: { lorryId, status: { in: ['LOADED', 'IN_TRANSIT'] } },
          orderBy: { createdAt: 'desc' }
        })
      : null;
    const dayCashTag = dayCashSheet ? `${DAY_CASH_TAG}${dayCashSheet.id}` : null;
    const storedReference = [reference?.trim(), cleanClientRef, dayCashTag].filter(Boolean).join(' | ') || null;

    // Generate unique receipt number: RCPT-YYYYMMDD-XXXX
    const dateStr = businessDateStr();
    const receiptNumber = await nextSequenceNumber(prisma, 'customerPayment', 'receiptNumber', `RCPT-${dateStr}-`, 4);

    // Execute in transaction: create payment receipt, create allocations, update bill balances, decrement customer balance
    const result = await prisma.$transaction(async (tx) => {
      const payment = await tx.customerPayment.create({
        data: {
          receiptNumber,
          customerId: id,
          amount: payAmount,
          paymentMethod: paymentMethod || 'CASH',
          chequeNumber: chequeNumber?.trim() || null,
          bankName: bankName?.trim() || null,
          chequeDate: chequeDate ? new Date(chequeDate) : null,
          chequeStatus: paymentMethod === 'CHEQUE' ? 'PENDING' : null,
          reference: storedReference,
          notes: notes?.trim() || null,
          collectedBy: collectedBy?.trim() || null,
          lorryId: lorryId || null
        } as any,
        include: {
          customer: true,
          lorry: true
        }
      });

      // Bill-to-Bill Knock-off Allocation
      let remainingToAllocate = payAmount;
      const allocationRecords = [];

      if (Array.isArray(allocations) && allocations.length > 0) {
        // Specific user-defined allocations
        for (const alloc of allocations) {
          const allocAmt = round2(parseFloat(alloc.amount));
          if (!(allocAmt > 0)) continue;

          const targetOrder = await tx.order.findUnique({ where: { id: alloc.orderId } });
          // Only this customer's own open bills can take the payment
          if (!targetOrder || targetOrder.customerId !== id || targetOrder.status === 'CANCELLED') continue;

          const currentPaid = targetOrder.paidAmount || 0;
          const currentBal = billDue(targetOrder);
          const applyAmt = round2(Math.min(allocAmt, currentBal, remainingToAllocate));
          if (applyAmt <= 0) continue;
          remainingToAllocate = round2(remainingToAllocate - applyAmt);
          const newPaid = round2(currentPaid + applyAmt);
          const { balance: newBal, status: newStatus } = billPaymentState(targetOrder.netTotal, newPaid);

          const createdAlloc = await tx.billPaymentAllocation.create({
            data: {
              paymentId: payment.id,
              orderId: targetOrder.id,
              amount: applyAmt,
              notes: `Allocated to Bill ${targetOrder.orderNumber}`
            }
          });
          allocationRecords.push(createdAlloc);

          await tx.order.update({
            where: { id: targetOrder.id },
            data: {
              paidAmount: newPaid,
              balanceAmount: newBal,
              cashReceived: newPaid,
              paymentStatus: newStatus
            }
          });
        }
      } else {
        // Automatic FIFO (First-In, First-Out) knock-off against oldest unpaid bills
        const unpaidBills = await tx.order.findMany({
          where: {
            customerId: id,
            paymentStatus: { in: ['UNPAID', 'PARTIAL'] },
            status: { not: 'CANCELLED' }
          },
          orderBy: { createdAt: 'asc' }
        });

        for (const bill of unpaidBills) {
          if (remainingToAllocate <= 0) break;

          const currentPaid = bill.paidAmount || 0;
          const currentBal = billDue(bill);
          if (currentBal <= 0) continue;

          const applyAmt = round2(Math.min(remainingToAllocate, currentBal));
          remainingToAllocate = round2(remainingToAllocate - applyAmt);

          const newPaid = round2(currentPaid + applyAmt);
          const { balance: newBal, status: newStatus } = billPaymentState(bill.netTotal, newPaid);

          const createdAlloc = await tx.billPaymentAllocation.create({
            data: {
              paymentId: payment.id,
              orderId: bill.id,
              amount: applyAmt,
              notes: `Auto FIFO knock-off for Bill ${bill.orderNumber}`
            }
          });
          allocationRecords.push(createdAlloc);

          await tx.order.update({
            where: { id: bill.id },
            data: {
              paidAmount: newPaid,
              balanceAmount: newBal,
              cashReceived: newPaid,
              paymentStatus: newStatus
            }
          });
        }
      }

      const updatedCustomer = await tx.customer.update({
        where: { id },
        data: {
          outstandingBalance: { decrement: payAmount }
        },
        include: { route: true }
      });

      if (dayCashSheet) {
        await tx.lorryLoading.update({
          where: { id: dayCashSheet.id },
          data: { cashCollected: { increment: payAmount } }
        });
      }

      return { payment, allocations: allocationRecords, customer: updatedCustomer };
    });

    res.status(201).json({
      message: `Payment of ${payAmount} recorded for ${customer.name}. Receipt: ${receiptNumber}.`,
      payment: result.payment,
      allocations: result.allocations,
      customer: result.customer
    });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// List customer payment receipts
app.get('/api/customers/:id/payments', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const payments = await prisma.customerPayment.findMany({
      where: { customerId: id },
      include: {
        lorry: true,
        allocations: {
          include: {
            order: {
              select: {
                id: true,
                orderNumber: true,
                netTotal: true,
                paperBillNumber: true
              }
            }
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });
    res.json(payments);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Void a customer payment receipt: take it off every bill it paid, add the amount back to
// what the customer owes, take its cash off an open lorry day sheet, and delete it.
async function voidCustomerPaymentTx(tx: any, payment: any) {
  // A bounced cheque has already been taken off its bills and added back to what the
  // customer owes. Voiding it must not do that a second time.
  const alreadyReversed = payment.chequeStatus === 'BOUNCED';
  // Revert allocations from orders
  for (const alloc of payment.allocations) {
    const order = await tx.order.findUnique({ where: { id: alloc.orderId } });
    if (order && !alreadyReversed) {
      const newPaid = round2(Math.max(0, (order.paidAmount || 0) - alloc.amount));
      const state = billPaymentState(order.netTotal, newPaid);

      await tx.order.update({
        where: { id: order.id },
        data: {
          paidAmount: newPaid,
          balanceAmount: state.balance,
          cashReceived: newPaid,
          paymentStatus: state.status
        }
      });
    }
    await tx.billPaymentAllocation.delete({ where: { id: alloc.id } });
  }

  if (!alreadyReversed) {
    await tx.customer.update({
      where: { id: payment.customerId },
      data: {
        outstandingBalance: { increment: payment.amount }
      }
    });
  }

  // Take the cash off the lorry's day-end figure again, if that day is still open
  const sheetMatch = (payment.reference || '').match(new RegExp(`${DAY_CASH_TAG}([\\w-]+)`));
  if (sheetMatch) {
    const sheet = await tx.lorryLoading.findUnique({ where: { id: sheetMatch[1] } });
    if (sheet && ['LOADED', 'IN_TRANSIT'].includes(sheet.status)) {
      await tx.lorryLoading.update({
        where: { id: sheet.id },
        data: { cashCollected: round2(Math.max(0, (sheet.cashCollected || 0) - payment.amount)) }
      });
    }
  }

  await tx.customerPayment.delete({ where: { id: payment.id } });
}

// Void / Delete customer payment (restores credit balance and reverses allocations)
app.delete('/api/customer-payments/:id', oneAtATime(req => `cheque:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const payment = await prisma.customerPayment.findUniqueOrThrow({
      where: { id },
      include: { allocations: true }
    });

    await prisma.$transaction(async (tx) => {
      await voidCustomerPaymentTx(tx, payment);
    });

    res.json({
      message: `Payment receipt ${payment.receiptNumber} voided. Customer balance restored by ${payment.amount}.`
    });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 6.1 CHEQUE MANAGEMENT (REP & OFFICE CHEQUES)
// ========================================================

// Get all cheques with search and status filtering
app.get('/api/cheques', async (req: Request, res: Response) => {
  try {
    const { status, search } = req.query;
    const where: any = {
      paymentMethod: 'CHEQUE'
    };

    if (status && status !== 'ALL') {
      where.chequeStatus = status;
    }

    if (search && typeof search === 'string' && search.trim() !== '') {
      const q = search.trim();
      where.OR = [
        { chequeNumber: { contains: q } },
        { bankName: { contains: q } },
        { receiptNumber: { contains: q } },
        { notes: { contains: q } },
        { customer: { name: { contains: q } } },
        { customer: { code: { contains: q } } }
      ];
    }

    const cheques = await prisma.customerPayment.findMany({
      where,
      orderBy: [
        { chequeDate: 'asc' },
        { createdAt: 'desc' }
      ],
      include: {
        customer: {
          include: { route: true }
        },
        lorry: true,
        allocations: {
          include: {
            order: true
          }
        }
      }
    });

    res.json(cheques);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get Cheque Management statistics & summary KPIs
app.get('/api/cheques/stats', async (_req: Request, res: Response) => {
  try {
    const allCheques = await prisma.customerPayment.findMany({
      where: { paymentMethod: 'CHEQUE' }
    });

    const now = lkDayEnd();

    let pendingCount = 0;
    let pendingAmount = 0;
    let maturedCount = 0;
    let maturedAmount = 0;
    let depositedCount = 0;
    let depositedAmount = 0;
    let clearedCount = 0;
    let clearedAmount = 0;
    let bouncedCount = 0;
    let bouncedAmount = 0;
    let totalCount = allCheques.length;
    let totalAmount = 0;

    for (const chq of allCheques) {
      const amt = chq.amount || 0;
      totalAmount += amt;
      const status = (chq as any).chequeStatus || 'PENDING';

      if (status === 'PENDING') {
        pendingCount++;
        pendingAmount += amt;
        if (chq.chequeDate && new Date(chq.chequeDate) <= now) {
          maturedCount++;
          maturedAmount += amt;
        }
      } else if (status === 'DEPOSITED') {
        depositedCount++;
        depositedAmount += amt;
      } else if (status === 'CLEARED') {
        clearedCount++;
        clearedAmount += amt;
      } else if (status === 'BOUNCED') {
        bouncedCount++;
        bouncedAmount += amt;
      }
    }

    res.json({
      totalCount,
      totalAmount,
      pendingCount,
      pendingAmount,
      maturedCount,
      maturedAmount,
      depositedCount,
      depositedAmount,
      clearedCount,
      clearedAmount,
      bouncedCount,
      bouncedAmount
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Update Cheque status (PENDING, DEPOSITED, CLEARED, BOUNCED)
app.put('/api/cheques/:id/status', oneAtATime(req => `cheque:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { status, depositBank, depositDate, clearedDate, bounceReason, notes } = req.body;

    if (!['PENDING', 'DEPOSITED', 'CLEARED', 'BOUNCED'].includes(status)) {
      return res.status(400).json({ error: 'Invalid cheque status.' });
    }

    const payment = await prisma.customerPayment.findUniqueOrThrow({
      where: { id },
      include: {
        allocations: {
          include: { order: true }
        },
        customer: true
      }
    });

    if (payment.paymentMethod !== 'CHEQUE') {
      return res.status(400).json({ error: 'This receipt is not a cheque.' });
    }
    const previousStatus = (payment as any).chequeStatus || 'PENDING';
    if (previousStatus === status && status !== 'DEPOSITED') {
      return res.json(await prisma.customerPayment.findUnique({
        where: { id },
        include: { customer: true, lorry: true, allocations: { include: { order: true } } }
      }));
    }

    await prisma.$transaction(async (tx) => {
      const updateData: any = {
        chequeStatus: status
      };

      if (notes !== undefined) updateData.notes = notes;

      if (status === 'DEPOSITED') {
        updateData.depositDate = depositDate ? new Date(depositDate) : new Date();
        if (depositBank) updateData.depositBank = depositBank.trim();
      } else if (status === 'CLEARED') {
        updateData.clearedDate = clearedDate ? new Date(clearedDate) : new Date();
      } else if (status === 'BOUNCED') {
        updateData.bouncedDate = new Date();
        updateData.bounceReason = bounceReason?.trim() || 'Payment bounced / returned by bank';
      }

      // If transition to BOUNCED: reverse order payments and restore customer outstanding credit
      if (status === 'BOUNCED' && previousStatus !== 'BOUNCED') {
        for (const alloc of payment.allocations) {
          const order = alloc.order;
          if (order) {
            const newPaid = round2(Math.max(0, (order.paidAmount || 0) - alloc.amount));
            const { balance: newBal, status: newStatus } = billPaymentState(order.netTotal, newPaid);

            await tx.order.update({
              where: { id: order.id },
              data: {
                paidAmount: newPaid,
                balanceAmount: newBal,
                paymentStatus: newStatus
              }
            });
          }
        }

        // Re-open debt on customer balance
        await tx.customer.update({
          where: { id: payment.customerId },
          data: {
            outstandingBalance: { increment: payment.amount }
          }
        });
      }

      // If recovering from a BOUNCED state back to PENDING/DEPOSITED/CLEARED
      if (previousStatus === 'BOUNCED' && status !== 'BOUNCED') {
        for (const alloc of payment.allocations) {
          const order = alloc.order;
          if (order) {
            const newPaid = round2(Math.min(order.netTotal, (order.paidAmount || 0) + alloc.amount));
            const { balance: newBal, status: newStatus } = billPaymentState(order.netTotal, newPaid);

            await tx.order.update({
              where: { id: order.id },
              data: {
                paidAmount: newPaid,
                balanceAmount: newBal,
                paymentStatus: newStatus
              }
            });
          }
        }

        // Decrement customer outstanding balance as cheque is no longer bounced
        await tx.customer.update({
          where: { id: payment.customerId },
          data: {
            outstandingBalance: { decrement: payment.amount }
          }
        });
      }

      await tx.customerPayment.update({
        where: { id },
        data: updateData
      });
    });

    const updated = await prisma.customerPayment.findUnique({
      where: { id },
      include: {
        customer: true,
        lorry: true,
        allocations: {
          include: { order: true }
        }
      }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Update Cheque details (edit Cheque #, bank, maturity date, notes)
app.put('/api/cheques/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { chequeNumber, bankName, chequeDate, notes, depositBank } = req.body;

    const data: any = {};
    if (chequeNumber !== undefined) data.chequeNumber = chequeNumber.trim();
    if (bankName !== undefined) data.bankName = bankName ? bankName.trim() : null;
    if (chequeDate !== undefined) data.chequeDate = chequeDate ? new Date(chequeDate) : null;
    if (notes !== undefined) data.notes = notes ? notes.trim() : null;
    if (depositBank !== undefined) data.depositBank = depositBank ? depositBank.trim() : null;

    const updated = await prisma.customerPayment.update({
      where: { id },
      data,
      include: {
        customer: true,
        lorry: true,
        allocations: {
          include: { order: true }
        }
      }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 7. ORDERS & BILL HISTORY
// ========================================================

// List orders with filter
app.get('/api/orders', async (req: Request, res: Response) => {
  try {
    const { status, lorryId, routeId, limit, from, to, startDate, endDate } = req.query;
    const where: any = {};
    if (status && typeof status === 'string' && status !== 'ALL') {
      where.status = status;
    }
    if (lorryId && typeof lorryId === 'string' && lorryId !== 'ALL') {
      where.lorryId = lorryId;
    }
    if (routeId && typeof routeId === 'string' && routeId !== 'ALL') {
      where.routeId = routeId;
    }
    const fromVal = (from || startDate) as string | undefined;
    const toVal = (to || endDate) as string | undefined;
    if (fromVal || toVal) {
      where.createdAt = {};
      if (fromVal) {
        where.createdAt.gte = new Date(fromVal);
      }
      if (toVal) {
        where.createdAt.lte = new Date(toVal);
      }
    }

    const orders = await prisma.order.findMany({
      where,
      include: {
        customer: true,
        lorry: true,
        route: true,
        items: { include: { product: true } },
        returns: { include: { product: true } }
      },
      orderBy: { createdAt: 'desc' },
      take: limit ? parseInt(limit as string, 10) : undefined
    });

    res.json(orders);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get single order
// Offline bills that were saved despite a problem (credit stop, not enough stock showing),
// because the goods had already been handed over. An admin checks each one.
// Settled day sheets where less cash was handed over than expected
app.get('/api/day-sheets/cash-shortages', async (req: Request, res: Response) => {
  if (req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can see cash shortages.' });
  }
  try {
    const sheets = await prisma.lorryLoading.findMany({
      where: { notes: { contains: CASH_SHORT_TAG } },
      include: { lorry: true },
      orderBy: { date: 'desc' }
    });
    res.json(sheets.map(sh => {
      const text = sh.notes || '';
      const start = text.indexOf(CASH_SHORT_TAG);
      const end = text.indexOf(']', start);
      return { ...sh, shortageText: text.slice(start + CASH_SHORT_TAG.length, end > start ? end : undefined).trim() };
    }));
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/day-sheets/:id/mark-cash-checked', async (req: Request, res: Response) => {
  if (req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can do this.' });
  }
  try {
    const sheet = await prisma.lorryLoading.findUniqueOrThrow({ where: { id: req.params.id } });
    if (!(sheet.notes || '').includes(CASH_SHORT_TAG)) return res.json(sheet);
    const reviewer = (await prisma.user.findUnique({ where: { id: req.authUser.id } }))?.fullName || 'admin';
    const updated = await prisma.lorryLoading.update({
      where: { id: sheet.id },
      data: {
        notes: (sheet.notes || '').replace(CASH_SHORT_TAG, `[Cash short, checked by ${reviewer} on ${lkDateDash(new Date())}:`)
      }
    });
    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.get('/api/orders/needs-review', async (req: Request, res: Response) => {
  if (req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can review flagged bills.' });
  }
  try {
    const orders = await prisma.order.findMany({
      where: { notes: { contains: NEEDS_REVIEW_TAG }, status: { not: 'CANCELLED' } },
      include: { customer: true, lorry: true },
      orderBy: { createdAt: 'desc' }
    });
    res.json(orders.map(o => {
      const start = (o.notes || '').indexOf(NEEDS_REVIEW_TAG);
      const end = (o.notes || '').indexOf(']', start);
      const reason = start >= 0
        ? (o.notes || '').slice(start + NEEDS_REVIEW_TAG.length, end > start ? end : undefined).trim()
        : '';
      return { ...o, reviewReason: reason };
    }));
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/orders/:id/mark-reviewed', async (req: Request, res: Response) => {
  if (req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can review flagged bills.' });
  }
  try {
    const order = await prisma.order.findUniqueOrThrow({ where: { id: req.params.id } });
    if (!(order.notes || '').includes(NEEDS_REVIEW_TAG)) {
      return res.json(order);
    }
    const reviewer = (await prisma.user.findUnique({ where: { id: req.authUser.id } }))?.fullName || 'admin';
    const updated = await prisma.order.update({
      where: { id: order.id },
      data: {
        notes: (order.notes || '').replace(NEEDS_REVIEW_TAG, `[Reviewed by ${reviewer} on ${lkDateDash(new Date())}:`)
      }
    });
    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.get('/api/orders/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const order = await prisma.order.findUniqueOrThrow({
      where: { id },
      include: {
        customer: true,
        lorry: true,
        route: true,
        items: { include: { product: true } },
        returns: { include: { product: true } },
        // Receipts that paid this bill (the bill editor needs to know what is already paid)
        allocations: { include: { payment: { select: { id: true, receiptNumber: true, paymentMethod: true, chequeStatus: true, amount: true } } } }
      }
    });
    res.json(order);
  } catch (error: any) {
    res.status(404).json({ error: 'Order not found' });
  }
});

// Create counter POS order (Direct warehouse sale for Walk-in or direct customers)
app.post('/api/orders', oneAtATime(req => `customer:${req.body?.customerId || 'walk-in'}`), async (req: Request, res: Response) => {
  const {
    customerId,
    walkInName,
    walkInPhone,
    paperBillNumber,
    items,
    returnItems,
    notes,
    paymentStatus,
    paymentMethod,
    cashReceived,
    chequeNumber,
    bankName,
    chequeDate,
    lorryId,
    settlePreviousBills
  } = req.body;

  if (lorryId) {
    // Forward to lorry bill entry logic
    return res.redirect(307, `/api/lorries/${lorryId}/bills`);
  }

  if ((!Array.isArray(items) || items.length === 0) && (!Array.isArray(returnItems) || returnItems.length === 0)) {
    return res.status(400).json({ error: 'At least one bill item or return item is required for the bill.' });
  }

  // Idempotency Check: the same counter bill sent again (offline sync retry, double tap) has the
  // same paper bill number, customer and sold lines. A reused paper bill number on a different
  // bill, or a lorry bill with the same number, is a different sale and must be saved.
  const cleanPaperBill = typeof paperBillNumber === 'string' && paperBillNumber.trim().length > 0 ? paperBillNumber.trim() : null;
  if (cleanPaperBill) {
    try {
      const isWalkIn = !customerId || customerId === 'walk-in' || customerId === 'WALK-IN';
      const existingOrder = await findDuplicateBill(
        prisma,
        { paperBillNumber: cleanPaperBill, customerId: isWalkIn ? null : customerId, lorryId: null, items, returnItems },
        {
          customer: true,
          items: { include: { product: true } },
          returns: { include: { product: true } }
        }
      );
      if (existingOrder) {
        console.log(`[Idempotency] Direct order with paperBillNumber "${cleanPaperBill}" already exists (${existingOrder.orderNumber}). Returning existing.`);
        return res.json(existingOrder);
      }
    } catch (e) {
      console.warn('[Idempotency] Failed paperBillNumber check in /api/orders', e);
    }
  }

  try {
    const isOfflineSync = req.body.offlineSync === true;
    const reviewReasons: string[] = [];
    const newOrder = await prisma.$transaction(async (tx) => {
      let customer;
      if (!customerId || customerId === 'walk-in' || customerId === 'WALK-IN') {
        customer = await tx.customer.findUnique({ where: { code: 'WALK-IN' } });
        if (!customer) {
          customer = await tx.customer.create({
            data: {
              code: 'WALK-IN',
              name: walkInName ? `Walk-in: ${walkInName.trim()}` : 'Walk-in Cash Customer',
              companyName: 'Counter Customer',
              phone: walkInPhone?.trim() || '—',
              deliveryAddress: 'Direct Warehouse Sales Counter',
              city: 'Warehouse Counter',
              pricingTier: 'STANDARD',
              discountPercentage: 0.0,
              creditLimit: 0,
              outstandingBalance: 0
            }
          });
        }
      } else {
        customer = await tx.customer.findUniqueOrThrow({ where: { id: customerId } });
      }

      let subtotal = 0;
      let totalItemDiscounts = 0;
      let totalBilledUnits = 0;
      let totalFreeUnits = 0;
      const orderItemsToCreate = [];

      // Stock log rows are written once the bill number is known (see below)
      const pendingStockMovements: { productId: string; quantity: number; isFreeIssue: boolean }[] = [];

      for (const item of (Array.isArray(items) ? items : [])) {
        const product = await tx.product.findUniqueOrThrow({ where: { id: item.productId } });
        const qty = parseInt(item.quantity, 10) || 0;
        const freeQty = parseInt(item.freeQuantity, 10) || 0;
        const totalNeeded = qty + freeQty;

        if (qty <= 0 && freeQty <= 0) continue;

        const availableRegular = product.currentStock;
        const availableFree = product.freeStock;
        const totalAvailable = availableRegular + availableFree;

        if (totalAvailable < totalNeeded) {
          const shortMsg = `Insufficient warehouse stock for "${product.name}". Available: ${availableRegular} regular + ${availableFree} free (${totalAvailable} total), required: ${qty} sold + ${freeQty} free (${totalNeeded} total)`;
          // An offline bill: the goods were already handed over, so the sale is recorded and flagged
          if (!isOfflineSync) throw new Error(shortMsg);
          reviewReasons.push(`warehouse showed only ${totalAvailable} of "${product.name}" but ${totalNeeded} were billed`);
        }

        const itemUnitPrice = item.unitPrice !== undefined && !isNaN(parseFloat(item.unitPrice)) && parseFloat(item.unitPrice) >= 0
          ? parseFloat(item.unitPrice)
          : product.unitPrice;

        const itemDiscountPercent = item.discountPercent !== undefined && !isNaN(parseFloat(item.discountPercent)) && parseFloat(item.discountPercent) >= 0
          ? parseFloat(item.discountPercent)
          : 0;

        let itemDiscountAmount = item.discountAmount !== undefined && !isNaN(parseFloat(item.discountAmount)) && parseFloat(item.discountAmount) >= 0
          ? parseFloat(item.discountAmount)
          : 0;

        const rawItemGross = round2(itemUnitPrice * qty);
        if (itemDiscountPercent > 0 && itemDiscountAmount === 0) {
          itemDiscountAmount = (rawItemGross * itemDiscountPercent) / 100;
        }
        itemDiscountAmount = round2(Math.min(itemDiscountAmount, rawItemGross));

        const lineTotal = round2(Math.max(0, rawItemGross - itemDiscountAmount));
        subtotal += rawItemGross;
        totalItemDiscounts += itemDiscountAmount;
        totalBilledUnits += qty;
        totalFreeUnits += freeQty;

        orderItemsToCreate.push({
          productId: product.id,
          quantity: qty,
          freeQuantity: freeQty,
          unitPrice: itemUnitPrice,
          discountPercent: itemDiscountPercent,
          discountAmount: itemDiscountAmount,
          lineTotal,
          // Today's cost is kept on the line, so a later cost change does not change this sale's profit
          unitCost: product.costPrice || 0
        });

        // Deduct from Warehouse Stock (Promotional free units consume freeStock first)
        const deductFromFree = Math.min(Math.max(0, availableFree), freeQty);
        const freeRemainder = freeQty - deductFromFree;
        const deductFromRegular = qty + freeRemainder;

        await tx.product.update({
          where: { id: product.id },
          data: {
            currentStock: deductFromRegular > 0 ? { decrement: deductFromRegular } : undefined,
            freeStock: deductFromFree > 0 ? { decrement: deductFromFree } : undefined
          }
        });

        if (deductFromRegular > 0) {
          pendingStockMovements.push({ productId: product.id, quantity: deductFromRegular, isFreeIssue: false });
        }
        if (deductFromFree > 0) {
          pendingStockMovements.push({ productId: product.id, quantity: deductFromFree, isFreeIssue: true });
        }
      }

      // A return-only bill (customer brings goods back, buys nothing) is allowed
      const hasReturnLines = Array.isArray(returnItems) && returnItems.some((r: any) => (parseInt(r?.quantity, 10) || 0) > 0);
      if (orderItemsToCreate.length === 0 && !hasReturnLines) {
        throw new Error('All bill item quantities are zero.');
      }

      // Process Returns & Damages
      let returnAmount = 0;
      const orderReturnsToCreate: any[] = [];
      if (Array.isArray(returnItems) && returnItems.length > 0) {
        for (const ret of returnItems) {
          const retQty = parseInt(ret.quantity, 10) || 0;
          if (retQty <= 0) continue;

          const retProduct = await tx.product.findUniqueOrThrow({ where: { id: ret.productId } });

          // STRICT CHECK: Customer must have purchased this product in a completed bill
          if (customer && customer.code !== 'WALK-IN') {
            const purchasedRecord = await tx.orderItem.findFirst({
              where: {
                productId: ret.productId,
                order: {
                  customerId: customer.id,
                  status: { not: 'CANCELLED' }
                }
              }
            });
            if (!purchasedRecord) {
              const noPurchaseMsg = `Cannot return "${retProduct.name}": ${customer.name} has no completed purchase bill records for this product.`;
              // An offline bill already happened in the shop: save it and let an admin check it
              if (!isOfflineSync) throw new Error(noPurchaseMsg);
              reviewReasons.push(`return of "${retProduct.name}", which ${customer.name} has no bill for`);
            }
          }
          const retUnitPrice = ret.unitPrice !== undefined && !isNaN(parseFloat(ret.unitPrice)) && parseFloat(ret.unitPrice) >= 0
            ? parseFloat(ret.unitPrice)
            : retProduct.unitPrice;
          const retTotal = round2(retQty * retUnitPrice);
          returnAmount += retTotal;
          const returnType = ret.returnType === 'RESALE' ? 'RESALE' : 'DAMAGE';

          orderReturnsToCreate.push({
            productId: retProduct.id,
            quantity: retQty,
            unitPrice: retUnitPrice,
            total: retTotal,
            returnType,
            reason: ret.reason?.trim() || (returnType === 'DAMAGE' ? 'Market return / Damaged / Expired' : 'Good condition return'),
            unitCost: retProduct.costPrice || 0
          });

          if (returnType === 'RESALE') {
            // Good condition items returned to inventory (warehouse stock)
            await tx.product.update({
              where: { id: retProduct.id },
              data: { currentStock: { increment: retQty } }
            });
            await tx.stockMovement.create({
              data: {
                productId: retProduct.id,
                type: 'RETURN',
                quantity: retQty,
                isFreeIssue: false,
                referenceId: paperBillNumber?.trim() || null,
                notes: `Counter customer return in good condition (Bill #${paperBillNumber || 'Counter'})`
              }
            });
          } else {
            // Damaged/Expired items tracked in damageStock - never mixed into sellable stock
            await tx.product.update({
              where: { id: retProduct.id },
              data: { damageStock: { increment: retQty } }
            });
            await tx.stockMovement.create({
              data: {
                productId: retProduct.id,
                type: 'DAMAGE_RETURN',
                quantity: retQty,
                isFreeIssue: false,
                referenceId: paperBillNumber?.trim() || null,
                notes: `Counter customer return - Damaged/Expired (Bill #${paperBillNumber || 'Counter'}: ${ret.reason || 'Damage'})`
              }
            });
          }
        }
      }

      const reqDiscountAmount = req.body.discountAmount !== undefined ? parseFloat(req.body.discountAmount) : null;
      const reqDiscountPercent = req.body.discountPercentage !== undefined ? parseFloat(req.body.discountPercentage) : null;

      const subtotalAfterItemDiscounts = Math.max(0, subtotal - totalItemDiscounts);
      let billDiscountAmount = 0;
      let finalDiscountPercentage = 0;

      if (reqDiscountAmount !== null && !isNaN(reqDiscountAmount) && reqDiscountAmount >= 0) {
        billDiscountAmount = round2(reqDiscountAmount);
        finalDiscountPercentage = subtotalAfterItemDiscounts > 0 ? (billDiscountAmount / subtotalAfterItemDiscounts) * 100 : 0;
      } else if (reqDiscountPercent !== null && !isNaN(reqDiscountPercent) && reqDiscountPercent >= 0) {
        finalDiscountPercentage = reqDiscountPercent;
        billDiscountAmount = round2((subtotalAfterItemDiscounts * reqDiscountPercent) / 100);
      } else {
        finalDiscountPercentage = customer.discountPercentage || 0;
        billDiscountAmount = round2((subtotalAfterItemDiscounts * finalDiscountPercentage) / 100);
      }

      const totalDiscountAmount = round2(totalItemDiscounts + billDiscountAmount);

      const reqAppliedCredit = req.body.appliedCreditAmount !== undefined ? parseFloat(req.body.appliedCreditAmount) : 0;
      const customerReturnCredit = customer.returnCreditBalance || 0;
      const appliedCreditAmount = round2(Math.min(Math.max(0, reqAppliedCredit || 0), customerReturnCredit));

      const bottleEx = await bottleExchangeFor(tx, req);

      subtotal = round2(subtotal);
      returnAmount = round2(returnAmount);
      const netBeforeCredit = round2(Math.max(0, subtotal - totalDiscountAmount - returnAmount));
      const netTotal = round2(Math.max(0, netBeforeCredit - appliedCreditAmount) + bottleEx.bottleChargeAmount);

      const isCheque = paymentMethod === 'CHEQUE';
      // Cash handed back as change is not part of the sale, so the amount paid is capped at the bill total.
      // Payment status is always worked out here, never taken from the device.
      const tenderedAmount = isCheque
        ? netTotal
        : round2(parseFloat(cashReceived !== undefined && cashReceived !== '' ? cashReceived : (paymentMethod === 'CASH' ? netTotal : 0)) || 0);
      const paidAmount = round2(Math.min(Math.max(0, tenderedAmount), netTotal));
      const { balance: balanceAmount, status: calculatedPaymentStatus } = billPaymentState(netTotal, paidAmount);

      // Enforce Hard Credit Stop for registered customers if credit/unpaid
      let orderNotes = notes?.trim() || (walkInName ? `Walk-in: ${walkInName}` : 'Warehouse Direct Counter Sale');
      const priceOverrideTag = await enforcePricingLimits(tx, req, {
        customer,
        items: orderItemsToCreate,
        returns: orderReturnsToCreate,
        gross: subtotal,
        totalDiscount: totalDiscountAmount,
        isOfflineSync,
        reviewReasons
      });
      if (priceOverrideTag) orderNotes = `${orderNotes} | ${priceOverrideTag}`;
      if (customer.code !== 'WALK-IN' && (balanceAmount > 0 || paymentMethod === 'CREDIT')) {
        const unpaidCustomerOrders = await tx.order.findMany({
          where: {
            customerId: customer.id,
            paymentStatus: { in: ['UNPAID', 'PARTIAL'] },
            status: { not: 'CANCELLED' }
          },
          select: {
            createdAt: true,
            netTotal: true,
            paidAmount: true,
            balanceAmount: true
          }
        });

        const sysSettings = getSettings();
        const maxAllowedDays = typeof sysSettings.maxCreditDays === 'number' && sysSettings.maxCreditDays > 0 ? sysSettings.maxCreditDays : 30;
        const nowMs = Date.now();
        const ONE_DAY_MS = 1000 * 60 * 60 * 24;
        let oldestDays = 0;
        for (const uOrder of unpaidCustomerOrders) {
          // A bill with nothing left to pay (e.g. a leftover fraction of a cent) is not overdue
          if (billDue(uOrder) <= 0) continue;
          const dOpen = Math.max(0, Math.floor((nowMs - new Date(uOrder.createdAt).getTime()) / ONE_DAY_MS));
          if (dOpen > oldestDays) oldestDays = dOpen;
        }

        const isOverdue = oldestDays > maxAllowedDays;
        const isExceedLimit = (customer.creditLimit || 0) > 0 && ((customer.outstandingBalance || 0) + balanceAmount) > (customer.creditLimit || 0);

        if (isOverdue || isExceedLimit) {
          const { adminOverridePasscode } = req.body;
          const authCheck = await verifyAdminCreditPasscode(adminOverridePasscode, req.authUser?.id);
          if (!authCheck.authorized && isOfflineSync) {
            // An offline bill: the goods were already handed over on credit, so record it and flag it
            reviewReasons.push(isOverdue
              ? `credit sale while the customer has bills ${oldestDays} days overdue (terms: ${maxAllowedDays} days)`
              : `credit sale takes the customer over the credit limit (Rs. ${(customer.creditLimit || 0).toLocaleString()})`);
          } else if (!authCheck.authorized) {
            const reason = isOverdue
              ? `Customer has unpaid bills ${oldestDays} days overdue (allowed credit terms: ${maxAllowedDays} days).`
              : `Customer outstanding balance will exceed credit limit (Rs. ${(customer.creditLimit || 0).toLocaleString()}).`;
            throw new Error(`HARD CREDIT STOP: ${reason} Admin Passcode is required to authorize credit sale. Or switch payment to CASH/CHEQUE.`);
          }
          if (authCheck.authorized) {
            const authTag = `[Credit Override Authorized by ${authCheck.name}]`;
            orderNotes = orderNotes ? `${orderNotes} | ${authTag}` : authTag;
          }
        }
      }

      const todayStr = businessDateStr();
      const isPureReturn = orderItemsToCreate.length === 0 && returnAmount > 0;
      const isExchangeOrder = Boolean(req.body.isExchangeOrder) || ((Array.isArray(items) && items.length > 0) && (Array.isArray(returnItems) && returnItems.length > 0));
      const orderPrefix = isPureReturn ? 'RET' : (isExchangeOrder ? 'EXC' : 'ORD');
      const orderNumber = await nextSequenceNumber(tx, 'order', 'orderNumber', `${orderPrefix}-${todayStr}-`, 4);

      const createdOrder = await tx.order.create({
        data: {
          orderNumber,
          paperBillNumber: paperBillNumber?.trim() || null,
          customerId: customer.id,
          lorryId: req.body.lorryId || null,
          routeId: req.body.routeId || customer.routeId || null,
          status: 'DELIVERED',
          paymentStatus: calculatedPaymentStatus,
          paymentMethod: paymentMethod || 'CASH',
          chequeNumber: isCheque ? (chequeNumber?.trim() || null) : null,
          bankName: isCheque ? (bankName?.trim() || null) : null,
          chequeDate: isCheque && chequeDate ? new Date(chequeDate) : (isCheque ? new Date() : null),
          subtotal,
          discountPercentage: finalDiscountPercentage,
          discountAmount: totalDiscountAmount,
          taxAmount: 0.0,
          returnAmount,
          appliedCreditAmount,
          isExchangeOrder,
          deliveredBottles: bottleEx.deliveredBottles,
          returnedGoodBottles: bottleEx.returnedGoodBottles,
          damagedBottles: bottleEx.damagedBottles,
          missingBottles: bottleEx.missingCharged,
          retainedBottles: bottleEx.missingRetained,
          bottleChargeAmount: bottleEx.bottleChargeAmount,
          netTotal,
          cashReceived: isCheque ? 0 : paidAmount,
          paidAmount,
          balanceAmount,
          notes: reviewReasons.length > 0
            ? `${orderNotes} | ${NEEDS_REVIEW_TAG} Offline bill: ${reviewReasons.join('; ')}]`
            : orderNotes,
          items: {
            create: orderItemsToCreate
          },
          returns: {
            create: orderReturnsToCreate
          }
        } as any,
        include: {
          customer: true,
          items: { include: { product: true } },
          returns: { include: { product: true } }
        }
      });

      // Apply Empty Bottle Ledger Transaction
      await applyBottleExchangeTx(tx, customer, bottleEx, createdOrder.id, req.body.lorryId || null, req.body.userId || null);

      // If paid by Cheque, create CustomerPayment for Cheque Management
      if (isCheque && netTotal > 0) {
        const startOfToday = lkDayStart();
        const endOfToday = lkDayEnd();
        const rcptNum = await nextSequenceNumber(tx, 'customerPayment', 'receiptNumber', `RCPT-${todayStr}-`, 4);

        const chqPayment = await tx.customerPayment.create({
          data: {
            receiptNumber: rcptNum,
            customerId: customer.id,
            amount: netTotal,
            paymentMethod: 'CHEQUE',
            chequeNumber: chequeNumber?.trim() || `CHQ-${createdOrder.orderNumber}`,
            bankName: bankName?.trim() || null,
            chequeDate: chequeDate ? new Date(chequeDate) : new Date(),
            chequeStatus: 'PENDING',
            notes: `Counter Cheque Payment for ${createdOrder.orderNumber}`,
            collectedBy: 'Warehouse Counter',
            lorryId: null
          } as any
        });

        await tx.billPaymentAllocation.create({
          data: {
            paymentId: chqPayment.id,
            orderId: createdOrder.id,
            amount: netTotal,
            notes: `Counter bill payment via Cheque #${chequeNumber?.trim() || 'N/A'}`
          }
        });
      }

      // Record Stock Movement Outbound: one row per stock bucket (regular / free issue).
      // Previously each sale was logged twice, doubling outbound figures in the stock report.
      for (const mv of pendingStockMovements) {
        await tx.stockMovement.create({
          data: {
            productId: mv.productId,
            type: 'OUTBOUND',
            quantity: -mv.quantity,
            isFreeIssue: mv.isFreeIssue,
            referenceId: createdOrder.orderNumber,
            notes: mv.isFreeIssue
              ? `Counter Sale ${createdOrder.orderNumber} to ${customer.name} (free issue, Cost: Rs. 0.00)`
              : `Counter Sale ${createdOrder.orderNumber} to ${customer.name}`
          }
        });
      }

      // Deduct applied return credit or add surplus return credit to customer's account
      if (appliedCreditAmount > 0 && customer.code !== 'WALK-IN') {
        await tx.customer.update({
          where: { id: customer.id },
          data: { returnCreditBalance: { decrement: appliedCreditAmount } }
        });
      }

      const billGross2 = Math.max(0, subtotal - totalDiscountAmount);
      const surplusReturnCredit2 = Math.max(0, returnAmount - billGross2);
      if (surplusReturnCredit2 > 0 && customer.code !== 'WALK-IN') {
        await tx.customer.update({
          where: { id: customer.id },
          data: { returnCreditBalance: { increment: surplusReturnCredit2 } }
        });
      }

      // If credit given and customer is an account holder
      if (calculatedPaymentStatus !== 'PAID' && customer.code !== 'WALK-IN') {
        const remainingCredit = balanceAmount;
        if (remainingCredit > 0) {
          await tx.customer.update({
            where: { id: customer.id },
            data: { outstandingBalance: { increment: remainingCredit } }
          });
        }
      }

      // Settle previous bills if provided for warehouse direct customer
      const settledReceipts: any[] = [];
      if (Array.isArray(settlePreviousBills) && settlePreviousBills.length > 0 && customer.code !== 'WALK-IN') {
        const startOfToday = lkDayStart();
        const endOfToday = lkDayEnd();

        for (const prevBill of settlePreviousBills) {
          const prevPayAmount = parseFloat(prevBill.amount);
          if (isNaN(prevPayAmount) || prevPayAmount <= 0) continue;

          const targetOrder = await tx.order.findUnique({ where: { id: prevBill.orderId } });
          // Only this customer's own bills can be settled here
          if (!targetOrder || targetOrder.customerId !== customer.id || targetOrder.status === 'CANCELLED') continue;

          const currentPaid = targetOrder.paidAmount || 0;
          const currentBal = billDue(targetOrder);
          const applyAmt = round2(Math.min(prevPayAmount, currentBal));
          if (applyAmt <= 0) continue;

          const rcptNum: string = await nextSequenceNumber(tx, 'customerPayment', 'receiptNumber', `RCPT-${todayStr}-`, 4);

          const paymentReceipt: any = await tx.customerPayment.create({
            data: {
              receiptNumber: rcptNum,
              customerId: customer.id,
              amount: applyAmt,
              paymentMethod: prevBill.paymentMethod || 'CASH',
              // Paid with the same cheque as this bill: keep its details (see the lorry bill route)
              ...((prevBill.paymentMethod || 'CASH') === 'CHEQUE' ? {
                chequeNumber: chequeNumber?.trim() || `CHQ-${orderNumber}`,
                bankName: bankName?.trim() || null,
                chequeDate: chequeDate ? new Date(chequeDate) : null
              } : {}),
              notes: `Cleared Previous Bill ${targetOrder.orderNumber} at Sales Counter`,
              collectedBy: 'Warehouse Counter'
            }
          });

          await tx.billPaymentAllocation.create({
            data: {
              paymentId: paymentReceipt.id,
              orderId: targetOrder.id,
              amount: applyAmt,
              notes: `Counter knock-off on ${orderNumber}`
            }
          });

          const updatedPaid = round2(currentPaid + applyAmt);
          const { balance: updatedBal, status: updatedStatus } = billPaymentState(targetOrder.netTotal, updatedPaid);

          await tx.order.update({
            where: { id: targetOrder.id },
            data: {
              paidAmount: updatedPaid,
              balanceAmount: updatedBal,
              cashReceived: updatedPaid,
              paymentStatus: updatedStatus
            }
          });

          await tx.customer.update({
            where: { id: customer.id },
            data: { outstandingBalance: { decrement: applyAmt } }
          });

          settledReceipts.push(paymentReceipt);
        }
      }

      // Auto-verify Store Visit if billed by lorry
      if (req.body.lorryId) {
        try {
          const startOfToday = lkDayStart();
          const existingVisit = await tx.customerVisit.findFirst({
            where: {
              customerId: customer.id,
              lorryId: req.body.lorryId,
              date: { gte: startOfToday }
            }
          });

          if (existingVisit) {
            await tx.customerVisit.update({
              where: { id: existingVisit.id },
              data: {
                orderId: createdOrder.id,
                status: 'VERIFIED',
                notes: existingVisit.notes ? `${existingVisit.notes} | Billed ${createdOrder.orderNumber}` : `Billed ${createdOrder.orderNumber}`
              }
            });
          } else {
            await tx.customerVisit.create({
              data: {
                customerId: customer.id,
                lorryId: req.body.lorryId,
                date: new Date(),
                checkInTime: new Date(),
                checkOutTime: new Date(),
                durationMinutes: 5,
                status: 'VERIFIED',
                orderId: createdOrder.id,
                notes: `Order created: ${createdOrder.orderNumber}`
              }
            });
          }
        } catch (visitErr) {
          console.warn('[Visit Verify] Note:', visitErr);
        }
      }


      // Auto-fulfill linked pre-orders if specified
      if (Array.isArray(req.body.fulfilledPreOrderIds) && req.body.fulfilledPreOrderIds.length > 0) {
        try {
          await tx.preOrder.updateMany({
            where: { id: { in: req.body.fulfilledPreOrderIds } },
            data: {
              status: 'FULFILLED',
              fulfilledOrderId: createdOrder.id,
              fulfilledAt: new Date()
            }
          });
        } catch (poErr) {
          console.warn('[PreOrder Fulfill in POS Order] Note:', poErr);
        }
      }

      return {
        ...createdOrder,
        previousBillsSettled: settledReceipts
      };
    });

    res.status(201).json(newOrder);
    // Attendance is marked after the sale is saved, so it can never block or slow the bill
    void autoMarkFieldStaffPresent(req.body.userId, lorryId || undefined, newOrder.orderNumber);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Undo everything a saved bill did: sold stock goes back (to the lorry if its day sheet is
// still open, otherwise to the warehouse), the lorry's day-sheet figures, customer returns,
// the customer's balance and return credit, the bottle count and linked pre-orders.
// Receipts recorded against the bill must already be voided. Used by cancel and delete.
async function reverseBillTx(tx: any, existing: any, actorId: string | null, verb: 'cancelled' | 'deleted') {
  const isWalkIn = existing.customer.code === 'WALK-IN';
  const ref = existing.orderNumber;

  // 1. Sold goods go back where they came from
  let activeLoading: any = null;
  if (existing.lorryId) {
    activeLoading = await tx.lorryLoading.findFirst({
      where: {
        lorryId: existing.lorryId,
        status: { in: ['LOADED', 'IN_TRANSIT'] },
        date: { lte: existing.createdAt }
      },
      orderBy: { date: 'desc' },
      include: { items: true }
    });
  }
  // A lorry bill whose day sheet is already settled: the lorry's stock was counted back
  // into the warehouse at settlement, so the goods are returned to the warehouse.
  const backToLorry = Boolean(existing.lorryId && activeLoading);

  for (const item of existing.items) {
    const qty = item.quantity || 0;
    const freeQty = item.freeQuantity || 0;
    if (qty + freeQty <= 0) continue;

    if (backToLorry) {
      await tx.lorryStock.upsert({
        where: { lorryId_productId: { lorryId: existing.lorryId!, productId: item.productId } },
        update: { quantity: { increment: qty }, freeQuantity: { increment: freeQty } },
        create: { lorryId: existing.lorryId!, productId: item.productId, quantity: qty, freeQuantity: freeQty }
      });
      const loadingItem = activeLoading.items.find((li: any) => li.productId === item.productId);
      if (loadingItem) {
        await tx.lorryLoadingItem.update({
          where: { id: loadingItem.id },
          data: {
            soldQty: Math.max(0, (loadingItem.soldQty || 0) - qty),
            freeQty: Math.max(0, (loadingItem.freeQty || 0) - freeQty)
          }
        });
        loadingItem.soldQty = Math.max(0, (loadingItem.soldQty || 0) - qty);
        loadingItem.freeQty = Math.max(0, (loadingItem.freeQty || 0) - freeQty);
      }
    } else {
      await tx.product.update({
        where: { id: item.productId },
        data: {
          currentStock: qty > 0 ? { increment: qty } : undefined,
          freeStock: freeQty > 0 ? { increment: freeQty } : undefined
        }
      });
    }

    if (!backToLorry) {
      if (qty > 0) {
        await tx.stockMovement.create({
          data: {
            productId: item.productId,
            type: 'RETURN',
            quantity: qty,
            isFreeIssue: false,
            referenceId: ref,
            notes: `Bill ${ref} ${verb}; sold stock returned to warehouse`
          }
        });
      }
      if (freeQty > 0) {
        await tx.stockMovement.create({
          data: {
            productId: item.productId,
            type: 'RETURN',
            quantity: freeQty,
            isFreeIssue: true,
            referenceId: ref,
            notes: `Bill ${ref} ${verb}; free issue stock returned to warehouse`
          }
        });
      }
    }
  }

  // 2. Lorry day-sheet figures, so the day-end cash and stock reconcile
  if (backToLorry) {
    const cashPart = existing.paymentMethod === 'CHEQUE' ? 0 : (existing.paidAmount || 0);
    await tx.lorryLoading.update({
      where: { id: activeLoading.id },
      data: {
        totalSoldItems: Math.max(0, (activeLoading.totalSoldItems || 0) - existing.items.reduce((a: number, b: any) => a + (b.quantity || 0), 0)),
        totalFreeItems: Math.max(0, (activeLoading.totalFreeItems || 0) - existing.items.reduce((a: number, b: any) => a + (b.freeQuantity || 0), 0)),
        totalSalesAmount: round2(Math.max(0, (activeLoading.totalSalesAmount || 0) - existing.netTotal)),
        cashCollected: round2(Math.max(0, (activeLoading.cashCollected || 0) - cashPart)),
        creditGiven: round2(Math.max(0, (activeLoading.creditGiven || 0) - (existing.balanceAmount || 0)))
      }
    });
  }

  // 3. Goods the customer returned on this bill go back off our books
  for (const ret of existing.returns) {
    if ((ret.quantity || 0) <= 0) continue;
    const isResale = ret.returnType === 'RESALE';
    if (isResale && backToLorry) {
      // Good returns on an open trip were put on the lorry, so they come off the lorry
      await tx.lorryStock.upsert({
        where: { lorryId_productId: { lorryId: existing.lorryId!, productId: ret.productId } },
        update: { quantity: { decrement: ret.quantity } },
        create: { lorryId: existing.lorryId!, productId: ret.productId, quantity: -ret.quantity, freeQuantity: 0 }
      });
      continue;
    }
    await tx.product.update({
      where: { id: ret.productId },
      data: isResale
        ? { currentStock: { decrement: ret.quantity } }
        : { damageStock: { decrement: ret.quantity } }
    });
    await tx.stockMovement.create({
      data: {
        productId: ret.productId,
        type: isResale ? 'RETURN' : 'DAMAGE_RETURN',
        quantity: -ret.quantity,
        isFreeIssue: false,
        referenceId: ref,
        notes: `Bill ${ref} ${verb}; customer return reversed`
      }
    });
  }

  // 4. Customer balance and return credit
  if (!isWalkIn) {
    const billGross = Math.max(0, (existing.subtotal || 0) - (existing.discountAmount || 0));
    const surplusCredit = round2(Math.max(0, (existing.returnAmount || 0) - billGross));
    const creditChange = round2((existing.appliedCreditAmount || 0) - surplusCredit);
    const owed = round2(existing.balanceAmount || 0);
    if (owed > 0 || creditChange !== 0) {
      await tx.customer.update({
        where: { id: existing.customerId },
        data: {
          outstandingBalance: owed > 0 ? { decrement: owed } : undefined,
          returnCreditBalance: creditChange !== 0 ? { increment: creditChange } : undefined
        }
      });
    }
  }

  // 5. Empty bottle balance
  const bottleDelta =
    (existing.deliveredBottles || 0) -
    (existing.returnedGoodBottles || 0) -
    (existing.damagedBottles || 0) -
    (existing.missingBottles || 0);
  const hadBottles =
    (existing.deliveredBottles || 0) + (existing.returnedGoodBottles || 0) +
    (existing.damagedBottles || 0) + (existing.missingBottles || 0) + (existing.retainedBottles || 0) > 0;
  if (hadBottles && !isWalkIn) {
    const newBottleBalance = Math.max(0, (existing.customer.emptyBottleBalance || 0) - bottleDelta);
    await tx.customer.update({
      where: { id: existing.customerId },
      data: { emptyBottleBalance: newBottleBalance }
    });
    await tx.customerBottleTransaction.create({
      data: {
        customerId: existing.customerId,
        orderId: existing.id,
        lorryId: existing.lorryId,
        userId: actorId,
        type: 'MANUAL_ADJUSTMENT',
        balanceAfter: newBottleBalance,
        notes: `Bill ${ref} ${verb}; bottle movement on that bill reversed`
      }
    });
  }

  // 6. Pre-orders this bill fulfilled are open again
  await tx.preOrder.updateMany({
    where: { fulfilledOrderId: existing.id },
    data: { status: 'PENDING', fulfilledOrderId: null, fulfilledAt: null }
  });

}

// Update order status. The only real change is cancelling a bill, which is admin-only and
// undoes everything the bill did: stock, lorry day-sheet figures, customer balance, return
// credit, returned goods, bottle balance and linked pre-orders. A cancelled bill stays
// cancelled. Receipts recorded against the bill must be voided first, so money is never
// silently moved between bills.
const ORDER_STATUSES = ['PENDING', 'DELIVERED', 'CANCELLED'];

app.patch('/api/orders/:id/status', async (req: Request, res: Response) => {
  const { id } = req.params;
  const { status, reason } = req.body;

  if (!ORDER_STATUSES.includes(status)) {
    return res.status(400).json({ error: `Invalid bill status. Use one of: ${ORDER_STATUSES.join(', ')}.` });
  }
  if (status === 'CANCELLED' && req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can cancel a bill.' });
  }

  try {
    const updated = await prisma.$transaction(async (tx) => {
      const existing = await tx.order.findUniqueOrThrow({
        where: { id },
        include: { items: true, returns: true, customer: true, allocations: { include: { payment: true } } }
      });

      if (existing.status === 'CANCELLED') {
        if (status === 'CANCELLED') return existing;
        throw new Error('This bill is cancelled and cannot be reopened. Enter a new bill instead.');
      }

      if (status !== 'CANCELLED') {
        return tx.order.update({
          where: { id },
          data: {
            status,
            deliveredAt: status === 'DELIVERED' ? new Date() : existing.deliveredAt
          }
        });
      }

      // ---- Cancelling ----
      if (existing.allocations.length > 0) {
        const receipts = Array.from(new Set(existing.allocations.map(a => a.payment?.receiptNumber).filter(Boolean)));
        throw new Error(
          `Payments are recorded against this bill (receipt ${receipts.join(', ')}). ` +
          `Void ${receipts.length > 1 ? 'those receipts' : 'that receipt'} in the customer's payment history first, then cancel the bill.`
        );
      }
      if (existing.items.length === 0) {
        throw new Error('A return-only bill cannot be cancelled, because its credit may already have paid off other bills. Enter a correcting bill instead.');
      }

      await reverseBillTx(tx, existing, req.authUser?.id || null, 'cancelled');

      const who = req.authUser ? (await tx.user.findUnique({ where: { id: req.authUser.id } }))?.fullName : null;
      const cancelNote = `[Cancelled ${lkDateDash(new Date())} by ${who || 'admin'}${typeof reason === 'string' && reason.trim() ? `: ${reason.trim()}` : ''}]`;

      return tx.order.update({
        where: { id },
        data: {
          status: 'CANCELLED',
          notes: existing.notes ? `${existing.notes} | ${cancelNote}` : cancelNote
        }
      });
    }, { timeout: 20000 });

    const full = await prisma.order.findUnique({
      where: { id },
      include: { customer: true, lorry: true, route: true, items: { include: { product: true } }, returns: { include: { product: true } } }
    });
    res.json(full || updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// The open day sheet a lorry bill belongs to. While it is open, the bill's goods move on the
// lorry; once it is settled the lorry's stock is back in the warehouse, so they move there.
async function openSheetForBill(tx: any, order: any) {
  if (!order.lorryId) return null;
  return tx.lorryLoading.findFirst({
    where: {
      lorryId: order.lorryId,
      status: { in: ['LOADED', 'IN_TRANSIT'] },
      date: { lte: order.createdAt }
    },
    orderBy: { date: 'desc' },
    include: { items: true }
  });
}

const fullBillInclude = {
  customer: true,
  lorry: true,
  route: true,
  items: { include: { product: true } },
  returns: { include: { product: true } },
  allocations: { include: { payment: { select: { id: true, receiptNumber: true, paymentMethod: true, chequeStatus: true, amount: true } } } }
};

async function adminName(tx: any, userId?: string) {
  if (!userId) return 'admin';
  return (await tx.user.findUnique({ where: { id: userId } }))?.fullName || 'admin';
}

// Delete a bill (admin only). Everything it did is undone first: its stock goes back, the
// customer's balance, return credit and bottle count are put back, lorry day-sheet figures
// are corrected, and payment receipts made only for this bill are voided. A receipt that
// also paid other bills must be voided by hand first, so other bills are never changed.
app.delete('/api/orders/:id', oneAtATime(req => `bill-change:${req.params.id}`), async (req: Request, res: Response) => {
  if (req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can delete a bill.' });
  }
  const { id } = req.params;
  try {
    const result = await prisma.$transaction(async (tx) => {
      const existing = await tx.order.findUnique({
        where: { id },
        include: {
          items: true,
          returns: true,
          customer: true,
          allocations: { include: { payment: { include: { allocations: true } } } }
        }
      });
      if (!existing) throw new Error('This bill was not found. It may already have been deleted.');

      const voidedReceipts: string[] = [];
      if (existing.status !== 'CANCELLED') {
        if (existing.items.length === 0) {
          throw new Error('This bill only has customer returns. Its credit may already have paid other bills, so it cannot be deleted. Enter a correcting bill instead.');
        }

        const payments = new Map<string, any>();
        for (const a of existing.allocations) if (a.payment) payments.set(a.payment.id, a.payment);
        const shared = [...payments.values()].filter(p => p.allocations.some((x: any) => x.orderId !== id));
        if (shared.length > 0) {
          const nums = shared.map(p => p.receiptNumber).join(', ');
          throw new Error(
            `Receipt ${nums} also paid other bills. Void ${shared.length > 1 ? 'those receipts' : 'that receipt'} ` +
            `in the customer's payment history first, then delete this bill.`
          );
        }

        let voidedTotal = 0;
        for (const p of payments.values()) {
          await voidCustomerPaymentTx(tx, p);
          voidedReceipts.push(p.receiptNumber);
          if (p.chequeStatus !== 'BOUNCED') voidedTotal = round2(voidedTotal + (p.amount || 0));
        }
        // Walk-in bills never add to the shared walk-in account's balance, so the void must not either
        if (existing.customer.code === 'WALK-IN' && voidedTotal > 0) {
          await tx.customer.update({ where: { id: existing.customerId }, data: { outstandingBalance: { decrement: voidedTotal } } });
        }

        const fresh = await tx.order.findUniqueOrThrow({ where: { id }, include: { items: true, returns: true, customer: true } });
        if (fresh.customer.code !== 'WALK-IN') {
          const billGross = Math.max(0, (fresh.subtotal || 0) - (fresh.discountAmount || 0));
          const surplus = round2(Math.max(0, (fresh.returnAmount || 0) - billGross));
          const creditChange = round2((fresh.appliedCreditAmount || 0) - surplus);
          if (creditChange < 0 && (fresh.customer.returnCreditBalance || 0) + creditChange < -0.005) {
            throw new Error('The return credit from this bill has already been used on other bills, so it cannot be deleted. Enter a correcting bill instead.');
          }
        }
        await reverseBillTx(tx, fresh, req.authUser?.id || null, 'deleted');
      }

      await tx.customerVisit.updateMany({ where: { orderId: id }, data: { orderId: null } });
      await tx.order.delete({ where: { id } });
      return { orderNumber: existing.orderNumber, voidedReceipts };
    }, { timeout: 30000 });

    const extra = result.voidedReceipts.length > 0 ? ` Receipt ${result.voidedReceipts.join(', ')} was voided with it.` : '';
    res.json({
      deleted: true,
      orderNumber: result.orderNumber,
      voidedReceipts: result.voidedReceipts,
      message: `Bill ${result.orderNumber} deleted. Its stock and amounts have been reversed.${extra}`
    });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Edit a saved bill (admin only): change its sold lines (products, quantities, free issues,
// prices, line discounts), the bill discount, the cash paid when it was billed and the paper
// bill number. Only the difference is applied: extra goods are taken from stock, goods taken
// off the bill go back, and the customer's balance and the lorry's day sheet move by the
// change. Customer returns and bottles on the bill stay as they are.
app.put('/api/orders/:id', oneAtATime(req => `bill-change:${req.params.id}`), async (req: Request, res: Response) => {
  if (req.authUser?.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Only an administrator can edit a bill.' });
  }
  const { id } = req.params;
  const { items, billDiscountAmount, cashPaid, paperBillNumber, reason } = req.body || {};
  if (!Array.isArray(items)) {
    return res.status(400).json({ error: 'The bill lines are missing.' });
  }

  try {
    await prisma.$transaction(async (tx) => {
      const existing = await tx.order.findUnique({
        where: { id },
        include: { items: true, returns: true, customer: true, allocations: { include: { payment: true } } }
      });
      if (!existing) throw new Error('This bill was not found. It may have been deleted.');
      if (existing.status === 'CANCELLED') throw new Error('A cancelled bill cannot be edited.');
      if (existing.items.length === 0) {
        throw new Error('This bill only has customer returns, so it cannot be edited. Enter a correcting bill instead.');
      }
      const isWalkIn = existing.customer.code === 'WALK-IN';
      const ref = existing.orderNumber;

      // 1. The new lines
      const newLines: any[] = [];
      for (const it of items) {
        const productId = String(it?.productId || '');
        const qty = wholeQty(it?.quantity);
        const freeQty = wholeQty(it?.freeQuantity);
        if (qty + freeQty <= 0) continue;
        const product = await tx.product.findUnique({ where: { id: productId } });
        if (!product) throw new Error('A product on this bill could not be found.');
        const priceIn = parseFloat(it?.unitPrice);
        const unitPrice = !isNaN(priceIn) && priceIn >= 0 ? round2(priceIn) : product.unitPrice;
        const gross = round2(unitPrice * qty);
        const discIn = parseFloat(it?.discountAmount);
        const discountAmount = round2(Math.min(gross, !isNaN(discIn) && discIn > 0 ? discIn : 0));
        const oldLine = existing.items.find((l: any) => l.productId === productId);
        newLines.push({
          productId,
          quantity: qty,
          freeQuantity: freeQty,
          unitPrice,
          discountPercent: gross > 0 ? round2((discountAmount / gross) * 100) : 0,
          discountAmount,
          lineTotal: round2(gross - discountAmount),
          // A line kept on the bill keeps the cost it was sold at; a new line takes today's cost
          unitCost: oldLine ? (oldLine.unitCost ?? product.costPrice ?? 0) : (product.costPrice || 0)
        });
      }
      if (newLines.length === 0) {
        throw new Error('A bill needs at least one item. To remove the whole bill, use Delete bill.');
      }

      // 2. Stock: only the difference moves
      const sheet = await openSheetForBill(tx, existing);
      const sumBy = (lines: any[]) => {
        const m = new Map<string, { q: number; f: number }>();
        for (const l of lines) {
          const c = m.get(l.productId) || { q: 0, f: 0 };
          c.q += l.quantity || 0;
          c.f += l.freeQuantity || 0;
          m.set(l.productId, c);
        }
        return m;
      };
      const oldM = sumBy(existing.items);
      const newM = sumBy(newLines);
      let dSold = 0;
      let dFree = 0;
      for (const pid of new Set([...oldM.keys(), ...newM.keys()])) {
        const o = oldM.get(pid) || { q: 0, f: 0 };
        const n = newM.get(pid) || { q: 0, f: 0 };
        const dq = n.q - o.q;
        const df = n.f - o.f;
        if (dq === 0 && df === 0) continue;
        dSold += dq;
        dFree += df;
        const product = await tx.product.findUniqueOrThrow({ where: { id: pid } });
        const backQty = Math.max(0, -dq);
        const backFree = Math.max(0, -df);
        const outQty = Math.max(0, dq);
        const outFree = Math.max(0, df);

        if (sheet) {
          const ls = await tx.lorryStock.findUnique({ where: { lorryId_productId: { lorryId: existing.lorryId!, productId: pid } } });
          const availReg = (ls?.quantity || 0) + backQty;
          const availFree = (ls?.freeQuantity || 0) + backFree;
          if (outQty + outFree > 0 && availReg + availFree < outQty + outFree) {
            throw new Error(`Not enough "${product.name}" on the lorry for this change. On the lorry: ${Math.max(0, availReg + availFree)}, extra needed: ${outQty + outFree}.`);
          }
          const fromFree = Math.min(Math.max(0, availFree), outFree);
          const fromReg = outQty + (outFree - fromFree);
          await tx.lorryStock.upsert({
            where: { lorryId_productId: { lorryId: existing.lorryId!, productId: pid } },
            update: { quantity: { increment: backQty - fromReg }, freeQuantity: { increment: backFree - fromFree } },
            create: { lorryId: existing.lorryId!, productId: pid, quantity: backQty - fromReg, freeQuantity: backFree - fromFree }
          });
          const li = sheet.items.find((x: any) => x.productId === pid);
          if (li) {
            await tx.lorryLoadingItem.update({
              where: { id: li.id },
              data: { soldQty: Math.max(0, (li.soldQty || 0) + dq), freeQty: Math.max(0, (li.freeQty || 0) + df) }
            });
          } else if (dq > 0 || df > 0) {
            await tx.lorryLoadingItem.create({
              data: { loadingId: sheet.id, productId: pid, loadedQty: 0, loadedFreeQty: 0, soldQty: Math.max(0, dq), freeQty: Math.max(0, df) }
            });
          }
        } else {
          const availReg = (product.currentStock || 0) + backQty;
          const availFree = (product.freeStock || 0) + backFree;
          if (outQty + outFree > 0 && availReg + availFree < outQty + outFree) {
            throw new Error(`Not enough "${product.name}" in the warehouse for this change. In stock: ${Math.max(0, availReg + availFree)}, extra needed: ${outQty + outFree}.`);
          }
          const fromFree = Math.min(Math.max(0, availFree), outFree);
          const fromReg = outQty + (outFree - fromFree);
          await tx.product.update({
            where: { id: pid },
            data: { currentStock: { increment: backQty - fromReg }, freeStock: { increment: backFree - fromFree } }
          });
          const moves: [number, boolean, string, string][] = [
            [backQty, false, 'RETURN', `Bill ${ref} edited; ${backQty} fewer sold, back to warehouse`],
            [backFree, true, 'RETURN', `Bill ${ref} edited; ${backFree} fewer free, back to warehouse`],
            [-fromReg, false, 'OUTBOUND', `Bill ${ref} edited; ${fromReg} more sold`],
            [-fromFree, true, 'OUTBOUND', `Bill ${ref} edited; ${fromFree} more free issue`]
          ];
          for (const [quantity, isFreeIssue, type, notes] of moves) {
            if (quantity === 0) continue;
            await tx.stockMovement.create({ data: { productId: pid, type, quantity, isFreeIssue, referenceId: ref, notes } });
          }
        }
      }

      // 3. New totals. Returns, used return credit and bottle charges stay as they were.
      const subtotal = round2(newLines.reduce((a, l) => a + l.unitPrice * l.quantity, 0));
      const itemDisc = round2(newLines.reduce((a, l) => a + l.discountAmount, 0));
      const afterItem = Math.max(0, round2(subtotal - itemDisc));
      const oldItemDisc = round2(existing.items.reduce((a: number, l: any) => a + (l.discountAmount || 0), 0));
      const oldBillDisc = Math.max(0, round2((existing.discountAmount || 0) - oldItemDisc));
      const bdIn = parseFloat(billDiscountAmount);
      const billDisc = round2(Math.min(afterItem, !isNaN(bdIn) && bdIn >= 0 ? bdIn : oldBillDisc));
      const totalDiscount = round2(itemDisc + billDisc);
      const discountPercentage = afterItem > 0 ? round2((billDisc / afterItem) * 100) : 0;
      const returnAmount = existing.returnAmount || 0;
      const netBeforeCredit = round2(Math.max(0, subtotal - totalDiscount - returnAmount));
      const netTotal = round2(Math.max(0, netBeforeCredit - (existing.appliedCreditAmount || 0)) + (existing.bottleChargeAmount || 0));

      // 4. Payments. Receipts stay as they are; the cash paid when billing can be changed.
      const liveAllocs = existing.allocations.filter((a: any) => a.payment?.chequeStatus !== 'BOUNCED');
      const receiptsPaid = round2(liveAllocs.reduce((a: number, x: any) => a + (x.amount || 0), 0));
      if (netTotal + 0.005 < receiptsPaid) {
        const nums = Array.from(new Set(liveAllocs.map((a: any) => a.payment?.receiptNumber).filter(Boolean))).join(', ');
        throw new Error(
          `Rs. ${receiptsPaid.toFixed(2)} has already been paid on this bill (receipt ${nums}). ` +
          `The new total, Rs. ${netTotal.toFixed(2)}, cannot be less than that. Void the receipt in the customer's payment history first.`
        );
      }
      const isCheque = existing.paymentMethod === 'CHEQUE';
      const oldBillCash = round2(Math.max(0, (existing.paidAmount || 0) - receiptsPaid));
      const cashIn = parseFloat(cashPaid);
      let newBillCash = isCheque ? oldBillCash : (!isNaN(cashIn) && cashIn >= 0 ? round2(cashIn) : oldBillCash);
      newBillCash = round2(Math.min(newBillCash, Math.max(0, netTotal - receiptsPaid)));
      const paidAmount = round2(receiptsPaid + newBillCash);
      const { balance: balanceAmount, status: paymentStatus } = billPaymentState(netTotal, paidAmount);
      const paymentMethod = isCheque ? 'CHEQUE' : (newBillCash > 0 ? 'CASH' : (receiptsPaid > 0 ? existing.paymentMethod : 'CREDIT'));

      // 5. Customer balance and return credit move by the change
      if (!isWalkIn) {
        const dBalance = round2(balanceAmount - (existing.balanceAmount || 0));
        const oldGross = Math.max(0, (existing.subtotal || 0) - (existing.discountAmount || 0));
        const oldSurplus = round2(Math.max(0, returnAmount - oldGross));
        const newSurplus = round2(Math.max(0, returnAmount - Math.max(0, subtotal - totalDiscount)));
        const dReturnCredit = round2(newSurplus - oldSurplus);
        if (dReturnCredit < 0 && (existing.customer.returnCreditBalance || 0) + dReturnCredit < -0.005) {
          throw new Error('This change would take back return credit the customer has already used on other bills.');
        }
        if (dBalance !== 0 || dReturnCredit !== 0) {
          await tx.customer.update({
            where: { id: existing.customerId },
            data: {
              outstandingBalance: dBalance !== 0 ? { increment: dBalance } : undefined,
              returnCreditBalance: dReturnCredit !== 0 ? { increment: dReturnCredit } : undefined
            }
          });
        }
      }

      // 6. The lorry's open day sheet, so day-end stock and cash still add up
      if (sheet) {
        const dNet = round2(netTotal - (existing.netTotal || 0));
        const dCash = isCheque ? 0 : round2(newBillCash - oldBillCash);
        const dCreditGiven = isCheque
          ? round2(balanceAmount - (existing.balanceAmount || 0))
          : round2((netTotal - newBillCash) - ((existing.netTotal || 0) - oldBillCash));
        await tx.lorryLoading.update({
          where: { id: sheet.id },
          data: {
            totalSoldItems: Math.max(0, (sheet.totalSoldItems || 0) + dSold),
            totalFreeItems: Math.max(0, (sheet.totalFreeItems || 0) + dFree),
            totalSalesAmount: round2(Math.max(0, (sheet.totalSalesAmount || 0) + dNet)),
            cashCollected: round2(Math.max(0, (sheet.cashCollected || 0) + dCash)),
            creditGiven: round2(Math.max(0, (sheet.creditGiven || 0) + dCreditGiven))
          }
        });
      }

      // 7. Save the bill with a note of who changed it
      const who = await adminName(tx, req.authUser?.id);
      const editNote = `[Edited ${lkDateDash(new Date())} by ${who}${typeof reason === 'string' && reason.trim() ? `: ${reason.trim()}` : ''}; was Rs. ${(existing.netTotal || 0).toFixed(2)}]`;
      await tx.orderItem.deleteMany({ where: { orderId: id } });
      await tx.order.update({
        where: { id },
        data: {
          subtotal,
          discountPercentage,
          discountAmount: totalDiscount,
          netTotal,
          paidAmount,
          cashReceived: isCheque ? existing.cashReceived : paidAmount,
          balanceAmount,
          paymentStatus,
          paymentMethod,
          paperBillNumber: typeof paperBillNumber === 'string' ? (paperBillNumber.trim() || null) : existing.paperBillNumber,
          notes: existing.notes ? `${existing.notes} | ${editNote}` : editNote,
          items: { create: newLines }
        }
      });
    }, { timeout: 30000 });

    const full = await prisma.order.findUnique({ where: { id }, include: fullBillInclude });
    res.json(full);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 7.1 PRE-ORDERS / OUT-OF-STOCK ADVANCE BOOKINGS
// ========================================================

// GET all pre-orders (with filters for status, customer, route, search)
app.get('/api/pre-orders', async (req: Request, res: Response) => {
  try {
    const { status, customerId, routeId, search } = req.query;

    const where: any = {};
    if (status && status !== 'ALL') {
      where.status = status as string;
    }
    if (customerId) {
      where.customerId = customerId as string;
    }
    if (routeId) {
      where.customer = { routeId: routeId as string };
    }
    if (search && typeof search === 'string' && search.trim()) {
      const q = search.trim();
      where.OR = [
        { preOrderNumber: { contains: q } },
        { customer: { name: { contains: q } } },
        { customer: { code: { contains: q } } },
        { items: { some: { product: { name: { contains: q } } } } },
        { items: { some: { product: { sku: { contains: q } } } } }
      ];
    }

    const preOrders = await prisma.preOrder.findMany({
      where,
      include: {
        customer: {
          include: {
            route: true
          }
        },
        lorry: true,
        items: {
          include: {
            product: {
              include: {
                lorryStocks: true
              }
            }
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    // Compute UI summary metadata for each pre-order
    const formatted = preOrders.map(po => {
      const totalItemsCount = po.items.reduce((sum, item) => sum + item.quantity, 0);
      const totalEstimatedValue = po.items.reduce((sum, item) => sum + item.lineTotal, 0);
      
      // Stock availability in central warehouse
      const hasAvailableStock = po.items.length > 0 && po.items.every(item => item.product.currentStock >= item.quantity);

      return {
        ...po,
        totalItemsCount,
        totalEstimatedValue,
        hasAvailableStock
      };
    });

    res.json(formatted);
  } catch (error: any) {
    console.error('Error fetching pre-orders:', error);
    res.status(500).json({ error: error.message || 'Failed to fetch pre-orders' });
  }
});

// GET pending pre-orders for a specific customer
app.get('/api/customers/:id/pre-orders', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { status = 'PENDING', lorryId } = req.query;

    const where: any = { customerId: id };
    if (status && status !== 'ALL') {
      where.status = status as string;
    }

    const preOrders = await prisma.preOrder.findMany({
      where,
      include: {
        customer: true,
        lorry: true,
        items: {
          include: {
            product: {
              include: {
                lorryStocks: true
              }
            }
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    // Annotate stock availability for lorry or warehouse
    const annotated = preOrders.map(po => {
      let isReady = true;
      const itemsWithStock = po.items.map(item => {
        let availableQty = 0;
        if (lorryId && typeof lorryId === 'string') {
          const lStock = item.product.lorryStocks?.find(ls => ls.lorryId === lorryId);
          availableQty = lStock?.quantity || 0;
        } else {
          availableQty = item.product.currentStock;
        }

        const isItemInStock = availableQty >= item.quantity;
        if (!isItemInStock) isReady = false;

        return {
          ...item,
          availableQty,
          isItemInStock
        };
      });

      return {
        ...po,
        items: itemsWithStock,
        totalItemsCount: po.items.reduce((sum, item) => sum + item.quantity, 0),
        totalEstimatedValue: po.items.reduce((sum, item) => sum + item.lineTotal, 0),
        hasAvailableStock: isReady
      };
    });

    res.json(annotated);
  } catch (error: any) {
    console.error('Error fetching customer pre-orders:', error);
    res.status(500).json({ error: error.message || 'Failed to fetch customer pre-orders' });
  }
});

// POST create a pre-order (from RepBilling, BillEntry, or Admin)
app.post('/api/pre-orders', oneAtATime(req => `pre-order:${req.body?.customerId}`), async (req: Request, res: Response) => {
  try {
    const { customerId, lorryId, userId, source = 'REP', notes, items } = req.body;

    if (!customerId) {
      return res.status(400).json({ error: 'Customer is required to take a pre-order.' });
    }
    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'At least one item is required for a pre-order.' });
    }
    for (const i of items) {
      const q = Number(i?.quantity);
      if (!i?.productId || !Number.isInteger(q) || q <= 0) {
        return res.status(400).json({ error: 'Every pre-order line needs a product and a whole quantity above zero.' });
      }
    }
    const knownProducts = await prisma.product.count({ where: { id: { in: Array.from(new Set(items.map((i: any) => String(i.productId)))) } } });
    if (knownProducts !== new Set(items.map((i: any) => String(i.productId))).size) {
      return res.status(400).json({ error: 'One of the products on this pre-order no longer exists. Refresh and try again.' });
    }

    // The same pre-order sent twice (double tap, slow network) is saved once
    const wanted = billItemsSignature(items);
    const recentSame = await prisma.preOrder.findMany({
      where: { customerId, status: 'PENDING', createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) } },
      include: { customer: { include: { route: true } }, lorry: true, items: { include: { product: true } } }
    });
    const duplicate = recentSame.find(p => billItemsSignature(p.items) === wanted);
    if (duplicate) {
      return res.status(200).json(duplicate);
    }

    const createdPreOrder = await prisma.$transaction(async (tx) => {
      // 1. Generate unique sequential preOrderNumber (e.g. PRE-20261122-0001)
      const dateStr = businessDateStr();
      const preOrderNumber = await nextSequenceNumber(tx, 'preOrder', 'preOrderNumber', `PRE-${dateStr}-`, 4);

      // 2. Fetch products to get accurate unit prices
      const productIds = items.map((i: any) => i.productId);
      const prods = await tx.product.findMany({
        where: { id: { in: productIds } }
      });
      const prodMap = new Map(prods.map(p => [p.id, p]));

      const preOrderItemsData = items.map((i: any) => {
        const p = prodMap.get(i.productId);
        const unitPrice = typeof i.unitPrice === 'number' && i.unitPrice >= 0 ? i.unitPrice : (p?.unitPrice || 0);
        const quantity = parseInt(i.quantity, 10) || 1;
        const lineTotal = unitPrice * quantity;

        return {
          productId: i.productId,
          quantity,
          unitPrice,
          lineTotal
        };
      });

      return tx.preOrder.create({
        data: {
          preOrderNumber,
          customerId,
          lorryId: lorryId || null,
          userId: userId || null,
          source: source || 'REP',
          status: 'PENDING',
          notes: notes ? String(notes).trim() : null,
          items: {
            create: preOrderItemsData
          }
        },
        include: {
          customer: {
            include: {
              route: true
            }
          },
          lorry: true,
          items: {
            include: {
              product: true
            }
          }
        }
      });
    });

    res.status(201).json(createdPreOrder);
  } catch (error: any) {
    console.error('Error creating pre-order:', error);
    res.status(500).json({ error: error.message || 'Failed to create pre-order' });
  }
});

// POST fulfill a pre-order
app.post('/api/pre-orders/:id/fulfill', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { orderId } = req.body;

    const current = await prisma.preOrder.findUnique({ where: { id } });
    if (!current) return res.status(404).json({ error: 'Pre-order not found' });
    if (current.status !== 'PENDING') {
      return res.status(400).json({ error: `This pre-order is already ${current.status.toLowerCase()}.` });
    }

    const updated = await prisma.preOrder.update({
      where: { id },
      data: {
        status: 'FULFILLED',
        fulfilledOrderId: orderId || null,
        fulfilledAt: new Date()
      },
      include: {
        customer: true,
        items: {
          include: { product: true }
        }
      }
    });

    res.json(updated);
  } catch (error: any) {
    console.error('Error fulfilling pre-order:', error);
    res.status(500).json({ error: error.message || 'Failed to fulfill pre-order' });
  }
});

// PATCH cancel a pre-order
app.patch('/api/pre-orders/:id/cancel', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { reason } = req.body;

    const existing = await prisma.preOrder.findUnique({ where: { id } });
    if (!existing) {
      return res.status(404).json({ error: 'Pre-order not found' });
    }
    if (existing.status === 'FULFILLED') {
      return res.status(400).json({ error: 'This pre-order was already delivered on a bill. Cancel that bill instead.' });
    }

    const updatedNotes = reason
      ? `${existing.notes ? `${existing.notes} | ` : ''}Cancelled: ${reason}`
      : existing.notes;

    const updated = await prisma.preOrder.update({
      where: { id },
      data: {
        status: 'CANCELLED',
        notes: updatedNotes
      },
      include: {
        customer: true,
        items: {
          include: { product: true }
        }
      }
    });

    res.json(updated);
  } catch (error: any) {
    console.error('Error cancelling pre-order:', error);
    res.status(500).json({ error: error.message || 'Failed to cancel pre-order' });
  }
});

// ========================================================
// 8. REPORTING & ANALYTICS (LORRY PERFORMANCE, ROUTES, CASH)
// ========================================================

// Dashboard statistics with date range support
app.get('/api/reports/dashboard-stats', async (req: Request, res: Response) => {
  try {
    const { from, to } = req.query;
    const startDate = from ? new Date(from as string) : lkDayStart();
    const endDate = to ? new Date(to as string) : lkDayEnd();

    const [periodOrders, allProducts, customerBalances, lorries, periodExpenses, customerPaymentsPeriod, reps] = await Promise.all([
      prisma.order.findMany({
        where: {
          createdAt: {
            gte: startDate,
            lte: endDate
          }
        },
        include: {
          customer: true,
          lorry: true,
          route: true,
          items: { include: { product: true } },
          returns: { include: { product: true } }
        },
        orderBy: { createdAt: 'desc' }
      }),
      prisma.product.findMany({
        include: { lorryStocks: true }
      }),
      prisma.customer.aggregate({
        _sum: { outstandingBalance: true }
      }),
      prisma.lorry.findMany({
        include: {
          route: true,
          lorryStocks: true,
          loadings: {
            where: {
              date: {
                gte: startDate,
                lte: endDate
              }
            },
            include: { items: true, expenses: true }
          }
        }
      }),
      prisma.expense.findMany({
        where: {
          date: {
            gte: startDate,
            lte: endDate
          }
        }
      }),
      prisma.customerPayment.findMany({
        where: {
          createdAt: {
            gte: startDate,
            lte: endDate
          }
        }
      }),
      prisma.user.findMany({
        where: { role: 'REP' },
        include: {
          lorry: { include: { route: true } }
        },
        orderBy: { fullName: 'asc' }
      })
    ]);

    const lowStockProducts = (allProducts as any[]).filter((p: any) => p.currentStock <= p.minStockAlert);
    const validOrders = (periodOrders as any[]).filter((o: any) => o.status !== 'CANCELLED');
    const revenueToday = validOrders.reduce((acc: number, order: any) => acc + order.netTotal, 0);
    const cashToday = validOrders.reduce((acc: number, order: any) => acc + (order.cashReceived || 0), 0);
    const chequesToday = validOrders.filter((o: any) => o.paymentMethod === 'CHEQUE').reduce((acc: number, order: any) => acc + order.netTotal, 0);
    const creditToday = validOrders.reduce((acc: number, order: any) => {
      if (order.paymentMethod === 'CHEQUE') return acc;
      return acc + (order.balanceAmount !== undefined ? order.balanceAmount : Math.max(0, order.netTotal - (order.cashReceived || 0)));
    }, 0);
    const expensesToday = (periodExpenses as any[]).reduce((acc: number, exp: any) => acc + exp.amount, 0);
    const netProfitToday = revenueToday - expensesToday;
    const creditCollectionsToday = (customerPaymentsPeriod || []).reduce((acc: number, p: any) => acc + p.amount, 0);

    // Lorry fleet status breakdown
    const fleetStatus = (lorries as any[]).map((l: any) => {
      const activeLoading = l.loadings?.[0];
      const floatingStockUnits = (l.lorryStocks || []).reduce((a: number, b: any) => a + b.quantity, 0);
      const lorryExpenses = (periodExpenses as any[]).filter((e: any) => e.lorryId === l.id);
      const todayExpenses = lorryExpenses.reduce((acc: number, e: any) => acc + e.amount, 0);

      return {
        id: l.id,
        vehicleNumber: l.vehicleNumber,
        driverName: l.driverName,
        routeName: l.route?.name || 'Unassigned',
        status: activeLoading ? (activeLoading.status === 'SETTLED' ? 'SETTLED' : 'ACTIVE') : 'READY_TO_LOAD',
        floatingStockUnits,
        todaySales: activeLoading?.totalSalesAmount || 0,
        todayCash: activeLoading?.cashCollected || 0,
        todayExpenses
      };
    });

    // Sales Reps live performance breakdown

    const startOfMonth = lkMonthStart();
    const mtdOrders = await prisma.order.findMany({
      where: {
        createdAt: { gte: startOfMonth },
        status: { not: 'CANCELLED' }
      },
      select: {
        id: true,
        lorryId: true,
        netTotal: true
      }
    });

    const repLiveStatus = (reps as any[]).map((r: any) => {
      const repOrdersToday = validOrders.filter((o: any) => o.lorryId === r.lorryId);
      const todaySales = repOrdersToday.reduce((acc: number, o: any) => acc + o.netTotal, 0);
      const todayCash = repOrdersToday.reduce((acc: number, o: any) => acc + Math.min(o.netTotal, o.cashReceived || 0), 0);
      const todayCheque = repOrdersToday.filter((o: any) => o.paymentMethod === 'CHEQUE').reduce((acc: number, o: any) => acc + o.netTotal, 0);
      const todayCredit = repOrdersToday.reduce((acc: number, o: any) => {
        if (o.paymentMethod === 'CHEQUE') return acc;
        return acc + (o.balanceAmount !== undefined ? o.balanceAmount : Math.max(0, o.netTotal - (o.cashReceived || 0)));
      }, 0);
      const todayBillsCount = repOrdersToday.length;

      const repMtdOrders = (mtdOrders as any[]).filter((o: any) => o.lorryId === r.lorryId);
      const monthToDateSales = repMtdOrders.reduce((acc: number, o: any) => acc + o.netTotal, 0);

      const dailyTarget = r.dailyTarget || 20000;
      const monthlyTarget = r.monthlyTarget || 500000;
      const dailyAchievementPercentage = dailyTarget > 0 ? Math.round((todaySales / dailyTarget) * 100) : 0;
      const monthlyAchievementPercentage = monthlyTarget > 0 ? Math.round((monthToDateSales / monthlyTarget) * 100) : 0;

      return {
        id: r.id,
        fullName: r.fullName,
        phone: r.phone,
        status: r.status as 'ACTIVE' | 'INACTIVE',
        vehicleNumber: r.lorry?.vehicleNumber || null,
        driverName: r.lorry?.driverName || null,
        routeName: r.lorry?.route?.name || 'Assigned Route',
        todaySales,
        todayCash,
        todayCredit,
        todayCheque,
        todayBillsCount,
        dailyTarget,
        dailyAchievementPercentage,
        monthlyTarget,
        monthToDateSales,
        monthlyAchievementPercentage
      };
    });

    res.json({
      revenueToday,
      cashToday,
      creditToday,
      chequesToday,
      expensesToday,
      netProfitToday,
      creditCollectionsToday,
      ordersTodayCount: validOrders.length,
      lowStockCount: lowStockProducts.length,
      totalOutstanding: customerBalances._sum.outstandingBalance || 0,
      fleetStatus,
      repLiveStatus,
      recentOrders: periodOrders.slice(0, 15),
      lowStockItems: lowStockProducts.slice(0, 5),
      period: {
        from: startDate.toISOString(),
        to: endDate.toISOString()
      }
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Lorry Performance & Settlement Report with date filtering
app.get('/api/reports/lorry-performance', async (req: Request, res: Response) => {
  try {
    const { from, to } = req.query;
    const loadingWhere: any = {};
    const orderWhere: any = { status: { not: 'CANCELLED' } };
    if (from || to) {
      const gte = from ? new Date(from as string) : undefined;
      const lte = to ? new Date(to as string) : undefined;
      loadingWhere.date = { gte, lte };
      orderWhere.createdAt = { gte, lte };
    }

    const [loadings, lorries, orders] = await Promise.all([
      prisma.lorryLoading.findMany({
        where: loadingWhere,
        include: {
          lorry: { include: { route: true } },
          items: { include: { product: true } }
        },
        orderBy: { createdAt: 'desc' },
        take: 100
      }),
      prisma.lorry.findMany({
        include: { route: true },
        orderBy: { vehicleNumber: 'asc' }
      }),
      prisma.order.findMany({
        where: orderWhere,
        select: {
          id: true,
          lorryId: true,
          netTotal: true,
          cashReceived: true,
          createdAt: true
        }
      })
    ]);

    // Compute sales, cash, credit for each loading sheet
    const enrichedLoadings = loadings.map(load => {
      const loadDateStr = lkDateDash(new Date(load.date));
      const matchingOrders = orders.filter(o => 
        o.lorryId === load.lorryId && 
        lkDateDash(new Date(o.createdAt)) === loadDateStr
      );

      const ordersTotal = matchingOrders.reduce((acc, o) => acc + (o.netTotal || 0), 0);
      const ordersCash = matchingOrders.reduce((acc, o) => acc + Math.min(o.netTotal || 0, o.cashReceived || 0), 0);

      const totalAllSales = Math.max(load.totalSalesAmount || 0, ordersTotal);
      const totalCashSales = load.cashCollected > 0 ? load.cashCollected : ordersCash;
      const totalCreditSale = load.creditGiven > 0 ? load.creditGiven : Math.max(0, totalAllSales - totalCashSales);

      return {
        ...load,
        totalAllSales,
        totalCashSales,
        totalCreditSale
      };
    });

    // Compute lorry-wise summaries
    const lorrySummaries = lorries.map(l => {
      const lorryLoads = enrichedLoadings.filter(ld => ld.lorryId === l.id);
      const lorryOrders = orders.filter(o => o.lorryId === l.id);

      const loadsSales = lorryLoads.reduce((sum, ld) => sum + ld.totalAllSales, 0);
      const loadsCash = lorryLoads.reduce((sum, ld) => sum + ld.totalCashSales, 0);
      const loadsCredit = lorryLoads.reduce((sum, ld) => sum + ld.totalCreditSale, 0);

      const ordersSales = lorryOrders.reduce((sum, o) => sum + (o.netTotal || 0), 0);
      const ordersCash = lorryOrders.reduce((sum, o) => sum + Math.min(o.netTotal || 0, o.cashReceived || 0), 0);

      const totalAllSales = Math.max(loadsSales, ordersSales);
      const totalCashSales = loadsCash > 0 ? loadsCash : ordersCash;
      const totalCreditSale = loadsCredit > 0 ? loadsCredit : Math.max(0, totalAllSales - totalCashSales);
      const cashRatio = totalAllSales > 0 ? (totalCashSales / totalAllSales) * 100 : 0;
      const totalSoldItems = lorryLoads.reduce((sum, ld) => sum + ld.totalSoldItems, 0);

      return {
        lorryId: l.id,
        vehicleNumber: l.vehicleNumber,
        driverName: l.driverName,
        routeName: l.route?.name || null,
        routeCode: l.route?.code || null,
        loadingsCount: lorryLoads.length,
        ordersCount: lorryOrders.length,
        totalAllSales,
        totalCashSales,
        totalCreditSale,
        cashRatio,
        totalSoldItems
      };
    });

    // Compute fleet-wide totals
    const totalAllSales = lorrySummaries.reduce((sum, l) => sum + l.totalAllSales, 0);
    const totalCashSales = lorrySummaries.reduce((sum, l) => sum + l.totalCashSales, 0);
    const totalCreditSale = lorrySummaries.reduce((sum, l) => sum + l.totalCreditSale, 0);
    const totalLoadedItems = enrichedLoadings.reduce((sum, ld) => sum + ld.totalLoadedItems, 0);
    const totalSoldItems = enrichedLoadings.reduce((sum, ld) => sum + ld.totalSoldItems, 0);
    const totalFreeItems = enrichedLoadings.reduce((sum, ld) => sum + (ld.totalFreeItems || 0), 0);
    const totalReturnedItems = enrichedLoadings.reduce((sum, ld) => sum + ld.totalReturnedItems, 0);

    const summary = {
      totalAllSales,
      totalCashSales,
      totalCreditSale,
      totalLoadedItems,
      totalSoldItems,
      totalFreeItems,
      totalReturnedItems,
      activeLorriesCount: lorries.length,
      totalLoadingsCount: enrichedLoadings.length
    };

    res.json({
      summary,
      lorrySummaries,
      loadings: enrichedLoadings
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Vehicle-wise Returns & Damages Report (Minimal, Clean & Clear)
app.get('/api/reports/vehicle-returns', async (req: Request, res: Response) => {
  try {
    const { from, to, lorryId } = req.query;
    const dateFilter: any = {};
    if (from || to) {
      if (from) dateFilter.gte = new Date(from as string);
      if (to) dateFilter.lte = new Date(to as string);
    }

    const orderWhere: any = {
      status: { not: 'CANCELLED' }
    };
    if (from || to) {
      orderWhere.createdAt = dateFilter;
    }
    if (lorryId && typeof lorryId === 'string' && lorryId !== 'ALL') {
      if (lorryId === 'COUNTER') {
        orderWhere.lorryId = null;
      } else {
        orderWhere.lorryId = lorryId;
      }
    }

    const [lorries, returnRecords, loadings] = await Promise.all([
      prisma.lorry.findMany({
        include: { route: true },
        orderBy: { vehicleNumber: 'asc' }
      }),
      prisma.orderReturn.findMany({
        where: {
          order: orderWhere
        },
        include: {
          product: true,
          order: {
            include: {
              customer: true,
              lorry: { include: { route: true } },
              route: true
            }
          }
        },
        orderBy: { createdAt: 'desc' }
      }),
      prisma.lorryLoading.findMany({
        where: (from || to) ? { date: dateFilter } : undefined,
        select: {
          id: true,
          lorryId: true,
          totalReturnedItems: true
        }
      })
    ]);

    // Map return records into flat details
    const returnDetails = returnRecords.map(r => ({
      id: r.id,
      orderId: r.orderId,
      orderNumber: r.order.orderNumber,
      paperBillNumber: r.order.paperBillNumber,
      date: r.createdAt.toISOString(),
      customerId: r.order.customerId,
      customerName: r.order.customer?.name || 'Customer',
      lorryId: r.order.lorryId,
      vehicleNumber: r.order.lorry?.vehicleNumber || (r.order.lorryId ? 'Unknown Lorry' : 'Warehouse Counter'),
      driverName: r.order.lorry?.driverName || (r.order.lorryId ? 'Driver' : 'Counter Sale'),
      routeName: r.order.route?.name || r.order.lorry?.route?.name || (r.order.lorryId ? 'Route' : 'Direct Counter'),
      productId: r.productId,
      productName: r.product?.name || 'Product',
      sku: r.product?.sku || '',
      unit: r.product?.unit || 'Unit',
      quantity: r.quantity,
      unitPrice: r.unitPrice,
      total: r.total,
      returnType: (r.returnType === 'RESALE' ? 'RESALE' : 'DAMAGE') as 'DAMAGE' | 'RESALE',
      reason: r.reason
    }));

    // Build vehicle-wise summaries
    const vehicleSummaries: any[] = lorries.map(l => {
      const vItems = returnDetails.filter(item => item.lorryId === l.id);
      const vOrders = new Set(vItems.map(i => i.orderId));

      const damageItems = vItems.filter(i => i.returnType === 'DAMAGE');
      const resaleItems = vItems.filter(i => i.returnType === 'RESALE');

      const damageCount = damageItems.reduce((acc, i) => acc + i.quantity, 0);
      const damageValue = damageItems.reduce((acc, i) => acc + i.total, 0);
      const resaleCount = resaleItems.reduce((acc, i) => acc + i.quantity, 0);
      const resaleValue = resaleItems.reduce((acc, i) => acc + i.total, 0);

      const eveningUnsoldReturnsCount = loadings
        .filter(ld => ld.lorryId === l.id)
        .reduce((acc, ld) => acc + (ld.totalReturnedItems || 0), 0);

      return {
        lorryId: l.id,
        vehicleNumber: l.vehicleNumber,
        driverName: l.driverName,
        routeName: l.route?.name || null,
        routeCode: l.route?.code || null,
        damageCount,
        damageValue,
        resaleCount,
        resaleValue,
        totalReturnsCount: damageCount + resaleCount,
        totalReturnsValue: damageValue + resaleValue,
        eveningUnsoldReturnsCount,
        billsWithReturnsCount: vOrders.size,
        items: vItems
      };
    });

    // Also include Counter returns if any or if specifically requested
    const counterItems = returnDetails.filter(item => !item.lorryId);
    if (counterItems.length > 0 || lorryId === 'COUNTER') {
      const counterOrders = new Set(counterItems.map(i => i.orderId));
      const damageItems = counterItems.filter(i => i.returnType === 'DAMAGE');
      const resaleItems = counterItems.filter(i => i.returnType === 'RESALE');

      const damageCount = damageItems.reduce((acc, i) => acc + i.quantity, 0);
      const damageValue = damageItems.reduce((acc, i) => acc + i.total, 0);
      const resaleCount = resaleItems.reduce((acc, i) => acc + i.quantity, 0);
      const resaleValue = resaleItems.reduce((acc, i) => acc + i.total, 0);

      vehicleSummaries.push({
        lorryId: null,
        vehicleNumber: 'Warehouse Counter',
        driverName: 'Direct Walk-in / Office',
        routeName: 'Central Warehouse',
        routeCode: 'WH-01',
        damageCount,
        damageValue,
        resaleCount,
        resaleValue,
        totalReturnsCount: damageCount + resaleCount,
        totalReturnsValue: damageValue + resaleValue,
        eveningUnsoldReturnsCount: 0,
        billsWithReturnsCount: counterOrders.size,
        items: counterItems
      });
    }

    // Filter if specific vehicle requested
    const filteredVehicles = (lorryId && lorryId !== 'ALL')
      ? vehicleSummaries.filter(v => (lorryId === 'COUNTER' ? v.lorryId === null : v.lorryId === lorryId))
      : vehicleSummaries;

    // Overall fleet totals
    const totalReturnValue = returnDetails.reduce((sum, i) => sum + i.total, 0);
    const totalDamageValue = returnDetails.filter(i => i.returnType === 'DAMAGE').reduce((sum, i) => sum + i.total, 0);
    const totalDamageUnits = returnDetails.filter(i => i.returnType === 'DAMAGE').reduce((sum, i) => sum + i.quantity, 0);
    const totalResaleValue = returnDetails.filter(i => i.returnType === 'RESALE').reduce((sum, i) => sum + i.total, 0);
    const totalResaleUnits = returnDetails.filter(i => i.returnType === 'RESALE').reduce((sum, i) => sum + i.quantity, 0);
    const totalEveningUnsoldUnits = loadings.reduce((sum, ld) => sum + (ld.totalReturnedItems || 0), 0);
    const totalVehiclesWithReturns = vehicleSummaries.filter(v => v.totalReturnsCount > 0).length;
    const totalBillsWithReturns = new Set(returnDetails.map(i => i.orderId)).size;

    res.json({
      summary: {
        totalReturnValue,
        totalDamageValue,
        totalDamageUnits,
        totalResaleValue,
        totalResaleUnits,
        totalEveningUnsoldUnits,
        totalVehiclesWithReturns,
        totalBillsWithReturns
      },
      vehicles: filteredVehicles,
      recentReturnItems: returnDetails
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Sales Rep Performance, Targets & Route Distribution Report with date filtering
app.get('/api/reports/rep-performance', async (req: Request, res: Response) => {
  try {
    const { from, to } = req.query;
    const orderWhere: any = { status: { not: 'CANCELLED' } };
    if (from || to) {
      orderWhere.createdAt = {
        gte: from ? new Date(from as string) : undefined,
        lte: to ? new Date(to as string) : undefined
      };
    }

    const startOfMonth = lkMonthStart();

    const [reps, ordersInPeriod, mtdOrders, customersInPeriod] = await Promise.all([
      prisma.user.findMany({
        where: { role: 'REP' },
        include: {
          lorry: { include: { route: true } }
        },
        orderBy: { fullName: 'asc' }
      }),
      prisma.order.findMany({
        where: orderWhere,
        include: {
          customer: true,
          lorry: { include: { route: true } }
        },
        orderBy: { createdAt: 'desc' }
      }),
      prisma.order.findMany({
        where: {
          createdAt: { gte: startOfMonth },
          status: { not: 'CANCELLED' }
        },
        select: {
          id: true,
          lorryId: true,
          netTotal: true
        }
      }),
      prisma.customer.findMany({
        where: from || to ? {
          createdAt: {
            gte: from ? new Date(from as string) : undefined,
            lte: to ? new Date(to as string) : undefined
          }
        } : {},
        select: {
          id: true,
          routeId: true
        }
      })
    ]);

    // Build Rep Summaries
    const repSummaries = reps.map(r => {
      const repOrders = ordersInPeriod.filter(o => o.lorryId === r.lorryId);
      const periodSales = repOrders.reduce((sum, o) => sum + (o.netTotal || 0), 0);
      const periodCash = repOrders.reduce((sum, o) => sum + Math.min(o.netTotal || 0, o.cashReceived || 0), 0);
      const periodCredit = Math.max(0, periodSales - periodCash);
      const cashRatio = periodSales > 0 ? (periodCash / periodSales) * 100 : 0;
      const ordersCount = repOrders.length;

      const dailyTarget = r.dailyTarget || 20000;
      const monthlyTarget = r.monthlyTarget || 500000;
      const targetNewClients = r.targetNewClients || 5;

      const dailyAchievementPercentage = dailyTarget > 0 ? Math.round((periodSales / dailyTarget) * 100) : 0;

      const repMtdOrders = mtdOrders.filter(o => o.lorryId === r.lorryId);
      const monthToDateSales = repMtdOrders.reduce((sum, o) => sum + (o.netTotal || 0), 0);
      const monthlyAchievementPercentage = monthlyTarget > 0 ? Math.round((monthToDateSales / monthlyTarget) * 100) : 0;

      const newClientsCount = customersInPeriod.filter(c => c.routeId && c.routeId === r.lorry?.routeId).length;

      const statusBadge: 'MET_TARGET' | 'ON_TRACK' | 'IN_PROGRESS' =
        dailyAchievementPercentage >= 100
          ? 'MET_TARGET'
          : dailyAchievementPercentage >= 70
            ? 'ON_TRACK'
            : 'IN_PROGRESS';

      return {
        repId: r.id,
        fullName: r.fullName,
        username: r.username,
        phone: r.phone,
        status: r.status as 'ACTIVE' | 'INACTIVE',
        lorryId: r.lorryId,
        vehicleNumber: r.lorry?.vehicleNumber || null,
        driverName: r.lorry?.driverName || null,
        routeName: r.lorry?.route?.name || null,
        routeCode: r.lorry?.route?.code || null,
        dailyTarget,
        monthlyTarget,
        targetNewClients,
        periodSales,
        periodCash,
        periodCredit,
        cashRatio,
        ordersCount,
        dailyAchievementPercentage,
        monthToDateSales,
        monthlyAchievementPercentage,
        newClientsCount,
        statusBadge
      };
    });

    // Build Rep Orders Detailed Log
    const repOrders = ordersInPeriod.map(o => {
      const rep = reps.find(r => r.lorryId === o.lorryId);
      return {
        orderId: o.id,
        orderNumber: o.orderNumber,
        paperBillNumber: o.paperBillNumber,
        customerId: o.customerId,
        customerName: o.customer?.name || 'Walk-in',
        customerCode: o.customer?.code || '',
        repId: rep?.id || null,
        repName: rep?.fullName || o.lorry?.driverName || 'Driver Rep',
        lorryId: o.lorryId,
        vehicleNumber: o.lorry?.vehicleNumber || null,
        routeName: o.lorry?.route?.name || (o as any).route?.name || null,
        netTotal: o.netTotal,
        cashReceived: o.cashReceived,
        paidAmount: o.paidAmount,
        balanceAmount: o.balanceAmount,
        paymentMethod: o.paymentMethod,
        paymentStatus: o.paymentStatus,
        chequeNumber: (o as any).chequeNumber || null,
        bankName: (o as any).bankName || null,
        createdAt: o.createdAt.toISOString()
      };
    });

    // Compute Summary totals across all reps
    const totalRepSales = repSummaries.reduce((sum, r) => sum + r.periodSales, 0);
    const totalRepCash = repSummaries.reduce((sum, r) => sum + r.periodCash, 0);
    const totalRepCredit = repSummaries.reduce((sum, r) => sum + r.periodCredit, 0);
    const totalRepBills = repSummaries.reduce((sum, r) => sum + r.ordersCount, 0);
    const totalDailyTarget = repSummaries.reduce((sum, r) => sum + r.dailyTarget, 0);
    const totalMonthlyTarget = repSummaries.reduce((sum, r) => sum + r.monthlyTarget, 0);
    const avgDailyAchievement =
      totalDailyTarget > 0 ? Math.round((totalRepSales / totalDailyTarget) * 100) : 0;
    const totalMtdSales = repSummaries.reduce((sum, r) => sum + r.monthToDateSales, 0);
    const avgMonthlyAchievement =
      totalMonthlyTarget > 0 ? Math.round((totalMtdSales / totalMonthlyTarget) * 100) : 0;

    const summary = {
      totalRepSales,
      totalRepCash,
      totalRepCredit,
      totalRepBills,
      totalDailyTarget,
      totalMonthlyTarget,
      avgDailyAchievement,
      avgMonthlyAchievement,
      activeRepsCount: repSummaries.filter(r => r.status === 'ACTIVE').length
    };

    res.json({
      summary,
      repSummaries,
      repOrders
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Sales summary by route with date filtering
app.get('/api/reports/route-sales', async (req: Request, res: Response) => {
  try {
    const { from, to } = req.query;
    const orderWhere: any = { status: { not: 'CANCELLED' } };
    if (from || to) {
      orderWhere.createdAt = {
        gte: from ? new Date(from as string) : undefined,
        lte: to ? new Date(to as string) : undefined
      };
    }

    const [routes, allOrders] = await Promise.all([
      prisma.route.findMany({
        include: {
          lorries: true,
          customers: true,
          orders: {
            where: orderWhere,
            include: { items: true }
          }
        },
        orderBy: { code: 'asc' }
      }),
      prisma.order.findMany({
        where: orderWhere,
        select: {
          id: true,
          routeId: true,
          lorryId: true,
          customerId: true,
          netTotal: true,
          cashReceived: true,
          paymentMethod: true,
          paymentStatus: true
        }
      })
    ]);

    const routeSummaries = routes.map(r => {
      const lorryIds = new Set(r.lorries.map(l => l.id));
      const customerIds = new Set(r.customers.map(c => c.id));

      // Match orders for this route: directly by routeId, or by assigned lorry or assigned customer
      const routeOrders = allOrders.filter(o => 
        o.routeId === r.id || 
        (o.lorryId && lorryIds.has(o.lorryId)) || 
        (o.customerId && customerIds.has(o.customerId))
      );

      const totalSales = routeOrders.reduce((acc, o) => acc + (o.netTotal || 0), 0);
      const totalCash = routeOrders.reduce((acc, o) => acc + (o.cashReceived || 0), 0);
      const totalCredit = routeOrders.reduce((acc, o) => acc + Math.max(0, (o.netTotal || 0) - (o.cashReceived || 0)), 0);
      const totalBills = routeOrders.length;
      const cashBillsCount = routeOrders.filter(o => (o.cashReceived || 0) >= (o.netTotal || 0)).length;
      const creditBillsCount = routeOrders.filter(o => (o.cashReceived || 0) < (o.netTotal || 0)).length;

      return {
        id: r.id,
        code: r.code,
        name: r.name,
        description: r.description,
        lorry: r.lorries[0] || null,
        customerCount: r.customers.length,
        totalBills,
        cashBillsCount,
        creditBillsCount,
        totalSales,
        totalCash,
        totalCredit
      };
    });

    res.json(routeSummaries);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// End-of-day sales summary
app.get('/api/reports/sales-summary', async (req: Request, res: Response) => {
  try {
    const { from, to, lorryId, routeId } = req.query;
    const startDate = from ? new Date(from as string) : lkDayStart();
    const endDate = to ? new Date(to as string) : lkDayEnd();

    const where: any = {
      createdAt: {
        gte: startDate,
        lte: endDate
      }
    };

    if (lorryId && typeof lorryId === 'string' && lorryId !== 'ALL') {
      where.lorryId = lorryId;
    }
    if (routeId && typeof routeId === 'string' && routeId !== 'ALL') {
      where.routeId = routeId;
    }

    const orders = await prisma.order.findMany({
      where,
      include: {
        customer: true,
        lorry: true,
        route: true,
        items: { include: { product: true } },
        returns: { include: { product: true } }
      },
      orderBy: { createdAt: 'desc' }
    });

    const validOrders = orders.filter(o => o.status !== 'CANCELLED');
    const totalGross = validOrders.reduce((acc, o) => acc + o.subtotal, 0);
    const totalDiscounts = validOrders.reduce((acc, o) => acc + o.discountAmount, 0);
    const totalNet = validOrders.reduce((acc, o) => acc + o.netTotal, 0);
    const totalCash = validOrders.reduce((acc, o) => acc + o.cashReceived, 0);

    res.json({
      from: startDate.toISOString(),
      to: endDate.toISOString(),
      ordersCount: validOrders.length,
      totalGross,
      totalDiscounts,
      totalNet,
      totalCash,
      totalCredit: totalNet - totalCash,
      orders
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Stock movement history with date filtering
app.get('/api/reports/stock-movements', async (req: Request, res: Response) => {
  try {
    const { type, limit, from, to } = req.query;
    const where: any = {};
    if (type && typeof type === 'string' && type !== 'ALL') {
      where.type = type;
    }
    if (from || to) {
      where.createdAt = {
        gte: from ? new Date(from as string) : undefined,
        lte: to ? new Date(to as string) : undefined
      };
    }

    const movements = await prisma.stockMovement.findMany({
      where,
      include: { product: true },
      orderBy: { createdAt: 'desc' },
      take: limit ? parseInt(limit as string, 10) : 100
    });

    res.json(movements);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Customer outstanding balances
app.get('/api/reports/customer-balances', async (_req: Request, res: Response) => {
  try {
    const customers = await prisma.customer.findMany({
      where: { outstandingBalance: { gt: 0 } },
      include: { route: true },
      orderBy: { outstandingBalance: 'desc' }
    });

    const totalOutstanding = customers.reduce((acc, c) => acc + c.outstandingBalance, 0);

    res.json({
      totalOutstanding,
      count: customers.length,
      customers
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Profit and Loss Statement with full financial breakdown & date filtering
app.get('/api/reports/profit-and-loss', async (req: Request, res: Response) => {
  try {
    const { from, to } = req.query;
    const startDate = from ? new Date(from as string) : lkDayStart();
    const endDate = to ? new Date(to as string) : lkDayEnd();

    const [orders, lorries, periodExpenses] = await Promise.all([
      prisma.order.findMany({
        where: {
          status: { not: 'CANCELLED' },
          createdAt: {
            gte: startDate,
            lte: endDate
          }
        },
        include: {
          items: {
            include: { product: true }
          },
          returns: {
            include: { product: true }
          },
          customer: true,
          lorry: {
            include: { route: true }
          },
          route: true
        },
        orderBy: { createdAt: 'desc' }
      }),
      prisma.lorry.findMany({
        include: { route: true }
      }),
      prisma.expense.findMany({
        where: {
          date: {
            gte: startDate,
            lte: endDate
          }
        },
        include: { lorry: true }
      })
    ]);

    // The cost saved on the bill line when it was sold; bills from before costs were saved
    // fall back to the product's cost today.
    const savedCost = (row: any) => (row.unitCost ?? row.product?.costPrice ?? 0);

    let grossRevenue = 0;
    let discounts = 0;
    let netRevenue = 0;
    let cogs = 0;
    let freeIssueCost = 0;
    let totalUnitsSold = 0;
    let totalFreeUnits = 0;
    let cashCollected = 0;

    // Track product-level breakdown
    const productStatsMap = new Map<string, {
      productId: string;
      name: string;
      sku: string;
      category: string;
      unit: string;
      unitPrice: number;
      costPrice: number;
      unitsSold: number;
      unitsFree: number;
      revenue: number;
      cogs: number;
      freeCost: number;
      totalCost: number;
      grossProfit: number;
      margin: number;
    }>();

    // Track channel breakdown
    const channelMap = new Map<string, {
      id: string;
      channelName: string;
      subtext: string;
      billsCount: number;
      netRevenue: number;
      cogs: number;
      freeIssueCost: number;
      totalCost: number;
      grossProfit: number;
      margin: number;
    }>();

    // Initialize lorries in channel map
    for (const lorry of lorries) {
      channelMap.set(lorry.id, {
        id: lorry.id,
        channelName: lorry.vehicleNumber,
        subtext: `${lorry.driverName} • ${lorry.route?.name || 'Assigned Route'}`,
        billsCount: 0,
        netRevenue: 0,
        cogs: 0,
        freeIssueCost: 0,
        totalCost: 0,
        grossProfit: 0,
        margin: 0
      });
    }

    // Warehouse direct counter channel
    const COUNTER_CHANNEL_ID = 'warehouse-counter';
    channelMap.set(COUNTER_CHANNEL_ID, {
      id: COUNTER_CHANNEL_ID,
      channelName: 'Warehouse Sales Counter',
      subtext: 'Direct Counter & Walk-in Cash Sales',
      billsCount: 0,
      netRevenue: 0,
      cogs: 0,
      freeIssueCost: 0,
      totalCost: 0,
      grossProfit: 0,
      margin: 0
    });

    // Daily breakdown map
    const dailyMap = new Map<string, {
      date: string;
      revenue: number;
      cost: number;
      profit: number;
      margin: number;
    }>();

    for (const order of orders) {
      grossRevenue += order.subtotal;
      discounts += order.discountAmount;
      netRevenue += order.netTotal;
      cashCollected += order.cashReceived;

      const channelKey = order.lorryId || COUNTER_CHANNEL_ID;
      const channel = channelMap.get(channelKey);
      if (channel) {
        channel.billsCount += 1;
        channel.netRevenue += order.netTotal;
      }

      const dateKey = lkDateDash(order.createdAt);
      let dayStat = dailyMap.get(dateKey);
      if (!dayStat) {
        dayStat = { date: dateKey, revenue: 0, cost: 0, profit: 0, margin: 0 };
        dailyMap.set(dateKey, dayStat);
      }
      dayStat.revenue += order.netTotal;

      // Good returns go back into stock to be sold again: the bill's revenue already went down by
      // their value, so their cost comes off the cost of sales too. Damaged returns stay a loss.
      for (const ret of (order as any).returns || []) {
        if (ret.returnType !== 'RESALE' || !ret.product) continue;
        const returnedCost = (ret.quantity || 0) * savedCost(ret);
        cogs -= returnedCost;
        if (channel) {
          channel.cogs -= returnedCost;
          channel.totalCost -= returnedCost;
        }
        dayStat.cost -= returnedCost;
      }

      for (const item of order.items) {
        const prod = item.product;
        const soldQty = item.quantity;
        const freeQty = item.freeQuantity || 0;
        const itemCogs = soldQty * savedCost(item);
        // Cost is NOT counted on free issues (free promotional units are acquired at Rs. 0.00 cost)
        const itemFreeCost = 0;
        const itemLineTotal = item.lineTotal;

        cogs += itemCogs;
        freeIssueCost += itemFreeCost;
        totalUnitsSold += soldQty;
        totalFreeUnits += freeQty;

        if (channel) {
          channel.cogs += itemCogs;
          channel.freeIssueCost += itemFreeCost;
          channel.totalCost += (itemCogs + itemFreeCost);
        }

        dayStat.cost += (itemCogs + itemFreeCost);

        // Product map
        let prodStat = productStatsMap.get(prod.id);
        if (!prodStat) {
          prodStat = {
            productId: prod.id,
            name: prod.name,
            sku: prod.sku,
            category: prod.category,
            unit: prod.unit,
            unitPrice: prod.unitPrice,
            costPrice: prod.costPrice,
            unitsSold: 0,
            unitsFree: 0,
            revenue: 0,
            cogs: 0,
            freeCost: 0,
            totalCost: 0,
            grossProfit: 0,
            margin: 0
          };
          productStatsMap.set(prod.id, prodStat);
        }

        prodStat.unitsSold += soldQty;
        prodStat.unitsFree += freeQty;
        prodStat.revenue += itemLineTotal;
        prodStat.cogs += itemCogs;
        prodStat.freeCost += itemFreeCost;
        prodStat.totalCost += (itemCogs + itemFreeCost);
      }
    }

    const totalCostOfSales = cogs + freeIssueCost;
    const grossProfit = netRevenue - totalCostOfSales;
    const grossProfitMargin = netRevenue > 0 ? (grossProfit / netRevenue) * 100 : 0;
    const markupPercentage = totalCostOfSales > 0 ? (grossProfit / totalCostOfSales) * 100 : 0;
    const chequesCollected = (orders as any[]).filter((o: any) => o.paymentMethod === 'CHEQUE').reduce((acc: number, o: any) => acc + o.netTotal, 0);
    const creditReceivables = (orders as any[]).reduce((acc: number, o: any) => {
      if (o.paymentMethod === 'CHEQUE') return acc;
      return acc + (o.balanceAmount !== undefined ? o.balanceAmount : Math.max(0, o.netTotal - (o.cashReceived || 0)));
    }, 0);

    // Process Operating Expenditures (OPEX)
    const totalExpenses = periodExpenses.reduce((acc, exp) => acc + exp.amount, 0);
    const netOperatingProfit = grossProfit - totalExpenses;
    const netProfitMargin = netRevenue > 0 ? (netOperatingProfit / netRevenue) * 100 : 0;

    let fleetExpenses = 0;
    let overheadExpenses = 0;
    const expenseCategoryMap = new Map<string, { category: string; amount: number; count: number }>();

    for (const exp of periodExpenses) {
      let catStat = expenseCategoryMap.get(exp.category);
      if (!catStat) {
        catStat = { category: exp.category, amount: 0, count: 0 };
        expenseCategoryMap.set(exp.category, catStat);
      }
      catStat.amount += exp.amount;
      catStat.count += 1;

      if (exp.lorryId) {
        fleetExpenses += exp.amount;
        const channel = channelMap.get(exp.lorryId);
        if (channel) {
          (channel as any).expenses = ((channel as any).expenses || 0) + exp.amount;
        }
      } else {
        overheadExpenses += exp.amount;
      }

      // Add expense to daily breakdown
      const dateKey = lkDateDash(exp.date);
      let dayStat = dailyMap.get(dateKey);
      if (!dayStat) {
        dayStat = { date: dateKey, revenue: 0, cost: 0, profit: 0, margin: 0 };
        dailyMap.set(dateKey, dayStat);
      }
      (dayStat as any).expenses = ((dayStat as any).expenses || 0) + exp.amount;
    }

    // Compute margins and net channel profit for channels
    const channelBreakdown = Array.from(channelMap.values()).map(c => {
      c.grossProfit = c.netRevenue - c.totalCost;
      c.margin = c.netRevenue > 0 ? (c.grossProfit / c.netRevenue) * 100 : 0;
      const channelExp = (c as any).expenses || 0;
      (c as any).expenses = channelExp;
      (c as any).netProfit = c.grossProfit - channelExp;
      return c;
    });

    // Compute margins for products & sort by profit descending
    const productBreakdown = Array.from(productStatsMap.values()).map(p => {
      p.grossProfit = p.revenue - p.totalCost;
      p.margin = p.revenue > 0 ? (p.grossProfit / p.revenue) * 100 : 0;
      // Average cost per unit actually sold in this period (costs saved on the bills)
      if (p.unitsSold > 0) p.costPrice = round2(p.cogs / p.unitsSold);
      return p;
    }).sort((a, b) => b.grossProfit - a.grossProfit);

    // Daily breakdown sorted by date
    const dailyBreakdown = Array.from(dailyMap.values()).map(d => {
      d.profit = d.revenue - d.cost;
      d.margin = d.revenue > 0 ? (d.profit / d.revenue) * 100 : 0;
      return d;
    }).sort((a, b) => a.date.localeCompare(b.date));

    res.json({
      period: {
        from: startDate.toISOString(),
        to: endDate.toISOString()
      },
      summary: {
        grossRevenue,
        discounts,
        netRevenue,
        cogs,
        freeIssueCost,
        totalCostOfSales,
        grossProfit,
        grossProfitMargin,
        markupPercentage,
        totalUnitsSold,
        totalFreeUnits,
        totalOrdersCount: orders.length,
        cashCollected,
        chequesCollected,
        creditReceivables,
        totalExpenses,
        netOperatingProfit,
        netProfitMargin,
        fleetExpenses,
        overheadExpenses
      },
      expensesByCategory: Array.from(expenseCategoryMap.values()),
      channelBreakdown,
      productBreakdown,
      dailyBreakdown
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// ========================================================
// 8.1 DISTRIBUTOR ENTERPRISE PERFORMANCE ANALYTICS
// ========================================================
app.get('/api/analytics/distributor-performance', async (req: Request, res: Response) => {
  try {
    const { from, to, timeframe, routeId } = req.query;

    const now = new Date();
    let startDate: Date;
    let endDate: Date;

    if (from && to) {
      startDate = new Date(from as string);
      endDate = new Date(to as string);
    } else if (timeframe === 'today') {
      startDate = lkDayStart(now);
      endDate = lkDayEnd(now);
    } else if (timeframe === 'week') {
      startDate = lkDayStart(new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000));
      endDate = lkDayEnd(now);
    } else if (timeframe === 'last_month') {
      const cur = businessYearMonth(now);
      const prev = cur.month === 1 ? { year: cur.year - 1, month: 12 } : { year: cur.year, month: cur.month - 1 };
      ({ start: startDate, end: endDate } = businessMonthRange(prev.year, prev.month));
    } else if (timeframe === 'year') {
      const { year } = businessYearMonth(now);
      startDate = new Date(`${year}-01-01T00:00:00.000+05:30`);
      endDate = new Date(`${year}-12-31T23:59:59.999+05:30`);
    } else {
      // default: 'month' (Current month)
      const cur = businessYearMonth(now);
      ({ start: startDate, end: endDate } = businessMonthRange(cur.year, cur.month));
    }

    const orderWhere: any = {
      status: { not: 'CANCELLED' },
      createdAt: { gte: startDate, lte: endDate }
    };
    if (routeId && typeof routeId === 'string' && routeId !== 'ALL') {
      orderWhere.routeId = routeId;
    }

    const [
      orders,
      routes,
      lorries,
      reps,
      customers,
      visits
    ] = await Promise.all([
      prisma.order.findMany({
        where: orderWhere,
        include: {
          items: {
            include: { product: true }
          },
          returns: {
            include: { product: true }
          },
          customer: true,
          lorry: true,
          route: true
        },
        orderBy: { createdAt: 'asc' }
      }),
      prisma.route.findMany({
        include: {
          lorries: true,
          customers: true
        }
      }),
      prisma.lorry.findMany({
        include: { route: true }
      }),
      prisma.user.findMany({
        where: { role: 'REP' },
        include: { lorry: { include: { route: true } } }
      }),
      prisma.customer.findMany({
        include: { route: true }
      }),
      prisma.customerVisit.findMany({
        where: {
          date: { gte: startDate, lte: endDate }
        }
      })
    ]);

    // 1. Executive Summary Calculations
    let grossRevenue = 0;
    let totalRevenue = 0;
    let discounts = 0;
    let returnsValue = 0;
    let cashSales = 0;
    let creditSales = 0;
    let chequeSales = 0;

    const activeCustomerSet = new Set<string>();
    const dailyMap = new Map<string, { date: string; label: string; sales: number; ordersCount: number; cash: number; credit: number }>();
    const productSalesMap = new Map<string, { id: string; sku: string; name: string; category: string; unitsSold: number; revenue: number }>();
    const categorySalesMap = new Map<string, { category: string; revenue: number; units: number }>();

    for (const order of orders) {
      grossRevenue += order.subtotal || 0;
      totalRevenue += order.netTotal || 0;
      discounts += order.discountAmount || 0;
      returnsValue += order.returnAmount || 0;

      if (order.customerId) {
        activeCustomerSet.add(order.customerId);
      }

      if (order.paymentMethod === 'CASH') {
        cashSales += order.netTotal;
      } else if (order.paymentMethod === 'CHEQUE') {
        chequeSales += order.netTotal;
      } else {
        creditSales += order.netTotal;
      }

      // Daily trend
      const dateKey = lkDateDash(order.createdAt);
      let dayItem = dailyMap.get(dateKey);
      if (!dayItem) {
        const dObj = new Date(order.createdAt);
        dayItem = {
          date: dateKey,
          label: dObj.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
          sales: 0,
          ordersCount: 0,
          cash: 0,
          credit: 0
        };
        dailyMap.set(dateKey, dayItem);
      }
      dayItem.sales += order.netTotal;
      dayItem.ordersCount += 1;
      if (order.paymentMethod === 'CASH') dayItem.cash += order.netTotal;
      else dayItem.credit += order.netTotal;

      // Product sales
      for (const it of order.items) {
        const p = it.product;
        if (!p) continue;
        let pData = productSalesMap.get(p.id);
        if (!pData) {
          pData = {
            id: p.id,
            sku: p.sku,
            name: p.name,
            category: p.category || 'General',
            unitsSold: 0,
            revenue: 0
          };
          productSalesMap.set(p.id, pData);
        }
        pData.unitsSold += it.quantity;
        pData.revenue += it.lineTotal || (it.quantity * it.unitPrice);

        // Category
        const cat = p.category || 'General';
        let catData = categorySalesMap.get(cat);
        if (!catData) {
          catData = { category: cat, revenue: 0, units: 0 };
          categorySalesMap.set(cat, catData);
        }
        catData.revenue += it.lineTotal || (it.quantity * it.unitPrice);
        catData.units += it.quantity;
      }
    }

    const totalOrders = orders.length;
    const averageOrderValue = totalOrders > 0 ? Math.round(totalRevenue / totalOrders) : 0;
    const returnRate = grossRevenue > 0 ? +((returnsValue / grossRevenue) * 100).toFixed(2) : 0;
    const cashCollectionRate = totalRevenue > 0 ? +((cashSales / totalRevenue) * 100).toFixed(1) : 0;

    const totalOutstandingCredit = customers.reduce((sum, c) => sum + (c.outstandingBalance || 0), 0);
    const totalCreditLimit = customers.reduce((sum, c) => sum + (c.creditLimit || 0), 0);
    const totalCustomers = customers.length;
    const activeCustomers = activeCustomerSet.size;
    const coverageRate = totalCustomers > 0 ? +((activeCustomers / totalCustomers) * 100).toFixed(1) : 0;

    // Monthly Target calculation
    const baseTarget = reps.reduce((sum, r) => sum + (r.monthlyTarget || 0), 0);
    const monthlyTarget = baseTarget > 0 ? baseTarget : 1000000;
    const achievementPercentage = monthlyTarget > 0 ? +((totalRevenue / monthlyTarget) * 100).toFixed(1) : 0;

    const totalVisits = visits.length;
    const verifiedVisits = visits.filter(v => v.status === 'VERIFIED').length;
    const strikeRate = totalVisits > 0 ? +((totalOrders / totalVisits) * 100).toFixed(1) : 0;

    // 2. Route Matrix
    const routesData = routes.map(r => {
      const routeOrders = orders.filter(o => o.routeId === r.id);
      const routeSales = routeOrders.reduce((sum, o) => sum + o.netTotal, 0);
      const routeReturns = routeOrders.reduce((sum, o) => sum + o.returnAmount, 0);
      const activeOutlets = new Set(routeOrders.map(o => o.customerId)).size;
      const totalOutlets = r.customers.length;
      const coveragePct = totalOutlets > 0 ? +((activeOutlets / totalOutlets) * 100).toFixed(1) : 0;
      const outstandingCredit = r.customers.reduce((sum, c) => sum + (c.outstandingBalance || 0), 0);
      
      const routeTarget = (monthlyTarget / (routes.length || 1));
      const achievementPct = routeTarget > 0 ? +((routeSales / routeTarget) * 100).toFixed(1) : 0;
      const rReturnRate = routeSales > 0 ? +((routeReturns / routeSales) * 100).toFixed(2) : 0;

      const primaryLorry = r.lorries[0];
      const assignedRep = reps.find(rep => rep.lorryId === primaryLorry?.id);

      let status: 'TOP_PERFORMER' | 'ON_TRACK' | 'NEEDS_ATTENTION' = 'ON_TRACK';
      if (achievementPct >= 85) status = 'TOP_PERFORMER';
      else if (achievementPct < 50) status = 'NEEDS_ATTENTION';

      return {
        id: r.id,
        code: r.code,
        name: r.name,
        sales: Math.round(routeSales),
        ordersCount: routeOrders.length,
        target: Math.round(routeTarget),
        achievementPct,
        activeOutlets,
        totalOutlets,
        coveragePct,
        outstandingCredit: Math.round(outstandingCredit),
        returnsValue: Math.round(routeReturns),
        returnRate: rReturnRate,
        lorryNumber: primaryLorry?.vehicleNumber || 'Unassigned',
        repName: assignedRep?.fullName || primaryLorry?.driverName || 'No Rep Assigned',
        status
      };
    }).sort((a, b) => b.sales - a.sales);

    // 3. Sales Reps Leaderboard
    const repsData = reps.map((rep) => {
      const repOrders = orders.filter(o => o.lorryId === rep.lorryId);
      const achievedSales = repOrders.reduce((sum, o) => sum + o.netTotal, 0);
      const cashCollected = repOrders.filter(o => o.paymentMethod === 'CASH').reduce((sum, o) => sum + o.netTotal, 0);
      const creditIssued = repOrders.filter(o => o.paymentMethod === 'CREDIT').reduce((sum, o) => sum + o.netTotal, 0);
      const target = rep.monthlyTarget > 0 ? rep.monthlyTarget : (monthlyTarget / (reps.length || 1));
      const achievementPct = target > 0 ? +((achievedSales / target) * 100).toFixed(1) : 0;
      const averageBillValue = repOrders.length > 0 ? Math.round(achievedSales / repOrders.length) : 0;
      
      const repVisits = visits.filter(v => v.lorryId === rep.lorryId);
      const repStrike = repVisits.length > 0 ? +((repOrders.length / repVisits.length) * 100).toFixed(1) : 0;

      return {
        id: rep.id,
        fullName: rep.fullName,
        phone: rep.phone,
        lorryNumber: rep.lorry?.vehicleNumber || 'No Lorry',
        routeName: rep.lorry?.route?.name || 'Unassigned',
        monthlyTarget: Math.round(target),
        achievedSales: Math.round(achievedSales),
        achievementPct,
        ordersCount: repOrders.length,
        averageBillValue,
        cashCollected: Math.round(cashCollected),
        creditIssued: Math.round(creditIssued),
        strikeRate: repStrike,
        rank: 0
      };
    }).sort((a, b) => b.achievedSales - a.achievedSales);

    // Assign ranking
    repsData.forEach((r, idx) => { r.rank = idx + 1; });

    // 4. Credit Aging Breakdown
    const debtorCustomers = customers.filter(c => (c.outstandingBalance || 0) > 0);
    let currentBucket = { count: 0, amount: 0, label: '0-15 Days (Current)' };
    let bucket16to30 = { count: 0, amount: 0, label: '16-30 Days' };
    let bucket31to60 = { count: 0, amount: 0, label: '31-60 Days' };
    let bucketOver60 = { count: 0, amount: 0, label: '60+ Days (Overdue Alert)' };

    const nowTime = now.getTime();
    for (const c of debtorCustomers) {
      const updatedTime = new Date(c.updatedAt).getTime();
      const ageDays = Math.floor((nowTime - updatedTime) / (1000 * 60 * 60 * 24));
      const amt = c.outstandingBalance;

      if (ageDays <= 15) {
        currentBucket.count++;
        currentBucket.amount += amt;
      } else if (ageDays <= 30) {
        bucket16to30.count++;
        bucket16to30.amount += amt;
      } else if (ageDays <= 60) {
        bucket31to60.count++;
        bucket31to60.amount += amt;
      } else {
        bucketOver60.count++;
        bucketOver60.amount += amt;
      }
    }

    // Top 8 debtors
    const topDebtors = debtorCustomers
      .sort((a, b) => b.outstandingBalance - a.outstandingBalance)
      .slice(0, 8)
      .map(c => ({
        id: c.id,
        code: c.code,
        name: c.name,
        phone: c.phone,
        routeName: c.route?.name || 'Local Route',
        balance: Math.round(c.outstandingBalance),
        creditLimit: Math.round(c.creditLimit || 50000),
        ratio: +((c.outstandingBalance / (c.creditLimit || 50000)) * 100).toFixed(0)
      }));

    // 5. Products & Brand Movement
    const topProducts = Array.from(productSalesMap.values())
      .sort((a, b) => b.revenue - a.revenue)
      .slice(0, 6)
      .map(p => ({
        ...p,
        revenue: Math.round(p.revenue),
        percentage: totalRevenue > 0 ? +((p.revenue / totalRevenue) * 100).toFixed(1) : 0
      }));

    const categoryBreakdown = Array.from(categorySalesMap.values())
      .sort((a, b) => b.revenue - a.revenue)
      .map(c => ({
        ...c,
        revenue: Math.round(c.revenue),
        percentage: totalRevenue > 0 ? +((c.revenue / totalRevenue) * 100).toFixed(1) : 0
      }));

    const timeSeries = Array.from(dailyMap.values()).sort((a, b) => a.date.localeCompare(b.date));

    return res.json({
      timeframe: (timeframe as string) || 'month',
      dateRange: {
        from: startDate.toISOString(),
        to: endDate.toISOString()
      },
      summary: {
        totalRevenue: Math.round(totalRevenue),
        grossRevenue: Math.round(grossRevenue),
        discounts: Math.round(discounts),
        returnsValue: Math.round(returnsValue),
        returnRate,
        totalOrders,
        averageOrderValue,
        cashSales: Math.round(cashSales),
        creditSales: Math.round(creditSales),
        chequeSales: Math.round(chequeSales),
        cashCollectionRate,
        totalOutstandingCredit: Math.round(totalOutstandingCredit),
        totalCreditLimit: Math.round(totalCreditLimit),
        totalCustomers,
        activeCustomers,
        coverageRate,
        monthlyTarget: Math.round(monthlyTarget),
        achievementPercentage,
        activeRoutesCount: routes.length,
        activeLorriesCount: lorries.filter(l => l.status === 'ACTIVE').length,
        activeRepsCount: reps.length,
        totalVisits,
        verifiedVisits,
        strikeRate
      },
      timeSeries,
      routes: routesData,
      reps: repsData,
      creditAging: {
        totalOutstanding: Math.round(totalOutstandingCredit),
        current: { count: currentBucket.count, amount: Math.round(currentBucket.amount), label: currentBucket.label },
        days16to30: { count: bucket16to30.count, amount: Math.round(bucket16to30.amount), label: bucket16to30.label },
        days31to60: { count: bucket31to60.count, amount: Math.round(bucket31to60.amount), label: bucket31to60.label },
        over60: { count: bucketOver60.count, amount: Math.round(bucketOver60.amount), label: bucketOver60.label },
        topDebtors
      },
      products: {
        topProducts,
        categoryBreakdown
      }
    });
  } catch (error: any) {
    console.error('[API Analytics] Distributor performance error:', error);
    return res.status(500).json({ error: error.message || 'Failed to load distributor performance analytics' });
  }
});

// ========================================================
// 9. EXPENSES & OPERATIONAL EXPENDITURES (OPEX)
// ========================================================

// List expenses with date, category, lorry, payment method & search filters
app.get('/api/expenses', async (req: Request, res: Response) => {
  try {
    const { from, to, category, lorryId, paymentMethod, search } = req.query;
    const where: any = {};

    if (from || to) {
      where.date = {
        gte: from ? new Date(from as string) : undefined,
        lte: to ? new Date(to as string) : undefined
      };
    }

    if (category && typeof category === 'string' && category !== 'ALL') {
      where.category = category;
    }

    if (lorryId && typeof lorryId === 'string' && lorryId !== 'ALL') {
      where.lorryId = lorryId === 'OVERHEAD' ? null : lorryId;
    }

    if (paymentMethod && typeof paymentMethod === 'string' && paymentMethod !== 'ALL') {
      where.paymentMethod = paymentMethod;
    }

    if (search && typeof search === 'string') {
      where.OR = [
        { title: { contains: search } },
        { expenseNumber: { contains: search } },
        { referenceNumber: { contains: search } },
        { paidTo: { contains: search } },
        { notes: { contains: search } }
      ];
    }

    const expenses = await prisma.expense.findMany({
      where,
      include: {
        lorry: {
          include: { route: true }
        },
        loading: true
      },
      orderBy: [{ date: 'desc' }, { createdAt: 'desc' }]
    });

    res.json(expenses);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Expense Summary KPIs & Category Breakdown
app.get('/api/expenses/summary', async (req: Request, res: Response) => {
  try {
    const { from, to } = req.query;
    const startDate = from ? new Date(from as string) : lkDayStart();
    const endDate = to ? new Date(to as string) : lkDayEnd();

    const [expenses, lorries] = await Promise.all([
      prisma.expense.findMany({
        where: {
          date: {
            gte: startDate,
            lte: endDate
          }
        },
        include: { lorry: true }
      }),
      prisma.lorry.findMany()
    ]);

    const totalAmount = expenses.reduce((acc, exp) => acc + exp.amount, 0);
    const totalCount = expenses.length;

    let fleetExpenses = 0;
    let overheadExpenses = 0;

    const categoryMap = new Map<string, { category: string; amount: number; count: number }>();
    const lorryMap = new Map<string, { lorryId: string; vehicleNumber: string; driverName: string; amount: number; count: number }>();
    const paymentMap = new Map<string, number>();

    for (const l of lorries) {
      lorryMap.set(l.id, {
        lorryId: l.id,
        vehicleNumber: l.vehicleNumber,
        driverName: l.driverName,
        amount: 0,
        count: 0
      });
    }

    for (const exp of expenses) {
      // By category
      let cat = categoryMap.get(exp.category);
      if (!cat) {
        cat = { category: exp.category, amount: 0, count: 0 };
        categoryMap.set(exp.category, cat);
      }
      cat.amount += exp.amount;
      cat.count += 1;

      // By lorry / fleet
      if (exp.lorryId) {
        fleetExpenses += exp.amount;
        let lStat = lorryMap.get(exp.lorryId);
        if (lStat) {
          lStat.amount += exp.amount;
          lStat.count += 1;
        }
      } else {
        overheadExpenses += exp.amount;
      }

      // By payment method
      const currentPm = paymentMap.get(exp.paymentMethod) || 0;
      paymentMap.set(exp.paymentMethod, currentPm + exp.amount);
    }

    res.json({
      totalAmount,
      totalCount,
      fleetExpenses,
      overheadExpenses,
      byCategory: Array.from(categoryMap.values()).sort((a, b) => b.amount - a.amount),
      byLorry: Array.from(lorryMap.values()),
      byPaymentMethod: Array.from(paymentMap.entries()).map(([paymentMethod, amount]) => ({
        paymentMethod,
        amount
      }))
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Get single expense
app.get('/api/expenses/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const expense = await prisma.expense.findUnique({
      where: { id },
      include: {
        lorry: { include: { route: true } },
        loading: true
      }
    });

    if (!expense) {
      return res.status(404).json({ error: 'Expense record not found.' });
    }

    res.json(expense);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Record a new Expense
app.post('/api/expenses', oneAtATime(() => 'expense-new'), async (req: Request, res: Response) => {
  try {
    const {
      category,
      title,
      amount,
      date,
      paymentMethod,
      referenceNumber,
      paidTo,
      notes,
      lorryId,
      loadingId
    } = req.body;

    if (!category || !title || amount === undefined || isNaN(parseFloat(amount)) || parseFloat(amount) <= 0) {
      return res.status(400).json({ error: 'Valid category, title, and positive amount are required.' });
    }

    // The same expense sent twice (double click) is saved once
    const repeatExpense = await prisma.expense.findFirst({
      where: {
        title: String(title).trim(), amount: parseFloat(amount), lorryId: lorryId || null,
        createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) }
      }
    });
    if (repeatExpense) {
      return res.status(400).json({ error: `This looks like a repeat of expense ${repeatExpense.expenseNumber}, saved a moment ago. Nothing was added. If it really is a second one, wait 2 minutes and try again.` });
    }

    const expenseDate = date ? new Date(date) : new Date();
    const todayStr = businessDateStr(expenseDate);
    const expenseNumber = await nextSequenceNumber(prisma, 'expense', 'expenseNumber', `EXP-${todayStr}-`, 4);

    // Auto-link active loading if lorryId is specified without loadingId. Only cash paid out of
    // the lorry's takings lowers what the driver hands over; office bank or cheque payments do not.
    const isCashExpense = (paymentMethod || 'CASH') === 'CASH';
    let finalLoadingId = isCashExpense ? (loadingId || null) : null;
    if (lorryId && !finalLoadingId && isCashExpense) {
      const activeLoading = await prisma.lorryLoading.findFirst({
        where: {
          lorryId,
          status: { in: ['LOADED', 'IN_TRANSIT'] }
        },
        orderBy: { date: 'desc' }
      });
      if (activeLoading) {
        finalLoadingId = activeLoading.id;
      }
    }

    const created = await prisma.expense.create({
      data: {
        expenseNumber,
        category: category.trim().toUpperCase(),
        title: title.trim(),
        amount: parseFloat(amount),
        date: expenseDate,
        paymentMethod: paymentMethod || 'CASH',
        referenceNumber: referenceNumber?.trim() || null,
        paidTo: paidTo?.trim() || null,
        notes: notes?.trim() || null,
        lorryId: lorryId || null,
        loadingId: finalLoadingId
      },
      include: {
        lorry: { include: { route: true } },
        loading: true
      }
    });

    res.status(201).json(created);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Update an Expense
app.put('/api/expenses/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const {
      category,
      title,
      amount,
      date,
      paymentMethod,
      referenceNumber,
      paidTo,
      notes,
      lorryId,
      loadingId
    } = req.body;

    const data: any = {};
    if (category !== undefined) data.category = category.trim().toUpperCase();
    if (title !== undefined) data.title = title.trim();
    if (amount !== undefined) {
      const numAmount = parseFloat(amount);
      if (isNaN(numAmount) || numAmount <= 0) {
        return res.status(400).json({ error: 'Amount must be a positive number.' });
      }
      data.amount = numAmount;
    }
    if (date !== undefined) data.date = new Date(date);
    if (paymentMethod !== undefined) data.paymentMethod = paymentMethod;
    if (referenceNumber !== undefined) data.referenceNumber = referenceNumber?.trim() || null;
    if (paidTo !== undefined) data.paidTo = paidTo?.trim() || null;
    if (notes !== undefined) data.notes = notes?.trim() || null;
    if (lorryId !== undefined) data.lorryId = lorryId || null;
    if (loadingId !== undefined) data.loadingId = loadingId || null;

    // Only cash paid out of a lorry's takings comes off that lorry's day-end cash. When the
    // lorry or the payment method changes, link the expense to the right day sheet again.
    const existing = await prisma.expense.findUnique({ where: { id } });
    if (!existing) return res.status(404).json({ error: 'Expense not found.' });
    const finalMethod = data.paymentMethod ?? existing.paymentMethod;
    const finalLorryId = data.lorryId !== undefined ? data.lorryId : existing.lorryId;
    if (finalMethod !== 'CASH' || !finalLorryId) {
      data.loadingId = null;
    } else if (loadingId === undefined && (finalLorryId !== existing.lorryId || existing.paymentMethod !== 'CASH')) {
      const activeLoading = await prisma.lorryLoading.findFirst({
        where: { lorryId: finalLorryId, status: { in: ['LOADED', 'IN_TRANSIT'] } },
        orderBy: { date: 'desc' }
      });
      data.loadingId = activeLoading?.id || null;
    }

    const updated = await prisma.expense.update({
      where: { id },
      data,
      include: {
        lorry: { include: { route: true } },
        loading: true
      }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// Delete an Expense
app.delete('/api/expenses/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const existing = await prisma.expense.findUnique({ where: { id } });
    if (!existing) {
      return res.json({ success: true, message: 'Expense already removed or does not exist.' });
    }
    await prisma.expense.delete({
      where: { id }
    });
    res.json({ success: true, message: 'Expense record deleted.' });
  } catch (error: any) {
    if (error.code === 'P2025') {
      return res.json({ success: true, message: 'Expense already removed or does not exist.' });
    }
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// 8. MANUFACTURING, BOM RECIPES & PRODUCTION RUNS
// ========================================================

// 1. List recipes with product and components
app.get('/api/manufacturing/recipes', async (req: Request, res: Response) => {
  try {
    const { search } = req.query;
    const where: any = {};
    if (search && typeof search === 'string') {
      where.OR = [
        { name: { contains: search } },
        { code: { contains: search } },
        { product: { name: { contains: search } } }
      ];
    }

    const recipes = await prisma.recipe.findMany({
      where,
      include: {
        product: true,
        items: {
          include: { componentProduct: true }
        },
        _count: { select: { productionRuns: true } }
      },
      orderBy: { createdAt: 'desc' }
    });
    res.json(recipes);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// 2. Get single recipe by ID
app.get('/api/manufacturing/recipes/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const recipe = await prisma.recipe.findUniqueOrThrow({
      where: { id },
      include: {
        product: true,
        items: {
          include: { componentProduct: true }
        },
        productionRuns: {
          take: 10,
          orderBy: { createdAt: 'desc' }
        }
      }
    });
    res.json(recipe);
  } catch (error: any) {
    res.status(404).json({ error: error.message });
  }
});

// 3. Create a new BOM Recipe
app.post('/api/manufacturing/recipes', async (req: Request, res: Response) => {
  try {
    const { name, productId, outputYield, estimatedOverheadCost, notes, items } = req.body;

    if (!name || !productId || !items || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'Recipe name, target finished product, and at least 1 raw material / component are required.' });
    }

    const code = await nextSequenceNumber(prisma, 'recipe', 'code', 'BOM-', 3);

    const recipe = await prisma.recipe.create({
      data: {
        code,
        name: name.trim(),
        productId,
        outputYield: parseInt(outputYield || 1, 10),
        estimatedOverheadCost: parseFloat(estimatedOverheadCost || 0),
        notes: notes?.trim() || null,
        items: {
          create: items.map((it: any) => ({
            componentProductId: it.componentProductId,
            quantity: parseFloat(it.quantity || 1),
            notes: it.notes?.trim() || null
          }))
        }
      },
      include: {
        product: true,
        items: {
          include: { componentProduct: true }
        }
      }
    });

    res.status(201).json(recipe);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 4. Update a BOM Recipe
app.put('/api/manufacturing/recipes/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { name, productId, outputYield, estimatedOverheadCost, notes, items } = req.body;

    const data: any = {};
    if (name !== undefined) data.name = name.trim();
    if (productId !== undefined) data.productId = productId;
    if (outputYield !== undefined) data.outputYield = parseInt(outputYield, 10);
    if (estimatedOverheadCost !== undefined) data.estimatedOverheadCost = parseFloat(estimatedOverheadCost);
    if (notes !== undefined) data.notes = notes?.trim() || null;

    if (items && Array.isArray(items)) {
      // Replace items
      await prisma.recipeItem.deleteMany({ where: { recipeId: id } });
      data.items = {
        create: items.map((it: any) => ({
          componentProductId: it.componentProductId,
          quantity: parseFloat(it.quantity || 1),
          notes: it.notes?.trim() || null
        }))
      };
    }

    const updated = await prisma.recipe.update({
      where: { id },
      data,
      include: {
        product: true,
        items: {
          include: { componentProduct: true }
        }
      }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 5. Delete a Recipe
app.delete('/api/manufacturing/recipes/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const existing = await prisma.recipe.findUnique({ where: { id } });
    if (!existing) {
      return res.json({ success: true, message: 'Recipe already removed or does not exist.' });
    }
    await prisma.recipe.delete({ where: { id } });
    res.json({ success: true, message: 'Recipe removed successfully.' });
  } catch (error: any) {
    if (error.code === 'P2025') {
      return res.json({ success: true, message: 'Recipe already removed or does not exist.' });
    }
    res.status(400).json({ error: error.message });
  }
});

// 6. List Production Runs
app.get('/api/manufacturing/production-runs', async (req: Request, res: Response) => {
  try {
    const { recipeId, status, from, to } = req.query;
    const where: any = {};
    if (recipeId && typeof recipeId === 'string' && recipeId !== 'ALL') where.recipeId = recipeId;
    if (status && typeof status === 'string' && status !== 'ALL') where.status = status;
    if (from || to) {
      where.createdAt = {};
      if (from) where.createdAt.gte = new Date(from as string);
      if (to) where.createdAt.lte = new Date(to as string);
    }

    const runs = await prisma.productionRun.findMany({
      where,
      include: {
        recipe: {
          include: { product: true }
        },
        items: {
          include: { product: true }
        }
      },
      orderBy: { createdAt: 'desc' }
    });
    res.json(runs);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// 7. Get single Production Run
app.get('/api/manufacturing/production-runs/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const run = await prisma.productionRun.findUniqueOrThrow({
      where: { id },
      include: {
        recipe: {
          include: { product: true }
        },
        items: {
          include: { product: true }
        }
      }
    });
    res.json(run);
  } catch (error: any) {
    res.status(404).json({ error: error.message });
  }
});

// 8. Create & Execute a Production Run
app.post('/api/manufacturing/production-runs', async (req: Request, res: Response) => {
  try {
    const {
      recipeId,
      targetQuantity,
      actualQuantity,
      overheadCost,
      producedBy,
      notes,
      completeImmediately = true
    } = req.body;

    const plannedQty = parseInt(targetQuantity, 10);
    if (isNaN(plannedQty) || plannedQty <= 0) {
      return res.status(400).json({ error: 'Valid positive target quantity required.' });
    }

    const recipe = await prisma.recipe.findUniqueOrThrow({
      where: { id: recipeId },
      include: {
        product: true,
        items: {
          include: { componentProduct: true }
        }
      }
    });

    const outputQty = actualQuantity !== undefined && actualQuantity !== '' ? parseInt(actualQuantity, 10) : plannedQty;
    if (!Number.isInteger(outputQty) || outputQty <= 0) {
      return res.status(400).json({ error: 'Enter how many units were made (a whole number above zero).' });
    }
    const outputYield = recipe.outputYield || 1;
    const batchMultiplier = outputQty / outputYield;

    // Generate batch number BATCH-YYYYMMDD-XXXX
    const today = new Date();
    const dateStr = businessDateStr(today);
    const batchNumber = await nextSequenceNumber(prisma, 'productionRun', 'batchNumber', `BATCH-${dateStr}-`, 4);

    // Calculate component quantities and costs
    let totalRawMaterialCost = 0;
    const itemsData = recipe.items.map((item) => {
      const requiredQty = item.quantity * batchMultiplier;
      const unitCost = item.componentProduct.costPrice || 0;
      const lineCost = requiredQty * unitCost;
      totalRawMaterialCost += lineCost;

      return {
        productId: item.componentProductId,
        plannedQuantity: requiredQty,
        actualQuantity: requiredQty,
        unitCost,
        lineCost
      };
    });

    const additionalOverhead = parseFloat(overheadCost !== undefined ? overheadCost : (recipe.estimatedOverheadCost * batchMultiplier)) || 0;
    const totalProductionCost = totalRawMaterialCost + additionalOverhead;
    const unitCost = outputQty > 0 ? (totalProductionCost / outputQty) : 0;

    const runStatus = completeImmediately ? 'COMPLETED' : 'IN_PROGRESS';

    // Execute in transaction
    const productionRun = await prisma.$transaction(async (tx) => {
      // Create ProductionRun record
      const run = await tx.productionRun.create({
        data: {
          batchNumber,
          recipeId,
          targetQuantity: plannedQty,
          actualQuantity: completeImmediately ? outputQty : 0,
          status: runStatus,
          totalRawMaterialCost,
          overheadCost: additionalOverhead,
          totalProductionCost,
          unitCost,
          producedBy: producedBy?.trim() || null,
          notes: notes?.trim() || null,
          startDate: today,
          completedAt: completeImmediately ? today : null,
          items: {
            create: itemsData
          }
        },
        include: {
          recipe: { include: { product: true } },
          items: { include: { product: true } }
        }
      });

      if (completeImmediately) {
        // 1. Deduct raw materials from warehouse stock
        for (const item of itemsData) {
          const used = await tx.product.update({
            where: { id: item.productId },
            data: {
              currentStock: { decrement: Math.round(item.actualQuantity) }
            }
          });
          if (used.currentStock < 0) {
            throw new Error(`Not enough "${used.name}" in the warehouse for this batch: it needs ${Math.round(item.actualQuantity)}, only ${used.currentStock + Math.round(item.actualQuantity)} in stock.`);
          }

          await tx.stockMovement.create({
            data: {
              productId: item.productId,
              type: 'MANUFACTURING_CONSUMPTION',
              quantity: -Math.round(item.actualQuantity),
              referenceId: batchNumber,
              notes: `Consumed in production batch ${batchNumber} for ${recipe.product.name}`
            }
          });
        }

        // 2. Add finished product to warehouse stock and update costPrice
        await tx.product.update({
          where: { id: recipe.productId },
          data: {
            currentStock: { increment: outputQty },
            costPrice: unitCost > 0 ? parseFloat(unitCost.toFixed(2)) : undefined
          }
        });

        await tx.stockMovement.create({
          data: {
            productId: recipe.productId,
            type: 'MANUFACTURING_OUTPUT',
            quantity: outputQty,
            referenceId: batchNumber,
            notes: `Manufactured ${outputQty} units in production batch ${batchNumber}`
          }
        });
      }

      return run;
    });

    res.status(201).json(productionRun);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 9. Complete an In-Progress Production Run
app.post('/api/manufacturing/production-runs/:id/complete', oneAtATime(req => `production:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { actualQuantity, notes } = req.body;

    const run = await prisma.productionRun.findUniqueOrThrow({
      where: { id },
      include: {
        recipe: { include: { product: true } },
        items: { include: { product: true } }
      }
    });

    if (run.status !== 'IN_PROGRESS') {
      return res.status(400).json({
        error: run.status === 'CANCELLED'
          ? 'This production run was cancelled, so it cannot be completed.'
          : 'Production run is already marked as completed.'
      });
    }

    const outputQty = actualQuantity !== undefined && actualQuantity !== '' ? parseInt(actualQuantity, 10) : run.targetQuantity;
    if (!Number.isInteger(outputQty) || outputQty <= 0) {
      return res.status(400).json({ error: 'Enter how many units were actually made (a whole number above zero).' });
    }
    // The batch cost is spread over what was actually made, not what was planned
    const actualUnitCost = run.totalProductionCost > 0 ? run.totalProductionCost / outputQty : 0;
    const completedAt = new Date();

    const updatedRun = await prisma.$transaction(async (tx) => {
      // Claim the run first, so it can only ever be completed once
      const claimed = await tx.productionRun.updateMany({ where: { id, status: 'IN_PROGRESS' }, data: { status: 'COMPLETED' } });
      if (claimed.count === 0) throw new Error('Production run is already marked as completed.');

      // 1. Deduct raw materials
      for (const item of run.items) {
        const used = await tx.product.update({
          where: { id: item.productId },
          data: {
            currentStock: { decrement: Math.round(item.actualQuantity) }
          }
        });
        if (used.currentStock < 0) {
          throw new Error(`Not enough "${used.name}" in the warehouse for this batch: it needs ${Math.round(item.actualQuantity)}, only ${used.currentStock + Math.round(item.actualQuantity)} in stock.`);
        }

        await tx.stockMovement.create({
          data: {
            productId: item.productId,
            type: 'MANUFACTURING_CONSUMPTION',
            quantity: -Math.round(item.actualQuantity),
            referenceId: run.batchNumber,
            notes: `Consumed in batch ${run.batchNumber}`
          }
        });
      }

      // 2. Add finished product
      await tx.product.update({
        where: { id: run.recipe.productId },
        data: {
          currentStock: { increment: outputQty },
          costPrice: actualUnitCost > 0 ? parseFloat(actualUnitCost.toFixed(2)) : undefined
        }
      });

      await tx.stockMovement.create({
        data: {
          productId: run.recipe.productId,
          type: 'MANUFACTURING_OUTPUT',
          quantity: outputQty,
          referenceId: run.batchNumber,
          notes: `Manufactured ${outputQty} units in batch ${run.batchNumber}`
        }
      });

      return tx.productionRun.update({
        where: { id },
        data: {
          status: 'COMPLETED',
          actualQuantity: outputQty,
          unitCost: actualUnitCost,
          completedAt,
          notes: notes !== undefined ? notes : run.notes
        },
        include: {
          recipe: { include: { product: true } },
          items: { include: { product: true } }
        }
      });
    });

    res.json(updatedRun);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 10. Cancel a Production Run
app.post('/api/manufacturing/production-runs/:id/cancel', oneAtATime(req => `production:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const run = await prisma.productionRun.findUniqueOrThrow({ where: { id } });
    if (run.status === 'COMPLETED') {
      return res.status(400).json({ error: 'Cannot cancel an already completed production run.' });
    }

    const updated = await prisma.productionRun.update({
      where: { id },
      data: { status: 'CANCELLED' }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 11. Manufacturing Summary Stats
app.get('/api/manufacturing/summary', async (_req: Request, res: Response) => {
  try {
    const [totalRuns, activeRecipes, completedRunsAgg] = await Promise.all([
      prisma.productionRun.count(),
      prisma.recipe.count(),
      prisma.productionRun.aggregate({
        where: { status: 'COMPLETED' },
        _sum: {
          actualQuantity: true,
          totalProductionCost: true
        }
      })
    ]);

    res.json({
      totalBatchesCount: totalRuns,
      totalUnitsManufactured: completedRunsAgg._sum.actualQuantity || 0,
      totalProductionCost: completedRunsAgg._sum.totalProductionCost || 0,
      activeRecipesCount: activeRecipes
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// ========================================================
// 8. GENERAL & BUSINESS SETTINGS
// ========================================================
// ========================================================
// 12. HR & PAYROLL MANAGEMENT (EMPLOYEES, ATTENDANCE, ADVANCES, PAYROLL)
// ========================================================

// 12.1 EMPLOYEES DIRECTORY
app.get('/api/hr/employees', async (req: Request, res: Response) => {
  try {
    // Automatically detect and sync sales reps and lorry drivers from fleet into staff directory
    await syncFleetAndRepsToEmployees();

    const { department, status, search } = req.query;
    const where: any = {};

    if (department && department !== 'ALL') {
      where.department = department;
    }

    if (status && status !== 'ALL') {
      where.status = status;
    }

    if (search && typeof search === 'string' && search.trim() !== '') {
      const q = search.trim();
      where.OR = [
        { fullName: { contains: q } },
        { callingName: { contains: q } },
        { employeeNumber: { contains: q } },
        { nicNumber: { contains: q } },
        { phone: { contains: q } },
        { designation: { contains: q } }
      ];
    }

    const employees = await prisma.employee.findMany({
      where,
      orderBy: { employeeNumber: 'asc' },
      include: {
        salaryAdvances: {
          where: { status: 'PENDING' }
        }
      }
    });

    res.json(employees);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Explicit endpoint to trigger Fleet & Rep sync
app.post('/api/hr/employees/sync', async (_req: Request, res: Response) => {
  try {
    await syncFleetAndRepsToEmployees();
    const count = await prisma.employee.count();
    res.json({ success: true, message: 'Staff directory successfully synced with fleet & reps', totalEmployees: count });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/hr/employees/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const employee = await prisma.employee.findUniqueOrThrow({
      where: { id },
      include: {
        attendances: {
          take: 31,
          orderBy: { date: 'desc' }
        },
        salaryAdvances: {
          orderBy: { date: 'desc' }
        },
        payrolls: {
          take: 12,
          orderBy: { createdAt: 'desc' }
        }
      }
    });
    res.json(employee);
  } catch (error: any) {
    res.status(404).json({ error: error.message });
  }
});

app.post('/api/hr/employees', async (req: Request, res: Response) => {
  try {
    const {
      fullName,
      callingName,
      nicNumber,
      phone,
      address,
      designation,
      department,
      employmentType,
      joinDate,
      basicSalary,
      dailyRate,
      otHourlyRate,
      allowances,
      commissionRate,
      bankName,
      branchName,
      accountNumber,
      epfNumber,
      userId,
      lorryId,
      notes
    } = req.body;

    if (!fullName || !fullName.trim()) {
      return res.status(400).json({ error: 'Full name is required.' });
    }
    if (!phone || !phone.trim()) {
      return res.status(400).json({ error: 'Phone number is required.' });
    }
    if (!designation || !designation.trim()) {
      return res.status(400).json({ error: 'Designation / job role is required.' });
    }

    // Auto-generate employee number EMP-001, EMP-002...
    const employeeNumber = await nextSequenceNumber(prisma, 'employee', 'employeeNumber', 'EMP-', 3);

    const newEmployee = await prisma.employee.create({
      data: {
        employeeNumber,
        fullName: fullName.trim(),
        callingName: callingName?.trim() || null,
        nicNumber: nicNumber?.trim() || null,
        phone: phone.trim(),
        address: address?.trim() || null,
        designation: designation.trim(),
        department: department || 'SALES_FLEET',
        employmentType: employmentType || 'FULL_TIME',
        joinDate: joinDate ? new Date(joinDate) : new Date(),
        status: 'ACTIVE',
        basicSalary: parseFloat(basicSalary) || 0.0,
        dailyRate: parseFloat(dailyRate) || 0.0,
        otHourlyRate: parseFloat(otHourlyRate) || 0.0,
        allowances: parseFloat(allowances) || 0.0,
        commissionRate: parseFloat(commissionRate) || 0.0,
        bankName: bankName?.trim() || null,
        branchName: branchName?.trim() || null,
        accountNumber: accountNumber?.trim() || null,
        epfNumber: epfNumber?.trim() || null,
        userId: userId || null,
        lorryId: lorryId || null,
        notes: notes?.trim() || null
      }
    });

    res.status(201).json(newEmployee);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.put('/api/hr/employees/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const {
      fullName,
      callingName,
      nicNumber,
      phone,
      address,
      designation,
      department,
      employmentType,
      joinDate,
      status,
      basicSalary,
      dailyRate,
      otHourlyRate,
      allowances,
      commissionRate,
      bankName,
      branchName,
      accountNumber,
      epfNumber,
      userId,
      lorryId,
      notes
    } = req.body;

    const updated = await prisma.employee.update({
      where: { id },
      data: {
        fullName: fullName !== undefined ? fullName.trim() : undefined,
        callingName: callingName !== undefined ? callingName.trim() : undefined,
        nicNumber: nicNumber !== undefined ? nicNumber.trim() : undefined,
        phone: phone !== undefined ? phone.trim() : undefined,
        address: address !== undefined ? address.trim() : undefined,
        designation: designation !== undefined ? designation.trim() : undefined,
        department: department !== undefined ? department : undefined,
        employmentType: employmentType !== undefined ? employmentType : undefined,
        joinDate: joinDate ? new Date(joinDate) : undefined,
        status: status !== undefined ? status : undefined,
        basicSalary: basicSalary !== undefined ? parseFloat(basicSalary) : undefined,
        dailyRate: dailyRate !== undefined ? parseFloat(dailyRate) : undefined,
        otHourlyRate: otHourlyRate !== undefined ? parseFloat(otHourlyRate) : undefined,
        allowances: allowances !== undefined ? parseFloat(allowances) : undefined,
        commissionRate: commissionRate !== undefined ? parseFloat(commissionRate) : undefined,
        bankName: bankName !== undefined ? bankName.trim() : undefined,
        branchName: branchName !== undefined ? branchName.trim() : undefined,
        accountNumber: accountNumber !== undefined ? accountNumber.trim() : undefined,
        epfNumber: epfNumber !== undefined ? epfNumber.trim() : undefined,
        userId: userId !== undefined ? userId : undefined,
        lorryId: lorryId !== undefined ? lorryId : undefined,
        notes: notes !== undefined ? notes.trim() : undefined
      }
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.delete('/api/hr/employees/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const payrollCount = await prisma.payroll.count({ where: { employeeId: id } });

    if (payrollCount > 0) {
      // Soft-delete to preserve payroll audit history
      const updated = await prisma.employee.update({
        where: { id },
        data: { status: 'TERMINATED' }
      });
      return res.json({ message: `Employee record archived and set to TERMINATED due to existing payroll history.`, employee: updated });
    }

    await prisma.employee.delete({ where: { id } });
    res.json({ message: 'Employee deleted successfully.' });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 12.2 DAILY ATTENDANCE
function getSriLankaDayBounds(dateInput?: string) {
  let dateStr = '';
  if (dateInput && /^\d{4}-\d{2}-\d{2}/.test(dateInput.trim())) {
    dateStr = dateInput.trim().slice(0, 10);
  } else {
    dateStr = getSriLankaNow().dateStr;
  }
  const startOfDay = new Date(`${dateStr}T00:00:00.000+05:30`);
  const endOfDay = new Date(`${dateStr}T23:59:59.999+05:30`);
  return { dateStr, startOfDay, endOfDay };
}

function computeDutyHours(checkInTime?: string | null, checkOutTime?: string | null): number {
  if (!checkInTime || !checkOutTime) return 0;
  const [inH, inM] = checkInTime.split(':').map(Number);
  const [outH, outM] = checkOutTime.split(':').map(Number);
  if (isNaN(inH) || isNaN(outH)) return 0;
  const inMins = inH * 60 + (inM || 0);
  const outMins = outH * 60 + (outM || 0);
  const diff = outMins >= inMins ? outMins - inMins : outMins + 24 * 60 - inMins;
  return Math.round((diff / 60) * 100) / 100;
}

app.get('/api/hr/attendance', async (req: Request, res: Response) => {
  try {
    const { date } = req.query;
    const { dateStr, startOfDay, endOfDay } = getSriLankaDayBounds(date as string | undefined);

    const [activeEmployees, attendances] = await Promise.all([
      prisma.employee.findMany({
        where: { status: 'ACTIVE' },
        orderBy: { employeeNumber: 'asc' }
      }),
      prisma.attendance.findMany({
        where: {
          date: {
            gte: startOfDay,
            lte: endOfDay
          }
        },
        include: { employee: true }
      })
    ]);

    // Merge so every active employee has an entry for the day (marked or pending)
    const attendanceMap = new Map<string, any>(attendances.map((a: any) => [a.employeeId, a]));
    const merged = activeEmployees.map((emp: any) => {
      const record = attendanceMap.get(emp.id);
      return {
        employeeId: emp.id,
        employee: emp,
        attendanceId: record?.id || null,
        date: dateStr,
        status: record?.status || 'PRESENT',
        checkInTime: record?.checkInTime || '',
        checkOutTime: record?.checkOutTime || '',
        dutyHours: record?.dutyHours || computeDutyHours(record?.checkInTime, record?.checkOutTime),
        otHours: record?.otHours || 0.0,
        notes: record?.notes || ''
      };
    });

    res.json({
      date: dateStr,
      attendances: merged,
      summary: {
        total: activeEmployees.length,
        present: attendances.filter((a: any) => a.status === 'PRESENT').length,
        halfDay: attendances.filter((a: any) => a.status === 'HALF_DAY').length,
        absent: attendances.filter((a: any) => a.status === 'ABSENT').length,
        leave: attendances.filter((a: any) => a.status === 'LEAVE').length,
        unmarked: activeEmployees.length - attendances.length
      }
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Staff-wise monthly attendance history (times & status per day)
app.get('/api/hr/attendance/staff/:employeeId', async (req: Request, res: Response) => {
  try {
    const { employeeId } = req.params;
    const lkNow = getSriLankaNow();
    const [defY, defM] = lkNow.dateStr.split('-').map(Number);
    const month = parseInt(req.query.month as string, 10) || defM;
    const year = parseInt(req.query.year as string, 10) || defY;

    const mStr = String(month).padStart(2, '0');
    const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
    const { start: startOfMonth, end: endOfMonth } = businessMonthRange(year, month);

    const [employee, records] = await Promise.all([
      prisma.employee.findUnique({ where: { id: employeeId } }),
      prisma.attendance.findMany({
        where: {
          employeeId,
          date: { gte: startOfMonth, lte: endOfMonth }
        },
        orderBy: { date: 'desc' }
      })
    ]);

    if (!employee) {
      return res.status(404).json({ error: 'Employee not found.' });
    }

    let effectiveLorryId = employee.lorryId || null;
    if (!effectiveLorryId && employee.userId) {
      const linkedUser = await prisma.user.findUnique({
        where: { id: employee.userId },
        select: { lorryId: true }
      });
      if (linkedUser?.lorryId) effectiveLorryId = linkedUser.lorryId;
    }

    let salesCount = 0;
    let totalSales = 0;
    if (effectiveLorryId) {
      const monthOrders = await prisma.order.findMany({
        where: {
          lorryId: effectiveLorryId,
          status: { not: 'CANCELLED' },
          createdAt: { gte: startOfMonth, lte: endOfMonth }
        },
        select: { netTotal: true }
      });
      salesCount = monthOrders.length;
      totalSales = monthOrders.reduce((s: number, o: any) => s + (Number(o.netTotal) || 0), 0);
    }

    const formatted = records.map((r: any) => {
      const dStr = new Intl.DateTimeFormat('en-CA', {
        timeZone: 'Asia/Colombo',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
      }).format(new Date(r.date));
      return {
        id: r.id,
        date: dStr,
        status: r.status,
        checkInTime: r.checkInTime || '',
        checkOutTime: r.checkOutTime || '',
        dutyHours: r.dutyHours || computeDutyHours(r.checkInTime, r.checkOutTime),
        otHours: r.otHours || 0,
        notes: r.notes || ''
      };
    });

    res.json({
      employee,
      month,
      year,
      records: formatted,
      summary: {
        presentDays: formatted.filter((r: any) => r.status === 'PRESENT').length,
        halfDays: formatted.filter((r: any) => r.status === 'HALF_DAY').length,
        absentDays: formatted.filter((r: any) => r.status === 'ABSENT').length,
        leaveDays: formatted.filter((r: any) => r.status === 'LEAVE').length,
        totalDutyHours: Math.round(formatted.reduce((s: number, r: any) => s + (r.dutyHours || 0), 0) * 10) / 10,
        totalOtHours: Math.round(formatted.reduce((s: number, r: any) => s + (r.otHours || 0), 0) * 10) / 10,
        salesCount,
        totalSales
      }
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/hr/attendance', async (req: Request, res: Response) => {
  try {
    const { employeeId, date, status, checkInTime, checkOutTime, otHours, notes } = req.body;

    if (!employeeId) {
      return res.status(400).json({ error: 'Employee ID is required.' });
    }

    const { startOfDay: attendanceDate } = getSriLankaDayBounds(date);
    const dutyHours = computeDutyHours(checkInTime, checkOutTime);

    const record = await prisma.attendance.upsert({
      where: {
        employeeId_date: {
          employeeId,
          date: attendanceDate
        }
      },
      update: {
        status: status || 'PRESENT',
        checkInTime: checkInTime || null,
        checkOutTime: checkOutTime || null,
        dutyHours,
        otHours: parseFloat(otHours) || 0.0,
        notes: notes !== undefined ? notes : undefined
      },
      create: {
        employeeId,
        date: attendanceDate,
        status: status || 'PRESENT',
        checkInTime: checkInTime || null,
        checkOutTime: checkOutTime || null,
        dutyHours,
        otHours: parseFloat(otHours) || 0.0,
        notes: notes || null
      },
      include: { employee: true }
    });

    res.json(record);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/hr/attendance/bulk', async (req: Request, res: Response) => {
  try {
    const { date, records, markAllPresent } = req.body;
    const { startOfDay: attendanceDate } = getSriLankaDayBounds(date);

    let rowsToProcess = records;

    if (markAllPresent) {
      const activeEmployees = await prisma.employee.findMany({
        where: { status: 'ACTIVE' }
      });
      rowsToProcess = activeEmployees.map((emp: any) => ({
        employeeId: emp.id,
        status: 'PRESENT',
        otHours: 0,
        notes: 'Bulk marked present'
      }));
    }

    if (!Array.isArray(rowsToProcess) || rowsToProcess.length === 0) {
      return res.status(400).json({ error: 'No attendance records provided.' });
    }

    const saved: any[] = [];
    for (const r of rowsToProcess) {
      if (!r.employeeId) continue;
      const dutyHours = computeDutyHours(r.checkInTime, r.checkOutTime);
      const rec = await prisma.attendance.upsert({
        where: {
          employeeId_date: {
            employeeId: r.employeeId,
            date: attendanceDate
          }
        },
        update: {
          status: r.status || 'PRESENT',
          checkInTime: r.checkInTime || null,
          checkOutTime: r.checkOutTime || null,
          dutyHours,
          otHours: parseFloat(r.otHours) || 0.0,
          notes: r.notes || null
        },
        create: {
          employeeId: r.employeeId,
          date: attendanceDate,
          status: r.status || 'PRESENT',
          checkInTime: r.checkInTime || null,
          checkOutTime: r.checkOutTime || null,
          dutyHours,
          otHours: parseFloat(r.otHours) || 0.0,
          notes: r.notes || null
        }
      });
      saved.push(rec);
    }

    res.json({ message: `Successfully recorded attendance for ${saved.length} employees.`, count: saved.length });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 12.3 SALARY ADVANCES (WIRED TO OPEX & PAYROLL)
app.get('/api/hr/advances', async (req: Request, res: Response) => {
  try {
    const { employeeId, status } = req.query;
    const where: any = {};

    if (employeeId && employeeId !== 'ALL') {
      where.employeeId = employeeId;
    }

    if (status && status !== 'ALL') {
      where.status = status;
    }

    const advances = await prisma.salaryAdvance.findMany({
      where,
      include: { employee: true, payroll: true },
      orderBy: { date: 'desc' }
    });

    res.json(advances);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/hr/advances', oneAtATime(req => `advance:${req.body?.employeeId}`), async (req: Request, res: Response) => {
  try {
    const { employeeId, amount, date, reason, paymentMethod, notes, syncToExpense = true } = req.body;

    const advAmount = parseFloat(amount);
    if (!employeeId || isNaN(advAmount) || advAmount <= 0) {
      return res.status(400).json({ error: 'Valid employee and positive advance amount required.' });
    }

    const employee = await prisma.employee.findUniqueOrThrow({ where: { id: employeeId } });

    // The same advance sent twice (double click) is recorded once; otherwise it would be taken
    // off the salary twice
    const repeatAdvance = await prisma.salaryAdvance.findFirst({
      where: { employeeId, amount: advAmount, createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) } }
    });
    if (repeatAdvance) {
      return res.status(400).json({ error: `This looks like a repeat of advance ${repeatAdvance.advanceNumber} for ${employee.fullName}, saved a moment ago. Nothing was added. If it really is a second advance, wait 2 minutes and try again.` });
    }

    const todayStr = businessDateStr();
    const advanceNumber = await nextSequenceNumber(prisma, 'salaryAdvance', 'advanceNumber', `ADV-${todayStr}-`, 4);
    const advanceDate = date ? new Date(date) : new Date();

    const result = await prisma.$transaction(async (tx) => {
      // 1. Create Salary Advance Record
      const newAdvance = await tx.salaryAdvance.create({
        data: {
          advanceNumber,
          employeeId,
          amount: advAmount,
          date: advanceDate,
          reason: reason?.trim() || 'Mid-month cash advance',
          paymentMethod: paymentMethod || 'CASH',
          status: 'PENDING',
          notes: notes?.trim() || null
        },
        include: { employee: true }
      });

      // 2. WIRED TO WHOLE APP: Auto-create Expense entry under SALARIES so cash outflow is tracked immediately
      if (syncToExpense) {
        const expenseNumber = await nextSequenceNumber(tx, 'expense', 'expenseNumber', `EXP-${todayStr}-`, 4);

        await tx.expense.create({
          data: {
            expenseNumber,
            category: 'SALARIES',
            title: `Salary Advance: ${employee.fullName} (${advanceNumber})`,
            amount: advAmount,
            date: advanceDate,
            paymentMethod: paymentMethod || 'CASH',
            referenceNumber: advanceNumber,
            paidTo: employee.fullName,
            notes: `Salary advance issued to ${employee.designation} ${employee.fullName}. Reason: ${reason || 'N/A'}`,
            lorryId: employee.lorryId || null
          }
        });
      }

      return newAdvance;
    });

    res.status(201).json(result);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.delete('/api/hr/advances/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const advance = await prisma.salaryAdvance.findUniqueOrThrow({ where: { id } });

    if (advance.status === 'DEDUCTED') {
      return res.status(400).json({ error: 'Cannot delete advance that has already been deducted in a settled payroll.' });
    }

    // Delete advance and any auto-created expense linked via referenceNumber
    await prisma.$transaction(async (tx) => {
      await tx.expense.deleteMany({
        where: { referenceNumber: advance.advanceNumber }
      });
      await tx.salaryAdvance.delete({ where: { id } });
    });

    res.json({ message: `Salary advance ${advance.advanceNumber} voided successfully.` });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 12.4 PAYROLL PROCESSING & AUTOMATIC COMMISSION / EXPENSE WIRING
app.get('/api/hr/payroll', async (req: Request, res: Response) => {
  try {
    const { month, year, employeeId } = req.query;
    const where: any = {};

    if (month) where.month = parseInt(month as string, 10);
    if (year) where.year = parseInt(year as string, 10);
    if (employeeId && employeeId !== 'ALL') where.employeeId = employeeId;

    const payrolls = await prisma.payroll.findMany({
      where,
      include: {
        employee: true,
        salaryAdvances: true
      },
      orderBy: { createdAt: 'desc' }
    });

    res.json(payrolls);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// PREVIEW SALARY CALCULATION FOR AN EMPLOYEE BEFORE FINALIZING
app.get('/api/hr/payroll/preview/:employeeId', async (req: Request, res: Response) => {
  try {
    const { employeeId } = req.params;
    const nowLk = businessYearMonth();
    const month = req.query.month ? parseInt(req.query.month as string, 10) : nowLk.month;
    const year = req.query.year ? parseInt(req.query.year as string, 10) : nowLk.year;

    const employee = await prisma.employee.findUniqueOrThrow({ where: { id: employeeId } });

    // Date bounds for the month, in Sri Lanka time
    const { start: startOfMonth, end: endOfMonth } = businessMonthRange(year, month);

    // 1. Attendance aggregation
    const attendances = await prisma.attendance.findMany({
      where: {
        employeeId,
        date: { gte: startOfMonth, lte: endOfMonth }
      }
    });

    const workedDays = attendances.filter((a: any) => a.status === 'PRESENT').length + (attendances.filter((a: any) => a.status === 'HALF_DAY').length * 0.5);
    const absentDays = attendances.filter((a: any) => a.status === 'ABSENT').length;
    const leaveDays = attendances.filter((a: any) => a.status === 'LEAVE').length;
    const totalOtHours = attendances.reduce((acc: number, a: any) => acc + (a.otHours || 0), 0);

    // 2. Earnings calculation
    let basicSalary = employee.basicSalary;
    if (employee.employmentType === 'DAILY_WAGE' && employee.dailyRate > 0) {
      basicSalary = employee.dailyRate * workedDays;
    }

    const otAmount = totalOtHours * (employee.otHourlyRate || 0);
    const allowances = employee.allowances || 0;

    // 3. Sales Rep Commission Cross-Wiring
    let salesCommission = 0;
    let monthlySalesTotal = 0;
    // Commission is on the sales of this person's lorry only. With no lorry linked (on the employee
    // or their login) there is no commission, never the whole company's sales.
    let commissionLorryId: string | null = employee.lorryId || null;
    if (!commissionLorryId && employee.userId) {
      commissionLorryId = (await prisma.user.findUnique({ where: { id: employee.userId } }))?.lorryId || null;
    }
    if (employee.commissionRate > 0 && commissionLorryId) {
      const orderWhere: any = {
        status: { not: 'CANCELLED' },
        createdAt: { gte: startOfMonth, lte: endOfMonth },
        lorryId: commissionLorryId
      };

      const deliveredOrders = await prisma.order.findMany({
        where: orderWhere,
        select: { netTotal: true }
      });

      monthlySalesTotal = deliveredOrders.reduce((acc: number, o: any) => acc + o.netTotal, 0);
      salesCommission = Math.round((monthlySalesTotal * employee.commissionRate) / 100);
    }

    const grossEarnings = basicSalary + otAmount + allowances + salesCommission;

    // 4. Pending Salary Advances to deduct
    const pendingAdvances = await prisma.salaryAdvance.findMany({
      where: {
        employeeId,
        status: 'PENDING',
        date: { lte: endOfMonth }
      }
    });
    const advancesTotal = round2(pendingAdvances.reduce((acc: number, adv: any) => acc + adv.amount, 0));

    // 5. Unpaid Absence Deduction (No-Pay)
    const standardWorkingDays = 26;
    const dailyBasicRate = basicSalary > 0
      ? Math.round((basicSalary / standardWorkingDays) * 100) / 100
      : (employee.dailyRate || 0);

    const totalUnpaidAbsences = absentDays;
    const absentDeduction = employee.employmentType === 'FULL_TIME'
      ? Math.round(totalUnpaidAbsences * dailyBasicRate)
      : 0;

    // 6. Statutory EPF / ETF (Sri Lankan standard)
    // Employee EPF: 8% of Basic
    // Employer EPF: 12% of Basic
    // Employer ETF: 3% of Basic
    const epfDeduction = employee.employmentType === 'FULL_TIME' ? Math.round(basicSalary * 0.08) : 0;
    const employerEpf = employee.employmentType === 'FULL_TIME' ? Math.round(basicSalary * 0.12) : 0;
    const employerEtf = employee.employmentType === 'FULL_TIME' ? Math.round(basicSalary * 0.03) : 0;

    // An advance bigger than what is left of the pay is not written off: the rest moves to next month
    const advancesDeducted = round2(Math.min(advancesTotal, Math.max(0, grossEarnings - epfDeduction - absentDeduction)));
    const advanceCarriedForward = round2(advancesTotal - advancesDeducted);
    const totalDeductions = advancesDeducted + epfDeduction + absentDeduction;
    const netPayable = Math.max(0, grossEarnings - totalDeductions);

    res.json({
      employee,
      period: { month, year },
      workedDays,
      absentDays,
      leaveDays,
      otHours: totalOtHours,
      basicSalary,
      otAmount,
      allowances,
      monthlySalesTotal,
      commissionRate: employee.commissionRate,
      salesCommission,
      grossEarnings,
      advancesDeducted,
      advancesTotal,
      advanceCarriedForward,
      pendingAdvances,
      absentDeduction,
      dailyBasicRate,
      epfDeduction,
      employerEpf,
      employerEtf,
      otherDeductions: 0,
      totalDeductions,
      netPayable
    });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/hr/payroll/generate', oneAtATime(req => `payroll:${req.body?.employeeId}`), async (req: Request, res: Response) => {
  try {
    const {
      employeeId,
      month,
      year,
      workedDays,
      absentDays,
      leaveDays,
      otHours,
      basicSalary,
      otAmount,
      allowances,
      salesCommission,
      performanceBonus,
      otherDeductions,
      paymentMethod = 'CASH',
      notes,
      syncToExpense = true
    } = req.body;
    // The web app sends autoPayNow (the "Mark as PAID immediately" box). Unticked means the
    // payslip waits for "Mark Paid", and no salary expense is booked yet.
    const paymentStatus: string = req.body.paymentStatus
      ? String(req.body.paymentStatus).toUpperCase()
      : (req.body.autoPayNow === false ? 'APPROVED' : 'PAID');

    if (!employeeId || !month || !year) {
      return res.status(400).json({ error: 'Employee, month, and year are required.' });
    }

    const employee = await prisma.employee.findUniqueOrThrow({ where: { id: employeeId } });

    // Check if payroll already exists for this employee for this month/year
    const existing = await prisma.payroll.findFirst({
      where: { employeeId, month: parseInt(month, 10), year: parseInt(year, 10) }
    });
    if (existing) {
      return res.status(400).json({ error: `Payslip already generated for ${employee.fullName} for ${month}/${year} (${existing.payslipNumber}).` });
    }

    const parsedMonth = parseInt(month, 10);
    const parsedYear = parseInt(year, 10);
    const { end: endOfMonth } = businessMonthRange(parsedYear, parsedMonth);

    const bSalary = parseFloat(basicSalary) || employee.basicSalary;
    const ot = parseFloat(otAmount) || 0;
    const allow = parseFloat(allowances) || 0;
    const comm = parseFloat(salesCommission) || 0;
    const bonus = parseFloat(performanceBonus) || 0;
    const otherDed = parseFloat(otherDeductions) || 0;

    const grossEarnings = bSalary + ot + allow + comm + bonus;

    // Find and deduct unsettled advances
    const pendingAdvances = await prisma.salaryAdvance.findMany({
      where: {
        employeeId,
        status: 'PENDING',
        date: { lte: endOfMonth }
      }
    });
    const advancesTotal = round2(pendingAdvances.reduce((acc: number, a: any) => acc + a.amount, 0));

    const epfDeduction = employee.employmentType === 'FULL_TIME' ? Math.round(bSalary * 0.08) : 0;
    const employerEpf = employee.employmentType === 'FULL_TIME' ? Math.round(bSalary * 0.12) : 0;
    const employerEtf = employee.employmentType === 'FULL_TIME' ? Math.round(bSalary * 0.03) : 0;

    // Unpaid Absence Deduction (No-Pay)
    const standardWorkingDays = 26;
    const dailyBasicRate = bSalary > 0
      ? Math.round((bSalary / standardWorkingDays) * 100) / 100
      : (employee.dailyRate || 0);

    const totalUnpaidAbsences = parseFloat(absentDays) || 0;
    const absentDed = req.body.absentDeduction !== undefined
      ? parseFloat(req.body.absentDeduction) || 0
      : (employee.employmentType === 'FULL_TIME' ? Math.round(totalUnpaidAbsences * dailyBasicRate) : 0);

    const totalOtherDeductions = otherDed + absentDed;
    // An advance bigger than what is left of the pay is not written off: the rest moves to next month
    const advancesDeducted = round2(Math.min(advancesTotal, Math.max(0, grossEarnings - epfDeduction - totalOtherDeductions)));
    const advanceCarriedForward = round2(advancesTotal - advancesDeducted);
    const totalDeductions = advancesDeducted + epfDeduction + totalOtherDeductions;
    const netPayable = Math.max(0, grossEarnings - totalDeductions);

    const dateStr = businessDateStr();
    const payslipNumber = await nextSequenceNumber(
      prisma,
      'payroll',
      'payslipNumber',
      `PAY-${parsedYear}${parsedMonth.toString().padStart(2, '0')}-`,
      4
    );

    const absentNote = absentDed > 0 ? `Unpaid Absence: -Rs. ${absentDed.toLocaleString()} (${totalUnpaidAbsences} days)` : '';
    const combinedNotes = [notes?.trim(), absentNote].filter(Boolean).join(' | ') || null;

    const result = await prisma.$transaction(async (tx) => {
      // 1. Create Payroll record
      const payroll = await tx.payroll.create({
        data: {
          payslipNumber,
          employeeId,
          month: parsedMonth,
          year: parsedYear,
          workedDays: parseInt(workedDays, 10) || 0,
          absentDays: parseInt(absentDays, 10) || 0,
          leaveDays: parseInt(leaveDays, 10) || 0,
          otHours: parseFloat(otHours) || 0.0,
          basicSalary: bSalary,
          otAmount: ot,
          allowances: allow,
          salesCommission: comm,
          performanceBonus: bonus,
          grossEarnings,
          advancesDeducted,
          epfDeduction,
          employerEpf,
          employerEtf,
          otherDeductions: totalOtherDeductions,
          totalDeductions,
          netPayable,
          paymentStatus,
          paymentMethod,
          paidAt: paymentStatus === 'PAID' ? new Date() : null,
          notes: combinedNotes
        },
        include: { employee: true }
      });

      // 2. Mark pending advances as DEDUCTED and link to this payroll
      if (pendingAdvances.length > 0) {
        await tx.salaryAdvance.updateMany({
          where: { id: { in: pendingAdvances.map((a: any) => a.id) } },
          data: {
            status: 'DEDUCTED',
            payrollId: payroll.id
          }
        });
      }
      // What could not be taken from this pay is still owed: deduct it from next month's pay.
      // No cash moves, so no expense is created for it.
      if (advanceCarriedForward > 0) {
        await tx.salaryAdvance.create({
          data: {
            advanceNumber: await nextSequenceNumber(tx, 'salaryAdvance', 'advanceNumber', `ADV-${businessDateStr()}-`, 4),
            employeeId,
            amount: advanceCarriedForward,
            date: (() => { const nm = nextMonthOf(parsedYear, parsedMonth); return businessMonthRange(nm.year, nm.month).start; })(),
            reason: `Advance balance carried from payslip ${payslipNumber}`,
            paymentMethod: 'CARRIED_FORWARD',
            status: 'PENDING',
            notes: `Advances of Rs. ${advancesTotal.toFixed(2)} were more than the pay could cover; Rs. ${advancesDeducted.toFixed(2)} deducted on ${payslipNumber}.`
          }
        });
      }

      // 3. WIRED TO WHOLE APP: Auto-create business Expense if PAID
      if (paymentStatus === 'PAID' && syncToExpense && netPayable > 0) {
        const expenseNumber = await nextSequenceNumber(tx, 'expense', 'expenseNumber', `EXP-${dateStr}-`, 4);

        const createdExpense = await tx.expense.create({
          data: {
            expenseNumber,
            category: 'SALARIES',
            title: `Salary: ${employee.fullName} (${parsedMonth}/${parsedYear})`,
            amount: netPayable,
            date: new Date(),
            paymentMethod,
            referenceNumber: payslipNumber,
            paidTo: employee.fullName,
            notes: `Monthly payroll ${payslipNumber} for ${employee.designation} ${employee.fullName}. Basic: ${bSalary}, Net: ${netPayable}`,
            lorryId: employee.lorryId || null
          }
        });

        await tx.payroll.update({
          where: { id: payroll.id },
          data: { expenseId: createdExpense.id }
        });
      }

      return payroll;
    });

    res.status(201).json(result);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.get('/api/hr/payroll/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const payroll = await prisma.payroll.findUniqueOrThrow({
      where: { id },
      include: {
        employee: true,
        salaryAdvances: true
      }
    });
    res.json(payroll);
  } catch (error: any) {
    res.status(404).json({ error: error.message });
  }
});

app.put('/api/hr/payroll/:id/status', oneAtATime(req => `payroll-status:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { paymentMethod } = req.body;
    // The web app sends "paymentStatus"; older callers sent "status"
    const status = String(req.body.paymentStatus ?? req.body.status ?? '').toUpperCase();
    if (!['PENDING', 'APPROVED', 'PAID'].includes(status)) {
      return res.status(400).json({ error: 'Payment status must be PENDING, APPROVED or PAID.' });
    }

    const existing = await prisma.payroll.findUniqueOrThrow({
      where: { id },
      include: { employee: true }
    });

    const updated = await prisma.$transaction(async (tx) => {
      // Taken back from PAID: the salary was not paid after all, so its expense goes too
      if (status !== 'PAID' && existing.expenseId) {
        await tx.expense.deleteMany({ where: { id: existing.expenseId } });
        await tx.payroll.update({ where: { id }, data: { expenseId: null } });
      }

      const payroll = await tx.payroll.update({
        where: { id },
        data: {
          paymentStatus: status,
          paymentMethod: paymentMethod || existing.paymentMethod,
          paidAt: status === 'PAID' ? (existing.paidAt || new Date()) : null
        },
        include: { employee: true }
      });

      // If transitioning to PAID and no expense exists yet, create OPEX record
      if (status === 'PAID' && !existing.expenseId && existing.netPayable > 0) {
        const dateStr = businessDateStr();
        const expenseNumber = await nextSequenceNumber(tx, 'expense', 'expenseNumber', `EXP-${dateStr}-`, 4);

        const createdExpense = await tx.expense.create({
          data: {
            expenseNumber,
            category: 'SALARIES',
            title: `Salary: ${existing.employee.fullName} (${existing.month}/${existing.year})`,
            amount: existing.netPayable,
            date: new Date(),
            paymentMethod: paymentMethod || existing.paymentMethod || 'CASH',
            referenceNumber: existing.payslipNumber,
            paidTo: existing.employee.fullName,
            notes: `Payslip ${existing.payslipNumber} settled.`,
            lorryId: existing.employee.lorryId || null
          }
        });

        await tx.payroll.update({
          where: { id },
          data: { expenseId: createdExpense.id }
        });
      }

      return payroll;
    });

    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.delete('/api/hr/payroll/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const payroll = await prisma.payroll.findUniqueOrThrow({ where: { id } });
    const carried = await prisma.salaryAdvance.findMany({
      where: { paymentMethod: 'CARRIED_FORWARD', reason: { contains: payroll.payslipNumber } }
    });
    if (carried.some(c => c.status === 'DEDUCTED')) {
      return res.status(400).json({ error: `The advance balance carried from ${payroll.payslipNumber} was already deducted on a later payslip. Delete that payslip first.` });
    }

    await prisma.$transaction(async (tx) => {
      // The carried-forward balance came from this payslip; the original advances become pending again
      if (carried.length > 0) {
        await tx.salaryAdvance.deleteMany({ where: { id: { in: carried.map(c => c.id) } } });
      }
      // Revert attached salary advances back to PENDING so they can be re-deducted
      await tx.salaryAdvance.updateMany({
        where: { payrollId: id },
        data: {
          status: 'PENDING',
          payrollId: null
        }
      });

      // Remove auto-created expense if exists
      if (payroll.expenseId) {
        await tx.expense.deleteMany({ where: { id: payroll.expenseId } });
      }
      await tx.expense.deleteMany({ where: { referenceNumber: payroll.payslipNumber } });

      await tx.payroll.delete({ where: { id } });
    });

    res.json({ message: `Payslip ${payroll.payslipNumber} deleted. Attached salary advances unlinked back to PENDING.` });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// 12.5 HR DASHBOARD SUMMARY
app.get('/api/hr/summary', async (_req: Request, res: Response) => {
  try {
    const today = getSriLankaNow().startOfDay;
    const tomorrow = new Date(today.getTime() + 24 * 60 * 60 * 1000);

    const { month: currentMonth, year: currentYear } = businessYearMonth();

    const [employees, todayAttendances, pendingAdvances, monthPayrolls] = await Promise.all([
      prisma.employee.findMany(),
      prisma.attendance.findMany({
        where: { date: { gte: today, lt: tomorrow } }
      }),
      prisma.salaryAdvance.findMany({
        where: { status: 'PENDING' }
      }),
      prisma.payroll.findMany({
        where: { month: currentMonth, year: currentYear }
      })
    ]);

    const activeEmployees = employees.filter((e: any) => e.status === 'ACTIVE');
    const todayPresentCount = todayAttendances.filter((a: any) => a.status === 'PRESENT').length;
    const todayAbsentCount = todayAttendances.filter((a: any) => a.status === 'ABSENT').length;
    const pendingAdvancesTotal = pendingAdvances.reduce((acc: number, a: any) => acc + a.amount, 0);
    const currentMonthPayrollTotal = monthPayrolls.reduce((acc: number, p: any) => acc + p.netPayable, 0);

    const departmentCounts: Record<string, number> = {};
    for (const e of activeEmployees) {
      departmentCounts[e.department] = (departmentCounts[e.department] || 0) + 1;
    }

    res.json({
      totalEmployees: employees.length,
      activeEmployees: activeEmployees.length,
      todayPresentCount,
      todayAbsentCount,
      pendingAdvancesTotal,
      currentMonthPayrollTotal,
      departmentCounts
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/settings', (req: Request, res: Response) => {
  const settings = { ...getSettings() };
  // Reps and suppliers must not learn the credit-override PIN
  if (req.authUser?.role !== 'ADMIN') {
    delete settings.adminCreditPasscode;
  }
  res.json(settings);
});

app.put('/api/settings', async (req: Request, res: Response) => {
  try {
    const current = getSettings();
    const updated = { ...current, ...req.body };
    await saveSettings(updated);
    res.json(updated);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// ========================================================
// BANK MANAGEMENT API
// ========================================================

// --- Bank Accounts ---
app.get('/api/bank/accounts', async (_req: Request, res: Response) => {
  try {
    const accounts = await prisma.bankAccount.findMany({
      where: { isActive: true },
      orderBy: { createdAt: 'asc' },
      include: { _count: { select: { transactions: true } } }
    });
    res.json(accounts);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/bank/accounts', async (req: Request, res: Response) => {
  try {
    const { name, bankName, accountNumber, accountType, balance, color, notes } = req.body;
    if (!name || !bankName || !accountNumber) {
      return res.status(400).json({ error: 'Name, bank name, and account number are required.' });
    }
    const account = await prisma.bankAccount.create({
      data: { name, bankName, accountNumber, accountType: accountType || 'CURRENT', balance: Number(balance) || 0, color: color || '#0C3B9B', notes }
    });
    res.json(account);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.put('/api/bank/accounts/:id', async (req: Request, res: Response) => {
  try {
    const { name, bankName, accountNumber, accountType, color, notes, isActive } = req.body;
    const account = await prisma.bankAccount.update({
      where: { id: req.params.id },
      data: { name, bankName, accountNumber, accountType, color, notes, ...(isActive !== undefined ? { isActive } : {}) }
    });
    res.json(account);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.delete('/api/bank/accounts/:id', async (req: Request, res: Response) => {
  try {
    await prisma.bankAccount.update({ where: { id: req.params.id }, data: { isActive: false } });
    res.json({ success: true });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// --- Bank Transactions ---
app.get('/api/bank/transactions', async (req: Request, res: Response) => {
  try {
    const { accountId, from, to, type, category } = req.query as Record<string, string>;
    const where: any = {};
    if (accountId) where.accountId = accountId;
    if (type) where.type = type;
    if (category) where.category = category;
    if (from || to) {
      where.transactedAt = {};
      if (from) where.transactedAt.gte = /^\d{4}-\d{2}-\d{2}$/.test(from) ? new Date(`${from}T00:00:00.000+05:30`) : new Date(from);
      if (to) where.transactedAt.lte = /^\d{4}-\d{2}-\d{2}$/.test(to) ? new Date(`${to}T23:59:59.999+05:30`) : new Date(to); // Sri Lanka days
    }
    const transactions = await prisma.bankTransaction.findMany({
      where,
      orderBy: { transactedAt: 'desc' },
      take: 500,
      include: { account: { select: { name: true, bankName: true, color: true } } }
    });
    res.json(transactions);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/bank/transactions', oneAtATime(req => `bank:${req.body?.accountId}`), async (req: Request, res: Response) => {
  try {
    const { accountId, type, amount, category, description, reference, transactedAt, transferToAccountId, relatedOrderId, relatedSupplierId, relatedEmployeeId } = req.body;
    if (!accountId || !type || !amount || !description) {
      return res.status(400).json({ error: 'Account, type, amount, and description are required.' });
    }
    const amt = round2(Math.abs(Number(amount)));
    if (isNaN(amt) || amt <= 0) return res.status(400).json({ error: 'Amount must be a positive number.' });
    if (type === 'TRANSFER_OUT' && transferToAccountId && transferToAccountId === accountId) {
      return res.status(400).json({ error: 'Choose a different account to transfer to.' });
    }

    const isCredit = ['DEPOSIT', 'TRANSFER_IN'].includes(type);
    const when = transactedAt ? new Date(transactedAt) : new Date();

    // The same entry sent twice (double click) is saved once
    const repeatTxn = await prisma.bankTransaction.findFirst({
      where: { accountId, type, amount: amt, description, createdAt: { gte: new Date(Date.now() - 2 * 60 * 1000) } }
    });
    if (repeatTxn) {
      return res.status(400).json({ error: 'This looks like a repeat of an entry saved a moment ago. Nothing was added. If it really is a second one, wait 2 minutes and try again.' });
    }

    // Both sides of a transfer are saved together, or neither is
    const txn = await prisma.$transaction(async (tx) => {
      const account = await tx.bankAccount.findUnique({ where: { id: accountId } });
      if (!account) throw new Error('Bank account not found.');
      const updatedAccount = await tx.bankAccount.update({
        where: { id: accountId },
        data: { balance: { increment: isCredit ? amt : -amt } }
      });
      const created = await tx.bankTransaction.create({
        data: {
          accountId, type, amount: amt, balanceAfter: updatedAccount.balance,
          category: category || 'OTHER', description,
          reference: reference || null,
          transactedAt: when,
          transferToAccountId: transferToAccountId || null,
          relatedOrderId: relatedOrderId || null,
          relatedSupplierId: relatedSupplierId || null,
          relatedEmployeeId: relatedEmployeeId || null,
        }
      });

      if (type === 'TRANSFER_OUT' && transferToAccountId) {
        const toAccount = await tx.bankAccount.findUnique({ where: { id: transferToAccountId } });
        if (!toAccount) throw new Error('The account to transfer to was not found.');
        const updatedTo = await tx.bankAccount.update({
          where: { id: transferToAccountId },
          data: { balance: { increment: amt } }
        });
        await tx.bankTransaction.create({
          data: {
            accountId: transferToAccountId, type: 'TRANSFER_IN', amount: amt, balanceAfter: updatedTo.balance,
            category: 'TRANSFER', description: `Transfer from ${account.name}`,
            reference: reference || null,
            transactedAt: when,
            transferToAccountId: accountId,
          }
        });
      }
      return created;
    });

    res.json(txn);
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.delete('/api/bank/transactions/:id', async (req: Request, res: Response) => {
  try {
    const txn = await prisma.bankTransaction.findUnique({ where: { id: req.params.id } });
    if (!txn) return res.status(404).json({ error: 'Transaction not found.' });

    await prisma.$transaction(async (tx) => {
      const undo = async (t: any) => {
        const credit = ['DEPOSIT', 'TRANSFER_IN'].includes(t.type);
        await tx.bankTransaction.delete({ where: { id: t.id } });
        await tx.bankAccount.update({
          where: { id: t.accountId },
          data: { balance: { increment: credit ? -t.amount : t.amount } }
        });
      };
      await undo(txn);

      // A transfer has a matching entry in the other account; remove that too
      if ((txn.type === 'TRANSFER_OUT' || txn.type === 'TRANSFER_IN') && txn.transferToAccountId) {
        const twin = await tx.bankTransaction.findFirst({
          where: {
            accountId: txn.transferToAccountId,
            transferToAccountId: txn.accountId,
            type: txn.type === 'TRANSFER_OUT' ? 'TRANSFER_IN' : 'TRANSFER_OUT',
            amount: txn.amount,
            transactedAt: {
              gte: new Date(txn.transactedAt.getTime() - 5000),
              lte: new Date(txn.transactedAt.getTime() + 5000)
            }
          }
        });
        if (twin) await undo(twin);
      }
    });
    res.json({ success: true });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

// --- Bank Summary ---
app.get('/api/bank/summary', async (_req: Request, res: Response) => {
  try {
    const accounts = await prisma.bankAccount.findMany({ where: { isActive: true } });
    const totalBalance = accounts.reduce((s, a) => s + a.balance, 0);

    const now = new Date();
    const startOfMonth = lkMonthStart(now);
    const monthTxns = await prisma.bankTransaction.findMany({
      where: { transactedAt: { gte: startOfMonth } }
    });
    const monthIn = monthTxns.filter(t => ['DEPOSIT', 'TRANSFER_IN'].includes(t.type)).reduce((s, t) => s + t.amount, 0);
    const monthOut = monthTxns.filter(t => ['WITHDRAWAL', 'TRANSFER_OUT'].includes(t.type)).reduce((s, t) => s + t.amount, 0);

    const recentTxns = await prisma.bankTransaction.findMany({
      orderBy: { transactedAt: 'desc' },
      take: 10,
      include: { account: { select: { name: true, color: true } } }
    });

    res.json({ totalBalance, accountCount: accounts.length, monthIn, monthOut, recentTransactions: recentTxns });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// ========================================================
// SERVE PRODUCTION FRONTEND (RAILWAY / WEB HOSTING)
// ========================================================
const distPath = path.join(__dirname, '../dist');
if (fs.existsSync(distPath)) {
  console.log(`[Express] Serving static web bundle from ${distPath}`);
  // Built JS/CSS files have a content hash in their names, so the browser can keep
  // them. index.html must always be fresh so a new release is picked up.
  app.use(express.static(distPath, {
    setHeaders: (res, filePath) => {
      if (/[\\/]assets[\\/]/.test(filePath)) {
        res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      } else {
        res.setHeader('Cache-Control', 'no-cache');
      }
    }
  }));

  // SPA fallback. API paths must be passed on: some /api routes are registered
  // below this point, and without next() those requests would hang forever.
  app.get('*', (req: Request, res: Response, next: NextFunction) => {
    if (req.path.startsWith('/api')) {
      return next();
    }
    res.sendFile(path.join(distPath, 'index.html'));
  });
}

// First run: no demo data and no default passwords. When there are no users yet,
// the login screen asks whoever opens the app to create the administrator account.
async function seedIfEmpty() {
  try {
    const userCount = await prisma.user.count();
    if (userCount === 0) {
      console.log('[System Init] No user accounts yet. Open the app to create the administrator account.');
    }
  } catch (err) {
    console.error('[System Init] User check skipped:', err);
  }
}

// ========================================================
// EMPTY BOTTLE LEDGER & REPORTING ENDPOINTS
// ========================================================
app.get('/api/customers/:id/bottle-ledger', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const customer = await prisma.customer.findUnique({
      where: { id },
      select: { id: true, name: true, emptyBottleBalance: true },
    });
    if (!customer) {
      return res.status(404).json({ error: 'Customer not found' });
    }
    const transactions = await (prisma as any).customerBottleTransaction.findMany({
      where: { customerId: id },
      orderBy: { createdAt: 'desc' },
      take: 100,
      include: {
        order: { select: { orderNumber: true, paperBillNumber: true } },
      },
    });
    res.json({
      emptyBottleBalance: customer.emptyBottleBalance || 0,
      transactions,
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/customers/:id/bottle-adjust', oneAtATime(req => `customer:${req.params.id}`), async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const { adjustmentType, quantity, ratePerBottle = 120.0, notes, userId } = req.body;
    const qty = parseInt(quantity, 10);
    if (!(qty > 0)) {
      return res.status(400).json({ error: 'Valid positive quantity is required.' });
    }

    const result = await prisma.$transaction(async (tx: any) => {
      const customer = await tx.customer.findUniqueOrThrow({ where: { id } });
      const currentBal = customer.emptyBottleBalance || 0;
      // Every adjustment settles bottles the shop holds; it cannot settle (or charge for) more
      if (qty > currentBal) {
        throw new Error(`${customer.name} holds only ${currentBal} empty bottle(s), so ${qty} cannot be settled.`);
      }
      const rate = parseFloat(ratePerBottle) > 0 ? parseFloat(ratePerBottle) : 120.0;

      let newBal = currentBal;
      let returnedGood = 0;
      let damagedBottles = 0;
      let missingCharged = 0;
      let totalFeeCharged = 0;
      let type = 'MANUAL_ADJUSTMENT';

      if (adjustmentType === 'RETURN_GOOD') {
        returnedGood = qty;
        newBal = Math.max(0, currentBal - qty);
        type = 'RETURN_COLLECTION';
      } else if (adjustmentType === 'CHARGE_DAMAGE') {
        damagedBottles = qty;
        totalFeeCharged = qty * rate;
        newBal = Math.max(0, currentBal - qty);
        type = 'DAMAGE_CHARGE';
      } else if (adjustmentType === 'CHARGE_MISSING') {
        missingCharged = qty;
        totalFeeCharged = qty * rate;
        newBal = Math.max(0, currentBal - qty);
        type = 'DAMAGE_CHARGE';
      } else {
        // WRITE_OFF
        newBal = Math.max(0, currentBal - qty);
      }

      await tx.customer.update({
        where: { id },
        data: { emptyBottleBalance: newBal },
      });

      const transaction = await tx.customerBottleTransaction.create({
        data: {
          customerId: id,
          userId: userId || null,
          type,
          deliveredFulls: 0,
          returnedGood,
          damagedBottles,
          missingCharged,
          missingRetained: 0,
          ratePerBottle: rate,
          totalFeeCharged,
          balanceAfter: newBal,
          notes: notes?.trim() || `Manual ${adjustmentType} (${qty} bottles)`,
        },
      });

      // A damage or missing-bottle charge is money the shop owes: put it on a bill so it is
      // collected like any other credit, instead of only sitting in the bottle history.
      let chargeBill: any = null;
      if (totalFeeCharged > 0) {
        const todayStr = businessDateStr();
        const orderNumber = await nextSequenceNumber(tx, 'order', 'orderNumber', `ORD-${todayStr}-`, 4);
        chargeBill = await tx.order.create({
          data: {
            orderNumber,
            customerId: id,
            routeId: customer.routeId || null,
            status: 'DELIVERED',
            paymentStatus: 'UNPAID',
            paymentMethod: 'CREDIT',
            subtotal: 0,
            damagedBottles,
            missingBottles: missingCharged,
            bottleChargeAmount: totalFeeCharged,
            netTotal: totalFeeCharged,
            cashReceived: 0,
            paidAmount: 0,
            balanceAmount: totalFeeCharged,
            notes: `Bottle charge: ${qty} ${damagedBottles ? 'damaged' : 'missing'} bottle(s) x Rs. ${rate}`,
          },
        });
        await tx.customer.update({
          where: { id },
          data: { outstandingBalance: { increment: totalFeeCharged } },
        });
        await tx.customerBottleTransaction.update({
          where: { id: transaction.id },
          data: { orderId: chargeBill.id },
        });
      }

      return { emptyBottleBalance: newBal, transaction, chargeBill };
    });

    res.json({ success: true, ...result });
  } catch (error: any) {
    res.status(400).json({ error: error.message });
  }
});

app.get('/api/reports/empty-bottles', async (req: Request, res: Response) => {
  try {
    const customersWithBalance = await prisma.customer.findMany({
      where: { emptyBottleBalance: { gt: 0 } },
      select: {
        id: true,
        code: true,
        name: true,
        phone: true,
        city: true,
        emptyBottleBalance: true,
        route: { select: { name: true } },
      },
      orderBy: { emptyBottleBalance: 'desc' },
    });

    const totalOutstandingInMarket = customersWithBalance.reduce(
      (sum, c) => sum + (c.emptyBottleBalance || 0),
      0
    );

    const recentTransactions = await (prisma as any).customerBottleTransaction.findMany({
      orderBy: { createdAt: 'desc' },
      take: 100,
      include: {
        customer: { select: { name: true, code: true } },
        order: { select: { orderNumber: true } },
      },
    });

    const aggregate = await (prisma as any).customerBottleTransaction.aggregate({
      _sum: {
        damagedBottles: true,
        missingCharged: true,
        totalFeeCharged: true,
      },
    });

    res.json({
      totalOutstandingInMarket,
      customersWithBalance,
      totalDamagedCharged: aggregate._sum?.damagedBottles || 0,
      totalMissingCharged: aggregate._sum?.missingCharged || 0,
      totalBottleRevenue: aggregate._sum?.totalFeeCharged || 0,
      recentTransactions,
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  }
});

// Unknown API routes: answer with a JSON 404 instead of leaving the request open.
// Must stay after every other /api route.
app.use('/api', (req: Request, res: Response) => {
  res.status(404).json({ error: `API route not found: ${req.method} ${req.originalUrl}` });
});

// Bill lines and returns keep the cost they were sold at (unitCost). The hosted server adds the
// column with "prisma db push"; the desktop app copies its database once and never updates it,
// so the column is added here when it is missing. Safe to run every start.
async function ensureSavedCostColumns() {
  const url = String(process.env.DATABASE_URL || '');
  try {
    if (url.startsWith('file:')) {
      for (const table of ['OrderItem', 'OrderReturn']) {
        const cols: any[] = await prisma.$queryRawUnsafe(`PRAGMA table_info("${table}")`);
        if (!cols.some(c => c.name === 'unitCost')) {
          await prisma.$executeRawUnsafe(`ALTER TABLE "${table}" ADD COLUMN "unitCost" REAL`);
          console.log(`[Startup] Added saved cost column to ${table}`);
        }
      }
    } else if (url.startsWith('postgres')) {
      for (const table of ['OrderItem', 'OrderReturn']) {
        await prisma.$executeRawUnsafe(`ALTER TABLE "${table}" ADD COLUMN IF NOT EXISTS "unitCost" DOUBLE PRECISION`);
      }
    }
  } catch (err) {
    console.error('[Startup] Could not check the saved cost columns:', err);
  }
}

// Bills made before costs were saved get the cost the product had at the time, worked out from
// the goods-received (GRN) and production history: the latest cost on or before the bill date,
// else the earliest one after it, else today's cost. Only empty costs are filled, once.
async function fillMissingSavedCosts() {
  try {
    const [itemsToFill, returnsToFill] = await Promise.all([
      prisma.orderItem.findMany({ where: { unitCost: null }, select: { id: true, productId: true, order: { select: { createdAt: true } } } }),
      prisma.orderReturn.findMany({ where: { unitCost: null }, select: { id: true, productId: true, createdAt: true } })
    ]);
    if (itemsToFill.length === 0 && returnsToFill.length === 0) return;

    const [grnLines, runs, products] = await Promise.all([
      prisma.purchaseOrderItem.findMany({
        where: { costPrice: { gt: 0 }, purchaseOrder: { status: 'RECEIVED' } },
        select: { productId: true, costPrice: true, purchaseOrder: { select: { receivedAt: true, date: true } } }
      }),
      prisma.productionRun.findMany({
        where: { status: 'COMPLETED', unitCost: { gt: 0 } },
        select: { unitCost: true, completedAt: true, updatedAt: true, recipe: { select: { productId: true } } }
      }),
      prisma.product.findMany({ select: { id: true, costPrice: true } })
    ]);

    const history = new Map<string, { t: number; cost: number }[]>();
    const add = (productId: string, when: Date | null | undefined, cost: number) => {
      if (!productId || !when || !(cost > 0)) return;
      const list = history.get(productId) || [];
      list.push({ t: new Date(when).getTime(), cost });
      history.set(productId, list);
    };
    for (const g of grnLines) add(g.productId, g.purchaseOrder.receivedAt || g.purchaseOrder.date, g.costPrice);
    for (const r of runs) add(r.recipe?.productId, r.completedAt || r.updatedAt, r.unitCost);
    for (const list of history.values()) list.sort((a, b) => a.t - b.t);
    const todayCost = new Map(products.map(p => [p.id, p.costPrice || 0]));

    const costAt = (productId: string, when: Date): number => {
      const list = history.get(productId);
      if (list && list.length > 0) {
        const t = new Date(when).getTime();
        let found: number | null = null;
        for (const h of list) {
          if (h.t <= t) found = h.cost; else break;
        }
        return round2(found ?? list[0].cost);
      }
      return todayCost.get(productId) || 0;
    };

    // Group rows that get the same cost, so the database is updated in a few large steps
    const fill = async (rows: { id: string; productId: string; when: Date }[], model: 'orderItem' | 'orderReturn') => {
      const byCost = new Map<number, string[]>();
      for (const r of rows) {
        const c = costAt(r.productId, r.when);
        const ids = byCost.get(c) || [];
        ids.push(r.id);
        byCost.set(c, ids);
      }
      for (const [cost, ids] of byCost) {
        for (let i = 0; i < ids.length; i += 500) {
          await (prisma as any)[model].updateMany({ where: { id: { in: ids.slice(i, i + 500) }, unitCost: null }, data: { unitCost: cost } });
        }
      }
    };
    await fill(itemsToFill.map(i => ({ id: i.id, productId: i.productId, when: i.order.createdAt })), 'orderItem');
    await fill(returnsToFill.map(r => ({ id: r.id, productId: r.productId, when: r.createdAt })), 'orderReturn');
    console.log(`[Startup] Saved the sale-time cost on ${itemsToFill.length} older bill lines and ${returnsToFill.length} returns`);
  } catch (err) {
    console.error('[Startup] Could not fill in costs for older bills:', err);
  }
}

// Settings are read from the database before the first request is answered
ensureSavedCostColumns().then(() => loadSettingsFromDatabase()).finally(() => {
  app.listen(Number(PORT), HOST, async () => {
    console.log(`[Express Backend] Distributor Server active on http://${HOST}:${PORT}`);
    await seedIfEmpty();
    await syncFleetAndRepsToEmployees();
    await fillMissingSavedCosts();
    await pruneOldTrailPoints();
  });
});
