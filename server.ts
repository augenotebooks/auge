import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { INITIAL_STORE_PRODUCTS } from './server/seedCatalog.ts';
import type {
  AdminActivityItem,
  AuthUser,
  ProductCategory,
  StoreProduct,
  UsageArea,
  UserRole,
} from './src/types/catalog.ts';

const PORT = Number(process.env.PORT) || 3000;
const ROOT_DIR = process.cwd();
const DATA_DIR = path.resolve(ROOT_DIR, 'server', 'data');
const STORE_FILE = path.resolve(DATA_DIR, 'store.json');
const UPLOADS_DIR = path.resolve(ROOT_DIR, 'public', 'uploads');
const SESSION_SECRET =
  process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

const VALID_CATEGORIES: Exclude<ProductCategory, 'all'>[] = [
  'notebooks',
  'macbook',
  'computadores',
  'monitores',
  'impressoras',
  'smart-tvs',
  'acessorios',
  'celulares',
  'gamer',
  'seminovos',
];

const VALID_AREAS: Record<Exclude<UsageArea, 'all'>, string> = {
  trabalho: 'Produtividade & Trabalho',
  edicao: 'Criação & Portabilidade',
  gamer: 'Jogos & Performance',
  mobilidade: 'Smartphones & Mobilidade',
};

interface PersistedCustomer {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  createdAt: string;
}

interface PersistedAdminAccount {
  email: string;
  passwordHash: string;
  updatedAt?: string;
}

interface PersistedStore {
  products: StoreProduct[];
  activities: AdminActivityItem[];
  adminPasswordHash: string | null;
  adminAccount: PersistedAdminAccount | null;
  customers: PersistedCustomer[];
  gptActionsTokenHash: string | null;
}

function ensureDirs(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

function readStore(): PersistedStore {
  ensureDirs();
  if (!fs.existsSync(STORE_FILE)) {
    const initial: PersistedStore = {
      products: INITIAL_STORE_PRODUCTS,
      activities: [
        {
          id: 'act-seed',
          timestamp: new Date().toISOString(),
          source: 'system',
          action: 'Catálogo inicial carregado',
          productName: 'Estoque AUGE Notebooks',
          summary: `${INITIAL_STORE_PRODUCTS.length} itens sincronizados com o painel.`,
        },
      ],
      adminPasswordHash: null,
      adminAccount: null,
      customers: [],
      gptActionsTokenHash: null,
    };
    fs.writeFileSync(STORE_FILE, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }

  try {
    const raw = fs.readFileSync(STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<PersistedStore>;
    const adminAccount =
      parsed.adminAccount &&
      typeof parsed.adminAccount.email === 'string' &&
      typeof parsed.adminAccount.passwordHash === 'string'
        ? parsed.adminAccount
        : null;
    const customers = Array.isArray(parsed.customers)
      ? parsed.customers.filter(
          (c): c is PersistedCustomer =>
            Boolean(c) &&
            typeof c.id === 'string' &&
            typeof c.name === 'string' &&
            typeof c.email === 'string' &&
            typeof c.passwordHash === 'string'
        )
      : [];

    return {
      products: Array.isArray(parsed.products)
        ? parsed.products
        : INITIAL_STORE_PRODUCTS,
      activities: Array.isArray(parsed.activities) ? parsed.activities : [],
      adminPasswordHash:
        typeof parsed.adminPasswordHash === 'string'
          ? parsed.adminPasswordHash
          : null,
      adminAccount,
      customers,
      gptActionsTokenHash:
        typeof parsed.gptActionsTokenHash === 'string'
          ? parsed.gptActionsTokenHash
          : null,
    };
  } catch {
    return {
      products: INITIAL_STORE_PRODUCTS,
      activities: [],
      adminPasswordHash: null,
      adminAccount: null,
      customers: [],
      gptActionsTokenHash: null,
    };
  }
}

function writeStore(data: PersistedStore): void {
  ensureDirs();
  const tmpFile = `${STORE_FILE}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, STORE_FILE);
}

function normalizeEmail(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.trim().toLowerCase().slice(0, 120);
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordHash(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = crypto.scryptSync(password, salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function createSessionToken(user: AuthUser): string {
  const payload = Buffer.from(
    JSON.stringify({
      id: user.id,
      role: user.role,
      email: user.email,
      name: user.name,
      exp: Date.now() + 1000 * 60 * 60 * 12,
      nonce: crypto.randomBytes(8).toString('hex'),
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): AuthUser | null {
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return null;

  try {
    const parsed = JSON.parse(
      Buffer.from(payload, 'base64url').toString('utf8')
    ) as {
      id?: string;
      role?: UserRole;
      email?: string;
      name?: string;
      exp?: number;
    };
    if (
      (parsed.role !== 'admin' && parsed.role !== 'customer') ||
      typeof parsed.email !== 'string' ||
      typeof parsed.name !== 'string' ||
      typeof parsed.exp !== 'number' ||
      parsed.exp <= Date.now()
    ) {
      return null;
    }
    return {
      id: typeof parsed.id === 'string' ? parsed.id : 'user',
      role: parsed.role,
      email: parsed.email,
      name: parsed.name,
    };
  } catch {
    return null;
  }
}

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower === '127.0.0.1' ||
    lower === '::1' ||
    lower === '0.0.0.0' ||
    lower.startsWith('::ffff:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80:') ||
    lower.endsWith('.local')
  ) {
    return true;
  }
  if (/^10\./.test(lower)) return true;
  if (/^192\.168\./.test(lower)) return true;
  if (/^169\.254\./.test(lower)) return true;
  const m172 = lower.match(/^172\.(\d+)\./);
  if (m172) {
    const oct = Number(m172[1]);
    if (oct >= 16 && oct <= 31) return true;
  }
  return false;
}

function sanitizeImageSource(rawSrc: unknown): string {
  if (typeof rawSrc !== 'string') {
    return '/src/assets/images/asus_vivobook_studio_1796412071028.jpg';
  }
  const src = rawSrc.trim();
  if (!src) {
    return '/src/assets/images/asus_vivobook_studio_1796412071028.jpg';
  }
  if (
    src.startsWith('/uploads/') ||
    src.startsWith('/src/assets/') ||
    src.startsWith('/assets/')
  ) {
    if (src.includes('..')) {
      throw new Error('Caminho de imagem inválido.');
    }
    return src;
  }
  let parsed: URL;
  try {
    parsed = new URL(src);
  } catch {
    throw new Error('URL de imagem inválida.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Apenas URLs HTTP/HTTPS são permitidas para imagens.');
  }
  if (isPrivateOrLoopbackHost(parsed.hostname)) {
    throw new Error('Host de imagem não permitido.');
  }
  return parsed.toString();
}

function saveBase64Upload(dataUrl: string): string {
  const match = dataUrl.match(
    /^data:(image\/(?:png|jpeg|jpg|webp));base64,([A-Za-z0-9+/=]+)$/
  );
  if (!match) {
    throw new Error('Formato inválido. Envie PNG, JPG ou WebP.');
  }
  const mime = match[1];
  const base64Body = match[2];
  const buffer = Buffer.from(base64Body, 'base64');
  if (buffer.length === 0 || buffer.length > 4 * 1024 * 1024) {
    throw new Error('A imagem deve ter no máximo 4 MB.');
  }
  const ext = mime === 'image/png' ? 'png' : mime === 'image/webp' ? 'webp' : 'jpg';
  const filename = `prod-${crypto.randomUUID()}.${ext}`;
  const targetPath = path.resolve(UPLOADS_DIR, filename);
  if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
    throw new Error('Caminho de upload inválido.');
  }
  ensureDirs();
  fs.writeFileSync(targetPath, buffer);
  return `/uploads/${filename}`;
}

function cleanText(val: unknown, maxLen: number, fallback = ''): string {
  if (typeof val !== 'string') return fallback;
  return val.replace(/[\u0000-\u001F\u007F]/g, ' ').trim().slice(0, maxLen);
}

function parseBRLNumber(rawPrice: unknown, fallback = 0): number {
  if (typeof rawPrice === 'number' && Number.isFinite(rawPrice) && rawPrice >= 0) {
    return Math.round(rawPrice * 100) / 100;
  }
  if (typeof rawPrice === 'string') {
    const cleaned = rawPrice
      .replace(/[^\d.,]/g, '')
      .replace(/\.(?=\d{3}(?:\D|$))/g, '')
      .replace(',', '.');
    const num = Number(cleaned);
    if (Number.isFinite(num) && num >= 0) {
      return Math.round(num * 100) / 100;
    }
  }
  return fallback;
}

function formatBRL(value: number): string {
  return new Intl.NumberFormat('pt-BR', {
    style: 'currency',
    currency: 'BRL',
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(value);
}

function slugifyId(name: string): string {
  const base = name
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 42);
  return `${base || 'produto'}-${crypto.randomBytes(2).toString('hex')}`;
}

function normalizeProductInput(
  body: Record<string, unknown>,
  createdVia: StoreProduct['createdVia']
): StoreProduct {
  const name = cleanText(body.name, 120);
  if (!name) {
    throw new Error('O nome do produto é obrigatório.');
  }

  const fullPrice = parseBRLNumber(body.fullPrice ?? body.price ?? body.priceLabel, 0);
  const priceLabel =
    cleanText(body.priceLabel, 80) ||
    (fullPrice > 0 ? `${formatBRL(fullPrice)} no Pix` : 'Sob consulta');

  const secondaryPriceLabel = cleanText(body.secondaryPriceLabel, 80) || undefined;

  const rawCategories = Array.isArray(body.categories)
    ? body.categories
    : typeof body.category === 'string'
      ? [body.category]
      : ['notebooks'];

  const categories = rawCategories
    .map((c) => String(c).trim().toLowerCase())
    .filter((c): c is Exclude<ProductCategory, 'all'> =>
      (VALID_CATEGORIES as string[]).includes(c)
    );

  const safeCategories: Exclude<ProductCategory, 'all'>[] =
    categories.length > 0 ? Array.from(new Set(categories)) : ['notebooks'];

  const rawArea = String(body.area ?? 'trabalho').trim().toLowerCase();
  const safeArea: Exclude<UsageArea, 'all'> =
    rawArea in VALID_AREAS ? (rawArea as Exclude<UsageArea, 'all'>) : 'trabalho';

  const stockRaw = Number(body.stockCount ?? 1);
  const stockCount =
    Number.isFinite(stockRaw) && stockRaw >= 0 ? Math.min(999, Math.floor(stockRaw)) : 1;

  const stockStatus: StoreProduct['stockStatus'] =
    body.stockStatus === 'Últimas unidades' || stockCount === 1
      ? body.stockStatus === 'Últimas unidades'
        ? 'Últimas unidades'
        : 'Pronta entrega'
      : 'Pronta entrega';

  let photoSrc: string;
  if (typeof body.photoDataUrl === 'string' && body.photoDataUrl.startsWith('data:image/')) {
    photoSrc = saveBase64Upload(body.photoDataUrl);
  } else {
    photoSrc = sanitizeImageSource(body.photoSrc ?? body.photoUrl ?? body.imageUrl);
  }

  const rawSpecs = Array.isArray(body.specs)
    ? body.specs.map((s) => cleanText(s, 140)).filter(Boolean).slice(0, 8)
    : typeof body.specsText === 'string'
      ? body.specsText
          .split('\n')
          .map((s) => cleanText(s, 140))
          .filter(Boolean)
          .slice(0, 8)
      : [];

  const description =
    cleanText(body.description, 420) ||
    `${name} disponível com curadoria técnica AUGE Notebooks em Brasília.`;

  const swatchHex = cleanText(body.swatchHex, 16) || '#0071e3';
  const safeSwatchHex = /^#[0-9a-fA-F]{6}$/.test(swatchHex) ? swatchHex : '#0071e3';
  const swatchLabel = cleanText(body.swatchLabel, 40) || 'Padrão';

  return {
    id: cleanText(body.id, 64) || slugifyId(name),
    sku:
      cleanText(body.sku, 32).toUpperCase() ||
      `AG-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    categories: safeCategories,
    subfolder: cleanText(body.subfolder, 48) || 'Curadoria AUGE',
    area: safeArea,
    areaLabel: VALID_AREAS[safeArea],
    stockCount,
    stockStatus,
    conditionTag: cleanText(body.conditionTag, 64) || 'Pronta entrega · Revisado',
    name,
    priceLabel,
    secondaryPriceLabel,
    fullPrice,
    description,
    specs:
      rawSpecs.length > 0
        ? rawSpecs
        : [description, 'Garantia e conferência presencial em Brasília / DF'],
    swatches: [{ id: 'primary', label: swatchLabel, hex: safeSwatchHex }],
    photoSrc,
    configSize: body.configSize === '16' ? '16' : '14',
    configFinish:
      body.configFinish === 'titanium-silver' ? 'titanium-silver' : 'space-black',
    createdVia,
    updatedAt: new Date().toISOString(),
  };
}

function appendActivity(
  store: PersistedStore,
  entry: Omit<AdminActivityItem, 'id' | 'timestamp'>
): void {
  store.activities.unshift({
    id: `act-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    ...entry,
  });
  store.activities = store.activities.slice(0, 40);
}

function requireAdminAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Autenticação administrativa necessária.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const user = verifySessionToken(token);
  if (!user) {
    res.status(401).json({ error: 'Sessão expirada ou inválida.' });
    return;
  }
  if (user.role !== 'admin') {
    res.status(403).json({ error: 'Acesso restrito ao administrador.' });
    return;
  }
  next();
}

function requireGptActionsAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Token Bearer da integração ausente.' });
    return;
  }
  const supplied = authHeader.slice(7).trim();
  const envToken = process.env.GPT_ACTIONS_TOKEN?.trim();
  if (envToken) {
    const a = Buffer.from(supplied);
    const b = Buffer.from(envToken);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      next();
      return;
    }
  }
  const store = readStore();
  if (store.gptActionsTokenHash) {
    const suppliedHash = Buffer.from(hashToken(supplied));
    const storedHash = Buffer.from(store.gptActionsTokenHash);
    if (
      suppliedHash.length === storedHash.length &&
      crypto.timingSafeEqual(suppliedHash, storedHash)
    ) {
      next();
      return;
    }
  }
  res.status(401).json({ error: 'Token Bearer inválido para integração ChatGPT.' });
}

function resolveLocalUploadToDataUrl(photoSrc: string): string | null {
  if (!photoSrc.startsWith('/uploads/')) return null;
  const filename = photoSrc.slice('/uploads/'.length);
  const fullPath = path.resolve(UPLOADS_DIR, filename);
  if (!fullPath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(fullPath)) {
    return null;
  }
  const ext = path.extname(filename).toLowerCase();
  const mime =
    ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
  const buf = fs.readFileSync(fullPath);
  return `data:${mime};base64,${buf.toString('base64')}`;
}

function getBaseUrl(req: Request): string {
  const envUrl = process.env.APP_URL?.trim();
  if (envUrl && envUrl !== 'MY_APP_URL') {
    return envUrl.replace(/\/+$/, '');
  }
  const hostHeader =
    (req.headers['x-forwarded-host'] as string | undefined)?.split(',')[0] ||
    req.headers.host ||
    `localhost:${PORT}`;
  const protoHeader =
    (req.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0] ||
    req.protocol ||
    'http';
  const proto = hostHeader.includes('.run.app') ? 'https' : protoHeader;
  return `${proto}://${hostHeader}`;
}

async function startServer(): Promise<void> {
  ensureDirs();
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '8mb' }));

  // Serve uploaded product photos safely
  app.use('/uploads', express.static(UPLOADS_DIR, { maxAge: '7d' }));

  // ── Public Catalog Read ──────────────────────────────────────────────────
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.get('/api/products', (_req, res) => {
    const store = readStore();
    res.json({ products: store.products });
  });

  // ── Unified Auth (Admin & Customer Accounts) ─────────────────────────────
  app.get('/api/auth/status', (req, res) => {
    const store = readStore();
    const envPass = process.env.AUGE_ADMIN_PASSCODE?.trim() || '';
    const hasAdminConfigured = Boolean(envPass || store.adminAccount);
    const authHeader = req.headers.authorization;
    const sessionUser = authHeader?.startsWith('Bearer ')
      ? verifySessionToken(authHeader.slice(7).trim())
      : null;

    res.json({
      authenticated: Boolean(sessionUser),
      user: sessionUser,
      needsAdminSetup: !hasAdminConfigured,
      usingEnvPasscode: Boolean(envPass),
    });
  });

  app.post('/api/auth/admin-setup', (req, res) => {
    const envPass = process.env.AUGE_ADMIN_PASSCODE?.trim();
    if (envPass) {
      res.status(409).json({
        error: 'O acesso administrativo já está configurado no servidor.',
      });
      return;
    }
    const store = readStore();
    if (store.adminAccount) {
      res.status(409).json({
        error: 'A conta administrativa já foi ativada.',
      });
      return;
    }

    const email = normalizeEmail(req.body?.email);
    const password =
      typeof req.body?.password === 'string' ? req.body.password.trim() : '';

    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Informe um e-mail administrativo válido.' });
      return;
    }
    if (password.length < 6 || password.length > 128) {
      res
        .status(400)
        .json({ error: 'Defina uma senha com no mínimo 6 caracteres.' });
      return;
    }
    if (store.customers.some((c) => c.email === email)) {
      res.status(409).json({
        error: 'Este e-mail já está cadastrado como cliente. Use outro e-mail.',
      });
      return;
    }

    store.adminAccount = {
      email,
      passwordHash: hashPassword(password),
      updatedAt: new Date().toISOString(),
    };
    store.adminPasswordHash = null;
    appendActivity(store, {
      source: 'system',
      action: 'Administrador configurado',
      productName: 'Conta Admin AUGE',
      summary: `Conta administrativa registrada com segurança.`,
    });
    writeStore(store);

    const adminUser: AuthUser = {
      id: 'admin',
      role: 'admin',
      name: 'Administrador AUGE',
      email,
    };
    res.status(201).json({
      token: createSessionToken(adminUser),
      user: adminUser,
    });
  });

  app.post('/api/auth/register', (req, res) => {
    const store = readStore();
    const name = cleanText(req.body?.name, 80);
    const email = normalizeEmail(req.body?.email);
    const password =
      typeof req.body?.password === 'string' ? req.body.password.trim() : '';

    if (name.length < 2) {
      res.status(400).json({ error: 'Informe seu nome completo.' });
      return;
    }
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Informe um endereço de e-mail válido.' });
      return;
    }
    if (password.length < 6 || password.length > 128) {
      res
        .status(400)
        .json({ error: 'A senha deve ter pelo menos 6 caracteres.' });
      return;
    }

    const envAdminEmail = normalizeEmail(
      process.env.AUGE_ADMIN_EMAIL || 'admin@augenotebooks.com.br'
    );
    const conflictsWithAdmin =
      (process.env.AUGE_ADMIN_PASSCODE?.trim() && email === envAdminEmail) ||
      store.adminAccount?.email === email;

    if (conflictsWithAdmin || store.customers.some((c) => c.email === email)) {
      res
        .status(409)
        .json({ error: 'Este e-mail já possui cadastro. Faça login.' });
      return;
    }

    const newCustomer: PersistedCustomer = {
      id: `cust-${crypto.randomUUID().slice(0, 8)}`,
      name,
      email,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    store.customers.push(newCustomer);
    writeStore(store);

    const user: AuthUser = {
      id: newCustomer.id,
      role: 'customer',
      name: newCustomer.name,
      email: newCustomer.email,
    };
    res.status(201).json({
      token: createSessionToken(user),
      user,
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password =
      typeof req.body?.password === 'string' ? req.body.password.trim() : '';

    if (!isValidEmail(email) || !password) {
      res.status(400).json({ error: 'Informe seu e-mail e senha.' });
      return;
    }

    const store = readStore();
    const envPass = process.env.AUGE_ADMIN_PASSCODE?.trim();
    const envAdminEmail = normalizeEmail(
      process.env.AUGE_ADMIN_EMAIL || 'admin@augenotebooks.com.br'
    );

    if (envPass && email === envAdminEmail) {
      const a = Buffer.from(password);
      const b = Buffer.from(envPass);
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        const adminUser: AuthUser = {
          id: 'admin',
          role: 'admin',
          name: 'Administrador AUGE',
          email: envAdminEmail,
        };
        res.json({
          token: createSessionToken(adminUser),
          user: adminUser,
        });
        return;
      }
      res.status(401).json({ error: 'E-mail ou senha incorretos.' });
      return;
    }

    if (store.adminAccount && email === store.adminAccount.email) {
      if (verifyPasswordHash(password, store.adminAccount.passwordHash)) {
        const adminUser: AuthUser = {
          id: 'admin',
          role: 'admin',
          name: 'Administrador AUGE',
          email: store.adminAccount.email,
        };
        res.json({
          token: createSessionToken(adminUser),
          user: adminUser,
        });
        return;
      }
      res.status(401).json({ error: 'E-mail ou senha incorretos.' });
      return;
    }

    const customer = store.customers.find((c) => c.email === email);
    if (customer && verifyPasswordHash(password, customer.passwordHash)) {
      const user: AuthUser = {
        id: customer.id,
        role: 'customer',
        name: customer.name,
        email: customer.email,
      };
      res.json({
        token: createSessionToken(user),
        user,
      });
      return;
    }

    res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  });

  // ── Admin Credentials Update (Email & Password inside Dashboard) ─────────
  app.put('/api/admin/credentials', requireAdminAuth, (req, res) => {
    const envPass = process.env.AUGE_ADMIN_PASSCODE?.trim();
    const store = readStore();
    const currentPassword =
      typeof req.body?.currentPassword === 'string'
        ? req.body.currentPassword.trim()
        : '';
    const newEmail = normalizeEmail(req.body?.newEmail);
    const newPassword =
      typeof req.body?.newPassword === 'string'
        ? req.body.newPassword.trim()
        : '';

    if (!currentPassword) {
      res.status(400).json({ error: 'Informe sua senha atual para confirmar.' });
      return;
    }
    if (!isValidEmail(newEmail)) {
      res.status(400).json({ error: 'Informe um novo e-mail válido.' });
      return;
    }
    if (newPassword && (newPassword.length < 6 || newPassword.length > 128)) {
      res
        .status(400)
        .json({ error: 'A nova senha deve ter entre 6 e 128 caracteres.' });
      return;
    }

    // Verify current password against active admin credential
    let currentValid = false;
    if (envPass) {
      const a = Buffer.from(currentPassword);
      const b = Buffer.from(envPass);
      currentValid = a.length === b.length && crypto.timingSafeEqual(a, b);
    } else if (store.adminAccount) {
      currentValid = verifyPasswordHash(
        currentPassword,
        store.adminAccount.passwordHash
      );
    }

    if (!currentValid) {
      res.status(401).json({ error: 'Senha atual incorreta.' });
      return;
    }

    if (store.customers.some((c) => c.email === newEmail)) {
      res.status(409).json({
        error: 'Este e-mail já está em uso por uma conta de cliente.',
      });
      return;
    }

    if (envPass && newPassword) {
      res.status(400).json({
        error:
          'A senha fixa está controlada por variável de ambiente (AUGE_ADMIN_PASSCODE). Remova a variável ou atualize-a nos Secrets.',
      });
      return;
    }

    const updatedHash = newPassword
      ? hashPassword(newPassword)
      : store.adminAccount?.passwordHash || hashPassword(currentPassword);

    store.adminAccount = {
      email: newEmail,
      passwordHash: updatedHash,
      updatedAt: new Date().toISOString(),
    };
    appendActivity(store, {
      source: 'system',
      action: 'Credenciais admin atualizadas',
      productName: 'Segurança AUGE',
      summary: 'E-mail ou senha administrativa alterados no painel.',
    });
    writeStore(store);

    const updatedUser: AuthUser = {
      id: 'admin',
      role: 'admin',
      name: 'Administrador AUGE',
      email: newEmail,
    };
    res.json({
      token: createSessionToken(updatedUser),
      user: updatedUser,
    });
  });

  // ── Protected Admin Overview & Integrations ──────────────────────────────
  app.get('/api/admin/overview', requireAdminAuth, (req, res) => {
    const store = readStore();
    const baseUrl = getBaseUrl(req);
    const model = process.env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';
    const openaiConfigured = Boolean(
      process.env.OPENAI_API_KEY?.trim() &&
        process.env.OPENAI_API_KEY.trim() !== 'MY_OPENAI_API_KEY'
    );
    const gptActionsTokenConfigured = Boolean(
      process.env.GPT_ACTIONS_TOKEN?.trim() || store.gptActionsTokenHash
    );

    res.json({
      products: store.products,
      activities: store.activities,
      integration: {
        openaiConfigured,
        openaiModel: model,
        gptActionsTokenConfigured,
        openApiUrl: `${baseUrl}/api/gpt-actions/openapi.json`,
        gptActionsEndpoint: `${baseUrl}/api/gpt-actions/products`,
      },
    });
  });

  app.post('/api/admin/webhook-token/rotate', requireAdminAuth, (_req, res) => {
    const store = readStore();
    const rawToken = `auge_gpt_${crypto.randomBytes(24).toString('hex')}`;
    store.gptActionsTokenHash = hashToken(rawToken);
    appendActivity(store, {
      source: 'system',
      action: 'Token ChatGPT Actions gerado',
      productName: 'Integração Custom GPT',
      summary: 'Novo Bearer Token gerado no servidor para comandos externos.',
    });
    writeStore(store);
    res.json({ token: rawToken });
  });

  // ── Protected Image Upload ───────────────────────────────────────────────
  app.post('/api/uploads/image', requireAdminAuth, (req, res) => {
    try {
      const dataUrl = req.body?.dataUrl;
      if (typeof dataUrl !== 'string') {
        res.status(400).json({ error: 'Imagem em base64 não enviada.' });
        return;
      }
      const url = saveBase64Upload(dataUrl);
      res.json({ url });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha no upload da imagem.',
      });
    }
  });

  // ── Protected Product CRUD ───────────────────────────────────────────────
  app.post('/api/products', requireAdminAuth, (req, res) => {
    try {
      const store = readStore();
      const source =
        req.body?.createdVia === 'chatgpt-api' ? 'chatgpt-api' : 'dashboard';
      const product = normalizeProductInput(
        (req.body ?? {}) as Record<string, unknown>,
        source
      );
      store.products.unshift(product);
      appendActivity(store, {
        source,
        action:
          source === 'chatgpt-api'
            ? 'Cadastro via Comando ChatGPT'
            : 'Produto cadastrado',
        productName: product.name,
        summary: `${product.priceLabel} · ${product.stockCount} un.`,
      });
      writeStore(store);
      res.status(201).json({ product, products: store.products });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Dados inválidos.',
      });
    }
  });

  app.put('/api/products/:id', requireAdminAuth, (req, res) => {
    try {
      const store = readStore();
      const id = cleanText(req.params.id, 64);
      const idx = store.products.findIndex((p) => p.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Produto não encontrado.' });
        return;
      }
      const existing = store.products[idx];
      const updated = normalizeProductInput(
        { ...(req.body ?? {}), id: existing.id } as Record<string, unknown>,
        existing.createdVia ?? 'dashboard'
      );
      store.products[idx] = updated;
      appendActivity(store, {
        source: 'dashboard',
        action: 'Produto atualizado',
        productName: updated.name,
        summary: `${updated.priceLabel} · ${updated.stockCount} un.`,
      });
      writeStore(store);
      res.json({ product: updated, products: store.products });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Erro ao atualizar produto.',
      });
    }
  });

  app.delete('/api/products/:id', requireAdminAuth, (req, res) => {
    const store = readStore();
    const id = cleanText(req.params.id, 64);
    const target = store.products.find((p) => p.id === id);
    if (!target) {
      res.status(404).json({ error: 'Produto não encontrado.' });
      return;
    }
    store.products = store.products.filter((p) => p.id !== id);
    appendActivity(store, {
      source: 'dashboard',
      action: 'Produto removido',
      productName: target.name,
      summary: `SKU ${target.sku} removido do catálogo.`,
    });
    writeStore(store);
    res.json({ products: store.products });
  });

  // ── Server-Side OpenAI (ChatGPT API) Natural-Language + Vision Registration ──
  app.post('/api/ai/chatgpt-product', requireAdminAuth, async (req, res) => {
    const apiKey = process.env.OPENAI_API_KEY?.trim();
    if (!apiKey || apiKey === 'MY_OPENAI_API_KEY') {
      res.status(503).json({
        configured: false,
        error:
          'Variável OPENAI_API_KEY não configurada no ambiente do servidor. Adicione sua chave OpenAI nas configurações de Secrets para usar comandos diretos da API do ChatGPT.',
      });
      return;
    }

    const command = cleanText(req.body?.command, 2000);
    if (!command) {
      res.status(400).json({
        error: 'Digite a ordem para o ChatGPT (nome, preço, descrição ou especificações).',
      });
      return;
    }

    const autoPublish = Boolean(req.body?.autoPublish);
    const model = process.env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';

    // Handle optional uploaded image or remote photo URL cleanly
    let storedPhotoUrl = '/src/assets/images/asus_vivobook_studio_1796412071028.jpg';
    let visionUrlForOpenAI: string | null = null;
    try {
      if (
        typeof req.body?.photoDataUrl === 'string' &&
        req.body.photoDataUrl.startsWith('data:image/')
      ) {
        storedPhotoUrl = saveBase64Upload(req.body.photoDataUrl);
        visionUrlForOpenAI = resolveLocalUploadToDataUrl(storedPhotoUrl);
      } else if (typeof req.body?.photoUrl === 'string' && req.body.photoUrl.trim()) {
        storedPhotoUrl = sanitizeImageSource(req.body.photoUrl);
        if (storedPhotoUrl.startsWith('/uploads/')) {
          visionUrlForOpenAI = resolveLocalUploadToDataUrl(storedPhotoUrl);
        } else if (storedPhotoUrl.startsWith('https://')) {
          visionUrlForOpenAI = storedPhotoUrl;
        }
      }
    } catch (imgErr) {
      res.status(400).json({
        error: imgErr instanceof Error ? imgErr.message : 'Imagem inválida.',
      });
      return;
    }

    const systemPrompt = `Você é o assistente de cadastro oficial da loja AUGE Notebooks (Brasília/DF).
Analise a instrução do administrador (e a imagem enviada, se houver) e retorne SOMENTE um JSON válido para cadastrar o produto no catálogo.
Regras:
- categories: array com 1 ou mais itens dentre: ["notebooks","macbook","computadores","monitores","impressoras","smart-tvs","acessorios","celulares","gamer","seminovos"]
- area: exatamente um dentre "trabalho", "edicao", "gamer", "mobilidade"
- stockCount: inteiro >= 1
- stockStatus: "Pronta entrega" ou "Últimas unidades"
- fullPrice: número decimal em BRL (ex: 3499.99)
- priceLabel: ex: "R$ 3.499,99 no Pix"
- secondaryPriceLabel: string opcional (ex: "R$ 2.999,99 no atacado") ou ""
- conditionTag: curta e objetiva (ex: "Novo · Lacrado" ou "Seminovo · Revisado")
- subfolder: ex: "Apple Silicon", "Lote Novo", "Notebooks Gamer", "Seminovos Revisados", "Desktops Gamer", "Smartphones Flagship"
- description: resumo vendedor claro em português (máximo 220 caracteres)
- specs: lista com 3 a 5 especificações objetivas
- swatchLabel: cor principal (ex: "Prata", "Midnight", "Preto Espacial")
- swatchHex: código hex (#RRGGBB)`;

    const userContent: Array<
      | { type: 'text'; text: string }
      | { type: 'image_url'; image_url: { url: string; detail: 'low' | 'auto' } }
    > = [{ type: 'text', text: `Ordem do administrador:\n${command}` }];

    if (visionUrlForOpenAI) {
      userContent.push({
        type: 'image_url',
        image_url: { url: visionUrlForOpenAI, detail: 'auto' },
      });
    }

    try {
      const openaiRes = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.2,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userContent },
          ],
          response_format: {
            type: 'json_schema',
            json_schema: {
              name: 'auge_product_draft',
              strict: true,
              schema: {
                type: 'object',
                additionalProperties: false,
                properties: {
                  name: { type: 'string' },
                  sku: { type: 'string' },
                  categories: {
                    type: 'array',
                    items: {
                      type: 'string',
                      enum: VALID_CATEGORIES,
                    },
                  },
                  subfolder: { type: 'string' },
                  area: {
                    type: 'string',
                    enum: ['trabalho', 'edicao', 'gamer', 'mobilidade'],
                  },
                  stockCount: { type: 'integer' },
                  stockStatus: {
                    type: 'string',
                    enum: ['Pronta entrega', 'Últimas unidades'],
                  },
                  conditionTag: { type: 'string' },
                  fullPrice: { type: 'number' },
                  priceLabel: { type: 'string' },
                  secondaryPriceLabel: { type: 'string' },
                  description: { type: 'string' },
                  specs: { type: 'array', items: { type: 'string' } },
                  swatchLabel: { type: 'string' },
                  swatchHex: { type: 'string' },
                },
                required: [
                  'name',
                  'sku',
                  'categories',
                  'subfolder',
                  'area',
                  'stockCount',
                  'stockStatus',
                  'conditionTag',
                  'fullPrice',
                  'priceLabel',
                  'secondaryPriceLabel',
                  'description',
                  'specs',
                  'swatchLabel',
                  'swatchHex',
                ],
              },
            },
          },
        }),
      });

      const payload = (await openaiRes.json()) as {
        error?: { message?: string };
        choices?: Array<{ message?: { content?: string } }>;
      };

      if (!openaiRes.ok) {
        res.status(openaiRes.status).json({
          configured: true,
          error:
            payload.error?.message ||
            'A API da OpenAI recusou a requisição. Verifique a chave configurada.',
        });
        return;
      }

      const rawJson = payload.choices?.[0]?.message?.content;
      if (!rawJson) {
        res.status(502).json({ error: 'Resposta vazia da API do ChatGPT.' });
        return;
      }

      const parsedDraft = JSON.parse(rawJson) as Record<string, unknown>;
      const normalized = normalizeProductInput(
        {
          ...parsedDraft,
          photoSrc: storedPhotoUrl,
          secondaryPriceLabel: parsedDraft.secondaryPriceLabel || undefined,
        },
        'chatgpt-api'
      );

      if (autoPublish) {
        const store = readStore();
        store.products.unshift(normalized);
        appendActivity(store, {
          source: 'chatgpt-api',
          action: 'Publicado direto via ChatGPT',
          productName: normalized.name,
          summary: `${normalized.priceLabel} · ${normalized.stockCount} un.`,
        });
        writeStore(store);
        res.status(201).json({
          published: true,
          product: normalized,
          products: store.products,
        });
        return;
      }

      res.json({
        published: false,
        draft: normalized,
      });
    } catch (err) {
      res.status(500).json({
        error:
          err instanceof Error
            ? `Erro ao comunicar com OpenAI: ${err.message}`
            : 'Falha ao processar comando no ChatGPT.',
      });
    }
  });

  // ── Direct ChatGPT Custom GPT Actions (OpenAPI 3.1 + Endpoints) ──────────
  app.get('/api/gpt-actions/openapi.json', (req, res) => {
    const baseUrl = getBaseUrl(req);
    res.json({
      openapi: '3.1.0',
      info: {
        title: 'AUGE Notebooks — Catálogo & Cadastro via ChatGPT',
        version: '1.0.0',
        description:
          'API oficial da loja AUGE Notebooks para consultar estoque e cadastrar ou atualizar produtos diretamente pelo ChatGPT com imagem, preço e descrição.',
      },
      servers: [{ url: baseUrl }],
      components: {
        securitySchemes: {
          bearerAuth: {
            type: 'http',
            scheme: 'bearer',
          },
        },
        schemas: {
          ProductInput: {
            type: 'object',
            required: ['name', 'fullPrice', 'description'],
            properties: {
              name: {
                type: 'string',
                description: 'Nome completo do notebook, MacBook, PC ou celular',
              },
              fullPrice: {
                type: 'number',
                description: 'Preço numérico em reais (ex: 4499.99)',
              },
              priceLabel: {
                type: 'string',
                description: 'Texto exibido do preço (ex: R$ 4.499,99 no Pix)',
              },
              secondaryPriceLabel: {
                type: 'string',
                description: 'Preço alternativo opcional (ex: R$ 3.999,00 no atacado)',
              },
              description: {
                type: 'string',
                description: 'Descrição comercial detalhada do produto',
              },
              photoUrl: {
                type: 'string',
                description: 'URL HTTPS pública da foto do produto (ou /uploads/...)',
              },
              categories: {
                type: 'array',
                description: 'Categorias aplicáveis na loja',
                items: { type: 'string', enum: VALID_CATEGORIES },
              },
              subfolder: {
                type: 'string',
                description: 'Subpasta (ex: Apple Silicon, Lote Novo, Notebooks Gamer)',
              },
              area: {
                type: 'string',
                description: 'Área de uso recomendada',
                enum: ['trabalho', 'edicao', 'gamer', 'mobilidade'],
              },
              conditionTag: {
                type: 'string',
                description: 'Condição curta (ex: Seminovo · Revisado ou Novo · Lacrado)',
              },
              stockCount: {
                type: 'integer',
                description: 'Quantidade de unidades disponíveis em estoque',
              },
              specs: {
                type: 'array',
                description: 'Lista de especificações técnicas principais',
                items: { type: 'string' },
              },
            },
          },
          ProductUpdateInput: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Nome do produto' },
              fullPrice: { type: 'number', description: 'Preço numérico em BRL' },
              priceLabel: { type: 'string', description: 'Texto do preço exibido' },
              description: { type: 'string', description: 'Descrição do produto' },
              photoUrl: { type: 'string', description: 'URL pública da imagem' },
              stockCount: { type: 'integer', description: 'Quantidade em estoque' },
              conditionTag: { type: 'string', description: 'Condição atual' },
            },
          },
          ProductResponse: {
            type: 'object',
            properties: {
              id: { type: 'string' },
              sku: { type: 'string' },
              name: { type: 'string' },
              priceLabel: { type: 'string' },
              fullPrice: { type: 'number' },
              description: { type: 'string' },
              photoSrc: { type: 'string' },
              stockCount: { type: 'integer' },
            },
          },
        },
      },
      security: [{ bearerAuth: [] }],
      paths: {
        '/api/gpt-actions/products': {
          get: {
            operationId: 'listProducts',
            summary: 'Listar todos os produtos atuais do catálogo AUGE',
            'x-openai-isConsequential': false,
            responses: {
              '200': {
                description: 'Lista de produtos no estoque AUGE',
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      properties: {
                        total: { type: 'integer' },
                        products: {
                          type: 'array',
                          items: { $ref: '#/components/schemas/ProductResponse' },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          post: {
            operationId: 'registerProduct',
            summary:
              'Cadastrar um novo produto na loja AUGE com nome, imagem, preço e descrição',
            'x-openai-isConsequential': false,
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ProductInput' },
                },
              },
            },
            responses: {
              '201': {
                description: 'Produto cadastrado com sucesso no catálogo AUGE',
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      properties: {
                        message: { type: 'string' },
                        product: { $ref: '#/components/schemas/ProductResponse' },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        '/api/gpt-actions/products/{id}': {
          patch: {
            operationId: 'updateProduct',
            summary: 'Atualizar preço, estoque ou descrição de um produto pelo ID',
            'x-openai-isConsequential': false,
            parameters: [
              {
                name: 'id',
                in: 'path',
                required: true,
                description: 'ID do produto cadastrado na AUGE',
                schema: { type: 'string' },
              },
            ],
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/ProductUpdateInput' },
                },
              },
            },
            responses: {
              '200': {
                description: 'Produto atualizado com sucesso',
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      properties: {
                        message: { type: 'string' },
                        product: { $ref: '#/components/schemas/ProductResponse' },
                      },
                    },
                  },
                },
              },
            },
          },
          delete: {
            operationId: 'deleteProduct',
            summary: 'Remover produto do catálogo pelo ID',
            'x-openai-isConsequential': true,
            parameters: [
              {
                name: 'id',
                in: 'path',
                required: true,
                description: 'ID do produto a ser removido',
                schema: { type: 'string' },
              },
            ],
            responses: {
              '200': {
                description: 'Produto removido do catálogo',
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      properties: {
                        message: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });
  });

  app.get('/api/gpt-actions/products', requireGptActionsAuth, (_req, res) => {
    const store = readStore();
    res.json({ total: store.products.length, products: store.products });
  });

  app.post('/api/gpt-actions/products', requireGptActionsAuth, (req, res) => {
    try {
      const store = readStore();
      const raw = (req.body ?? {}) as Record<string, unknown>;
      const mappedBody: Record<string, unknown> = {
        ...raw,
        name: raw.name ?? raw.title,
        photoUrl: raw.photoUrl ?? raw.photoSrc ?? raw.imageUrl ?? raw.image,
      };
      const product = normalizeProductInput(mappedBody, 'gpt-actions');
      store.products.unshift(product);
      appendActivity(store, {
        source: 'gpt-actions',
        action: 'Ordem recebida do ChatGPT',
        productName: product.name,
        summary: `${product.priceLabel} · ${product.stockCount} un.`,
      });
      writeStore(store);
      res.status(201).json({
        message: `Produto "${product.name}" cadastrado com sucesso na AUGE Notebooks.`,
        product,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Dados inválidos no payload.',
      });
    }
  });

  app.patch('/api/gpt-actions/products/:id', requireGptActionsAuth, (req, res) => {
    try {
      const store = readStore();
      const id = cleanText(req.params.id, 64);
      const idx = store.products.findIndex((p) => p.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Produto não encontrado.' });
        return;
      }
      const existing = store.products[idx];
      const merged = normalizeProductInput(
        { ...existing, ...(req.body ?? {}), id: existing.id } as Record<
          string,
          unknown
        >,
        'gpt-actions'
      );
      store.products[idx] = merged;
      appendActivity(store, {
        source: 'gpt-actions',
        action: 'Atualizado via Custom GPT Actions',
        productName: merged.name,
        summary: `${merged.priceLabel} · ${merged.stockCount} un.`,
      });
      writeStore(store);
      res.json({ message: 'Produto atualizado com sucesso.', product: merged });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Erro ao atualizar.',
      });
    }
  });

  app.delete('/api/gpt-actions/products/:id', requireGptActionsAuth, (req, res) => {
    const store = readStore();
    const id = cleanText(req.params.id, 64);
    const target = store.products.find((p) => p.id === id);
    if (!target) {
      res.status(404).json({ error: 'Produto não encontrado.' });
      return;
    }
    store.products = store.products.filter((p) => p.id !== id);
    appendActivity(store, {
      source: 'gpt-actions',
      action: 'Removido via Custom GPT Actions',
      productName: target.name,
      summary: `Removido via integração externa ChatGPT.`,
    });
    writeStore(store);
    res.json({ message: `Produto "${target.name}" removido.` });
  });

  // ── Vite Middleware (Dev) or Static Dist (Prod) ──────────────────────────
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AUGE Notebooks server listening on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
