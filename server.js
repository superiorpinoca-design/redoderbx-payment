'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

// Load .env if present (without overriding existing process.env)
function loadDotEnv() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  } catch {}
}

loadDotEnv();

const PORT = Number(process.env.PORT) || 3000;
const CASAKU_BASE_URL = String(process.env.CASAKU_BASE_URL || 'https://api.casaku.id').replace(/\/+$/, '');
const CASAKU_CREATE_PATH = String(process.env.CASAKU_CREATE_PATH || '/api/generate/v2/qris');
const CASAKU_STATUS_PATH = String(process.env.CASAKU_STATUS_PATH || '/api/generate/check-status');
const CASAKU_LICENSE_KEY = String(process.env.CASAKU_LICENSE_KEY || '').trim();
const CASAKU_QR_ID = String(process.env.CASAKU_QR_ID || '').trim();
const CASAKU_PACKAGE_IDS = String(process.env.CASAKU_PACKAGE_IDS || 'id.dana')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const CASAKU_WEBHOOK_SECRET = String(process.env.CASAKU_WEBHOOK_SECRET || '').trim();
const DISCORD_WEBHOOK_URL = String(process.env.DISCORD_WEBHOOK_URL || '').trim();

async function sendDiscordEmbed({ title, description = '', color = 0x3b82f6, fields = [] }) {
  if (!DISCORD_WEBHOOK_URL) return;
  try {
    await fetch(DISCORD_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        embeds: [{
          title,
          description,
          color,
          fields,
          timestamp: new Date().toISOString(),
          footer: { text: 'YefallMultiRo • Casaku QRIS' }
        }]
      }),
      signal: AbortSignal.timeout(8000)
    });
  } catch {}
}

const DATA_DIR = process.env.VERCEL ? '/tmp/redoderbx-payment' : path.join(__dirname, 'data');
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
const ONLINE_TABS_FILE = path.join(DATA_DIR, 'online-tabs.json');
const ORDER_TTL_MS = 15 * 60 * 1000;
const ONLINE_TTL_MS = 90 * 1000;

function readOnlineTabs() {
  try {
    if (!fs.existsSync(ONLINE_TABS_FILE)) return {};
    const obj = JSON.parse(fs.readFileSync(ONLINE_TABS_FILE, 'utf8'));
    return obj && typeof obj === 'object' ? obj : {};
  } catch {
    return {};
  }
}

function writeOnlineTabs(map) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(ONLINE_TABS_FILE, JSON.stringify(map), 'utf8');
  } catch {}
}

function pruneAndSumTabs(map) {
  const now = Date.now();
  let totalTabs = 0;
  for (const [sid, entry] of Object.entries(map)) {
    if (!entry || now - Number(entry.ts || 0) > ONLINE_TTL_MS) {
      delete map[sid];
    } else {
      totalTabs += Math.max(0, Math.floor(Number(entry.tabs) || 0));
    }
  }
  return totalTabs;
}

const PLANS = {
  hourly: {
    id: 'hourly',
    name: '1 Hari (Daily)',
    price: Number(process.env.PRICE_DAILY || process.env.PRICE_HOURLY) || 1000,
    days: 1,
    hours: 0,
    durationMs: 24 * 60 * 60 * 1000
  },
  daily: {
    id: 'daily',
    name: '1 Hari (Daily)',
    price: Number(process.env.PRICE_DAILY || process.env.PRICE_HOURLY) || 1000,
    days: 1,
    hours: 0,
    durationMs: 24 * 60 * 60 * 1000
  },
  weekly: {
    id: 'weekly',
    name: 'Weekly (7 Hari)',
    price: Number(process.env.PRICE_WEEKLY) || 6000,
    days: 7,
    durationMs: 7 * 24 * 60 * 60 * 1000
  },
  monthly: {
    id: 'monthly',
    name: 'Monthly (30 Hari)',
    price: Number(process.env.PRICE_MONTHLY) || 50000,
    days: 30,
    durationMs: 30 * 24 * 60 * 60 * 1000
  }
};

function getPrivateKeyPem() {
  if (process.env.ED25519_PRIVATE_KEY_B64) {
    return Buffer.from(process.env.ED25519_PRIVATE_KEY_B64.trim(), 'base64').toString('utf8');
  }
  const keyPath = process.env.PRIVATE_KEY_PATH || path.join(__dirname, '..', 'admin-tools', 'private.pem');
  if (fs.existsSync(keyPath)) {
    return fs.readFileSync(keyPath, 'utf8');
  }
  throw new Error('Ed25519 private key tidak ditemukan (set ED25519_PRIVATE_KEY_B64 atau PRIVATE_KEY_PATH)');
}

function signLicenseKey(plan, hwid = 'ANY', label = '') {
  const planInfo = PLANS[String(plan || '').toLowerCase()];
  if (!planInfo) {
    throw new Error('Plan harus salah satu dari: hourly, weekly, monthly');
  }
  const privateKey = getPrivateKeyPem();
  const now = Date.now();
  const payload = {
    id: crypto.randomUUID(),
    plan: planInfo.id,
    hwid: String(hwid || 'ANY').trim().toUpperCase(),
    label: String(label || '').trim(),
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + planInfo.durationMs).toISOString()
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.sign(null, Buffer.from(payloadB64, 'utf8'), privateKey);
  const sigB64 = sig.toString('base64url');
  return {
    key: `RRMC-${payloadB64}.${sigB64}`,
    payload
  };
}

function readOrders() {
  try {
    if (!fs.existsSync(ORDERS_FILE)) return [];
    const arr = JSON.parse(fs.readFileSync(ORDERS_FILE, 'utf8'));
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function writeOrders(orders) {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(ORDERS_FILE, JSON.stringify(orders, null, 2), 'utf8');
}

function getOrderTokenSecret() {
  return CASAKU_WEBHOOK_SECRET || process.env.ED25519_PRIVATE_KEY_B64 || 'rrmc-order-secret';
}

function encodeOrderToken(data) {
  const b64 = Buffer.from(JSON.stringify(data), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getOrderTokenSecret()).update(b64).digest('hex').slice(0, 16);
  return `ORD.${b64}.${sig}`;
}

function decodeOrderToken(token) {
  const raw = String(token || '').trim();
  if (!raw.startsWith('ORD.')) return null;
  const parts = raw.split('.');
  if (parts.length !== 3) return null;
  const [, b64, sig] = parts;
  const expected = crypto.createHmac('sha256', getOrderTokenSecret()).update(b64).digest('hex').slice(0, 16);
  if (sig !== expected) return null;
  try {
    return JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function readBody(req) {
  if (req.body && typeof req.body === 'object') {
    return Promise.resolve(req.body);
  }
  if (typeof req.body === 'string') {
    try { return Promise.resolve(JSON.parse(req.body)); } catch { return Promise.resolve({}); }
  }
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        reject(new Error('Payload terlalu besar'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        resolve({});
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, x-license-key, x-webhook-secret',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
  });
  res.end(JSON.stringify(data));
}

async function createCasakuQris(amount) {
  if (!CASAKU_LICENSE_KEY || !CASAKU_QR_ID) {
    throw new Error('CASAKU_LICENSE_KEY atau CASAKU_QR_ID belum diisi di .env server');
  }
  const url = `${CASAKU_BASE_URL}${CASAKU_CREATE_PATH}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'x-license-key': CASAKU_LICENSE_KEY
    },
    body: JSON.stringify({
      id: CASAKU_QR_ID,
      qr_id: CASAKU_QR_ID,
      amount,
      packageIds: CASAKU_PACKAGE_IDS,
      expiredInMinutes: 15,
      qrType: 'dynamic',
      paymentMethod: 'qris',
      useQris: true,
      useUniqueCode: true
    }),
    signal: AbortSignal.timeout(10000)
  });

  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  if (!res.ok) {
    throw new Error(json?.message || json?.error || `Casaku API HTTP ${res.status}`);
  }
  const d = json?.data || json || {};
  const transactionId = String(d.transactionId || d.transaction_id || d.id || '');
  const totalAmount = Number(d.totalAmount || d.total_amount || d.amount || amount);
  const qrString = String(d.qr_string || d.qrString || d.qris || '');
  const qrImageUrl = String(d.qr_url || d.qrUrl || d.qrImageUrl || d.imageUrl || '');
  if (!qrString && !qrImageUrl) {
    throw new Error('Casaku tidak mengembalikan data QRIS');
  }
  return { transactionId, totalAmount, qrString, qrImageUrl };
}

function isPaidStatus(rawStatus, rawEvent) {
  const s = String(rawStatus || '').trim().toUpperCase();
  const e = String(rawEvent || '').trim().toLowerCase();
  return ['PAID', 'SUCCESS', 'SETTLED', 'COMPLETED', 'BERHASIL', 'LUNAS'].includes(s) ||
    e.includes('success') || e.includes('paid') || e.includes('settled');
}

async function checkCasakuStatus(transactionId) {
  if (!transactionId || !CASAKU_LICENSE_KEY) return { ok: false, paid: false };
  try {
    const res = await fetch(`${CASAKU_BASE_URL}${CASAKU_STATUS_PATH}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'x-license-key': CASAKU_LICENSE_KEY
      },
      body: JSON.stringify({ transactionId }),
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) return { ok: false, paid: false };
    const json = await res.json().catch(() => ({}));
    const d = json?.data || json || {};
    const paid = isPaidStatus(d.status || json?.status, d.event || json?.event);
    return { ok: true, paid, raw: d };
  } catch {
    return { ok: false, paid: false };
  }
}

async function handleRequest(req, res) {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, x-license-key, x-webhook-secret',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
    });
    res.end();
    return;
  }

  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  if (req.method === 'GET' && (pathname === '/' || pathname === '/health')) {
    return sendJson(res, 200, {
      ok: true,
      service: 'YefallMultiRo Payment Server',
      status: 'running',
      plans: PLANS
    });
  }

  if (req.method === 'GET' && pathname === '/api/app-config') {
    const mode = String(process.env.APP_STATUS || 'active').trim().toLowerCase();
    const message = String(process.env.APP_MESSAGE || '').trim();
    let latestVersion = String(process.env.LATEST_VERSION || '').trim();
    let downloadUrl = String(process.env.UPDATE_DOWNLOAD_URL || '').trim();
    let updateNotes = String(process.env.UPDATE_NOTES || '').trim();
    const ghRepo = String(process.env.GITHUB_REPO || '').trim();

    if ((!latestVersion || !downloadUrl) && ghRepo) {
      try {
        const ghRes = await fetch(`https://api.github.com/repos/${ghRepo}/releases/latest`, {
          headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'YefallManager-Updater' },
          signal: AbortSignal.timeout(3000)
        });
        if (ghRes.ok) {
          const rel = await ghRes.json();
          const tag = String(rel.tag_name || '').replace(/^v/i, '').trim();
          const assets = Array.isArray(rel.assets) ? rel.assets : [];
          const exeAsset = assets.find((a) => /setup\.exe$/i.test(a.name)) || assets.find((a) => /\.exe$/i.test(a.name));
          if (!latestVersion && tag) latestVersion = tag;
          if (!downloadUrl && exeAsset?.browser_download_url) downloadUrl = exeAsset.browser_download_url;
          if (!updateNotes && rel.body) updateNotes = String(rel.body).slice(0, 600);
        }
      } catch {}
    }

    return sendJson(res, 200, {
      ok: true,
      mode: ['active', 'stopped', 'license_required'].includes(mode) ? mode : 'active',
      message,
      monthlyPrice: PLANS.monthly.price,
      latestVersion,
      downloadUrl,
      updateNotes
    });
  }

  if (pathname === '/api/online-tabs') {
    const map = readOnlineTabs();
    if (req.method === 'POST') {
      const body = await readBody(req).catch(() => ({}));
      const sid = String(body.sid || '').trim().slice(0, 64);
      const tabs = Math.max(0, Math.min(500, Math.floor(Number(body.tabs) || 0)));
      if (sid) {
        if (tabs > 0) map[sid] = { tabs, ts: Date.now() };
        else delete map[sid];
      }
      const totalTabs = pruneAndSumTabs(map);
      writeOnlineTabs(map);
      return sendJson(res, 200, { ok: true, totalTabs });
    }
    if (req.method === 'GET') {
      const totalTabs = pruneAndSumTabs(map);
      writeOnlineTabs(map);
      return sendJson(res, 200, { ok: true, totalTabs });
    }
  }

  if (req.method === 'POST' && pathname === '/api/orders') {
    try {
      const body = await readBody(req);
      const hwid = String(body.hwid || '').trim().toUpperCase();
      const planKey = String(body.plan || '').trim().toLowerCase();
      const customAmount = Math.floor(Number(body.amount) || 0);
      const planInfo = PLANS[planKey];
      if (!hwid) {
        return sendJson(res, 400, { ok: false, error: 'HWID wajib diisi' });
      }
      if (!planInfo && customAmount < 1000) {
        return sendJson(res, 400, { ok: false, error: 'Plan tidak valid atau nominal minimal Rp 1.000' });
      }

      const targetPrice = customAmount >= 1000 ? customAmount : planInfo.price;
      const targetPlanId = planInfo ? planInfo.id : 'custom';
      const targetDays = planInfo ? planInfo.days : 0;
      const qris = await createCasakuQris(targetPrice);
      const now = Date.now();
      const expiresAtMs = now + ORDER_TTL_MS;
      const orderId = encodeOrderToken({
        t: qris.transactionId,
        h: hwid,
        p: targetPlanId,
        a: qris.totalAmount,
        e: expiresAtMs
      });
      const order = {
        orderId,
        transactionId: qris.transactionId,
        hwid,
        plan: targetPlanId,
        days: targetDays,
        baseAmount: targetPrice,
        totalAmount: qris.totalAmount,
        qrString: qris.qrString,
        qrImageUrl: qris.qrImageUrl,
        status: 'PENDING',
        createdAt: new Date(now).toISOString(),
        expiresAt: new Date(expiresAtMs).toISOString(),
        licenseKey: '',
        paidAt: ''
      };

      const orders = readOrders();
      orders.push(order);
      writeOrders(orders);

      sendDiscordEmbed({
        title: targetPlanId === 'custom' ? '💖 Donasi QRIS Baru' : '🧾 Order QRIS Baru',
        color: 0xf59e0b,
        fields: [
          { name: 'Order ID', value: order.orderId, inline: true },
          { name: 'Paket', value: planInfo ? planInfo.name : 'Donasi Bebas', inline: true },
          { name: 'Total Bayar', value: `Rp ${Number(order.totalAmount).toLocaleString('id-ID')}`, inline: true },
          { name: 'HWID', value: `\`${order.hwid}\``, inline: false }
        ]
      }).catch(() => {});

      return sendJson(res, 200, {
        ok: true,
        orderId: order.orderId,
        transactionId: order.transactionId,
        plan: order.plan,
        days: order.days,
        totalAmount: order.totalAmount,
        qrString: order.qrString,
        qrImageUrl: order.qrImageUrl,
        expiresAt: order.expiresAt
      });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message });
    }
  }

  const orderMatch = pathname.match(/^\/api\/orders\/([^/]+)$/);
  if (req.method === 'GET' && orderMatch) {
    const orderId = decodeURIComponent(orderMatch[1]);
    const orders = readOrders();
    let idx = orders.findIndex((o) => o.orderId === orderId);
    let order = idx !== -1 ? orders[idx] : null;

    if (!order) {
      const decoded = decodeOrderToken(orderId);
      if (!decoded) {
        return sendJson(res, 404, { ok: false, error: 'Order tidak ditemukan' });
      }
      order = {
        orderId,
        transactionId: String(decoded.t || ''),
        hwid: String(decoded.h || ''),
        plan: String(decoded.p || 'weekly'),
        totalAmount: Number(decoded.a || 0),
        status: 'PENDING',
        expiresAt: new Date(Number(decoded.e || 0)).toISOString(),
        licenseKey: '',
        paidAt: ''
      };
      orders.push(order);
      idx = orders.length - 1;
    }

    if (order.status === 'PENDING' && Date.now() >= Date.parse(order.expiresAt)) {
      order.status = 'EXPIRED';
      writeOrders(orders);
    }

    if (order.status === 'PENDING' && order.transactionId) {
      const st = await checkCasakuStatus(order.transactionId);
      if (st.ok && st.paid) {
        const isDonation = order.plan === 'custom' || order.hwid === 'DONATION-YEFALL';
        const issued = isDonation
          ? null
          : signLicenseKey(order.plan, order.hwid, `QRIS ${order.orderId.slice(0, 14)}`);
        order.status = 'PAID';
        order.licenseKey = issued ? issued.key : '';
        order.paidAt = new Date().toISOString();
        writeOrders(orders);
        console.log(`[PAID-POLL] ${order.orderId.slice(0, 16)} (${order.plan}) -> HWID ${order.hwid}`);

        sendDiscordEmbed({
          title: isDonation ? '💖 Donasi QRIS Diterima' : '✅ Pembayaran QRIS Lunas & Lisensi Aktif',
          color: 0x10b981,
          fields: isDonation
            ? [
                { name: 'Order ID', value: order.orderId.slice(0, 18), inline: true },
                { name: 'Total Donasi', value: `Rp ${Number(order.totalAmount).toLocaleString('id-ID')}`, inline: true }
              ]
            : [
                { name: 'Order ID', value: order.orderId.slice(0, 18), inline: true },
                { name: 'Paket', value: order.plan.toUpperCase(), inline: true },
                { name: 'Total Bayar', value: `Rp ${Number(order.totalAmount).toLocaleString('id-ID')}`, inline: true },
                { name: 'HWID', value: `\`${order.hwid}\``, inline: true },
                { name: 'Berlaku Sampai', value: issued.payload.expiresAt || '-', inline: true },
                { name: 'License Key', value: `\`\`\`${issued.key}\`\`\``, inline: false }
              ]
        }).catch(() => {});
      }
    }

    if (order.status === 'PAID') {
      return sendJson(res, 200, {
        ok: true,
        orderId: order.orderId,
        status: 'PAID',
        plan: order.plan,
        totalAmount: order.totalAmount,
        licenseKey: order.licenseKey
      });
    }
    return sendJson(res, 200, {
      ok: true,
      orderId: order.orderId,
      status: order.status,
      plan: order.plan,
      totalAmount: order.totalAmount,
      expiresAt: order.expiresAt
    });
  }

  if (req.method === 'POST' && pathname === '/webhook/casaku') {
    if (CASAKU_WEBHOOK_SECRET) {
      const incoming = String(
        req.headers['x-webhook-secret'] ||
        urlObj.searchParams.get('secret') ||
        ''
      ).trim();
      if (incoming !== CASAKU_WEBHOOK_SECRET) {
        return sendJson(res, 401, { ok: false, error: 'Invalid webhook secret' });
      }
    }

    const body = await readBody(req);
    const payload = body?.data || body || {};
    const status = payload.status || body.status || '';
    const event = body.event || payload.event || '';

    if (!isPaidStatus(status, event)) {
      return sendJson(res, 200, { ok: true, ignored: true, reason: 'Status belum PAID' });
    }

    const txId = String(payload.transactionId || payload.transaction_id || payload.id || '').trim();
    const paidAmount = Number(payload.totalAmount || payload.total_amount || payload.amount || 0);

    const orders = readOrders();
    const now = Date.now();
    let idx = -1;

    if (txId) {
      idx = orders.findIndex((o) => o.transactionId && o.transactionId === txId);
    }
    if (idx === -1 && paidAmount > 0) {
      for (let i = orders.length - 1; i >= 0; i--) {
        const o = orders[i];
        if (o.status === 'PENDING' && Number(o.totalAmount) === paidAmount && now < Date.parse(o.expiresAt)) {
          idx = i;
          break;
        }
      }
    }

    if (idx === -1) {
      return sendJson(res, 404, { ok: false, error: 'Order pending yang cocok tidak ditemukan' });
    }

    const order = orders[idx];
    if (order.status !== 'PAID') {
      const isDonation = order.plan === 'custom' || order.hwid === 'DONATION-YEFALL';
      const issued = isDonation ? null : signLicenseKey(order.plan, order.hwid, `QRIS ${order.orderId}`);
      order.status = 'PAID';
      order.licenseKey = issued ? issued.key : '';
      order.paidAt = new Date().toISOString();
      writeOrders(orders);
      console.log(`[PAID] ${order.orderId} (${order.plan}) -> HWID ${order.hwid} Rp ${order.totalAmount}`);

      sendDiscordEmbed({
        title: isDonation ? '💖 Donasi QRIS Diterima' : '✅ Pembayaran QRIS Lunas & Lisensi Aktif',
        color: 0x10b981,
        fields: isDonation
          ? [
              { name: 'Order ID', value: order.orderId, inline: true },
              { name: 'Total Donasi', value: `Rp ${Number(order.totalAmount).toLocaleString('id-ID')}`, inline: true }
            ]
          : [
              { name: 'Order ID', value: order.orderId, inline: true },
              { name: 'Paket', value: order.plan.toUpperCase(), inline: true },
              { name: 'Total Bayar', value: `Rp ${Number(order.totalAmount).toLocaleString('id-ID')}`, inline: true },
              { name: 'HWID', value: `\`${order.hwid}\``, inline: true },
              { name: 'Berlaku Sampai', value: issued.payload.expiresAt || '-', inline: true },
              { name: 'License Key', value: `\`\`\`${issued.key}\`\`\``, inline: false }
            ]
      }).catch(() => {});
    }

    return sendJson(res, 200, {
      ok: true,
      orderId: order.orderId,
      status: 'PAID'
    });
  }

  return sendJson(res, 404, { ok: false, error: 'Endpoint tidak ditemukan' });
}

if (require.main === module) {
  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { ok: false, error: err.message });
    });
  });
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`YefallMultiRo Payment Server berjalan di port ${PORT}`);
  });
}

const appHandler = async (req, res) => {
  try {
    await handleRequest(req, res);
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: false, error: err.message }));
  }
};
appHandler.signLicenseKey = signLicenseKey;
appHandler.PLANS = PLANS;
appHandler.handleRequest = handleRequest;
appHandler.encodeOrderToken = encodeOrderToken;
appHandler.decodeOrderToken = decodeOrderToken;

module.exports = appHandler;
