// ============================================================
// 站点主控 · 独立管理端 API
// 只管理已售出 / 已部署的站点台账（买家、到期日期、备注），不做接码业务
// 部署：Cloudflare Pages（Functions）+ D1，绑定变量名必须为 DB
// ============================================================

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 登录有效期 30 天
// 默认登录密码：qq123654（SHA-256），登录后可在「设置」里修改
const DEFAULT_PASSWORD_HASH = '7d57a21ae4f96a41869242764c63c2b5a307b44955cf486e4b7b7e2ec2255396';
const LOGIN_MAX_FAILS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LOCK_MS = 10 * 60 * 1000;
const MAX_SITES = 500;

let schemaReady = false;

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    }
  });
}

async function sha256Hex(value) {
  const data = new TextEncoder().encode(String(value == null ? '' : value));
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqual(a, b) {
  const x = String(a || ''), y = String(b || '');
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function cleanStr(v, max) {
  return String(v == null ? '' : v).trim().slice(0, max);
}

function isValidDateStr(v) {
  return /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(new Date(v + 'T00:00:00Z').getTime());
}

function dateStrToUtcMs(v) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v || '');
  if (!m) return NaN;
  return Date.UTC(+m[1], +m[2] - 1, +m[3]);
}

function todayCstStr() {
  return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
}

function addDaysToDateStr(v, days) {
  const ms = dateStrToUtcMs(v);
  if (!Number.isFinite(ms)) return '';
  return new Date(ms + days * 86400000).toISOString().slice(0, 10);
}

function normalizeSiteUrl(raw) {
  let s = String(raw == null ? '' : raw).trim().slice(0, 300);
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return u.toString();
  } catch (e) {
    return '';
  }
}

function rowToSite(r) {
  return {
    id: r.id,
    name: r.name || '',
    buyer: r.buyer || '',
    siteType: r.site_type || '',
    url: r.url || '',
    startDate: r.start_date || '',
    expireDate: r.expire_date || '',
    note: r.note || '',
    createdAt: r.created_at || 0,
    updatedAt: r.updated_at || 0
  };
}

async function ensureSchema(DB) {
  if (schemaReady) return;
  await DB.batch([
    DB.prepare(`CREATE TABLE IF NOT EXISTS hub_sites (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      buyer TEXT DEFAULT '',
      site_type TEXT DEFAULT '',
      url TEXT DEFAULT '',
      start_date TEXT DEFAULT '',
      expire_date TEXT DEFAULT '',
      note TEXT DEFAULT '',
      created_at INTEGER,
      updated_at INTEGER
    )`),
    DB.prepare(`CREATE TABLE IF NOT EXISTS hub_kv (
      key TEXT PRIMARY KEY,
      value TEXT
    )`)
  ]);
  schemaReady = true;
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  if (request.method === 'OPTIONS') {
    // 同源使用，不开放跨域
    return new Response(null, {
      status: 204,
      headers: {
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
      }
    });
  }

  try {
    const DB = env.DB;
    if (!DB) throw new Error('后端未绑定 D1 数据库（变量名应为 DB）');
    await ensureSchema(DB);

    const action = url.searchParams.get('action') || '';

    async function kvGet(key) {
      const row = await DB.prepare('SELECT value FROM hub_kv WHERE key = ?').bind(key).first();
      if (!row) return null;
      try { return JSON.parse(row.value); } catch (e) { return null; }
    }
    async function kvPut(key, obj) {
      await DB.prepare(
        'INSERT INTO hub_kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
      ).bind(key, JSON.stringify(obj)).run();
    }
    async function kvDel(key) {
      await DB.prepare('DELETE FROM hub_kv WHERE key = ?').bind(key).run();
    }

    async function readJsonBody() {
      try {
        const ct = String(request.headers.get('content-type') || '');
        if (ct.includes('application/json')) return await request.json() || {};
        const text = await request.text();
        return text ? JSON.parse(text) : {};
      } catch (e) {
        return {};
      }
    }

    // ===== 登录防爆破：同一 IP 15 分钟内错 5 次锁 10 分钟 =====
    function clientIp() {
      try {
        const h = request.headers;
        const raw = (h && (h.get('cf-connecting-ip') || h.get('x-forwarded-for'))) || 'unknown';
        return String(raw).split(',')[0].trim().slice(0, 64) || 'unknown';
      } catch (e) { return 'unknown'; }
    }
    const guardKey = () => '__guard__:' + clientIp();
    async function readGuard() {
      const g = await kvGet(guardKey()) || {};
      return { fails: Number(g.fails) || 0, firstAt: Number(g.firstAt) || 0, lockUntil: Number(g.lockUntil) || 0 };
    }
    async function noteFailure() {
      const g = await readGuard();
      const now = Date.now();
      const inWindow = g.firstAt && (now - g.firstAt) <= LOGIN_WINDOW_MS;
      const fails = (inWindow ? g.fails : 0) + 1;
      const firstAt = inWindow ? g.firstAt : now;
      const lockUntil = fails >= LOGIN_MAX_FAILS ? now + LOGIN_LOCK_MS : 0;
      try { await kvPut(guardKey(), { fails, firstAt, lockUntil }); } catch (e) {}
    }

    async function currentPasswordHash() {
      const cfg = await kvGet('__hub_password__');
      return String((cfg && cfg.hash) || DEFAULT_PASSWORD_HASH);
    }

    function getBearerToken() {
      const auth = String(request.headers.get('authorization') || '');
      const m = /^Bearer\s+(.+)$/i.exec(auth);
      return m ? m[1].trim() : '';
    }
    async function getAuthToken() {
      const token = getBearerToken();
      if (!token) return '';
      const sess = await kvGet('sess:' + token);
      if (!sess || !sess.expiresAt || sess.expiresAt < Date.now()) return '';
      return token;
    }

    async function getSiteById(id) {
      const row = await DB.prepare('SELECT * FROM hub_sites WHERE id = ?').bind(id).first();
      return row ? rowToSite(row) : null;
    }

    // ================= 动作分发 =================
    switch (action) {
      case 'login': {
        const g = await readGuard();
        const now = Date.now();
        if (g.lockUntil && g.lockUntil > now) {
          const mins = Math.ceil((g.lockUntil - now) / 60000);
          return jsonResponse({ success: false, error: `尝试次数过多，请 ${mins} 分钟后再试` }, 429);
        }
        const body = await readJsonBody();
        const password = cleanStr(body.password, 200);
        if (!password) return jsonResponse({ success: false, error: '请输入登录密码' }, 400);
        const hash = await sha256Hex(password);
        const ok = constantTimeEqual(hash, await currentPasswordHash());
        if (!ok) {
          await noteFailure();
          return jsonResponse({ success: false, error: '登录密码不正确' }, 403);
        }
        await kvDel(guardKey());
        const bytes = new Uint8Array(24);
        crypto.getRandomValues(bytes);
        const token = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
        const expiresAt = now + SESSION_TTL_MS;
        await kvPut('sess:' + token, { expiresAt, createdAt: now });
        return jsonResponse({ success: true, token, expiresAt });
      }

      case 'logout': {
        const token = getBearerToken();
        if (token) { try { await kvDel('sess:' + token); } catch (e) {} }
        return jsonResponse({ success: true });
      }

      case 'me': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        return jsonResponse({ success: true });
      }

      case 'changePassword': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        const body = await readJsonBody();
        const currentPassword = cleanStr(body.currentPassword, 200);
        const newPassword = cleanStr(body.newPassword, 200);
        if (newPassword.length < 6) return jsonResponse({ success: false, error: '新密码至少 6 位' }, 400);
        const oldHash = await sha256Hex(currentPassword);
        if (!constantTimeEqual(oldHash, await currentPasswordHash())) {
          return jsonResponse({ success: false, error: '当前密码不正确' }, 403);
        }
        await kvPut('__hub_password__', { hash: await sha256Hex(newPassword), updatedAt: Date.now() });
        // 改密后让所有旧登录态失效，并给当前设备换发新令牌（其他设备需用新密码重登）
        await DB.prepare("DELETE FROM hub_kv WHERE key LIKE 'sess:%'").run();
        const newBytes = new Uint8Array(24);
        crypto.getRandomValues(newBytes);
        const newToken = Array.from(newBytes).map(b => b.toString(16).padStart(2, '0')).join('');
        const edAt = Date.now() + SESSION_TTL_MS;
        await kvPut('sess:' + newToken, { expiresAt: edAt, createdAt: Date.now() });
        return jsonResponse({ success: true, token: newToken, expiresAt: edAt });
      }

      case 'listSites': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        const { results } = await DB.prepare('SELECT * FROM hub_sites ORDER BY created_at DESC').all();
        const sites = (results || []).map(rowToSite);
        // 附带上一次「检测在线」的缓存结果（只返回仍存在的站点）
        const online = await kvGet('online:map');
        const saved = (online && online.results) || {};
        const onlineResults = {};
        for (const s of sites) { if (saved[s.id]) onlineResults[s.id] = saved[s.id]; }
        return jsonResponse({
          success: true,
          sites,
          onlineResults,
          onlineCheckedAt: Number(online && online.checkedAt) || 0
        });
      }

      case 'saveSite': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        const body = await readJsonBody();
        const name = cleanStr(body.name, 60);
        if (!name) return jsonResponse({ success: false, error: '请填写站点名称' }, 400);
        const buyer = cleanStr(body.buyer, 60);
        const siteType = cleanStr(body.siteType, 30) || '其他';
        const rawUrl = cleanStr(body.url, 300);
        const siteUrl = normalizeSiteUrl(rawUrl);
        if (rawUrl && !siteUrl) return jsonResponse({ success: false, error: '访问地址格式不正确，应以 http:// 或 https:// 开头' }, 400);
        const startDate = isValidDateStr(cleanStr(body.startDate, 10)) ? cleanStr(body.startDate, 10) : '';
        const expireDate = cleanStr(body.expireDate, 10);
        if (!isValidDateStr(expireDate)) return jsonResponse({ success: false, error: '请选择有效的到期日期' }, 400);
        const note = cleanStr(body.note, 300);
        const now = Date.now();
        const idInput = cleanStr(body.id, 40);
        if (idInput) {
          if (!/^[A-Za-z0-9_-]{6,40}$/.test(idInput)) return jsonResponse({ success: false, error: '站点ID不合法' }, 400);
          const existing = await getSiteById(idInput);
          if (!existing) return jsonResponse({ success: false, error: '站点不存在或已被删除' }, 404);
          await DB.prepare(
            `UPDATE hub_sites SET name = ?, buyer = ?, site_type = ?, url = ?, start_date = ?, expire_date = ?, note = ?, updated_at = ? WHERE id = ?`
          ).bind(name, buyer, siteType, siteUrl, startDate, expireDate, note, now, idInput).run();
          return jsonResponse({ success: true, site: await getSiteById(idInput) });
        }
        const countRow = await DB.prepare('SELECT COUNT(*) AS c FROM hub_sites').first();
        if (countRow && Number(countRow.c) >= MAX_SITES) {
          return jsonResponse({ success: false, error: `站点数量已达上限（${MAX_SITES} 个）` }, 400);
        }
        const rand = new Uint8Array(4);
        crypto.getRandomValues(rand);
        const id = 's' + now.toString(36) + Array.from(rand).map(b => b.toString(36).padStart(2, '0')).join('').slice(0, 6);
        await DB.prepare(
          `INSERT INTO hub_sites (id, name, buyer, site_type, url, start_date, expire_date, note, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(id, name, buyer, siteType, siteUrl, startDate, expireDate, note, now, now).run();
        return jsonResponse({ success: true, site: await getSiteById(id) });
      }

      case 'deleteSite': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        const body = await readJsonBody();
        const id = cleanStr(body.id, 40);
        if (!id) return jsonResponse({ success: false, error: '缺少站点ID' }, 400);
        await DB.prepare('DELETE FROM hub_sites WHERE id = ?').bind(id).run();
        return jsonResponse({ success: true });
      }

      case 'renewSite': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        const body = await readJsonBody();
        const id = cleanStr(body.id, 40);
        let days = parseInt(body.days, 10);
        if (!Number.isFinite(days) || days < 1 || days > 3650) return jsonResponse({ success: false, error: '续期天数需在 1-3650 之间' }, 400);
        const site = await getSiteById(id);
        if (!site) return jsonResponse({ success: false, error: '站点不存在或已被删除' }, 404);
        const today = todayCstStr();
        const base = (site.expireDate && site.expireDate > today) ? site.expireDate : today;
        const nextExpire = addDaysToDateStr(base, days);
        await DB.prepare('UPDATE hub_sites SET expire_date = ?, updated_at = ? WHERE id = ?').bind(nextExpire, Date.now(), id).run();
        return jsonResponse({ success: true, site: await getSiteById(id), addedDays: days });
      }

      case 'checkSites': {
        const token = await getAuthToken();
        if (!token) return jsonResponse({ success: false, error: '登录已失效，请重新登录' }, 401);
        const { results } = await DB.prepare("SELECT id, url FROM hub_sites WHERE url IS NOT NULL AND url != ''").all();
        const targets = (results || []).filter(s => /^https?:\/\//i.test(String(s.url || '')));
        const out = {};
        let idx = 0;
        async function worker() {
          while (idx < targets.length) {
            const t = targets[idx++];
            const t0 = Date.now();
            const ctrl = new AbortController();
            const tid = setTimeout(() => ctrl.abort(), 6000);
            try {
              const resp = await fetch(t.url, { method: 'GET', signal: ctrl.signal, redirect: 'follow' });
              clearTimeout(tid);
              try { if (resp.body && resp.body.cancel) await resp.body.cancel(); } catch (e) {}
              out[t.id] = { online: resp.status < 500, status: resp.status, ms: Date.now() - t0 };
            } catch (e) {
              clearTimeout(tid);
              out[t.id] = { online: false, status: 0, ms: Date.now() - t0, error: String((e && e.message) || e).slice(0, 120) };
            }
          }
        }
        await Promise.all([worker(), worker(), worker(), worker()]);
        // 保存本次检测结果，刷新页面/换设备后仍能看到上次检测状态
        const checkedAt = Date.now();
        const savedResults = {};
        for (const id of Object.keys(out)) savedResults[id] = Object.assign({ at: checkedAt }, out[id]);
        try { await kvPut('online:map', { checkedAt, results: savedResults }); } catch (e) {}
        return jsonResponse({ success: true, results: out, checkedAt });
      }

      default:
        return jsonResponse({ error: '未知操作' }, 400);
    }
  } catch (e) {
    return jsonResponse({ error: '服务异常：' + String((e && e.message) || e) }, 500);
  }
}
