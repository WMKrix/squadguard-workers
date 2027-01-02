// Cloudflare Worker (ES module). Bind a KV namespace as GAME_SAVES.
const MAX_BYTES = 500000, TOKEN_TTL = 30 * 86400000;
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
  'Cache-Control': 'no-store',
  'Content-Type': 'application/json; charset=utf-8'
};

const reply = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: CORS });
const sha = async value => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))].map(x => x.toString(16).padStart(2, '0')).join('');
const random = () => [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, '0')).join('');
const validNick = n => typeof n === 'string' && /^[\p{L}\p{N}_-]{2,24}$/u.test(n);
const validPin = p => typeof p === 'string' && /^\d{4,6}$/.test(p);
const validToken = t => typeof t === 'string' && /^[a-f0-9]{64}$/.test(t);

function equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

async function pinHash(pin, salt) {
  const digest = await sha(`${salt}:${pin}`);
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(digest), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 100000 }, k, 256);
  return [...new Uint8Array(bits)].map(x => x.toString(16).padStart(2, '0')).join('');
}

async function authorized(record, body, now, env, key) {
  if (validPin(body.pin)) return equal(record.pinHash, await pinHash(body.pin, record.salt));
  if (validToken(body.token)) {
    const hash = await sha(body.token);
    const session = await env.GAME_SAVES.get('session:' + hash, 'json');
    return !!session && session.key === key && session.expires > now;
  }
  return false;
}

async function readBody(request) {
  const len = Number(request.headers.get('Content-Length') || 0);
  if (len > MAX_BYTES) throw new Error('size');
  if (!request.body) throw new Error('json');
  const reader = request.body.getReader();
  let size = 0;
  const parts = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BYTES) {
        await reader.cancel();
        throw new Error('size');
      }
      parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const p of parts) {
    bytes.set(p, offset);
    offset += p.length;
  }
  const obj = JSON.parse(new TextDecoder().decode(bytes));
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('json');
  return obj;
}

const RESOURCES = [
  'wood', 'stone', 'grass', 'earth', 'rope', 'copper', 'iron', 'silicon', 'steel', 'food',
  'wild', 'domestic', 'bone', 'fur', 'hide', 'fineHide', 'fineBone', 'coin', 'silver', 'gold',
  'sticks', 'coal', 'jade', 'ceramic', 'water', 'grain', 'flour', 'bread', 'roastWild',
  'roastDomestic', 'rawFish', 'friedFish', 'hay', 'milk', 'butter', 'curd', 'softCheese',
  'agedCheese', 'eggs', 'feathers', 'wool', 'honey', 'wax', 'driedFood', 'castIron',
  'gears', 'wire', 'science', 'energy'
];

const BUILDINGS = new Set([
  'workbench', 'home', 'mine', 'warehouse', 'outpostStorage', 'barn', 'fields', 'pasture',
  'kennel', 'apiary', 'snare', 'barracks', 'market', 'hut', 'collector', 'purifier',
  'bridge', 'caveMine', 'fire', 'mill', 'forge', 'fence', 'pier', 'cellar', 'trail',
  'sewing', 'healer', 'beacon', 'road', 'tower', 'jadeShop', 'tavern', 'academy',
  'blastFurnace', 'workshop', 'foundry', 'steamEngine', 'lab', 'batteryBank',
  'hydroPlant', 'windDynamo', 'powerGrid'
]);

const TASKS = new Set([
  'build', 'scout', 'gather', 'huntFauna', 'tameWolf', 'tameWild', 'family', 'mentor',
  'trainEngineer', 'breedLivestock', 'breedDogs', 'dairy', 'apiaryCollect', 'snareCheck',
  'industry', 'cave', 'collect', 'cook', 'mill', 'bake', 'harvest', 'pasture', 'tame',
  'forge', 'seed', 'waterField', 'craft', 'hunt', 'train', 'attack', 'persuade',
  'insulate', 'slaughter', 'petAssign', 'gearRecipe', 'fish', 'feast', 'assist',
  'mine', 'steel', 'fence', 'quest', 'equip'
]);

const integer = (v, min = 0, max = Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(v) && v >= min && v <= max;
const isObj = o => !!o && typeof o === 'object' && !Array.isArray(o);
const goodKey = k => typeof k === 'string' && /^-?\d+,-?\d+$/.test(k);

function validSave(s, now) {
  if (!isObj(s) || s.version !== 1) return false;
  if (!Number.isFinite(s.updatedAt) || s.updatedAt < 0 || s.updatedAt > now + 300000) return false;
  if (!isObj(s.resources) || !RESOURCES.every(k => integer(s.resources[k]))) return false;
  if (!isObj(s.buildings)) return false;

  if (!Array.isArray(s.sites) || !s.sites.some(b => b?.type === 'home') || s.sites.length > 500) return false;
  for (const b of s.sites) {
    if (!isObj(b) || typeof b.id !== 'string' || !BUILDINGS.has(b.type) || !goodKey(b.k) || !integer(b.level, 1, 10)) return false;
  }

  if (!Array.isArray(s.people) || s.people.length < 1 || s.people.length > 150) return false;
  for (const p of s.people) {
    if (!isObj(p) || !integer(p.id, 1) || typeof p.name !== 'string' || p.name.length > 80) return false;
    if (!['builder', 'warrior', 'engineer'].includes(p.role) || !integer(p.level, 1)) return false;
    if (!integer(p.weapon) || !integer(p.armor)) return false;
    if (p.task !== null && p.task !== undefined) {
      if (!isObj(p.task) || !TASKS.has(p.task.type)) return false;
      if (!Number.isFinite(p.task.start) || !Number.isFinite(p.task.end) || p.task.end < p.task.start) return false;
    }
  }

  if (!isObj(s.open) || Object.keys(s.open).length > 15000) return false;
  if (!integer(s.nextId, 1) || !integer(s.wanderers, 0, 20) || !integer(s.captives)) return false;
  if (!integer(s.marketDay) || typeof s.marketBought !== 'boolean') return false;
  if (!Array.isArray(s.tribute)) return false;
  if (!isObj(s.raid) || !Number.isFinite(s.raid.at) || !Number.isFinite(s.raid.start) || !Number.isFinite(s.raid.end) || !integer(s.raid.level, 1, 20)) return false;
  if (!Array.isArray(s.log) || s.log.length > 80 || !s.log.every(l => isObj(l) && Number.isFinite(l.t) && typeof l.msg === 'string' && l.msg.length <= 2000)) return false;

  return true;
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url), path = url.pathname, now = Date.now();
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
      if (path === '/api/time' && request.method === 'GET') return reply({ timestamp: now });
      if (!['/api/auth', '/api/save'].includes(path)) return reply({ error: 'Маршрут не найден' }, 404);
      if (request.method !== 'POST') return reply({ error: 'Метод не поддерживается' }, 405);
      if (!env.GAME_SAVES) return reply({ error: 'Не настроен KV binding GAME_SAVES' }, 503);

      let b;
      try {
        b = await readBody(request);
      } catch (e) {
        return reply({ error: e.message === 'size' ? 'Слишком большой запрос' : 'Некорректный JSON' }, e.message === 'size' ? 413 : 400);
      }

      const nick = typeof b.nick === 'string' ? b.nick.trim().normalize('NFKC') : '';
      if (!validNick(nick) || (!validPin(b.pin) && !validToken(b.token))) {
        return reply({ error: 'Ник: 2–24 буквы, цифры, _ или -; ПИН: 4–6 цифр' }, 400);
      }

      const key = 'player:' + nick.toLowerCase();
      let record = await env.GAME_SAVES.get(key, 'json');

      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const rateKey = 'rate:' + await sha(ip + ':' + nick.toLowerCase());
      let rate = await env.GAME_SAVES.get(rateKey, 'json');
      if (!rate || rate.until <= now) rate = { count: 0, until: now + 900000 };
      if (rate.count >= 12) return reply({ error: 'Слишком много попыток. Повторите через 15 минут.' }, 429);

      async function deny() {
        rate.count++;
        await env.GAME_SAVES.put(rateKey, JSON.stringify(rate), { expirationTtl: Math.max(60, Math.ceil((rate.until - now) / 1000)) });
        return reply({ error: 'Неверный ник, ПИН или истекшая сессия' }, 401);
      }

      if (path === '/api/auth') {
        let created = false, token = b.token;
        if (!record) {
          if (!validPin(b.pin)) return deny();
          const salt = random();
          record = { nick, salt, pinHash: await pinHash(b.pin, salt), save: null, revision: 0 };
          created = true;
        } else if (!await authorized(record, b, now, env, key)) {
          return deny();
        }
        if (created) await env.GAME_SAVES.put(key, JSON.stringify(record));
        if (validPin(b.pin)) {
          token = random();
          await env.GAME_SAVES.put('session:' + await sha(token), JSON.stringify({ key, expires: now + TOKEN_TTL }), { expirationTtl: TOKEN_TTL / 1000 });
        }
        return reply({ nick: record.nick, token, save: record.save, revision: record.revision || 0, timestamp: now, created });
      }

      if (!record || !await authorized(record, b, now, env, key)) return deny();
      if (!validSave(b.save, now)) {
        return reply({ error: 'Некорректное сохранение' }, 400);
      }

      // Безусловная запись сохранения без проверки ревизии
      record.save = b.save;
      record.revision = (record.revision || 0) + 1;
      record.savedAt = now;
      await env.GAME_SAVES.put(key, JSON.stringify(record));

      return reply({ ok: true, revision: record.revision, timestamp: now });
    } catch (e) {
      console.error('SquadGuard API:', e?.message);
      return reply({ error: 'Внутренняя ошибка сервера' }, 500);
    }
  }
};
