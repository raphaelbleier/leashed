// Out-of-band callback receiver (HTTP/S only). It never fetches anything itself. See docs/oob.md.
import { DurableObject } from "cloudflare:workers";

const MAX_BODY = 4096;
const MAX_URL = 2048;
const MAX_HEADERS = 64;
const MAX_HEADER_VALUE = 1024;
const MAX_TTL = 6 * 86400; // below the retention, so hits outlive their token by a day or more
const MAX_RETENTION = 7 * 86400;
const MAX_TOKENS = 500;
const MAX_HITS = 200;
const MAX_HITS_PER_MINUTE = 60;
const MAX_HOPS = 12;
const REDACT = new Set(["authorization", "cookie", "proxy-authorization"]);
const NAME = /^[A-Za-z0-9._-]{1,64}$/;
const HOST = /^([a-z0-9.-]+|\[[0-9a-f:.]+\])$/;

const reply = (body, status, headers = {}) =>
  new Response(body, { status, headers: { "content-type": "text/plain", "cache-control": "no-store", ...headers } });
// Every refusal is this one answer, so a dead token cannot be told from a path that never existed.
const notFound = () => reply("Not found\n", 404);
const json = (data, status = 200) => reply(JSON.stringify(data), status, { "content-type": "application/json" });
const randomHex = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.retention = Math.min(Number(env.RETENTION_SECONDS) || MAX_RETENTION, MAX_RETENTION) * 1000;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, engagement TEXT, finding TEXT,
      marker TEXT, created INTEGER, expires INTEGER, revoked INTEGER DEFAULT 0, redirect TEXT)`);
    this.sql.exec("CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, ts INTEGER, data TEXT)");
    this.sql.exec("CREATE INDEX IF NOT EXISTS hits_token ON hits (token, ts)");
  }

  purge() {
    const cut = Date.now() - this.retention;
    this.sql.exec("DELETE FROM hits WHERE token IN (SELECT token FROM tokens WHERE created <= ?)", cut);
    return this.sql.exec("DELETE FROM tokens WHERE created <= ? RETURNING token", cut).toArray().length;
  }

  async schedule() {
    const { oldest } = this.sql.exec("SELECT MIN(created) AS oldest FROM tokens").one();
    if (oldest !== null) await this.ctx.storage.setAlarm(oldest + this.retention);
  }

  async alarm() {
    console.log(`oob: purged ${this.purge()}`);
    await this.schedule();
  }

  async create(engagement, finding, ttl, redirect) {
    this.purge();
    const now = Date.now();
    const { n } = this.sql.exec("SELECT COUNT(*) AS n FROM tokens WHERE revoked = 0 AND expires > ?", now).one();
    if (n >= MAX_TOKENS) return null;
    const row = { token: randomHex(), marker: randomHex(), engagement, finding, expires: now + ttl * 1000 };
    this.sql.exec(
      "INSERT INTO tokens (token, engagement, finding, marker, created, expires, redirect) VALUES (?, ?, ?, ?, ?, ?, ?)",
      row.token, engagement, finding, row.marker, now, row.expires, redirect && JSON.stringify(redirect));
    await this.schedule();
    return row;
  }

  // null = dead token. A live token over its limits still answers, the hit is just not stored.
  hit(token, data) {
    this.purge();
    const now = Date.now();
    const [row] = this.sql.exec(
      "SELECT marker, redirect FROM tokens WHERE token = ? AND revoked = 0 AND expires > ?", token, now).toArray();
    if (!row) return null;
    const { total, recent } = this.sql.exec(
      "SELECT COUNT(*) AS total, COUNT(CASE WHEN ts > ? THEN 1 END) AS recent FROM hits WHERE token = ?",
      now - 60000, token).one();
    if (total < MAX_HITS && recent < MAX_HITS_PER_MINUTE) {
      this.sql.exec("INSERT INTO hits (token, ts, data) VALUES (?, ?, ?)", token, now, JSON.stringify(data));
    }
    return { marker: row.marker, redirect: row.redirect && JSON.parse(row.redirect) };
  }

  hits(token) {
    this.purge();
    return this.sql.exec("SELECT ts, data FROM hits WHERE token = ? ORDER BY id", token).toArray()
      .map((r) => ({ time: new Date(r.ts).toISOString(), ...JSON.parse(r.data) }));
  }

  list(engagement) {
    this.purge();
    return this.sql.exec(
      `SELECT token, engagement, finding, expires, revoked, (SELECT COUNT(*) FROM hits h WHERE h.token = t.token) AS hits
       FROM tokens t WHERE ? IS NULL OR engagement = ? ORDER BY created`, engagement, engagement).toArray()
      .map((r) => ({ ...r, expires: new Date(r.expires).toISOString(), revoked: !!r.revoked }));
  }

  revoke(token) {
    return this.sql.exec("UPDATE tokens SET revoked = 1 WHERE token = ? RETURNING token", token).toArray().length > 0;
  }
}

async function readCapped(request) {
  const chunks = [];
  let size = 0;
  if (request.body) {
    const reader = request.body.getReader();
    while (size <= MAX_BODY) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
    if (size > MAX_BODY) await reader.cancel();
  }
  const bytes = await new Blob(chunks).arrayBuffer();
  return { body: new TextDecoder().decode(bytes.slice(0, MAX_BODY)), truncated: size > MAX_BODY };
}

async function authorized(request, secret) {
  if (!secret || secret.length < 32) return false;
  const digest = (s) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  const [given, wanted] = await Promise.all(
    [digest(request.headers.get("authorization") || ""), digest(`Bearer ${secret}`)]);
  return crypto.subtle.timingSafeEqual(given, wanted);
}

// Returns the redirect to store, null for none, or throws on anything not exactly allowed.
function parseRedirect(input) {
  if (input === undefined || input === null) return null;
  const { statuses, target = null, hosts = [] } = input;
  if (!Array.isArray(statuses) || statuses.length < 1 || statuses.length > MAX_HOPS
      || !statuses.every((s) => Number.isInteger(s) && s >= 300 && s <= 399)) throw new Error("statuses");
  if (!Array.isArray(hosts) || hosts.length > MAX_HOPS
      || !hosts.every((h) => typeof h === "string" && HOST.test(h))) throw new Error("hosts");
  if (target === null) return { statuses, target };
  const url = new URL(target);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password
      || url.href.length > MAX_URL || !hosts.includes(url.hostname)) throw new Error("target");
  return { statuses, target: url.href };
}

async function admin(request, url, store) {
  const [, , kind, token, sub] = url.pathname.split("/");
  if (kind !== "tokens") return notFound();
  if (!token && request.method === "GET") return json(await store.list(url.searchParams.get("engagement")));
  if (!token && request.method === "POST") {
    let input, redirect;
    try {
      const { body, truncated } = await readCapped(request);
      if (truncated) throw new Error("size");
      input = JSON.parse(body);
      redirect = parseRedirect(input.redirect);
    } catch {
      return json({ error: "bad request" }, 400);
    }
    const { engagement, finding, ttl = 86400 } = input;
    if (![engagement, finding].every((v) => typeof v === "string" && NAME.test(v))
        || !Number.isInteger(ttl) || ttl < 1 || ttl > MAX_TTL) return json({ error: "bad request" }, 400);
    const row = await store.create(engagement, finding, ttl, redirect);
    if (!row) return json({ error: "too many live tokens" }, 429);
    return json({ ...row, expires: new Date(row.expires).toISOString(), url: `${url.origin}/${row.token}` }, 201);
  }
  if (token && sub === "hits" && request.method === "GET") return json(await store.hits(token));
  if (token && !sub && request.method === "DELETE") {
    return (await store.revoke(token)) ? json({ revoked: token }) : notFound();
  }
  return notFound();
}

async function callback(request, url, token, rest, ip, store) {
  const headers = [];
  for (const [name, value] of request.headers) {
    if (headers.length === MAX_HEADERS) break;
    headers.push([name.slice(0, 256), REDACT.has(name) ? "[REDACTED]" : value.slice(0, MAX_HEADER_VALUE)]);
  }
  const found = await store.hit(token, {
    method: request.method.slice(0, 32),
    path: (url.pathname + url.search).slice(0, MAX_URL),
    headers,
    ...(await readCapped(request)),
    ip,
  });
  if (!found) return notFound();
  const { marker, redirect } = found;
  if (redirect && rest !== "/_final") {
    // Hop number from the path; it only picks among the stored statuses, never the destination.
    const hop = Number(/^\/_r\/(\d{1,2})$/.exec(rest)?.[1] ?? 0);
    if (hop < redirect.statuses.length) {
      const last = hop + 1 === redirect.statuses.length;
      const next = last ? redirect.target || `${url.origin}/${token}/_final` : `${url.origin}/${token}/_r/${hop + 1}`;
      return reply(null, redirect.statuses[hop], { location: next });
    }
  }
  return reply(`${marker}\n`, 200);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const ip = request.headers.get("cf-connecting-ip") || "";
      if (!(await env.LIMITER.limit({ key: ip })).success) return notFound();
      const store = () => env.STORE.getByName("store");
      if (url.pathname.startsWith("/api/")) {
        return (await authorized(request, env.OOB_SECRET)) ? await admin(request, url, store()) : notFound();
      }
      const match = /^\/([0-9a-f]{32})(\/.*)?$/.exec(url.pathname);
      return match ? await callback(request, url, match[1], match[2] || "", ip, store()) : notFound();
    } catch (err) {
      console.error(`oob: ${err.message}`);
      return notFound();
    }
  },
};
