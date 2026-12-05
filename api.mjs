import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const store = () => getStore("hotel");
const json = (d, s = 200) =>
  new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const clean = (s, n) => String(s ?? "").trim().replace(/\s+/g, " ").slice(0, n);
const norm = (s) => clean(s, 200).toLowerCase();
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString("hex");
const same = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fail = (status, msg, errors) => Object.assign(new Error(msg), { status, errors });

async function read(key, fallback) {
  return (await store().get(key, { type: "json" })) ?? fallback;
}

// Read-modify-write with optimistic concurrency so two admins never overwrite each other.
async function mutate(key, fallback, fn) {
  const s = store();
  for (let i = 0; i < 6; i++) {
    const cur = await s.getWithMetadata(key, { type: "json" });
    const next = fn(structuredClone(cur ? cur.data : fallback));
    const res = await s.setJSON(key, next, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
    if (res.modified) return next;
  }
  throw fail(503, "Busy, please try again.");
}

async function getAuth() {
  let a = await read("auth", null);
  if (!a) {
    const salt = crypto.randomBytes(16).toString("hex");
    a = { user: "admin", salt, hash: hashPw("admin123", salt), secret: crypto.randomBytes(32).toString("hex"), isDefault: true };
    const r = await store().setJSON("auth", a, { onlyIfNew: true });
    if (!r.modified) a = await read("auth", a);
  }
  return a;
}

const sign = (a) => {
  const p = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 3600 * 1000 })).toString("base64url");
  return p + "." + crypto.createHmac("sha256", a.secret).update(p).digest("base64url");
};

async function requireAdmin(req) {
  const [p, sig] = (req.headers.get("authorization") || "").replace(/^Bearer /, "").split(".");
  if (p && sig) {
    const a = await getAuth();
    if (same(sig, crypto.createHmac("sha256", a.secret).update(p).digest("base64url"))) {
      try {
        if (JSON.parse(Buffer.from(p, "base64url").toString()).exp > Date.now()) return a;
      } catch {}
    }
  }
  throw fail(401, "Please log in again.");
}

export default async (req) => {
  const u = new URL(req.url);
  const path = (u.searchParams.get("a") || u.pathname.replace(/^\/(\.netlify\/functions\/api|api)\/?/, "")).replace(/^\/+/, "");
  const m = req.method;
  try {
    if (path === "data" && m === "GET") {
      return json({ guests: await read("guests", []), contacts: await read("contacts", []) });
    }
    const body = m === "POST" || m === "PUT" ? await req.json().catch(() => ({})) : {};

    if (path === "login" && m === "POST") {
      const a = await getAuth();
      const ok = same(clean(body.username, 80), a.user) && same(hashPw(String(body.password ?? ""), a.salt), a.hash);
      if (!ok) { await sleep(800); throw fail(401, "Wrong username or password."); }
      return json({ token: sign(a), isDefault: !!a.isDefault });
    }

    const auth = await requireAdmin(req);

    if (path === "guests" && m === "POST") {
      const main = clean(body.main, 80), room = clean(body.room, 20);
      const comps = (Array.isArray(body.companions) ? body.companions : []).map((c) => clean(c, 80)).filter(Boolean).slice(0, 20);
      if (!main || !room) throw fail(400, "Main guest name and room are required.");
      const id = body.id ? String(body.id).slice(0, 60) : crypto.randomUUID();
      const guests = await mutate("guests", [], (g) => {
        const others = g.filter((x) => x.id !== id), errs = [], used = new Map();
        others.forEach((x) => [x.main, ...(x.companions || [])].forEach((n) => used.set(norm(n), x.room)));
        if (others.some((x) => norm(x.room) === norm(room))) errs.push(`Room ${room} is already allotted.`);
        const seen = new Set();
        [main, ...comps].forEach((n) => {
          const k = norm(n);
          if (used.has(k)) errs.push(`"${n}" is already listed in room ${used.get(k)}.`);
          else if (seen.has(k)) errs.push(`"${n}" is repeated in this entry.`);
          seen.add(k);
        });
        if (errs.length) throw fail(409, errs.join(" "), errs);
        const rec = { id, main, companions: comps, room, ts: Date.now() };
        const i = g.findIndex((x) => x.id === id);
        if (i >= 0) g[i] = rec; else g.push(rec);
        return g;
      });
      return json({ guests });
    }

    if (path === "guests" && m === "DELETE") {
      const id = new URL(req.url).searchParams.get("id");
      return json({ guests: await mutate("guests", [], (g) => g.filter((x) => x.id !== id)) });
    }

    if (path === "contacts" && m === "PUT") {
      const list = (Array.isArray(body.list) ? body.list : []).slice(0, 20).map((c) => ({
        name: clean(c?.name, 80), role: clean(c?.role, 60), phone: clean(c?.phone, 20),
      }));
      if (list.some((c) => !c.name || !/^[\d+\-\s()]{5,20}$/.test(c.phone))) throw fail(400, "Each contact needs a name and a valid phone number.");
      await store().setJSON("contacts", list);
      return json({ contacts: list });
    }

    if (path === "password" && m === "POST") {
      if (!same(hashPw(String(body.current ?? ""), auth.salt), auth.hash)) throw fail(401, "Current password is wrong.");
      const user = clean(body.user ?? body.username, 40), pw = String(body.newPassword ?? "");
      if (!user || pw.length < 6) throw fail(400, "Username required and password must be at least 6 characters.");
      const salt = crypto.randomBytes(16).toString("hex");
      const a = { user, salt, hash: hashPw(pw, salt), secret: crypto.randomBytes(32).toString("hex"), isDefault: false };
      await store().setJSON("auth", a);
      return json({ token: sign(a) });
    }

    throw fail(404, "Not found.");
  } catch (e) {
    return json({ error: e.message || "Server error", errors: e.errors }, e.status || 500);
  }
};

export const config = { path: "/api/*" };
