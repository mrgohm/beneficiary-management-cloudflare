// adminTransfer.js - ADMIN CSV import / export for ALL portal tables (Cloudflare D1)
// Columns are read from D1 itself (PRAGMA table_info), so this always matches schema.sql.

const DATASETS = [
  { name: "Role_Master",        label: "Role Master" },
  { name: "Districts",          label: "Districts" },
  { name: "Location_Master",    label: "Location Master" },
  { name: "Users",              label: "Users",              secret: ["PasswordSalt", "PasswordHash"] },
  { name: "Institution_Users",  label: "Institution Users" },
  { name: "Beneficiary_Data",   label: "Beneficiary Data",   sensitive: true },
  { name: "Family_Members",     label: "Family Members" },
  { name: "Document_Uploads",   label: "Document Uploads" },
  { name: "Verification_Log",   label: "Verification Log",   appendOnly: true },
  { name: "Correction_History", label: "Correction History", appendOnly: true },
  { name: "Audit_Log",          label: "Audit Log",          appendOnly: true }
];
const EXPORT_CHUNK = 1000, IMPORT_CHUNK_APPEND = 200, IMPORT_CHUNK_UPSERT = 100;
const q = s => '"' + String(s).replaceAll('"', '""') + '"';
const metaCache = new Map();

// ---- Aadhaar: AES-GCM, same format as the Worker's encryptAadhaar ('enc:v1:' + iv.cipher, base64url) ----
const b64u = bytes => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, ""); };
const unb64u = s => { s = s.replaceAll("-", "+").replaceAll("_", "/"); return Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };
let aesKey = null;
async function getAesKey(env) {
  if (aesKey) return aesKey;
  if (!env.AADHAAR_ENCRYPTION_KEY) throw new Error("AADHAAR_ENCRYPTION_KEY is not configured.");
  const raw = Uint8Array.from(atob(env.AADHAAR_ENCRYPTION_KEY), c => c.charCodeAt(0));
  if (raw.length !== 32) throw new Error("AADHAAR_ENCRYPTION_KEY must decode to exactly 32 bytes.");
  return (aesKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]));
}
async function decryptAadhaar(v, env) {            // stored value -> plain 12 digits
  v = String(v ?? "");
  if (!v.startsWith("enc:v1:")) return v;            // legacy plain value
  try {
    const [iv, ct] = v.slice(7).split(".");
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(iv) }, await getAesKey(env), unb64u(ct));
    return new TextDecoder().decode(plain);
  } catch { return "[DECRYPT FAILED]"; }
}
async function encryptAadhaar(digits, env) {        // plain 12 digits -> stored value
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await getAesKey(env), new TextEncoder().encode(digits));
  return "enc:v1:" + b64u(iv) + "." + b64u(new Uint8Array(ct));
}

async function meta(env, ds) {
  if (metaCache.has(ds.name)) return metaCache.get(ds.name);
  const info = (await env.DB.prepare(`PRAGMA table_info(${q(ds.name)})`).all()).results;
  if (!info.length) throw new Error(`Table ${ds.name} does not exist in D1.`);
  const secret = new Set(ds.secret || []);
  const cols = info.map(c => c.name).filter(c => !secret.has(c));
  let key = info.filter(c => c.pk > 0).sort((a, b) => a.pk - b.pk).map(c => c.name);
  if (!key.length) key = [cols[0]];
  const m = { cols, key };
  metaCache.set(ds.name, m);
  return m;
}

export async function handleAdminTransfer(req, env, user, url, h) {
  const { response, fail, audit, uid } = h;
  const path = url.pathname, method = req.method;
  if (!path.startsWith("/api/admin/transfer/")) return null;
  if (user.Role !== "ADMIN") return fail("Only ADMIN can import or export data.", 403);

  // ---- list of tables ----
  if (path === "/api/admin/transfer/info" && method === "GET") {
    const counts = await env.DB.batch(DATASETS.map(d => env.DB.prepare(`SELECT COUNT(*) AS n FROM ${q(d.name)}`)));
    const datasets = [];
    for (let i = 0; i < DATASETS.length; i++) {
      const d = DATASETS[i], m = await meta(env, d);
      datasets.push({ name: d.name, label: d.label, rows: counts[i].results[0].n, key: m.key,
        headers: m.cols, sensitive: !!d.sensitive, appendOnly: !!d.appendOnly, secrets: d.secret || [] });
    }
    return response({ success: true, datasets, exportChunk: EXPORT_CHUNK,
      importChunkAppend: IMPORT_CHUNK_APPEND, importChunkUpsert: IMPORT_CHUNK_UPSERT });
  }

  const m1 = path.match(/^\/api\/admin\/transfer\/([^/]+)\/(export|import)$/);
  if (!m1) return fail("API route not found.", 404);
  const ds = DATASETS.find(d => d.name === decodeURIComponent(m1[1]));
  if (!ds) return fail("Table is not enabled for import/export.", 403);
  const { cols, key } = await meta(env, ds);

  // ---- export (paged, never loads everything at once) ----
  if (m1[2] === "export" && method === "GET") {
    const offset = Math.max(0, parseInt(url.searchParams.get("offset") || "0", 10) || 0);
    const limit = Math.min(EXPORT_CHUNK, Math.max(1, parseInt(url.searchParams.get("limit") || EXPORT_CHUNK, 10) || EXPORT_CHUNK));
    const total = (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${q(ds.name)}`).first()).n;
    const rs = (await env.DB.prepare(`SELECT ${cols.map(q).join(",")} FROM ${q(ds.name)} ORDER BY rowid LIMIT ? OFFSET ?`).bind(limit, offset).all()).results;
    if (ds.name === "Beneficiary_Data") {
      try { await getAesKey(env); } catch (e) { return fail(e.message, 503); }
      for (const r of rs) if (r.AadhaarNumber) r.AadhaarNumber = await decryptAadhaar(r.AadhaarNumber, env);
    }
    const rows = rs.map(r => cols.map(c => (r[c] == null ? "" : String(r[c]))));
    const next = offset + rows.length;
    if (offset === 0) {
      await env.DB.prepare("INSERT INTO Export_History(ExportId,TableName,Format,ExportedBy,RowCount) VALUES(?,?,?,?,?)")
        .bind(uid("exp_"), ds.name, "csv", user.UserId, total).run();
      await audit(env, user, "EXPORT_TABLE", null, { table: ds.name, rows: total });
    }
    return response({ success: true, headers: cols, rows, total, next, done: next >= total || rows.length === 0 });
  }

  // ---- import (one chunk per call; UI loops over chunks) ----
  if (m1[2] === "import" && method === "POST") {
    let d; try { d = await req.json(); } catch { return fail("Invalid request body."); }
    const headers = (d.headers || []).map(x => String(x).trim()), rows = d.rows || [];
    const mode = d.mode === "UPSERT" ? "UPSERT" : "APPEND", dryRun = d.dryRun !== false, startRow = d.startRow || 2;
    if (mode === "UPSERT" && ds.appendOnly) return fail(`${ds.label} is an audit/history table: only "Add new rows only" is allowed.`);
    if (!Array.isArray(rows) || rows.length > 500) return fail("Too many rows in one chunk.");
    const bad = headers.filter(x => x && !cols.includes(x));
    if (bad.length) return fail("Unknown columns: " + bad.join(", "));
    const missing = key.filter(k => !headers.includes(k));
    if (missing.length) return fail("Missing key columns: " + missing.join(", "));

    const hasAadhaar = ds.name === "Beneficiary_Data" && headers.includes("AadhaarNumber");
    if (hasAadhaar) { try { await getAesKey(env); } catch (e) { return fail(e.message, 503); } }
    const t = { inserted: 0, updated: 0, unchanged: 0, skipped: 0, errorCount: 0 }, errors = [];
    const err = (row, message) => { t.errorCount++; errors.push({ row, message }); };
    const clean = [], seen = new Set();
    rows.forEach((arr, i) => {
      const rn = startRow + i, o = {};
      headers.forEach((hd, j) => { if (hd) o[hd] = String(arr[j] ?? "").trim(); });
      const kv = key.map(k => o[k]);
      if (kv.some(v => !v)) return err(rn, "Missing " + key.filter(k => !o[k]).join(", "));
      if (hasAadhaar && o.AadhaarNumber && !o.AadhaarNumber.startsWith("enc:v1:")) {
        const dg = o.AadhaarNumber.replace(/\D/g, "");
        if (!/^\d{12}$/.test(dg)) return err(rn, "Aadhaar must contain exactly 12 digits");
        o.AadhaarNumber = dg;
      }
      const kid = kv.join("\u0001");
      if (seen.has(kid)) return err(rn, "Duplicate key inside this file section");
      seen.add(kid); clean.push({ rn, o, kv });
    });

    // look up existing rows by key
    const existing = new Map(), sel = cols.map(q).join(",");
    if (key.length === 1) {
      for (let s = 0; s < clean.length; s += 90) {
        const part = clean.slice(s, s + 90);
        const rs = (await env.DB.prepare(`SELECT ${sel} FROM ${q(ds.name)} WHERE ${q(key[0])} IN (${part.map(() => "?").join(",")})`).bind(...part.map(p => p.kv[0])).all()).results;
        rs.forEach(r => existing.set(String(r[key[0]]), r));
      }
    } else {
      for (const p of clean) {
        const r = await env.DB.prepare(`SELECT ${sel} FROM ${q(ds.name)} WHERE ${key.map(k => q(k) + "=?").join(" AND ")}`).bind(...p.kv).first();
        if (r) existing.set(p.kv.join("\u0001"), r);
      }
    }

    const stmts = [], tally = [];
    for (const p of clean) {
      const ex = existing.get(key.length === 1 ? p.kv[0] : p.kv.join("\u0001"));
      if (hasAadhaar && p.o.AadhaarNumber && !p.o.AadhaarNumber.startsWith("enc:v1:")) {
        const same = ex && (await decryptAadhaar(ex.AadhaarNumber, env)) === p.o.AadhaarNumber;
        p.o.AadhaarNumber = same ? String(ex.AadhaarNumber) : (dryRun ? p.o.AadhaarNumber : await encryptAadhaar(p.o.AadhaarNumber, env));
      }
      const keys = cols.filter(c => Object.hasOwn(p.o, c));
      if (!ex) {
        stmts.push(env.DB.prepare(`INSERT INTO ${q(ds.name)}(${keys.map(q).join(",")}) VALUES(${keys.map(() => "?").join(",")})`).bind(...keys.map(k => p.o[k])));
        tally.push("inserted");
      } else if (mode === "APPEND") { t.skipped++; }
      else {
        const changed = keys.filter(k => !key.includes(k) && String(ex[k] ?? "") !== p.o[k]);
        if (!changed.length) { t.unchanged++; continue; }
        stmts.push(env.DB.prepare(`UPDATE ${q(ds.name)} SET ${changed.map(k => q(k) + "=?").join(",")} WHERE ${key.map(k => q(k) + "=?").join(" AND ")}`).bind(...changed.map(k => p.o[k]), ...p.kv));
        tally.push("updated");
      }
    }

    if (dryRun) { tally.forEach(x => t[x]++); }
    else {
      for (let s = 0; s < stmts.length; s += 50) {
        try { await env.DB.batch(stmts.slice(s, s + 50)); tally.slice(s, s + 50).forEach(x => t[x]++); }
        catch (e) { err(startRow, `Rows in this batch were not saved: ${e.message}`); }
      }
      if (t.inserted || t.updated) await audit(env, user, "IMPORT_TABLE", null, { table: ds.name, mode, ...t });
    }
    return response({ success: true, ...t, errors });
  }
  return fail("Method not allowed.", 405);
}
