// adminUsers.js - Staff users + custom roles (ADMIN only, Cloudflare D1)
// Routes: GET/POST /api/admin/staff-users   GET/POST /api/admin/roles   POST /api/admin/roles/:id/delete
// Login is by email OTP, so the page's Password field is ignored.

const SYSTEM = [
  ["DATA_ENTRY",   "Data entry staff",        { DATA_ENTRY: true,  VERIFICATION: false, UPDATE_USER: false }],
  ["VERIFICATION", "Verification officer",    { DATA_ENTRY: false, VERIFICATION: true,  UPDATE_USER: false }],
  ["UPDATE_USER",  "Correction / update user",{ DATA_ENTRY: false, VERIFICATION: false, UPDATE_USER: true  }],
  ["ADMIN",        "Administrator",           { DATA_ENTRY: true,  VERIFICATION: true,  UPDATE_USER: true  }]
];
const NEED = ["RoleId","RoleName","BaseRole","PermissionsJson","Status","Description","IsSystem"];
const isSys = v => v === 1 || v === true || /^(1|true|yes)$/i.test(String(v ?? ""));
const BASES = ["DATA_ENTRY", "VERIFICATION", "UPDATE_USER", "ADMIN"];
let ready = false;

async function ensureRoles(env) {
  if (ready) return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS Role_Master(
    RoleId TEXT PRIMARY KEY, RoleName TEXT NOT NULL UNIQUE, Description TEXT, BaseRole TEXT, PermissionsJson TEXT,
    Status TEXT DEFAULT 'ACTIVE', IsSystem INTEGER DEFAULT 0,
    CreatedAt TEXT DEFAULT CURRENT_TIMESTAMP, UpdatedAt TEXT DEFAULT CURRENT_TIMESTAMP)`).run();
  const have = (await env.DB.prepare("PRAGMA table_info(Role_Master)").all()).results.map(c => c.name);
  const missing = NEED.filter(c => !have.includes(c));
  if (missing.length) throw new Error("Role_Master table is missing columns: " + missing.join(", "));
  await env.DB.batch(SYSTEM.map(([name, desc, perms]) => env.DB.prepare(
    `INSERT INTO Role_Master(RoleId,RoleName,BaseRole,PermissionsJson,Status,Description,IsSystem,CreatedAt,UpdatedAt)
     SELECT ?,?,?,?,'ACTIVE',?,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS(SELECT 1 FROM Role_Master WHERE RoleName=?)`)
    .bind("role_" + name.toLowerCase(), name, name, JSON.stringify(perms), desc, name)));
  ready = true;
}
const parsePerms = s => { try { return JSON.parse(s || "{}"); } catch { return {}; } };
const toRole = r => ({ RoleId: r.RoleId, RoleName: r.RoleName, BaseRole: r.BaseRole, Permissions: parsePerms(r.PermissionsJson),
  Status: r.Status || "ACTIVE", Description: r.Description || "", IsSystem: isSys(r.IsSystem) });

export async function handleAdminUsers(req, env, user, url, h) {
  const { response, audit, uid } = h, path = url.pathname, method = req.method;
  const isUsers = path === "/api/admin/staff-users", isRoles = path === "/api/admin/roles";
  const del = path.match(/^\/api\/admin\/roles\/([^/]+)\/delete$/);
  if (!isUsers && !isRoles && !del) return null;
  const out = (ok, message, extra = {}) => response({ ok, success: true, message, ...extra });   // page reads res.ok / res.message
  if (user.Role !== "ADMIN") return out(false, "Only ADMIN can manage staff users and roles.");
  try { await ensureRoles(env); } catch (e) { return out(false, e.message); }
  let body = {}; if (method === "POST") { try { body = await req.json(); } catch { return out(false, "Invalid request."); } }
  const t = k => String(body[k] ?? "").trim();

  // ---------- staff users ----------
  if (isUsers && method === "GET") {
    const rows = (await env.DB.prepare("SELECT UserId,Email,DisplayName,Role,Districts,Status FROM Users WHERE Role<>'INSTITUTION_USER' ORDER BY DisplayName LIMIT 2000").all()).results;
    const users = rows.map(u => { let ds = []; try { ds = JSON.parse(u.Districts || "[]"); } catch {}
      return { ...u, Districts: ds.includes("*") ? "ALL" : ds.join(", ") }; });
    return out(true, "", { users });
  }
  if (isUsers && method === "POST") {
    const email = t("Email").toLowerCase(), role = t("Role"), status = t("Status").toUpperCase() === "INACTIVE" ? "INACTIVE" : "ACTIVE";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return out(false, "Enter a valid email address.");
    if (!t("DisplayName")) return out(false, "Name is required.");
    const r = await env.DB.prepare("SELECT RoleName FROM Role_Master WHERE RoleName=? AND Status='ACTIVE'").bind(role).first();
    if (!r) return out(false, "Select an active role.");
    let ds;
    if (role === "ADMIN" || /^all$/i.test(t("Districts"))) ds = ["*"];
    else ds = [...new Set(t("Districts").split(",").map(x => x.trim()).filter(Boolean))];
    if (role !== "ADMIN" && !ds.length) return out(false, "Select at least one district.");
    const ex = await env.DB.prepare("SELECT UserId,Role FROM Users WHERE lower(Email)=?").bind(email).first();
    if (ex?.Role === "INSTITUTION_USER") return out(false, "This email is an institution user. Manage it on the Institution Users screen.");
    if (ex && ex.UserId === user.UserId && (status === "INACTIVE" || role !== "ADMIN")) return out(false, "You cannot deactivate or demote your own admin account.");
    if (ex) await env.DB.prepare("UPDATE Users SET DisplayName=?,Role=?,Districts=?,Status=?,UpdatedAt=CURRENT_TIMESTAMP WHERE UserId=?").bind(t("DisplayName"), role, JSON.stringify(ds), status, ex.UserId).run();
    else await env.DB.prepare("INSERT INTO Users(UserId,Email,DisplayName,Role,Districts,Status) VALUES(?,?,?,?,?,?)").bind(uid("usr_"), email, t("DisplayName"), role, JSON.stringify(ds), status).run();
    if (ex && status === "INACTIVE") await env.DB.prepare("UPDATE Sessions SET Revoked=1 WHERE UserId=?").bind(ex.UserId).run();
    await audit(env, user, ex ? "UPDATE_USER" : "CREATE_USER", null, { email, role, status });
    return out(true, ex ? "User account updated." : "User account created. They sign in with an email OTP.");
  }

  // ---------- roles ----------
  if (isRoles && method === "GET") {
    const rows = (await env.DB.prepare("SELECT * FROM Role_Master ORDER BY IsSystem DESC, RoleName").all()).results;
    return out(true, "", { roles: rows.map(toRole) });
  }
  if (isRoles && method === "POST") {
    const name = t("RoleName").toUpperCase().replace(/\s+/g, "_"), base = t("BaseRole");
    const p = body.Permissions || {}, perms = { DATA_ENTRY: !!p.DATA_ENTRY, VERIFICATION: !!p.VERIFICATION, UPDATE_USER: !!p.UPDATE_USER };
    const status = t("Status").toUpperCase() === "INACTIVE" ? "INACTIVE" : "ACTIVE";
    if (!/^[A-Z0-9_]{3,40}$/.test(name)) return out(false, "Role name: 3-40 letters, digits or underscores.");
    if (!BASES.includes(base) || base === "ADMIN") return out(false, "Choose a valid base role.");
    if (t("RoleId")) {
      const cur = await env.DB.prepare("SELECT * FROM Role_Master WHERE RoleId=?").bind(t("RoleId")).first();
      if (!cur) return out(false, "Role not found.");
      if (isSys(cur.IsSystem)) return out(false, "System roles cannot be changed.");
      await env.DB.prepare("UPDATE Role_Master SET BaseRole=?,PermissionsJson=?,Status=?,Description=?,UpdatedAt=CURRENT_TIMESTAMP WHERE RoleId=?").bind(base, JSON.stringify(perms), status, t("Description"), cur.RoleId).run();
      await audit(env, user, "UPDATE_ROLE", null, { role: cur.RoleName, status });
      return out(true, "Role updated.");
    }
    if (await env.DB.prepare("SELECT 1 FROM Role_Master WHERE RoleName=?").bind(name).first()) return out(false, "A role with this name already exists.");
    await env.DB.prepare("INSERT INTO Role_Master(RoleId,RoleName,BaseRole,PermissionsJson,Status,Description,IsSystem,CreatedAt,UpdatedAt) VALUES(?,?,?,?,?,?,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)").bind(uid("role_"), name, base, JSON.stringify(perms), status, t("Description")).run();
    await audit(env, user, "CREATE_ROLE", null, { role: name });
    return out(true, "Role created.");
  }
  if (del && method === "POST") {
    const cur = await env.DB.prepare("SELECT * FROM Role_Master WHERE RoleId=?").bind(decodeURIComponent(del[1])).first();
    if (!cur) return out(false, "Role not found.");
    if (isSys(cur.IsSystem)) return out(false, "System roles cannot be deleted.");
    const used = await env.DB.prepare("SELECT COUNT(*) n FROM Users WHERE Role=?").bind(cur.RoleName).first();
    if (used.n) return out(false, `${used.n} user(s) still have this role. Reassign them first.`);
    await env.DB.prepare("DELETE FROM Role_Master WHERE RoleId=?").bind(cur.RoleId).run();
    await audit(env, user, "DELETE_ROLE", null, { role: cur.RoleName });
    return out(true, "Role deleted.");
  }
  return null;
}
