// institutionUsers.js - Institution User list / create / update / deactivate (ADMIN only, Cloudflare D1)
// Login stays by email OTP, so each institution user also gets a row in Users (Role = INSTITUTION_USER).

const NEED = ["UserId","Email","DisplayName","Status","AssignmentLevel","District","Geography","HUD","Block","PHC","HSC","Sector"];
const q = s => '"' + String(s).replaceAll('"', '""') + '"';
let ready = false;

async function ensureTable(env) {
  if (ready) return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS Institution_Users(
    UserId TEXT PRIMARY KEY, Email TEXT NOT NULL UNIQUE, DisplayName TEXT, Status TEXT DEFAULT 'ACTIVE',
    AssignmentLevel TEXT, District TEXT, Geography TEXT, HUD TEXT, Block TEXT, PHC TEXT, HSC TEXT, Sector TEXT,
    CreatedAt TEXT DEFAULT CURRENT_TIMESTAMP, UpdatedAt TEXT DEFAULT CURRENT_TIMESTAMP)`).run();
  const have = (await env.DB.prepare("PRAGMA table_info(Institution_Users)").all()).results.map(c => c.name);
  const missing = NEED.filter(c => !have.includes(c));
  if (missing.length) throw new Error("Institution_Users table is missing columns: " + missing.join(", "));
  ready = true;
}

export async function handleInstitutionUsers(req, env, user, url, h) {
  const { response, fail, audit, uid } = h, path = url.pathname, method = req.method;
  if (!path.startsWith("/api/admin/institution-users")) return null;
  if (user.Role !== "ADMIN") return response({ ok: false, success: true, message: "Only ADMIN can manage institution users." }, 403);
  const bad = m => response({ ok: false, success: true, message: m });   // page reads res.ok / res.message
  try { await ensureTable(env); } catch (e) { return bad(e.message); }

  if (path === "/api/admin/institution-users" && method === "GET") {
    const users = (await env.DB.prepare(`SELECT ${NEED.map(q).join(",")} FROM Institution_Users ORDER BY District, DisplayName LIMIT 2000`).all()).results;
    return response({ ok: true, success: true, users });
  }

  if (path === "/api/admin/institution-users" && method === "POST") {
    let d; try { d = await req.json(); } catch { return bad("Invalid request."); }
    const t = k => String(d[k] ?? "").trim();
    const email = t("Email").toLowerCase(), level = t("AssignmentLevel").toUpperCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return bad("Enter a valid email address.");
    if (!t("DisplayName")) return bad("Name is required.");
    for (const k of ["District", "HUD", "Block", "PHC"]) if (!t(k)) return bad(`${k} is required.`);
    if (!level) return bad("Assignment level is required.");
    if (level === "HSC" && !t("HSC")) return bad("HSC is required for HSC level.");
    if (level === "SECTOR" && !t("Sector")) return bad("Sector is required for Sector level.");
    const status = t("Status").toUpperCase() === "INACTIVE" ? "INACTIVE" : "ACTIVE";
    const vals = { DisplayName: t("DisplayName"), Status: status, AssignmentLevel: level, District: t("District"), Geography: t("Geography"),
      HUD: t("HUD"), Block: t("Block"), PHC: t("PHC"), HSC: level === "HSC" ? t("HSC") : "", Sector: level === "SECTOR" ? t("Sector") : "" };

    const acct = await env.DB.prepare("SELECT UserId,Role FROM Users WHERE lower(Email)=?").bind(email).first();
    if (acct && acct.Role !== "INSTITUTION_USER") return bad("This email already belongs to a staff account with another role.");
    const iu = await env.DB.prepare("SELECT UserId FROM Institution_Users WHERE lower(Email)=?").bind(email).first();
    const userId = acct?.UserId || iu?.UserId || uid("usr_");
    const districts = JSON.stringify([vals.District]);
    const stmts = [];
    if (acct) stmts.push(env.DB.prepare("UPDATE Users SET DisplayName=?,Status=?,Districts=?,UpdatedAt=CURRENT_TIMESTAMP WHERE UserId=?").bind(vals.DisplayName, status, districts, userId));
    else stmts.push(env.DB.prepare("INSERT INTO Users(UserId,Email,DisplayName,Role,Districts,Status) VALUES(?,?,?,'INSTITUTION_USER',?,?)").bind(userId, email, vals.DisplayName, districts, status));
    const cols = Object.keys(vals);
    if (iu) stmts.push(env.DB.prepare(`UPDATE Institution_Users SET ${cols.map(c => q(c) + "=?").join(",")},UpdatedAt=CURRENT_TIMESTAMP WHERE UserId=?`).bind(...cols.map(c => vals[c]), iu.UserId));
    else stmts.push(env.DB.prepare(`INSERT INTO Institution_Users(UserId,Email,${cols.map(q).join(",")}) VALUES(?,?,${cols.map(() => "?").join(",")})`).bind(userId, email, ...cols.map(c => vals[c])));
    try { await env.DB.batch(stmts); } catch (e) { return bad("Could not save: " + e.message); }
    await audit(env, user, iu ? "UPDATE_INSTITUTION_USER" : "CREATE_INSTITUTION_USER", null, { email, level, district: vals.District });
    return response({ ok: true, success: true, message: iu ? "Institution user updated." : "Institution user created. They sign in with an email OTP." });
  }

  const m = path.match(/^\/api\/admin\/institution-users\/([^/]+)\/deactivate$/);
  if (m && method === "POST") {
    const id = decodeURIComponent(m[1]);
    const row = await env.DB.prepare("SELECT UserId,Email FROM Institution_Users WHERE UserId=?").bind(id).first();
    if (!row) return bad("Institution user not found.");
    await env.DB.batch([
      env.DB.prepare("UPDATE Institution_Users SET Status='INACTIVE',UpdatedAt=CURRENT_TIMESTAMP WHERE UserId=?").bind(id),
      env.DB.prepare("UPDATE Users SET Status='INACTIVE',UpdatedAt=CURRENT_TIMESTAMP WHERE UserId=? AND Role='INSTITUTION_USER'").bind(id),
      env.DB.prepare("UPDATE Sessions SET Revoked=1 WHERE UserId=?").bind(id)
    ]);
    await audit(env, user, "DEACTIVATE_INSTITUTION_USER", null, { email: row.Email });
    return response({ ok: true, success: true, message: "Institution user deactivated." });
  }
  return fail("API route not found.", 404);
}
