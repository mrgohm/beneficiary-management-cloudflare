// institutionDashboard.js - staff Institution Dashboard + per-record documents (Cloudflare D1)
// GET /api/institution/dashboard?district=&search=
// GET /api/institution/records/:recordId/documents   (ADMIN only, same as the page)

const ROW_LIMIT = 2000, RECORD_LIMIT = 5000;
const unitExpr = `COALESCE(NULLIF(b.HSCName,''),NULLIF(b.SectorName,''),'')`;
const labelExpr = `CASE WHEN COALESCE(b.HSCName,'')<>'' THEN 'HSC' ELSE 'Sector' END`;
const docJoin = `LEFT JOIN (SELECT RecordId,COUNT(*) n,
    MAX(DocumentType='AADHAAR_FRONT') af,MAX(DocumentType='AADHAAR_BACK') ab,
    MAX(DocumentType='RATION_FRONT') rf,MAX(DocumentType='RATION_BACK') rb
  FROM Document_Uploads GROUP BY RecordId) d ON d.RecordId=b.RecordId`;

export async function handleInstitutionDashboard(req, env, user, url, h) {
  const { response, fail } = h, path = url.pathname;
  const ok = o => response({ ok: true, success: true, ...o });

  if (path === "/api/institution/dashboard" && req.method === "GET") {
    const district = url.searchParams.get("district") || "ALL";
    const search = (url.searchParams.get("search") || "").trim();
    let where = " WHERE 1=1", binds = [];
    if (user.Role !== "ADMIN") {
      let ds = []; try { ds = JSON.parse(user.Districts || "[]"); } catch {}
      if (!ds.includes("*")) {
        if (!ds.length) return ok({ rows: [], totals: { records: 0, documents: 0, aadhaarFront: 0, aadhaarBack: 0, rationFront: 0, rationBack: 0, missingAadhaar: 0 } });
        where += ` AND b.DistrictName IN (${ds.map(() => "?").join(",")})`; binds.push(...ds);
      }
    }
    if (district !== "ALL") where += " AND b.DistrictName=?", binds.push(district);
    if (search) {
      where += " AND (b.HUDName LIKE ? OR b.BlockName LIKE ? OR b.PHCName LIKE ? OR b.HSCName LIKE ? OR b.SectorName LIKE ?)";
      binds.push(...Array(5).fill("%" + search + "%"));
    }
    const rows = (await env.DB.prepare(`SELECT b.DistrictName AS district,COALESCE(b.Geography,'') AS geography,COALESCE(b.HUDName,'') AS hud,
        COALESCE(b.BlockName,'') AS block,COALESCE(b.PHCName,'') AS phc,${unitExpr} AS unit,${labelExpr} AS unitLabel,
        COUNT(*) AS records,SUM(COALESCE(d.n,0)) AS documents,SUM(COALESCE(d.af,0)) AS aadhaarFront,SUM(COALESCE(d.ab,0)) AS aadhaarBack,
        SUM(COALESCE(d.rf,0)) AS rationFront,SUM(COALESCE(d.rb,0)) AS rationBack,
        SUM(CASE WHEN COALESCE(d.af,0)=0 OR COALESCE(d.ab,0)=0 THEN 1 ELSE 0 END) AS missingAadhaar,
        SUM(CASE WHEN b.Status IN ('DRAFT','VERIFICATION_PENDING') THEN 1 ELSE 0 END) AS pending,
        SUM(CASE WHEN b.Status='UPDATE_PENDING' THEN 1 ELSE 0 END) AS updatePending,
        SUM(CASE WHEN b.Status='VERIFIED' THEN 1 ELSE 0 END) AS verified,
        SUM(CASE WHEN b.Status='APPROVED' THEN 1 ELSE 0 END) AS approved
      FROM Beneficiary_Data b ${docJoin}${where}
      GROUP BY b.DistrictName,b.Geography,b.HUDName,b.BlockName,b.PHCName,${unitExpr},${labelExpr}
      ORDER BY b.DistrictName,b.HUDName,b.BlockName,b.PHCName LIMIT ${ROW_LIMIT}`).bind(...binds).all()).results;

    // record list per institution row (for the "view records" popup)
    const recs = (await env.DB.prepare(`SELECT b.RecordId,b.MemberName,b.Status,b.DistrictName,COALESCE(b.Geography,'') g,COALESCE(b.HUDName,'') h,
        COALESCE(b.BlockName,'') bl,COALESCE(b.PHCName,'') p,${unitExpr} u,COALESCE(d.n,0) n,COALESCE(d.af,0) af,COALESCE(d.ab,0) ab
      FROM Beneficiary_Data b ${docJoin}${where} ORDER BY b.CreatedAt DESC LIMIT ${RECORD_LIMIT}`).bind(...binds).all()).results;
    const idx = new Map(rows.map(r => { r.recordList = []; return [[r.district, r.geography, r.hud, r.block, r.phc, r.unit].join("\u0001"), r]; }));
    for (const x of recs) {
      const r = idx.get([x.DistrictName, x.g, x.h, x.bl, x.p, x.u].join("\u0001"));
      if (r) r.recordList.push({ recordId: x.RecordId, memberName: x.MemberName, status: x.Status, documentCount: x.n, aadhaarFront: !!x.af, aadhaarBack: !!x.ab });
    }
    const totals = { records: 0, documents: 0, aadhaarFront: 0, aadhaarBack: 0, rationFront: 0, rationBack: 0, missingAadhaar: 0 };
    for (const r of rows) for (const k of Object.keys(totals)) totals[k] += Number(r[k] || 0);
    return ok({ rows, totals, truncated: rows.length >= ROW_LIMIT || recs.length >= RECORD_LIMIT });
  }

  const m = path.match(/^\/api\/institution\/records\/([^/]+)\/documents$/);
  if (m && req.method === "GET") {
    if (user.Role !== "ADMIN") return fail("Only ADMIN can view institution documents.", 403);
    const id = decodeURIComponent(m[1]);
    const rec = await env.DB.prepare("SELECT RecordId,MemberName FROM Beneficiary_Data WHERE RecordId=?").bind(id).first();
    if (!rec) return fail("Record not found.", 404);
    const docs = (await env.DB.prepare("SELECT * FROM Document_Uploads WHERE RecordId=?").bind(id).all()).results;
    return ok({ recordId: rec.RecordId, memberName: rec.MemberName,
      documents: docs.map(d => ({ documentType: d.DocumentType, fileName: d.FileName, driveUrl: d.DriveUrl || "", uploadedAt: d.UploadedAt || d.CreatedAt || "" })) });
  }
  return null;
}
