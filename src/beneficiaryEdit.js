// beneficiaryEdit.js - beneficiary corrections for staff and for applicants (Cloudflare D1)
//  Staff (logged in):  POST /api/beneficiaries/:id/staff-edit   (saveStaffEdit: ADMIN / UPDATE_USER, ticked fields only)
//                      POST /api/beneficiaries/:id/update       (updateBeneficiary: only fields the Verification Officer selected)
//  Applicant (public): POST /api/public/edit/start              (startApplicantEdit: record + mobile + Aadhaar proof -> edit token)
//                      POST /api/public/edit/save               (saveApplicantEdit: ticked fields only)
//                      POST /api/public/edit/modify             (submitPublicApplicantModification: officer-selected fields only)
// Every edit: old/new values go to Correction_History, Aadhaar is re-encrypted, the record returns to VERIFICATION_PENDING.

const DOCS = { AadhaarFront: ["AADHAAR_FRONT", "AadhaarFrontUrl"], AadhaarBack: ["AADHAAR_BACK", "AadhaarBackUrl"],
               RationFront: ["RATION_FRONT", "RationFrontUrl"], RationBack: ["RATION_BACK", "RationBackUrl"] };
const FIELDS = ["MemberName", "DateOfBirth", "Gender", "BirthDistrict", "MobileNumber", "RationCardNumber", "MultipleWorkersInFamily", "AadhaarNumber"];
const EDITABLE_STATUS = ["DRAFT", "VERIFICATION_PENDING", "UPDATE_PENDING"];
const q = s => '"' + String(s).replaceAll('"', '""') + '"';
const bad = m => { const e = new Error(m); e.user = true; return e; };

// ---------- Aadhaar decrypt (same format as the Worker's encryptAadhaar) ----------
const unb64u = s => { s = s.replaceAll("-", "+").replaceAll("_", "/"); return Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };
async function decryptAadhaar(v, env) {
  v = String(v ?? "");
  if (!v.startsWith("enc:v1:")) return v;
  if (!env.AADHAAR_ENCRYPTION_KEY) throw bad("AADHAAR_ENCRYPTION_KEY is not configured.");
  const key = await crypto.subtle.importKey("raw", Uint8Array.from(atob(env.AADHAAR_ENCRYPTION_KEY), c => c.charCodeAt(0)), { name: "AES-GCM" }, false, ["decrypt"]);
  const [iv, ct] = v.slice(7).split(".");
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(iv) }, key, unb64u(ct)));
}

// ---------- validation / normalisation ----------
function normalize(f, raw, p) {
  const s = String(raw ?? "").trim();
  if (!s) throw bad(`${f} is required.`);
  switch (f) {
    case "MemberName": return s.toUpperCase();
    case "DateOfBirth": {
      let m = s.match(/^(\d{2})-(\d{2})-(\d{4})$/), iso = m ? `${m[3]}-${m[2]}-${m[1]}` : s;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(iso)) throw bad("Date of birth must be DD-MM-YYYY.");
      const d = new Date(iso + "T00:00:00Z");
      if (isNaN(d) || d.toISOString().slice(0, 10) !== iso || d > new Date() || d.getUTCFullYear() < 1900) throw bad("Enter a valid date of birth.");
      return iso;
    }
    case "Gender": { const g = s.toUpperCase(); if (!["MALE", "FEMALE", "OTHER"].includes(g)) throw bad("Select a valid gender."); return g; }
    case "BirthDistrict": return s;
    case "MobileNumber": { const d = s.replace(/\D/g, ""); if (!/^[6-9]\d{9}$/.test(d)) throw bad("Enter a valid 10-digit mobile number."); return d; }
    case "RationCardNumber": { const r = s.toUpperCase(); if (r.length > 40) throw bad("Ration card number is too long."); return r; }
    case "MultipleWorkersInFamily": { const y = s.toUpperCase(); if (!["YES", "NO"].includes(y)) throw bad("Select YES or NO."); return y; }
    case "AadhaarNumber": {
      const d = s.replace(/\D/g, "");
      if (!/^\d{12}$/.test(d)) throw bad("Aadhaar must contain exactly 12 digits.");
      if (String(p.ConfirmAadhaarNumber ?? "").replace(/\D/g, "") !== d) throw bad("Aadhaar confirmation does not match.");
      return d;
    }
  }
  throw bad("Field not editable: " + f);
}

// ---------- shared edit engine ----------
async function applyEdit(env, h, rec, { fields, p, actorId, actorLabel, remarks, replaceFamily }) {
  const { uid } = h;
  if (String(remarks || "").trim().length < 5) throw bad("Edit remarks are required (at least 5 characters).");
  const set = [], binds = [], hist = [], changed = [];
  for (const f of fields.filter(x => FIELDS.includes(x))) {
    let nv = normalize(f, p[f], p), ov = String(rec[f] ?? "");
    if (f === "AadhaarNumber") {
      if ((await decryptAadhaar(rec.AadhaarNumber, env)) === nv) continue;
      nv = await h.encryptAadhaar(nv, env);
    } else if (ov === nv) continue;
    set.push(`${q(f)}=?`); binds.push(nv); hist.push([f, ov, nv]); changed.push(f);
  }
  // documents
  const docRows = [];
  for (const f of fields.filter(x => DOCS[x])) {
    const doc = p.documents?.[f]; if (!doc?.data) continue;
    const folder = env[`DRIVE_FOLDER_${String(rec.DistrictName).toUpperCase().replace(/[^A-Z0-9]/g, "_")}`] || await h.ensureDistrictDriveFolder(env, rec.DistrictName);
    let up; try { up = await h.publicDriveUpload(env, doc, folder, rec.RecordId, DOCS[f][0]); } catch (e) { throw bad(e.message); }
    const link = `https://drive.google.com/file/d/${up.id}/view`;
    set.push(`${q(DOCS[f][1])}=?`); binds.push(link);
    hist.push([f, String(rec[DOCS[f][1]] ?? ""), link]); changed.push(f);
    docRows.push([DOCS[f][0], doc.name || DOCS[f][0], up.id, link]);
  }
  // family members (only on the officer-selected correction flows)
  let famStmts = [];
  if (replaceFamily && Array.isArray(p.familyMembers) && p.familyMembers.length) {
    if (p.familyMembers.length > 50) throw bad("Enter between 1 and 50 family members.");
    const old = (await env.DB.prepare("SELECT COUNT(*) n FROM Family_Members WHERE RecordId=?").bind(rec.RecordId).first()).n;
    famStmts = [env.DB.prepare("DELETE FROM Family_Members WHERE RecordId=?").bind(rec.RecordId),
      ...p.familyMembers.map(f => env.DB.prepare("INSERT INTO Family_Members(FamilyMemberId,RecordId,FamilyMemberName,Relationship,Gender,DateOfBirth,WorkerCategory,CreatedBy) VALUES(?,?,?,?,?,?,?,?)")
        .bind(uid("fam_"), rec.RecordId, String(f.FamilyMemberName || f.name || "").trim().toUpperCase(), f.Relationship || f.relationship || "", f.Gender || f.gender || "", f.DateOfBirth || f.dob || "", f.WorkerCategory || f.workerCategory || "", actorId))];
    hist.push(["FamilyMembers", String(old), String(p.familyMembers.length)]); changed.push("FamilyMembers");
  }
  if (!changed.length) throw bad("No changes detected.");

  const stmts = [
    env.DB.prepare(`UPDATE Beneficiary_Data SET ${set.length ? set.join(",") + "," : ""}Status='VERIFICATION_PENDING',UpdatedBy=?,UpdatedAt=CURRENT_TIMESTAMP,Version=Version+1 WHERE RecordId=?`).bind(...binds, actorId, rec.RecordId),
    ...hist.map(([f, o, n]) => env.DB.prepare("INSERT INTO Correction_History(HistoryId,RecordId,FieldName,OldValue,NewValue,UpdatedBy,Remarks) VALUES(?,?,?,?,?,?,?)").bind(uid("hist_"), rec.RecordId, f, o, n, actorId, String(remarks).trim())),
    ...docRows.map(d => env.DB.prepare("INSERT INTO Document_Uploads(DocumentId,RecordId,DocumentType,FileName,DriveFileId,DriveUrl,UploadedBy) VALUES(?,?,?,?,?,?,?)").bind(uid("doc_"), rec.RecordId, d[0], d[1], d[2], d[3], actorId)),
    ...famStmts,
    env.DB.prepare("UPDATE Correction_Requests SET Status='UPDATED',ReviewedBy=?,ReviewedAt=CURRENT_TIMESTAMP WHERE RecordId=? AND Status='PENDING'").bind(actorId, rec.RecordId),
    env.DB.prepare("INSERT INTO Verification_Log(LogId,RecordId,Action,Remarks,ActionBy) VALUES(?,?,?,?,?)").bind(uid("vlog_"), rec.RecordId, actorLabel, String(remarks).trim(), actorId)
  ];
  await env.DB.batch(stmts);
  return changed;
}

async function pendingAllowed(env, recordId) {
  const rq = await env.DB.prepare("SELECT RequestId FROM Correction_Requests WHERE RecordId=? AND Status='PENDING' ORDER BY rowid DESC LIMIT 1").bind(recordId).first();
  if (!rq) return null;
  return (await env.DB.prepare("SELECT FieldName FROM Correction_Fields WHERE RequestId=?").bind(rq.RequestId).all()).results.map(x => x.FieldName);
}
const getRec = (env, id) => env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE RecordId=?").bind(id).first();
const done = (response, changed) => response({ ok: true, success: true, changed, message: "Changes saved and sent back for verification." });

// ====================== STAFF (after login) ======================
export async function handleStaffEdit(req, env, user, url, h) {
  const { response, fail, audit } = h;
  const m = url.pathname.match(/^\/api\/beneficiaries\/([^/]+)\/(staff-edit|update)$/);
  if (!m || req.method !== "POST") return null;
  try {
    const id = decodeURIComponent(m[1]), kind = m[2], p = await req.json().catch(() => ({}));
    if (!h.hasRole(user, "UPDATE_USER")) return fail("Update role required.", 403);
    const rec = await getRec(env, id);
    if (!rec) return fail("Record not found.", 404);
    if (!h.allowedDistrict(user, rec.DistrictName)) return fail("District access denied.", 403);
    let fields, remarks, replaceFamily = false;
    if (kind === "staff-edit") {
      if (user.Role !== "ADMIN" && !EDITABLE_STATUS.includes(rec.Status)) return fail("Only records that are not yet verified can be edited. Ask an ADMIN.", 409);
      fields = [...new Set(Array.isArray(p.Fields) ? p.Fields : [])].filter(f => FIELDS.includes(f) || DOCS[f]);
      if (!fields.length) return fail("Tick at least one field to correct.");
      remarks = p.EditRemarks;
    } else {
      if (rec.Status !== "UPDATE_PENDING") return fail("This record is not waiting for a correction.", 409);
      const allowed = await pendingAllowed(env, id);
      if (!allowed) return fail("No pending correction request for this record.", 409);
      fields = allowed.filter(f => FIELDS.includes(f));
      Object.keys(p.documents || {}).forEach(k => { if (DOCS[k]) fields.push(k); });
      remarks = p.UpdateRemarks; replaceFamily = true;
    }
    const changed = await applyEdit(env, h, rec, { fields, p, actorId: user.UserId, actorLabel: kind === "staff-edit" ? "STAFF_EDIT" : "CORRECTION_APPLIED", remarks, replaceFamily });
    await audit(env, user, kind === "staff-edit" ? "STAFF_EDIT" : "APPLY_CORRECTION_FORM", id, { fields: changed });
    return done(response, changed);
  } catch (e) { return e.user ? fail(e.message) : fail("Could not save the edit: " + e.message, 500); }
}

// ====================== APPLICANT (public, no login) ======================
async function verifyToken(token, env, h) {
  const [body, sig] = String(token || "").split(".");
  if (!body || !sig || (await h.hmac(body, env.SESSION_SECRET)) !== sig) throw bad("Edit session is invalid. Start again.");
  let d; try { d = JSON.parse(new TextDecoder().decode(unb64u(body))); } catch { throw bad("Edit session is invalid. Start again."); }
  if (d.typ !== "edit" || !d.rid || d.exp < Date.now()) throw bad("Edit session expired. Start again.");
  return d.rid;
}

export async function handlePublicEdit(req, env, url, h) {
  const { response, fail, audit } = h, path = url.pathname;
  if (!path.startsWith("/api/public/edit/") || req.method !== "POST") return null;
  try {
    const d = await req.json().catch(() => ({}));
    if (path === "/api/public/edit/start") {
      const id = String(d.recordId || "").trim().toUpperCase(), mobile = String(d.mobile || "").replace(/\D/g, ""), aad = String(d.aadhaar || "").replace(/\D/g, "");
      if (!id || !/^[6-9]\d{9}$/.test(mobile) || !/^\d{12}$/.test(aad)) return fail("Application ID, mobile number and 12-digit Aadhaar are required.");
      const fails = (await env.DB.prepare("SELECT COUNT(*) n FROM Audit_Log WHERE Action='EDIT_PROOF_FAILED' AND RecordId=? AND CreatedAt>datetime('now','-15 minutes')").bind(id).first()).n;
      if (fails >= 5) return fail("Too many wrong attempts. Try again after 15 minutes.", 429);
      const rec = await env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE upper(RecordId)=? AND MobileNumber=?").bind(id, mobile).first();
      const ok = rec && (await decryptAadhaar(rec.AadhaarNumber, env)) === aad;
      if (!ok) { await audit(env, null, "EDIT_PROOF_FAILED", id, {}); return fail("Details do not match our records.", 403); }
      if (!["VERIFICATION_PENDING", "UPDATE_PENDING"].includes(rec.Status)) return fail("This application can no longer be edited.", 409);
      const payload = { typ: "edit", rid: rec.RecordId, exp: Date.now() + 30 * 60000 };
      const editToken = await h.signToken(payload, env.SESSION_SECRET);
      return response({ ok: true, success: true, editToken, record: {
        RecordId: rec.RecordId, MemberName: rec.MemberName, DateOfBirth: rec.DateOfBirth, Gender: rec.Gender, BirthDistrict: rec.BirthDistrict,
        MobileNumber: rec.MobileNumber, RationCardNumber: rec.RationCardNumber, MultipleWorkersInFamily: rec.MultipleWorkersInFamily,
        AadhaarMasked: "XXXX XXXX " + aad.slice(-4) } });
    }
    const rid = await verifyToken(d.editToken, env, h), p = d.payload || {};
    const rec = await getRec(env, rid);
    if (!rec) return fail("Record not found.", 404);
    if (!["VERIFICATION_PENDING", "UPDATE_PENDING"].includes(rec.Status)) return fail("This application can no longer be edited.", 409);
    let fields, remarks, replaceFamily = false;
    if (path === "/api/public/edit/save") {
      fields = [...new Set(Array.isArray(p.Fields) ? p.Fields : [])].filter(f => FIELDS.includes(f) || DOCS[f]);
      if (!fields.length) return fail("Tick at least one field to correct.");
      remarks = p.EditRemarks;
    } else if (path === "/api/public/edit/modify") {
      if (rec.Status !== "UPDATE_PENDING") return fail("This application is not waiting for a correction.", 409);
      const allowed = await pendingAllowed(env, rid);
      if (!allowed) return fail("No pending correction request for this application.", 409);
      fields = allowed.filter(f => FIELDS.includes(f));
      Object.keys(p.documents || {}).forEach(k => { if (DOCS[k]) fields.push(k); });
      remarks = p.UpdateRemarks; replaceFamily = true;
    } else return fail("API route not found.", 404);
    const changed = await applyEdit(env, h, rec, { fields, p, actorId: "PUBLIC", actorLabel: "APPLICANT_EDIT", remarks, replaceFamily });
    await audit(env, null, "APPLICANT_EDIT", rid, { fields: changed });
    return done(response, changed);
  } catch (e) { return e.user ? fail(e.message) : fail("Could not save the edit: " + e.message, 500); }
}
