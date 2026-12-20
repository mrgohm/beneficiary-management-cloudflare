import * as XLSX from "xlsx";

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const TABLES = {
  Beneficiary_Data: ["RecordId","SchemeName","StateName","DistrictName","MemberName","DateOfBirth","Gender","AadhaarNumber","RationCardNumber","MobileNumber","MultipleWorkersInFamily","AadhaarFrontUrl","AadhaarBackUrl","RationFrontUrl","RationBackUrl","Status","CreatedBy","CreatedAt","UpdatedBy","UpdatedAt","VerifiedBy","VerifiedAt","ApprovedBy","ApprovedAt","VerifierRemarks","CorrectionRemarks","Version","BirthDistrict","InstitutionDistrictName","HUDName","BlockName","PHCName","SectorName","HSCName","NINNumber","Geography","HMISCode"],
  Districts: ["DistrictName","StateName","Active"],
  Family_Members: ["FamilyMemberId","RecordId","FamilyMemberName","Relationship","Gender","DateOfBirth","WorkerCategory","CreatedBy","CreatedAt","UpdatedBy","UpdatedAt"],
  Location_Master: ["S.No","District Name","geography","HUD Name","Block Name","PHC Name","HSC Name","NIN No","HMIS Code"],
  Users: ["UserId","Email","DisplayName","Role","Districts","Status","PasswordSalt","PasswordHash","MustChangePassword","CreatedAt","UpdatedAt"]
};
const EDITABLE_CORRECTION_FIELDS = new Set([
  "SchemeName","StateName","DistrictName","MemberName","DateOfBirth","Gender",
  "AadhaarNumber","RationCardNumber","MobileNumber","MultipleWorkersInFamily",
  "BirthDistrict","InstitutionDistrictName","HUDName","BlockName","PHCName",
  "SectorName","HSCName","NINNumber","Geography","HMISCode"
]);

function response(data, status=200) { return new Response(JSON.stringify(data), {status, headers: JSON_HEADERS}); }
function fail(message, status=400) { return response({success:false,message}, status); }
function uid(prefix="") { return prefix + crypto.randomUUID(); }
async function sha(value) {
  const bytes = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(hash)].map(x=>x.toString(16).padStart(2,"0")).join("");
}
async function hmac(value, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return [...new Uint8Array(sig)].map(x=>x.toString(16).padStart(2,"0")).join("");
}
function b64url(bytes) {
  let s = ""; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
}
async function signToken(payload, secret) {
  const body = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  return body + "." + await hmac(body, secret);
}
async function readBody(req) { try { return await req.json(); } catch { return {}; } }
function csvEscape(v) { const s = v == null ? "" : String(v); return /[",\r\n]/.test(s) ? `"${s.replaceAll('"','""')}"` : s; }
function parseCsv(text) {
  const rows=[]; let row=[], cell="", quoted=false;
  for(let i=0;i<text.length;i++){const c=text[i], n=text[i+1];
    if(quoted){if(c==='"'&&n==='"'){cell+='"';i++;}else if(c==='"')quoted=false;else cell+=c;}
    else if(c==='"')quoted=true; else if(c===","){row.push(cell);cell="";}
    else if(c==="\n"){row.push(cell);rows.push(row);row=[];cell="";}
    else if(c!=="\r")cell+=c;
  }
  if(cell.length||row.length){row.push(cell);rows.push(row);}
  if(!rows.length)return [];
  const headers=rows.shift().map(x=>x.trim());
  return rows.filter(r=>r.some(x=>x!=="")).map(r=>Object.fromEntries(headers.map((h,i)=>[h,r[i]??""])));
}
function safeTable(name) { return Object.hasOwn(TABLES,name) ? name : null; }
function hasRole(user,...roles) { return user && (user.Role==="ADMIN" || roles.includes(user.Role)); }
async function audit(env,user,action,recordId,details={}) {
  await env.DB.prepare("INSERT INTO Audit_Log(AuditId,UserId,Email,Action,RecordId,Details) VALUES(?,?,?,?,?,?)")
    .bind(uid("aud_"),user?.UserId||null,user?.Email||null,action,recordId||null,JSON.stringify(details)).run();
}
async function getUser(req,env) {
  const auth=req.headers.get("authorization")||"";
  const token=auth.startsWith("Bearer ")?auth.slice(7):"";
  if(!token)return null;
  const tokenHash=await sha(token);
  const row=await env.DB.prepare(`SELECT u.*,s.ExpiresAt FROM Sessions s JOIN Users u ON u.UserId=s.UserId
    WHERE s.TokenHash=? AND s.Revoked=0 AND s.ExpiresAt>? AND u.Status='ACTIVE'`).bind(tokenHash,Date.now()).first();
  if(!row)return null;
  return row;
}
function allowedDistrict(user,district) {
  if(user.Role==="ADMIN")return true;
  let ds=[]; try{ds=JSON.parse(user.Districts||"[]");}catch{}
  return ds.includes("*") || ds.includes(district);
}
async function googleAccessToken(env) {
  const form=new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,
    refresh_token:env.GOOGLE_REFRESH_TOKEN,grant_type:"refresh_token"});
  const r=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:form});
  const j=await r.json(); if(!r.ok||!j.access_token)throw new Error("Google OAuth token refresh failed"); return j.access_token;
}
async function sendOtp(env,email,code) {
  const token=await googleAccessToken(env);
  const raw=`To: ${email}\r\nFrom: ${env.GMAIL_SENDER}\r\nSubject: Beneficiary Portal login OTP\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nYour OTP is ${code}. It expires in ${env.OTP_EXPIRY_MINUTES||5} minutes. Do not share it.`;
  const encoded=btoa(unescape(encodeURIComponent(raw))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
  const r=await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send",{method:"POST",headers:{authorization:`Bearer ${token}`,"content-type":"application/json"},body:JSON.stringify({raw:encoded})});
  if(!r.ok)throw new Error("Gmail API could not send OTP");
}
async function driveUpload(env, file, folderId, fileName, mimeType) {
  const token=await googleAccessToken(env);
  const metadata={name:fileName,mimeType,parents:[folderId]};
  const boundary="beneficiary_"+crypto.randomUUID().replaceAll("-","");
  const prefix=`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n--${boundary}\r\nContent-Type: ${mimeType}\r\n\r\n`;
  const suffix=`\r\n--${boundary}--`;
  const body=new Blob([prefix,file,suffix]);
  const r=await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,webViewLink",{method:"POST",headers:{authorization:`Bearer ${token}`,"content-type":`multipart/related; boundary=${boundary}`},body});
  const j=await r.json(); if(!r.ok)throw new Error("Google Drive upload failed"); return j;
}
function districtFolderName(d) { return String(d||"Unassigned").replace(/[\\/:*?"<>|]/g,"_").slice(0,80); }

async function route(req,env) {
  const url=new URL(req.url), path=url.pathname, method=req.method;
  if(path==="/api/health")return response({success:true,service:"Beneficiary Management API",database:"D1"});
  if(path==="/api/auth/request-otp"&&method==="POST"){
    const {email}=await readBody(req); const clean=String(email||"").trim().toLowerCase();
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean))return fail("Enter a valid email address.");
    const user=await env.DB.prepare("SELECT UserId FROM Users WHERE lower(Email)=? AND Status='ACTIVE'").bind(clean).first();
    if(!user)return fail("This email is not enabled for portal access.",403);
    const code=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0");
    const id=uid("otp_"), hash=await sha(clean+":"+code+":"+env.SESSION_SECRET);
    const expiry=Date.now()+Number(env.OTP_EXPIRY_MINUTES||5)*60000;
    await env.DB.prepare("INSERT INTO OTP_Logs(OtpId,Email,CodeHash,ExpiresAt) VALUES(?,?,?,?)").bind(id,clean,hash,expiry).run();
    try{await sendOtp(env,clean,code);}catch(e){await env.DB.prepare("DELETE FROM OTP_Logs WHERE OtpId=?").bind(id).run();return fail(e.message,502);}
    return response({success:true,message:"OTP sent to your registered email address."});
  }
  if(path==="/api/auth/verify-otp"&&method==="POST"){
    const {email,otp}=await readBody(req), clean=String(email||"").trim().toLowerCase();
    const row=await env.DB.prepare("SELECT * FROM OTP_Logs WHERE Email=? AND Consumed=0 AND ExpiresAt>? ORDER BY CreatedAt DESC LIMIT 1").bind(clean,Date.now()).first();
    if(!row)return fail("OTP expired or not found.",401);
    if(row.Attempts>=5)return fail("Too many attempts. Request a new OTP.",429);
    const expected=await sha(clean+":"+String(otp||"")+":"+env.SESSION_SECRET);
    if(expected!==row.CodeHash){await env.DB.prepare("UPDATE OTP_Logs SET Attempts=Attempts+1 WHERE OtpId=?").bind(row.OtpId).run();return fail("Incorrect OTP.",401);}
    await env.DB.prepare("UPDATE OTP_Logs SET Consumed=1 WHERE OtpId=?").bind(row.OtpId).run();
    const user=await env.DB.prepare("SELECT * FROM Users WHERE lower(Email)=? AND Status='ACTIVE'").bind(clean).first();
    const token=crypto.randomUUID()+crypto.randomUUID(), exp=Date.now()+Number(env.SESSION_EXPIRY_HOURS||12)*3600000;
    await env.DB.prepare("INSERT INTO Sessions(SessionId,UserId,TokenHash,ExpiresAt) VALUES(?,?,?,?)").bind(uid("ses_"),user.UserId,await sha(token),exp).run();
    await audit(env,user,"LOGIN",null,{});
    return response({success:true,token,user:{UserId:user.UserId,Email:user.Email,DisplayName:user.DisplayName,Role:user.Role,Districts:user.Districts}});
  }
  const user=await getUser(req,env);
  if(path.startsWith("/api/")&&!user)return fail("Authentication required.",401);
  if(path==="/api/auth/me")return response({success:true,user:{UserId:user.UserId,Email:user.Email,DisplayName:user.DisplayName,Role:user.Role,Districts:user.Districts}});
  if(path==="/api/auth/logout"&&method==="POST"){
    const token=(req.headers.get("authorization")||"").slice(7);
    await env.DB.prepare("UPDATE Sessions SET Revoked=1 WHERE TokenHash=?").bind(await sha(token)).run();
    return response({success:true});
  }
  if(path==="/api/beneficiaries"&&method==="GET"){
    const district=url.searchParams.get("district")||"", q=url.searchParams.get("q")||"";
    if(district&&!allowedDistrict(user,district))return fail("District access denied.",403);
    const page=Math.max(1,Number(url.searchParams.get("page")||1)), limit=Math.min(100,Math.max(1,Number(url.searchParams.get("limit")||25))), offset=(page-1)*limit;
    let where=" WHERE 1=1 ", binds=[];
    if(user.Role!=="ADMIN"){let ds=[];try{ds=JSON.parse(user.Districts||"[]");}catch{} if(!ds.includes("*")){if(!ds.length)return response({success:true,rows:[],page,total:0});where+=" AND DistrictName IN ("+ds.map(()=>"?").join(",")+")";binds.push(...ds);}}
    if(district){where+=" AND DistrictName=?";binds.push(district);}
    if(q){where+=" AND (MemberName LIKE ? OR RecordId LIKE ? OR MobileNumber LIKE ?)";binds.push("%"+q+"%","%"+q+"%","%"+q+"%");}
    const total=await env.DB.prepare("SELECT COUNT(*) n FROM Beneficiary_Data"+where).bind(...binds).first();
    const rows=await env.DB.prepare("SELECT RecordId,SchemeName,StateName,DistrictName,MemberName,DateOfBirth,Gender,MobileNumber,Status,Version,CreatedAt,UpdatedAt FROM Beneficiary_Data"+where+" ORDER BY CreatedAt DESC LIMIT ? OFFSET ?").bind(...binds,limit,offset).all();
    return response({success:true,rows:rows.results,page,limit,total:total.n});
  }
  if(path==="/api/beneficiaries"&&method==="POST"){
    if(!hasRole(user,"DATA_ENTRY","INSTITUTION_USER"))return fail("Permission denied.",403);
    const d=await readBody(req); if(!d.RecordId||!d.MemberName||!d.DistrictName)return fail("RecordId, MemberName and DistrictName are required.");
    if(!allowedDistrict(user,d.DistrictName))return fail("District access denied.",403);
    const cols=TABLES.Beneficiary_Data.filter(k=>Object.hasOwn(d,k)&&!["Status","CreatedBy","CreatedAt","Version","ApprovedBy","ApprovedAt","VerifiedBy","VerifiedAt"].includes(k));
    const vals=cols.map(k=>d[k]);
    try{
      await env.DB.prepare(`INSERT INTO Beneficiary_Data(${cols.join(",")},Status,CreatedBy,Version) VALUES(${cols.map(()=>"?").join(",")},'DRAFT',?,1)`).bind(...vals,user.UserId).run();
    }catch{return fail("RecordId already exists or data is invalid.",409);}
    await audit(env,user,"CREATE_BENEFICIARY",d.RecordId,{});
    return response({success:true,RecordId:d.RecordId},201);
  }
  const recordMatch=path.match(/^\/api\/beneficiaries\/([^/]+)$/);
  if(recordMatch&&method==="GET"){
    const id=decodeURIComponent(recordMatch[1]), row=await env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE RecordId=?").bind(id).first();
    if(!row)return fail("Record not found.",404); if(!allowedDistrict(user,row.DistrictName))return fail("District access denied.",403);
    return response({success:true,record:row});
  }
  if(path.match(/^\/api\/beneficiaries\/[^/]+\/request-correction$/)&&method==="POST"){
    if(!hasRole(user,"VERIFICATION"))return fail("Verification role required.",403);
    const id=decodeURIComponent(path.split("/")[3]), d=await readBody(req), fields=Array.isArray(d.fields)?d.fields:[];
    const record=await env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE RecordId=?").bind(id).first();
    if(!record)return fail("Record not found.",404); if(!allowedDistrict(user,record.DistrictName))return fail("District access denied.",403);
    const valid=[...new Set(fields)].filter(f=>EDITABLE_CORRECTION_FIELDS.has(f));
    if(!valid.length)return fail("Select at least one permitted correction field.");
    const rid=uid("cor_");
    await env.DB.prepare("INSERT INTO Correction_Requests(RequestId,RecordId,RequestedBy,Remarks) VALUES(?,?,?,?)").bind(rid,id,user.UserId,String(d.remarks||"")).run();
    for(const field of valid)await env.DB.prepare("INSERT INTO Correction_Fields(RequestId,FieldName,OldValue) VALUES(?,?,?)").bind(rid,field,record[field]??null).run();
    await env.DB.prepare("UPDATE Beneficiary_Data SET Status='UPDATE_PENDING',CorrectionRemarks=?,UpdatedBy=?,UpdatedAt=CURRENT_TIMESTAMP WHERE RecordId=?").bind(String(d.remarks||""),user.UserId,id).run();
    await env.DB.prepare("INSERT INTO Verification_Log(LogId,RecordId,Action,Remarks,ActionBy) VALUES(?,?,?,?,?)").bind(uid("vlog_"),id,"REQUEST_CORRECTION",String(d.remarks||""),user.UserId).run();
    await audit(env,user,"REQUEST_CORRECTION",id,{fields:valid,requestId:rid});
    return response({success:true,requestId:rid,allowedFields:valid});
  }
  if(path.match(/^\/api\/corrections\/[^/]+\/apply$/)&&method==="POST"){
    if(!hasRole(user,"UPDATE_USER"))return fail("Update role required.",403);
    const rid=decodeURIComponent(path.split("/")[3]), d=await readBody(req);
    const request=await env.DB.prepare("SELECT * FROM Correction_Requests WHERE RequestId=? AND Status='PENDING'").bind(rid).first();
    if(!request)return fail("Pending correction request not found.",404);
    const rec=await env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE RecordId=?").bind(request.RecordId).first();
    if(!allowedDistrict(user,rec.DistrictName))return fail("District access denied.",403);
    const fields=await env.DB.prepare("SELECT FieldName,OldValue FROM Correction_Fields WHERE RequestId=?").bind(rid).all();
    const allow=new Map(fields.results.map(x=>[x.FieldName,x.OldValue]));
    const changes=Object.entries(d.values||{});
    if(!changes.length||changes.some(([k])=>!allow.has(k)||!EDITABLE_CORRECTION_FIELDS.has(k)))return fail("Only fields selected by the Verification Officer may be changed.",403);
    const stmts=[];
    for(const [field,value] of changes){
      stmts.push(env.DB.prepare(`UPDATE Beneficiary_Data SET "${field}"=?,UpdatedBy=?,UpdatedAt=CURRENT_TIMESTAMP,Version=Version+1 WHERE RecordId=?`).bind(String(value??""),user.UserId,request.RecordId));
      stmts.push(env.DB.prepare("INSERT INTO Correction_History(HistoryId,RecordId,FieldName,OldValue,NewValue,UpdatedBy,Remarks) VALUES(?,?,?,?,?,?,?)").bind(uid("hist_"),request.RecordId,field,allow.get(field),String(value??""),user.UserId,String(d.remarks||"")));
    }
    stmts.push(env.DB.prepare("UPDATE Correction_Requests SET Status='UPDATED',ReviewedBy=?,ReviewedAt=CURRENT_TIMESTAMP WHERE RequestId=?").bind(user.UserId,rid));
    stmts.push(env.DB.prepare("UPDATE Beneficiary_Data SET Status='VERIFICATION_PENDING' WHERE RecordId=?").bind(request.RecordId));
    await env.DB.batch(stmts); await audit(env,user,"APPLY_CORRECTION",request.RecordId,{requestId:rid,fields:changes.map(x=>x[0])});
    return response({success:true,message:"Selected correction fields updated; record returned for verification."});
  }
  if(path.match(/^\/api\/beneficiaries\/[^/]+\/verify$/)&&method==="POST"){
    if(!hasRole(user,"VERIFICATION"))return fail("Verification role required.",403);
    const id=decodeURIComponent(path.split("/")[3]), d=await readBody(req), action=d.action;
    if(!["VERIFIED","RETURN"].includes(action))return fail("Action must be VERIFIED or RETURN.");
    const rec=await env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE RecordId=?").bind(id).first();
    if(!rec)return fail("Record not found.",404); if(!allowedDistrict(user,rec.DistrictName))return fail("District access denied.",403);
    const status=action==="VERIFIED"?"VERIFIED":"UPDATE_PENDING";
    await env.DB.batch([
      env.DB.prepare("UPDATE Beneficiary_Data SET Status=?,VerifiedBy=?,VerifiedAt=CURRENT_TIMESTAMP,VerifierRemarks=?,UpdatedBy=?,UpdatedAt=CURRENT_TIMESTAMP WHERE RecordId=?").bind(status,user.UserId,String(d.remarks||""),user.UserId,id),
      env.DB.prepare("INSERT INTO Verification_Log(LogId,RecordId,Action,Remarks,ActionBy) VALUES(?,?,?,?,?)").bind(uid("vlog_"),id,action,String(d.remarks||""),user.UserId)
    ]);
    await audit(env,user,action,id,{remarks:d.remarks||""}); return response({success:true,status});
  }
  if(path.match(/^\/api\/beneficiaries\/[^/]+\/approve$/)&&method==="POST"){
    if(user.Role!=="ADMIN")return fail("Only ADMIN can approve records.",403);
    const id=decodeURIComponent(path.split("/")[3]), d=await readBody(req);
    const rec=await env.DB.prepare("SELECT * FROM Beneficiary_Data WHERE RecordId=?").bind(id).first();
    if(!rec)return fail("Record not found.",404);
    if(rec.Status!=="VERIFIED")return fail("Only VERIFIED records can be approved.",409);
    await env.DB.batch([
      env.DB.prepare("UPDATE Beneficiary_Data SET Status='APPROVED',ApprovedBy=?,ApprovedAt=CURRENT_TIMESTAMP WHERE RecordId=?").bind(user.UserId,id),
      env.DB.prepare("INSERT INTO Approval_History(ApprovalId,RecordId,Action,ActionBy,Remarks) VALUES(?,?,?,?,?)").bind(uid("app_"),id,"APPROVED",user.UserId,String(d.remarks||""))
    ]);
    await audit(env,user,"APPROVE",id,{}); return response({success:true,status:"APPROVED"});
  }
  if(path==="/api/documents/upload"&&method==="POST"){
    const form=await req.formData(), recordId=String(form.get("recordId")||""), type=String(form.get("documentType")||"OTHER"), file=form.get("file");
    if(!(file instanceof File)||!recordId)return fail("recordId and file are required.");
    if(file.size>10*1024*1024)return fail("Maximum file size is 10 MB.");
    const rec=await env.DB.prepare("SELECT DistrictName FROM Beneficiary_Data WHERE RecordId=?").bind(recordId).first();
    if(!rec)return fail("Beneficiary record not found.",404); if(!allowedDistrict(user,rec.DistrictName))return fail("District access denied.",403);
    if(!hasRole(user,"DATA_ENTRY","INSTITUTION_USER","UPDATE_USER"))return fail("Document upload permission denied.",403);
    const parent=env[`DRIVE_FOLDER_${rec.DistrictName.toUpperCase().replace(/[^A-Z0-9]/g,"_")}`]||env.GOOGLE_DRIVE_ROOT_FOLDER_ID;
    if(!parent)return fail("Google Drive folder configuration missing.",500);
    try{
      const saved=await driveUpload(env,file,parent,`${recordId}_${Date.now()}_${file.name}`,file.type||"application/octet-stream");
      await env.DB.prepare("INSERT INTO Document_Uploads(DocumentId,RecordId,DocumentType,FileName,DriveFileId,DriveUrl,UploadedBy) VALUES(?,?,?,?,?,?,?)").bind(uid("doc_"),recordId,type,file.name,saved.id,saved.webViewLink||"",user.UserId).run();
      await audit(env,user,"UPLOAD_DOCUMENT",recordId,{documentType:type,fileName:file.name});
      return response({success:true,fileId:saved.id});
    }catch(e){return fail(e.message,502);}
  }
  const importMatch=path.match(/^\/api\/data\/([^/]+)\/import-preview$/);
  if(importMatch&&method==="POST"){
    if(user.Role!=="ADMIN")return fail("Only ADMIN can import data.",403);
    const table=safeTable(importMatch[1]); if(!table)return fail("Table is not import-enabled.",403);
    const form=await req.formData(), file=form.get("file"), mode=String(form.get("mode")||"insert");
    if(!(file instanceof File))return fail("Select a file.");
    if(file.size>15*1024*1024)return fail("Maximum import size is 15 MB.");
    const ext=file.name.toLowerCase().split(".").pop(); let rows=[];
    try{
      if(ext==="json"){const parsed=JSON.parse(await file.text());rows=Array.isArray(parsed)?parsed:parsed.rows;}
      else if(ext==="csv")rows=parseCsv(await file.text());
      else if(ext==="xlsx"||ext==="xls"){const wb=XLSX.read(await file.arrayBuffer(),{type:"array",cellDates:true});rows=XLSX.utils.sheet_to_json(wb.Sheets[wb.SheetNames[0]],{defval:"",raw:false});}
      else return fail("Supported formats: CSV, JSON, XLSX.");
    }catch{return fail("Could not read the import file.");}
    if(!Array.isArray(rows)||rows.length>5000)return fail("File must contain up to 5,000 data rows.");
    const cols=TABLES[table], preview=[], errors=[], seen=new Set(); let duplicates=0;
    for(let i=0;i<rows.length;i++){
      const src=rows[i]||{}, row={}; for(const c of cols)if(Object.hasOwn(src,c))row[c]=String(src[c]??"").trim();
      const key=table==="Beneficiary_Data"?"RecordId":cols[0];
      if(!row[key]){errors.push({row:i+2,error:`Missing ${key}`});continue;}
      if(seen.has(row[key])){duplicates++;errors.push({row:i+2,error:`Duplicate ${key} inside file`});continue;} seen.add(row[key]);
      const existing=await env.DB.prepare(`SELECT 1 FROM "${table}" WHERE "${key}"=?`).bind(row[key]).first();
      if(existing){duplicates++;errors.push({row:i+2,error:`${key} already exists`});continue;}
      preview.push(row);
    }
    const importId=uid("imp_");
    await env.DB.prepare("INSERT INTO Import_History(ImportId,TableName,FileName,ImportedBy,TotalRows,DuplicateRows,ErrorRows,Status,DetailsJson) VALUES(?,?,?,?,?,?,?,?,?)").bind(importId,table,file.name,user.UserId,rows.length,duplicates,errors.length,"PREVIEW",JSON.stringify({mode,validRows:preview.length,errors:errors.slice(0,200)})).run();
    for(let start=0;start<preview.length;start+=50){
      const batch=preview.slice(start,start+50).map((row,i)=>env.DB.prepare("INSERT INTO Import_Staging(StagingId,ImportId,RowNumber,RowJson) VALUES(?,?,?,?)").bind(uid("stg_"),importId,start+i+2,JSON.stringify(row)));
      if(batch.length)await env.DB.batch(batch);
    }
    return response({success:true,importId,table,totalRows:rows.length,validRows:preview.length,duplicateRows:duplicates,errorRows:errors.length,errors:errors.slice(0,200),preview:preview.slice(0,50),message:"Validation complete. Submit importId to /api/data/import-commit to insert validated rows."});
  }
  if(path==="/api/data/import-commit"&&method==="POST"){
    if(user.Role!=="ADMIN")return fail("Only ADMIN can commit imports.",403);
    const d=await readBody(req), history=await env.DB.prepare("SELECT * FROM Import_History WHERE ImportId=? AND ImportedBy=? AND Status='PREVIEW'").bind(d.importId,user.UserId).first();
    if(!history)return fail("Import preview not found or already used.",404);
    const table=safeTable(history.TableName); if(!table)return fail("Import table is not enabled.",403);
    const staged=await env.DB.prepare("SELECT RowJson FROM Import_Staging WHERE ImportId=? ORDER BY RowNumber").bind(d.importId).all();
    const cols=TABLES[table]; let inserted=0, errors=[];
    for(let start=0;start<staged.results.length;start+=40){
      const batch=[];
      for(let i=start;i<Math.min(start+40,staged.results.length);i++){
        const row=JSON.parse(staged.results[i].RowJson);
        const keys=cols.filter(k=>Object.hasOwn(row,k));
        if(!keys.length)continue;
        const values=keys.map(k=>row[k]);
        const sql=`INSERT INTO "${table}"(${keys.map(k=>`"${k}"`).join(",")}) VALUES(${keys.map(()=>"?").join(",")})`;
        batch.push(env.DB.prepare(sql).bind(...values));
      }
      if(batch.length){
        try{const result=await env.DB.batch(batch);inserted+=result.filter(x=>x.success!==false).length;}
        catch(e){errors.push({batch:start/40+1,error:e.message});}
      }
    }
    const status=errors.length?"PARTIAL":"COMPLETED";
    await env.DB.batch([
      env.DB.prepare("UPDATE Import_History SET InsertedRows=?,Status=?,DetailsJson=? WHERE ImportId=?").bind(inserted,status,JSON.stringify({batchErrors:errors}),d.importId),
      env.DB.prepare("DELETE FROM Import_Staging WHERE ImportId=?").bind(d.importId)
    ]);
    await audit(env,user,"IMPORT_TABLE",null,{importId:d.importId,table,insertedRows:inserted,status});
    return response({success:errors.length===0,importId:d.importId,table,insertedRows:inserted,status,batchErrors:errors});
  }
  const exportMatch=path.match(/^\/api\/data\/([^/]+)\/export$/);
  if(exportMatch&&method==="GET"){
    if(!hasRole(user,"ADMIN","VERIFICATION"))return fail("Export permission denied.",403);
    const table=safeTable(exportMatch[1]); if(!table)return fail("Table is not export-enabled.",403);
    const format=(url.searchParams.get("format")||"json").toLowerCase(); if(!["json","csv","xlsx"].includes(format))return fail("Format must be json, csv or xlsx.");
    let rows=(await env.DB.prepare(`SELECT * FROM "${table}" LIMIT 10000`).all()).results;
    if(user.Role!=="ADMIN"&&table==="Beneficiary_Data"){let ds=[];try{ds=JSON.parse(user.Districts||"[]");}catch{}rows=rows.filter(r=>ds.includes("*")||ds.includes(r.DistrictName));}
    await env.DB.prepare("INSERT INTO Export_History(ExportId,TableName,Format,ExportedBy,RowCount) VALUES(?,?,?,?,?)").bind(uid("exp_"),table,format,user.UserId,rows.length).run();
    if(format==="json")return new Response(JSON.stringify(rows),{headers:{"content-type":"application/json","content-disposition":`attachment; filename="${table}.json"`}});
    if(format==="csv"){
      const cols=TABLES[table], lines=[cols.map(csvEscape).join(","),...rows.map(r=>cols.map(c=>csvEscape(r[c])).join(","))];
      return new Response(lines.join("\r\n"),{headers:{"content-type":"text/csv; charset=utf-8","content-disposition":`attachment; filename="${table}.csv"`}});
    }
    const wb=XLSX.utils.book_new(), ws=XLSX.utils.json_to_sheet(rows); XLSX.utils.book_append_sheet(wb,ws,table.slice(0,31));
    const out=XLSX.write(wb,{type:"array",bookType:"xlsx"});
    return new Response(out,{headers:{"content-type":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet","content-disposition":`attachment; filename="${table}.xlsx"`}});
  }
  if(path==="/api/admin/users"&&method==="POST"){
    if(user.Role!=="ADMIN")return fail("Only ADMIN can manage users.",403);
    const d=await readBody(req); if(!d.Email||!d.DisplayName||!d.Role)return fail("Email, DisplayName and Role are required.");
    const id=uid("usr_");
    await env.DB.prepare("INSERT INTO Users(UserId,Email,DisplayName,Role,Districts,Status) VALUES(?,?,?,?,?,?)").bind(id,String(d.Email).toLowerCase(),d.DisplayName,d.Role,JSON.stringify(d.Districts||[]),d.Status||"ACTIVE").run();
    await audit(env,user,"CREATE_USER",null,{email:d.Email,role:d.Role});
    return response({success:true,UserId:id},201);
  }
  if(path==="/api/admin/districts"&&method==="GET")return response({success:true,rows:(await env.DB.prepare("SELECT * FROM Districts WHERE Active=1 ORDER BY DistrictName").all()).results});
  if(path==="/api/admin/audit"&&method==="GET"){
    if(user.Role!=="ADMIN")return fail("Only ADMIN can view audit log.",403);
    return response({success:true,rows:(await env.DB.prepare("SELECT * FROM Audit_Log ORDER BY CreatedAt DESC LIMIT 500").all()).results});
  }
  if(path.startsWith("/api/"))return fail("API route not found.",404);
  return env.ASSETS.fetch(req);
}

export default {
  async fetch(request, env) {
    try {
      if(!env.SESSION_SECRET)return fail("Worker secret SESSION_SECRET is not configured.",500);
      return await route(request,env);
    } catch(e) {
      return fail("Server error: "+(e?.message||"unknown error"),500);
    }
  }
};
