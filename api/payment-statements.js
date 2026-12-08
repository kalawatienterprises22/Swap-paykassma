const { getPool } = require("./_lib/db");
const { sendJson, allowMethods } = require("./_lib/http");
const { verifyAdminToken } = require("./_lib/auth");
const crypto = require("crypto");

function parseCsv(text) {
  const rows=[]; let row=[], cell="", quoted=false;
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(quoted){ if(c==='"'&&text[i+1]==='"'){cell+='"';i++;} else if(c==='"') quoted=false; else cell+=c; }
    else if(c==='"') quoted=true;
    else if(c===','){row.push(cell);cell="";}
    else if(c==='\n'){row.push(cell);rows.push(row);row=[];cell="";}
    else if(c!=='\r') cell+=c;
  }
  row.push(cell); if(row.some(x=>x.trim())) rows.push(row);
  if(!rows.length) return [];
  const headers=rows.shift().map(h=>h.trim().toLowerCase().replace(/[^a-z0-9]/g,""));
  return rows.filter(r=>r.some(x=>String(x||"").trim())).map(r=>Object.fromEntries(headers.map((h,i)=>[h,String(r[i]||"").trim()])));
}
function pick(row,names){for(const n of names){if(row[n]!==undefined&&row[n]!=="")return row[n];}return "";}
function parseAmount(raw){const n=Number(String(raw).replace(/[₹,\s]/g,"").replace(/^INR/i,""));return Number.isFinite(n)?Math.abs(n):0;}
function direction(row){
 const d=(pick(row,["type","creditdebit","drcr","transactiontype","mode"])+" "+pick(row,["creditdebitindicator","crdr"])).toLowerCase();
 if(/credit|\bcr\b|received|deposit/.test(d))return "CREDIT";
 if(/debit|\bdr\b|withdraw|sent|paid/.test(d))return "DEBIT";
 if(row.credit||row.deposit||row.creditamount)return "CREDIT";
 if(row.debit||row.withdrawal||row.debitamount)return "DEBIT";
 return "UNKNOWN";
}
function parseDate(raw){if(!raw)return null;let d=new Date(raw);if(Number.isNaN(d.getTime())){const m=String(raw).match(/^(\\d{1,2})[/-](\\d{1,2})[/-](\\d{2,4})(?:\\s+(\\d{1,2}):(\\d{2})(?::(\\d{2}))?)?$/);if(m){let y=Number(m[3]);if(y<100)y+=2000;d=new Date(y,Number(m[2])-1,Number(m[1]),Number(m[4]||0),Number(m[5]||0),Number(m[6]||0));}}return Number.isNaN(d.getTime())?null:d.toISOString();}
async function auth(req,res){const h=req.headers.authorization||"",t=h.startsWith("Bearer ")?h.slice(7):"";if(!t){sendJson(res,401,{ok:false,message:"Authentication required"});return null;}try{return await verifyAdminToken(t);}catch{sendJson(res,401,{ok:false,message:"Invalid or expired session"});return null;}}
module.exports=async(req,res)=>{
 if(!allowMethods(req,res,["GET","POST"]))return;
 const actor=await auth(req,res);if(!actor)return;
 if(!["ADMIN","SUPER_ADMIN"].includes(actor.role))return sendJson(res,403,{ok:false,message:"Statement upload and reconciliation are restricted to Admin and Super Admin"});
 const pool=getPool();
 const scope=actor.role==="ADMIN"?"AND parent_admin_id=$1":"";
 if(req.method==="GET"){
  if(req.query?.merchants==="1"){
   const vals=actor.role==="ADMIN"?[actor.sub]:[];
   const m=await pool.query(`SELECT id,user_id,display_name FROM sp_users WHERE role='MERCHANT' ${scope} ORDER BY display_name,user_id`,vals);
   return sendJson(res,200,{ok:true,merchants:m.rows});
  }
  if(req.query?.accounts_for){
   const merchantId=String(req.query.accounts_for);
   const m=await pool.query(`SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' ${scope}`,actor.role==="ADMIN"?[merchantId,actor.sub]:[merchantId]);
   if(!m.rowCount)return sendJson(res,404,{ok:false,message:"Merchant not found in your scope"});
   const a=await pool.query("SELECT id,account_name,provider_label FROM sp_merchant_accounts WHERE merchant_id=$1 AND status='APPROVED' ORDER BY account_name",[merchantId]);
   return sendJson(res,200,{ok:true,accounts:a.rows});
  }
  const vals=actor.role==="ADMIN"?[actor.sub]:[];
  const rows=await pool.query(`SELECT r.*,u.user_id,u.display_name,a.account_name,a.provider_label
   FROM sp_payment_statement_rows r JOIN sp_users u ON u.id=r.merchant_id
   JOIN sp_merchant_accounts a ON a.id=r.account_id
   WHERE (${actor.role==="ADMIN"?"u.parent_admin_id=$1":"TRUE"})
   ORDER BY r.created_at DESC LIMIT 500`,vals);
  return sendJson(res,200,{ok:true,rows:rows.rows});
 }
 const b=req.body||{};
 if(b.action==="upload"){
  const merchantId=String(b.merchant_id||""),accountId=String(b.account_id||""),fileName=String(b.file_name||"statement.csv").slice(0,180);
  if(!/^[0-9a-f-]{36}$/i.test(merchantId)||!/^[0-9a-f-]{36}$/i.test(accountId))return sendJson(res,400,{ok:false,message:"Select a Merchant and approved payment account"});
  const raw=String(b.csv_base64||"");
  if(!raw||raw.length>1400000)return sendJson(res,400,{ok:false,message:"Upload a CSV file up to 1 MB"});
  let csv;try{csv=Buffer.from(raw,"base64").toString("utf8");}catch{return sendJson(res,400,{ok:false,message:"Invalid CSV file"});}
  const parsed=parseCsv(csv);if(!parsed.length)return sendJson(res,400,{ok:false,message:"No transaction rows found in CSV"});
  const m=await pool.query(`SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' ${scope}`,actor.role==="ADMIN"?[merchantId,actor.sub]:[merchantId]);
  if(!m.rowCount)return sendJson(res,404,{ok:false,message:"Merchant not found in your assigned scope"});
  const a=await pool.query("SELECT id FROM sp_merchant_accounts WHERE id=$1 AND merchant_id=$2 AND status='APPROVED'",[accountId,merchantId]);
  if(!a.rowCount)return sendJson(res,400,{ok:false,message:"Select an approved payment account belonging to this Merchant"});
  const prepared=[];
  for(const row of parsed){
   const amount=parseAmount(pick(row,["amount","transactionamount","txnamount","creditamount","debitamount","withdrawalamount"]));
   if(!amount)continue;
   const ref=pick(row,["utr","utrno","rrn","upireferenceno","upirefno","transactionid","txn id","txnno","referenceno","reference"]);
   const dir=direction(row);
   const dt=parseDate(pick(row,["date","transactiondate","txndate","valuedate","timestamp"]));
   const desc=pick(row,["narration","description","remarks","details","particulars","transactiondetails"]).slice(0,1000);
   const stableRef=ref.slice(0,120)||("NOREF-"+crypto.createHash("sha256").update([amount.toFixed(2),dir,dt||"",desc].join("|")).digest("hex").slice(0,24));
   prepared.push({amount,ref:stableRef,dir,dt,desc});
  }
  if(!prepared.length)return sendJson(res,400,{ok:false,message:"No valid amount rows found. CSV must include Amount and transaction reference columns."});
  if(prepared.length>5000)return sendJson(res,400,{ok:false,message:"Maximum 5,000 statement rows per upload"});
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   const up=await client.query("INSERT INTO sp_payment_statement_uploads(merchant_id,account_id,uploaded_by,file_name,row_count) VALUES($1,$2,$3,$4,$5) RETURNING id",[merchantId,accountId,actor.sub,fileName,prepared.length]);
   let inserted=0,matched=0,duplicates=0;
   for(const x of prepared){
    let match=null;
    if(x.ref){const q=await client.query("SELECT id,status,ledger_entry_id FROM sp_payment_notifications WHERE merchant_id=$1 AND account_id=$2 AND upper(transaction_reference)=upper($3) ORDER BY received_at DESC LIMIT 1",[merchantId,accountId,x.ref]);match=q.rows[0]||null;}
    let status=x.dir==="DEBIT"?"STATEMENT_DEBIT":match?.ledger_entry_id?"MATCHED_AUTO_DEBITED":match?"MATCHED_NEEDS_REVIEW":x.dir==="CREDIT"?"UNMATCHED_CREDIT":"NEEDS_REVIEW";
    const note=x.dir==="DEBIT"?"Outgoing statement transaction; no Paykassma debit created":match?.ledger_entry_id?"Matched to notification already posted in Ledger":match?"Notification found but no Ledger debit; Admin review required":x.dir==="CREDIT"?"Credit not matched to a push notification; Admin review required":"Direction unclear; no Ledger entry created";
    const q=await client.query(`INSERT INTO sp_payment_statement_rows(upload_id,merchant_id,account_id,transaction_reference,amount_inr,direction,transaction_at,description,status,matched_notification_id,review_note)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING RETURNING id`,
      [up.rows[0].id,merchantId,accountId,x.ref||null,x.amount.toFixed(2),x.dir,x.dt,x.desc,status,match?.id||null,note]);
    if(q.rowCount){inserted++;if(match)matched++;}else duplicates++;
   }
   await client.query("UPDATE sp_payment_statement_uploads SET row_count=$1 WHERE id=$2",[inserted,up.rows[0].id]);
   await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'PAYMENT_STATEMENT_UPLOADED','MERCHANT',$2,$3)",[actor.sub,merchantId,JSON.stringify({upload_id:up.rows[0].id,file_name:fileName,inserted,matched,duplicates})]);
   await client.query("COMMIT");
   return sendJson(res,201,{ok:true,upload_id:up.rows[0].id,inserted,matched,duplicates,message:"Statement imported. Matched entries were not debited again; unmatched credits remain for Admin review."});
  }catch(e){await client.query("ROLLBACK");console.error("Statement upload error:",e.message);return sendJson(res,500,{ok:false,message:"Unable to import statement"});}
  finally{client.release();}
 }
 if(b.action==="approve_debit"){
  const rowId=String(b.row_id||"");if(!/^[0-9a-f-]{36}$/i.test(rowId))return sendJson(res,400,{ok:false,message:"Invalid statement row"});
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   const q=await client.query(`SELECT r.*,u.parent_admin_id,u.status AS merchant_status FROM sp_payment_statement_rows r JOIN sp_users u ON u.id=r.merchant_id WHERE r.id=$1 AND (${actor.role==="ADMIN"?"u.parent_admin_id=$2":"TRUE"}) FOR UPDATE OF r,u`,actor.role==="ADMIN"?[rowId,actor.sub]:[rowId]);
   if(!q.rowCount){await client.query("ROLLBACK");return sendJson(res,404,{ok:false,message:"Statement row not found in your scope"});}
   const r=q.rows[0];if(r.direction!=="CREDIT"||!["UNMATCHED_CREDIT","MATCHED_NEEDS_REVIEW","NEEDS_REVIEW"].includes(r.status)){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Only unposted incoming credits can be approved"});}
   if(r.ledger_entry_id){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"This statement row already has a Ledger entry"});}
   if(r.merchant_status!=="ACTIVE"){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Merchant account is not active"});}
   const ref="STMT-"+r.account_id+"-"+(r.transaction_reference||r.id).replace(/[^A-Za-z0-9_-]/g,"").slice(0,70);
   const prior=await client.query("SELECT id FROM sp_ledger WHERE merchant_id=$1 AND reference=$2",[r.merchant_id,ref]);
   if(prior.rowCount){await client.query("UPDATE sp_payment_statement_rows SET status='MATCHED_AUTO_DEBITED',ledger_entry_id=$2 WHERE id=$1",[r.id,prior.rows[0].id]);await client.query("COMMIT");return sendJson(res,200,{ok:true,duplicate:true});}
   const bal=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS balance FROM sp_ledger WHERE merchant_id=$1",[r.merchant_id]);
   if(Number(bal.rows[0].balance)+0.000001<Number(r.amount_inr)){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Insufficient Paykassma balance; no debit posted"});}
   const entry=await client.query("INSERT INTO sp_ledger(merchant_id,reference,entry_type,amount_inr,description,created_by,account_id) VALUES($1,$2,'PAYMENT',$3,$4,$5,$6) RETURNING id",[r.merchant_id,ref,-Number(r.amount_inr),("Statement-approved debit · "+(r.transaction_reference||"No UTR")+" · "+r.description).slice(0,240),actor.sub,r.account_id]);
   await client.query("UPDATE sp_payment_statement_rows SET status='STATEMENT_DEBITED',ledger_entry_id=$2,review_note='Admin approved debit from uploaded statement' WHERE id=$1",[r.id,entry.rows[0].id]);
   if(r.matched_notification_id)await client.query("UPDATE sp_payment_notifications SET status='AUTO_DEBITED',ledger_entry_id=$2,processing_note='Ledger debit verified from uploaded payment statement' WHERE id=$1 AND ledger_entry_id IS NULL",[r.matched_notification_id,entry.rows[0].id]);
   await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'STATEMENT_ROW_DEBIT_APPROVED','MERCHANT',$2,$3)",[actor.sub,r.merchant_id,JSON.stringify({statement_row_id:r.id,ledger_entry_id:entry.rows[0].id,amount_inr:r.amount_inr,reference:r.transaction_reference})]);
   await client.query("COMMIT");return sendJson(res,200,{ok:true,ledger_entry_id:entry.rows[0].id,message:"Statement credit verified and Paykassma Ledger debited."});
  }catch(e){await client.query("ROLLBACK");if(e.code==="23505")return sendJson(res,409,{ok:false,message:"Transaction already exists in Ledger"});console.error("Statement approval error:",e.message);return sendJson(res,500,{ok:false,message:"Unable to approve statement debit"});}
  finally{client.release();}
 }
 return sendJson(res,400,{ok:false,message:"Unsupported statement action"});
};
