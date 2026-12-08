const { getPool } = require("./_lib/db");
const { sendJson, allowMethods } = require("./_lib/http");
const { verifyAdminToken } = require("./_lib/auth");


function statementCsv(text) {
  const rows=[]; let row=[], cell="", quoted=false;
  for(let i=0;i<text.length;i++){const ch=text[i];if(quoted){if(ch==='"'&&text[i+1]==='"'){cell+='"';i++;}else if(ch==='"')quoted=false;else cell+=ch;}else if(ch==='"')quoted=true;else if(ch===','){row.push(cell);cell="";}else if(ch==='\\n'){row.push(cell);rows.push(row);row=[];cell="";}else if(ch!=='\\r')cell+=ch;}
  row.push(cell);if(row.some(v=>v.trim()))rows.push(row);if(!rows.length)return [];
  const headers=rows.shift().map(v=>v.trim().toLowerCase().replace(/[^a-z0-9]/g,""));
  return rows.filter(r=>r.some(v=>String(v||"").trim())).map(r=>Object.fromEntries(headers.map((h,i)=>[h,String(r[i]||"").trim()])));
}
function statementPick(row,names){for(const n of names)if(row[n]!==undefined&&row[n]!=="")return row[n];return "";}
function statementAmount(raw){const n=Number(String(raw).replace(/[₹,\\s]/g,"").replace(/^INR/i,""));return Number.isFinite(n)?Math.abs(n):0;}
function statementDirection(row){const d=(statementPick(row,["type","creditdebit","drcr","transactiontype","mode"])+" "+statementPick(row,["creditdebitindicator","crdr"])).toLowerCase();if(/credit|\\bcr\\b|received|deposit/.test(d)||row.credit||row.deposit||row.creditamount)return "CREDIT";if(/debit|\\bdr\\b|withdraw|sent|paid/.test(d)||row.debit||row.withdrawal||row.debitamount)return "DEBIT";return "UNKNOWN";}
function statementDate(raw){if(!raw)return null;let d=new Date(raw);if(Number.isNaN(d.getTime())){const m=String(raw).match(/^(\\d{1,2})[/-](\\d{1,2})[/-](\\d{2,4})(?:\\s+(\\d{1,2}):(\\d{2})(?::(\\d{2}))?)?$/);if(m){let y=Number(m[3]);if(y<100)y+=2000;d=new Date(y,Number(m[2])-1,Number(m[1]),Number(m[4]||0),Number(m[5]||0),Number(m[6]||0));}}return Number.isNaN(d.getTime())?null:d.toISOString();}
async function handlePaymentStatements(req,res,actor,pool){
  if(!["ADMIN","SUPER_ADMIN"].includes(actor.role))return sendJson(res,403,{ok:false,message:"Statement upload and reconciliation are restricted to Admin and Super Admin"});
  const scope=actor.role==="ADMIN"?"AND parent_admin_id=$1":"";
  if(req.method==="GET"){
    if(req.query?.merchants==="1"){const vals=actor.role==="ADMIN"?[actor.sub]:[];const m=await pool.query(`SELECT id,user_id,display_name FROM sp_users WHERE role='MERCHANT' ${scope} ORDER BY display_name,user_id`,vals);return sendJson(res,200,{ok:true,merchants:m.rows});}
    if(req.query?.accounts_for){const mid=String(req.query.accounts_for);const m=await pool.query(`SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' ${scope}`,actor.role==="ADMIN"?[mid,actor.sub]:[mid]);if(!m.rowCount)return sendJson(res,404,{ok:false,message:"Merchant not found in your scope"});const a=await pool.query("SELECT id,account_name,provider_label FROM sp_merchant_accounts WHERE merchant_id=$1 AND status='APPROVED' ORDER BY account_name",[mid]);return sendJson(res,200,{ok:true,accounts:a.rows});}
    const vals=actor.role==="ADMIN"?[actor.sub]:[];const rows=await pool.query(`SELECT r.*,u.user_id,u.display_name,a.account_name,a.provider_label FROM sp_payment_statement_rows r JOIN sp_users u ON u.id=r.merchant_id JOIN sp_merchant_accounts a ON a.id=r.account_id WHERE ${actor.role==="ADMIN"?"u.parent_admin_id=$1":"TRUE"} ORDER BY r.created_at DESC LIMIT 500`,vals);return sendJson(res,200,{ok:true,rows:rows.rows});
  }
  const b=req.body||{};
  if(b.action==="payment_statement_upload"){
    const mid=String(b.merchant_id||""),aid=String(b.account_id||""),file=String(b.file_name||"statement.csv").slice(0,180),raw=String(b.csv_base64||"");
    if(!/^[0-9a-f-]{36}$/i.test(mid)||!/^[0-9a-f-]{36}$/i.test(aid))return sendJson(res,400,{ok:false,message:"Select a Merchant and approved payment account"});
    if(!raw||raw.length>1400000)return sendJson(res,400,{ok:false,message:"Upload a CSV file up to 1 MB"});
    const csv=Buffer.from(raw,"base64").toString("utf8"),parsed=statementCsv(csv);if(!parsed.length)return sendJson(res,400,{ok:false,message:"No transaction rows found in CSV"});
    const m=await pool.query(`SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' ${scope}`,actor.role==="ADMIN"?[mid,actor.sub]:[mid]);if(!m.rowCount)return sendJson(res,404,{ok:false,message:"Merchant not found in your assigned scope"});
    const a=await pool.query("SELECT id FROM sp_merchant_accounts WHERE id=$1 AND merchant_id=$2 AND status='APPROVED'",[aid,mid]);if(!a.rowCount)return sendJson(res,400,{ok:false,message:"Select an approved payment account belonging to this Merchant"});
    const rows=[];for(const row of parsed){const amount=statementAmount(statementPick(row,["amount","transactionamount","txnamount","creditamount","debitamount","withdrawalamount"]));if(!amount)continue;const ref=statementPick(row,["utr","utrno","rrn","upireferenceno","upirefno","transactionid","txn id","txnno","referenceno","reference"]);const dir=statementDirection(row);const dt=statementDate(statementPick(row,["date","transactiondate","txndate","valuedate","timestamp"]));const desc=statementPick(row,["narration","description","remarks","details","particulars","transactiondetails"]).slice(0,1000);rows.push({amount,ref:ref.slice(0,120)||("NOREF-"+require("crypto").createHash("sha256").update([amount.toFixed(2),dir,dt||"",desc].join("|")).digest("hex").slice(0,24)),dir,dt,desc});}
    if(!rows.length)return sendJson(res,400,{ok:false,message:"No valid amount rows found. CSV must include Amount and transaction reference columns"});if(rows.length>5000)return sendJson(res,400,{ok:false,message:"Maximum 5,000 statement rows per upload"});
    const client=await pool.connect();try{await client.query("BEGIN");const up=await client.query("INSERT INTO sp_payment_statement_uploads(merchant_id,account_id,uploaded_by,file_name,row_count) VALUES($1,$2,$3,$4,$5) RETURNING id",[mid,aid,actor.sub,file,rows.length]);let inserted=0,matched=0,duplicates=0;
      for(const x of rows){let match=null;if(x.ref&&!x.ref.startsWith("NOREF-")){const q=await client.query("SELECT id,status,ledger_entry_id FROM sp_payment_notifications WHERE merchant_id=$1 AND account_id=$2 AND upper(transaction_reference)=upper($3) ORDER BY received_at DESC LIMIT 1",[mid,aid,x.ref]);match=q.rows[0]||null;}
        const status=x.dir==="DEBIT"?"STATEMENT_DEBIT":match?.ledger_entry_id?"MATCHED_AUTO_DEBITED":match?"MATCHED_NEEDS_REVIEW":x.dir==="CREDIT"?"UNMATCHED_CREDIT":"NEEDS_REVIEW";
        const note=x.dir==="DEBIT"?"Outgoing statement transaction; no Paykassma debit created":match?.ledger_entry_id?"Matched to notification already posted in Ledger":match?"Notification found but no Ledger debit; Admin review required":x.dir==="CREDIT"?"Credit not matched to a push notification; Admin review required":"Direction unclear; no Ledger entry created";
        const q=await client.query(`INSERT INTO sp_payment_statement_rows(upload_id,merchant_id,account_id,transaction_reference,amount_inr,direction,transaction_at,description,status,matched_notification_id,review_note) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING RETURNING id`,[up.rows[0].id,mid,aid,x.ref,x.amount.toFixed(2),x.dir,x.dt,x.desc,status,match?.id||null,note]);if(q.rowCount){inserted++;if(match)matched++;}else duplicates++;
      }
      await client.query("UPDATE sp_payment_statement_uploads SET row_count=$1 WHERE id=$2",[inserted,up.rows[0].id]);await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'PAYMENT_STATEMENT_UPLOADED','MERCHANT',$2,$3)",[actor.sub,mid,JSON.stringify({upload_id:up.rows[0].id,file_name:file,inserted,matched,duplicates})]);await client.query("COMMIT");return sendJson(res,201,{ok:true,upload_id:up.rows[0].id,inserted,matched,duplicates,message:"Statement imported. Matched entries were not debited again; unmatched credits remain for Admin review."});
    }catch(e){await client.query("ROLLBACK");console.error("Statement upload error:",e.message);return sendJson(res,500,{ok:false,message:"Unable to import statement"});}finally{client.release();}
  }
  if(b.action==="payment_statement_approve_debit"){
    const id=String(b.row_id||"");if(!/^[0-9a-f-]{36}$/i.test(id))return sendJson(res,400,{ok:false,message:"Invalid statement row"});const client=await pool.connect();try{await client.query("BEGIN");const q=await client.query(`SELECT r.*,u.parent_admin_id,u.status AS merchant_status FROM sp_payment_statement_rows r JOIN sp_users u ON u.id=r.merchant_id WHERE r.id=$1 AND ${actor.role==="ADMIN"?"u.parent_admin_id=$2":"TRUE"} FOR UPDATE OF r,u`,actor.role==="ADMIN"?[id,actor.sub]:[id]);if(!q.rowCount){await client.query("ROLLBACK");return sendJson(res,404,{ok:false,message:"Statement row not found in your scope"});}const r=q.rows[0];if(r.direction!=="CREDIT"||!["UNMATCHED_CREDIT","MATCHED_NEEDS_REVIEW","NEEDS_REVIEW"].includes(r.status)||r.ledger_entry_id){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Only unposted incoming credits can be approved"});}if(r.merchant_status!=="ACTIVE"){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Merchant account is not active"});}const ref="STMT-"+r.account_id+"-"+String(r.transaction_reference||r.id).replace(/[^A-Za-z0-9_-]/g,"").slice(0,70);const prior=await client.query("SELECT id FROM sp_ledger WHERE merchant_id=$1 AND reference=$2",[r.merchant_id,ref]);if(prior.rowCount){await client.query("UPDATE sp_payment_statement_rows SET status='STATEMENT_DEBITED',ledger_entry_id=$2 WHERE id=$1",[r.id,prior.rows[0].id]);await client.query("COMMIT");return sendJson(res,200,{ok:true,duplicate:true});}const bal=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS balance FROM sp_ledger WHERE merchant_id=$1",[r.merchant_id]);if(Number(bal.rows[0].balance)+0.000001<Number(r.amount_inr)){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Insufficient Paykassma balance; no debit posted"});}const entry=await client.query("INSERT INTO sp_ledger(merchant_id,reference,entry_type,amount_inr,description,created_by,account_id) VALUES($1,$2,'PAYMENT',$3,$4,$5,$6) RETURNING id",[r.merchant_id,ref,-Number(r.amount_inr),("Statement-approved debit · "+r.transaction_reference+" · "+r.description).slice(0,240),actor.sub,r.account_id]);await client.query("UPDATE sp_payment_statement_rows SET status='STATEMENT_DEBITED',ledger_entry_id=$2,review_note='Admin approved debit from uploaded statement' WHERE id=$1",[r.id,entry.rows[0].id]);if(r.matched_notification_id)await client.query("UPDATE sp_payment_notifications SET status='AUTO_DEBITED',ledger_entry_id=$2,processing_note='Ledger debit verified from uploaded payment statement' WHERE id=$1 AND ledger_entry_id IS NULL",[r.matched_notification_id,entry.rows[0].id]);await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'STATEMENT_ROW_DEBIT_APPROVED','MERCHANT',$2,$3)",[actor.sub,r.merchant_id,JSON.stringify({statement_row_id:r.id,ledger_entry_id:entry.rows[0].id,amount_inr:r.amount_inr,reference:r.transaction_reference})]);await client.query("COMMIT");return sendJson(res,200,{ok:true,ledger_entry_id:entry.rows[0].id,message:"Statement credit verified and Paykassma Ledger debited."});}catch(e){await client.query("ROLLBACK");if(e.code==="23505")return sendJson(res,409,{ok:false,message:"Transaction already exists in Ledger"});console.error("Statement approval error:",e.message);return sendJson(res,500,{ok:false,message:"Unable to approve statement debit"});}finally{client.release();}
  }
  return sendJson(res,400,{ok:false,message:"Unsupported statement action"});
}

async function authenticate(req,res) {
  const h=req.headers.authorization||"", token=h.startsWith("Bearer ")?h.slice(7):"";
  if(!token){sendJson(res,401,{ok:false,message:"Authentication required"});return null;}
  try{return await verifyAdminToken(token);}catch{sendJson(res,401,{ok:false,message:"Invalid or expired session"});return null;}
}

module.exports = async (req,res) => {
  if(!allowMethods(req,res,["GET","POST","PATCH"])) return;
  const actor=await authenticate(req,res);
  if(!actor) return;
  if(!["SUPER_ADMIN","ADMIN","MERCHANT"].includes(actor.role)) return sendJson(res,403,{ok:false,message:"Access denied"});
  const pool=getPool();
  if (String(req.query?.resource || "") === "payment-statements" || ["payment_statement_upload","payment_statement_approve_debit"].includes(String(req.body?.action||""))) return handlePaymentStatements(req,res,actor,pool);

  if (String(req.query?.resource || "") === "withdrawals") {
    if (req.method === "GET") {
      const scope = actor.role === "MERCHANT" ? "w.merchant_id=$1" : actor.role === "ADMIN" ? "u.parent_admin_id=$1" : "TRUE";
      const values = actor.role === "SUPER_ADMIN" ? [] : [actor.sub];
      const result = await pool.query(
        `SELECT w.id,w.merchant_id,u.user_id,u.display_name,w.account_id,
                a.account_name,a.provider_label,a.account_details,w.amount_inr,
                w.status,w.requested_at,w.reviewed_at,w.review_note,w.payout_reference,w.paid_at
         FROM sp_withdrawal_requests w
         JOIN sp_users u ON u.id=w.merchant_id
         JOIN sp_merchant_accounts a ON a.id=w.account_id
         WHERE ${scope}
         ORDER BY w.requested_at DESC LIMIT 300`,
        values
      );
      return sendJson(res,200,{ok:true,requests:result.rows});
    }

    if (req.method === "POST") {
      if (actor.role !== "MERCHANT") return sendJson(res,403,{ok:false,message:"Only Merchants can request withdrawals"});
      const accountId=String(req.body?.account_id||"");
      const amount=Number(req.body?.amount_inr);
      if(!/^[0-9a-f-]{36}$/i.test(accountId)||!Number.isFinite(amount)||amount<=0||amount>100000000000)
        return sendJson(res,400,{ok:false,message:"Select an approved account and enter a valid amount"});
      const client=await pool.connect();
      try {
        await client.query("BEGIN");
        const account=await client.query("SELECT id FROM sp_merchant_accounts WHERE id=$1 AND merchant_id=$2 AND status='APPROVED' FOR UPDATE",[accountId,actor.sub]);
        if(!account.rowCount){await client.query("ROLLBACK");return sendJson(res,400,{ok:false,message:"Choose an approved withdrawal account"});}
        const merchant=await client.query("SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' AND status='ACTIVE' FOR UPDATE",[actor.sub]);
        if(!merchant.rowCount){await client.query("ROLLBACK");return sendJson(res,403,{ok:false,message:"Active Merchant account required"});}
        const balance=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS balance FROM sp_ledger WHERE merchant_id=$1",[actor.sub]);
        const reserved=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS reserved FROM sp_withdrawal_requests WHERE merchant_id=$1 AND status IN ('PENDING','APPROVED')",[actor.sub]);
        const available=Number(balance.rows[0].balance)-Number(reserved.rows[0].reserved);
        if(amount>available+0.000001){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Insufficient available balance after pending withdrawal reservations",available_inr:Math.max(0,available)});}
        const saved=await client.query("INSERT INTO sp_withdrawal_requests(merchant_id,account_id,amount_inr) VALUES($1,$2,$3) RETURNING id,amount_inr,status,requested_at",[actor.sub,accountId,amount.toFixed(2)]);
        await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'WITHDRAWAL_REQUESTED','WITHDRAWAL',$2,$3)",[actor.sub,saved.rows[0].id,JSON.stringify({account_id:accountId,amount_inr:amount})]);
        await client.query("COMMIT");
        return sendJson(res,201,{ok:true,request:saved.rows[0],message:"Withdrawal request submitted for Admin review. No money has been transferred."});
      } catch(e) { await client.query("ROLLBACK"); throw e; }
      finally { client.release(); }
    }

    if(actor.role==="MERCHANT") return sendJson(res,403,{ok:false,message:"Admin review required"});
    const id=String(req.body?.id||""), action=String(req.body?.action||""), note=String(req.body?.review_note||"").trim().slice(0,500);
    if(!/^[0-9a-f-]{36}$/i.test(id)||!["approve","reject","mark_paid"].includes(action))
      return sendJson(res,400,{ok:false,message:"Invalid withdrawal review action"});
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      const q=await client.query(
        `SELECT w.*,u.parent_admin_id FROM sp_withdrawal_requests w
         JOIN sp_users u ON u.id=w.merchant_id
         WHERE w.id=$1 AND ($2='SUPER_ADMIN' OR ($2='ADMIN' AND u.parent_admin_id=$3))
         FOR UPDATE OF w,u`,
        [id,actor.role,actor.sub]
      );
      if(!q.rowCount){await client.query("ROLLBACK");return sendJson(res,404,{ok:false,message:"Withdrawal request not found in your assigned scope"});}
      const w=q.rows[0];
      if(action==="approve"||action==="reject"){
        if(w.status!=="PENDING"){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Only pending requests can be approved or rejected"});}
        const next=action==="approve"?"APPROVED":"REJECTED";
        const saved=await client.query("UPDATE sp_withdrawal_requests SET status=$1,reviewed_by=$2,reviewed_at=now(),review_note=$3 WHERE id=$4 RETURNING id,status,amount_inr",[next,actor.sub,note,id]);
        await client.query("INSERT INTO sp_notifications(user_id,title,message,category) VALUES($1,$2,$3,'WITHDRAWAL')",[w.merchant_id,next==="APPROVED"?"Withdrawal approved":"Withdrawal rejected",next==="APPROVED"?"Your withdrawal request was approved. Payout is not yet confirmed.":"Your withdrawal request was rejected. "+note]);
        await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,$2,'WITHDRAWAL',$3,$4)",[actor.sub,"WITHDRAWAL_"+next,id,JSON.stringify({amount_inr:w.amount_inr,review_note:note})]);
        await client.query("COMMIT");
        return sendJson(res,200,{ok:true,request:saved.rows[0]});
      }
      if(w.status!=="APPROVED"){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Only approved requests can be marked paid"});}
      const payoutReference=String(req.body?.payout_reference||"").trim();
      if(payoutReference.length<4||payoutReference.length>120){await client.query("ROLLBACK");return sendJson(res,400,{ok:false,message:"Enter the external bank / UPI transfer reference after completing the transfer"});}
      await client.query("SELECT id FROM sp_users WHERE id=$1 FOR UPDATE",[w.merchant_id]);
      const balance=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS balance FROM sp_ledger WHERE merchant_id=$1",[w.merchant_id]);
      const reserved=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS reserved FROM sp_withdrawal_requests WHERE merchant_id=$1 AND status IN ('PENDING','APPROVED') AND id<>$2",[w.merchant_id,id]);
      if(Number(balance.rows[0].balance)-Number(reserved.rows[0].reserved)<Number(w.amount_inr)-0.000001){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Available balance is no longer sufficient to complete this payout"});}
      const ledgerReference="WITHDRAWAL-"+id;
      await client.query("INSERT INTO sp_ledger(merchant_id,reference,entry_type,amount_inr,description,created_by,account_id) VALUES($1,$2,'PAYMENT',$3,$4,$5,$6)",[w.merchant_id,ledgerReference,-Number(w.amount_inr),"Withdrawal payout · "+payoutReference,actor.sub,w.account_id]);
      const saved=await client.query("UPDATE sp_withdrawal_requests SET status='PAID',reviewed_by=$1,reviewed_at=COALESCE(reviewed_at,now()),payout_reference=$2,paid_at=now(),review_note=$3 WHERE id=$4 RETURNING id,status,amount_inr,payout_reference,paid_at",[actor.sub,payoutReference,note,id]);
      await client.query("INSERT INTO sp_notifications(user_id,title,message,category) VALUES($1,'Withdrawal paid',$2,'WITHDRAWAL')",[w.merchant_id,"Your withdrawal of INR "+Number(w.amount_inr).toFixed(2)+" was marked paid. Reference: "+payoutReference]);
      await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'WITHDRAWAL_PAID','WITHDRAWAL',$2,$3)",[actor.sub,id,JSON.stringify({amount_inr:w.amount_inr,payout_reference:payoutReference,ledger_reference:ledgerReference})]);
      await client.query("COMMIT");
      return sendJson(res,200,{ok:true,request:saved.rows[0],message:"Payout recorded. This endpoint does not initiate a bank transfer."});
    } catch(e) {
      await client.query("ROLLBACK");
      if(e.code==="23505") return sendJson(res,409,{ok:false,message:"This payout reference or ledger entry has already been used"});
      throw e;
    } finally { client.release(); }
  }

  if(req.method==="GET"){
    if(String(req.query?.portal||"")==="merchant" && actor.role!=="MERCHANT") return sendJson(res,403,{ok:false,message:"Merchant dashboard access is only available to Merchant accounts. Please use your role dashboard."});
    try{
      const scope = actor.role==="MERCHANT" ? "u.id=$1" : actor.role==="ADMIN" ? "u.parent_admin_id=$1" : "TRUE";
      const values=actor.role==="SUPER_ADMIN"?[]:[actor.sub];
      const [summary,entries,accountBreakdown]=await Promise.all([
        pool.query(
          `SELECT u.id AS merchant_id,u.user_id,u.display_name,
             COALESCE(SUM(l.amount_inr),0)::numeric(20,2) AS balance_inr,
             COALESCE(SUM(l.amount_inr) FILTER (WHERE l.amount_inr>0),0)::numeric(20,2) AS total_credited,
             COALESCE(-SUM(l.amount_inr) FILTER (WHERE l.amount_inr<0),0)::numeric(20,2) AS total_debited,
             COALESCE(-SUM(l.amount_inr) FILTER (WHERE l.entry_type='COMMISSION' AND l.amount_inr<0),0)::numeric(20,2) AS total_commission,
             COALESCE(-SUM(l.amount_inr) FILTER (WHERE l.entry_type='CHARGE' AND l.amount_inr<0),0)::numeric(20,2) AS total_charges
           FROM sp_users u LEFT JOIN sp_ledger l ON l.merchant_id=u.id
           WHERE ${scope} AND u.role='MERCHANT'
           GROUP BY u.id,u.user_id,u.display_name ORDER BY u.display_name`,
          values
        ),
        pool.query(
          `SELECT l.id,l.merchant_id,u.user_id,u.display_name,l.reference,l.entry_type,
             l.amount_inr,l.description,l.created_at,l.account_id,a.account_name,a.provider_label
           FROM sp_ledger l JOIN sp_users u ON u.id=l.merchant_id
           LEFT JOIN sp_merchant_accounts a ON a.id=l.account_id
           WHERE ${scope}
           ORDER BY l.created_at DESC LIMIT 300`,
          values
        ),
        pool.query(
          `SELECT a.id AS account_id,a.merchant_id,u.user_id,a.account_name,a.provider_label,
             COALESCE(-SUM(l.amount_inr) FILTER (WHERE l.amount_inr<0),0)::numeric(20,2) AS total_debited,
             COUNT(l.id)::integer AS transaction_count
           FROM sp_merchant_accounts a
           JOIN sp_users u ON u.id=a.merchant_id
           LEFT JOIN sp_ledger l ON l.account_id=a.id AND l.merchant_id=a.merchant_id
           WHERE ${scope} AND a.status='APPROVED'
           GROUP BY a.id,a.merchant_id,u.user_id,a.account_name,a.provider_label
           ORDER BY a.account_name`,
          values
        )
      ]);
      const totals=summary.rows.reduce((a,r)=>({
        deposited:a.deposited+Number(r.total_credited),
        paid:a.paid+Number(r.total_debited),
        commission:a.commission+Number(r.total_commission),
        charges:a.charges+Number(r.total_charges),
        balance:a.balance+Number(r.balance_inr)
      }),{deposited:0,paid:0,commission:0,charges:0,balance:0});
      if(actor.role==="MERCHANT"){
        const reserved=await pool.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS reserved FROM sp_withdrawal_requests WHERE merchant_id=$1 AND status IN ('PENDING','APPROVED')",[actor.sub]);
        totals.reserved=Number(reserved.rows[0].reserved);
        totals.balance-=totals.reserved;
      }
      return sendJson(res,200,{ok:true,merchants:summary.rows,entries:entries.rows,account_breakdown:accountBreakdown.rows,totals});
    }catch(e){
      console.error("Balance read error:",e.message);
      return sendJson(res,500,{ok:false,message:e.code==="42703"?"Run the latest parent-admin migration in Neon SQL Editor first.":"Balance data unavailable"});
    }
  }

  if(actor.role==="MERCHANT") return sendJson(res,403,{ok:false,message:"Merchant payment entries require a verified payment notification; manual balance changes are disabled"});
  const {merchant_id,type,amount,reference,description}=req.body||{};
  const allowed=["DEPOSIT","PAYMENT","MANUAL_CREDIT","MANUAL_DEBIT","COMMISSION","CHARGE"];
  const value=Number(amount);
  if(!allowed.includes(type)||!Number.isFinite(value)||value<=0||value>100000000000||
     typeof reference!=="string"||reference.trim().length<4||reference.trim().length>120){
    return sendJson(res,400,{ok:false,message:"Enter a valid type, amount and unique reference (at least 4 characters)"});
  }
  if(typeof merchant_id!=="string"||!/^[0-9a-f-]{36}$/i.test(merchant_id)) return sendJson(res,400,{ok:false,message:"Select a valid merchant"});
  if(type==="PAYMENT" && (!description||String(description).trim().length<2)) return sendJson(res,400,{ok:false,message:"Payment description is required"});

  const signedAmount=["DEPOSIT","MANUAL_CREDIT"].includes(type)?value:-value;
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const merchant=await client.query(
      `SELECT id,user_id FROM sp_users
       WHERE id=$1 AND role='MERCHANT' AND status='ACTIVE'
         AND ($2='SUPER_ADMIN' OR ($2='ADMIN' AND parent_admin_id=$3))
       FOR UPDATE`,
      [merchant_id,actor.role,actor.sub]
    );
    if(!merchant.rowCount){await client.query("ROLLBACK");return sendJson(res,404,{ok:false,message:"Active merchant not found in your assigned scope"});}
    if(signedAmount<0){
      const bal=await client.query("SELECT COALESCE(SUM(amount_inr),0)::numeric AS balance FROM sp_ledger WHERE merchant_id=$1",[merchant_id]);
      if(Number(bal.rows[0].balance)+signedAmount < -0.000001){await client.query("ROLLBACK");return sendJson(res,409,{ok:false,message:"Insufficient merchant balance"});}
    }
    const inserted=await client.query(
      `INSERT INTO sp_ledger(merchant_id,reference,entry_type,amount_inr,description,created_by)
       VALUES($1,$2,$3,$4,$5,$6)
       RETURNING id,merchant_id,reference,entry_type,amount_inr,description,created_at`,
      [merchant_id,reference.trim(),type,signedAmount,String(description||type).trim().slice(0,240),actor.sub]
    );
    await client.query("INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'BALANCE_LEDGER_ENTRY','MERCHANT',$2,$3)",
      [actor.sub,merchant_id,JSON.stringify({type,amount:value,reference:reference.trim()})]);
    await client.query("COMMIT");
    return sendJson(res,201,{ok:true,entry:inserted.rows[0]});
  }catch(e){
    await client.query("ROLLBACK");
    if(e.code==="23505") return sendJson(res,409,{ok:false,message:"This reference number has already been used"});
    console.error("Balance entry error:",e.message);
    return sendJson(res,500,{ok:false,message:e.code==="42703"?"Run the latest parent-admin migration in Neon SQL Editor first.":"Unable to save balance entry"});
  }finally{client.release();}
};
