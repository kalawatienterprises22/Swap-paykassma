const { getPool } = require("./_lib/db");
const { sendJson, allowMethods } = require("./_lib/http");
const { verifyAdminToken } = require("./_lib/auth");

const ALLOWED_PACKAGES = new Set([
  "com.google.android.apps.nbu.paisa.user",
  "com.phonepe.app",
  "com.bharatpe.app",
  "com.paytm.business"
]);

module.exports = async (req, res) => {
  if (!allowMethods(req, res, ["GET", "POST"])) return;
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return sendJson(res, 401, { ok: false, message: "Authentication required" });

  let actor;
  try {
    actor = await verifyAdminToken(token);
  } catch {
    return sendJson(res, 401, { ok: false, message: "Invalid or expired session" });
  }
  if (!["MERCHANT", "ADMIN", "SUPER_ADMIN"].includes(actor.role)) {
    return sendJson(res, 403, { ok: false, message: "Access denied" });
  }

  const body = req.body || {};
  const pool = getPool();

  if (req.method === "GET" && String(req.query?.my_accounts || "") === "1") {
    if (actor.role !== "MERCHANT") return sendJson(res,403,{ok:false,message:"Merchant account selection is only available in the Merchant APK"});
    const deviceId=String(req.query?.device_id||"").slice(0,80);
    try {
      const result=await pool.query(
        `SELECT a.id,a.account_name,a.provider_key,a.provider_label,a.status,
                d.device_id AS assigned_device_id,d.device_name AS assigned_device_name
         FROM sp_merchant_accounts a
         LEFT JOIN sp_merchant_devices d ON d.merchant_id=a.merchant_id AND d.account_id=a.id
         WHERE a.merchant_id=$1 AND a.status='APPROVED'
         ORDER BY a.submitted_at,a.account_name`,
        [actor.sub]
      );
      return sendJson(res,200,{ok:true,accounts:result.rows.map(a=>({...a,available:!a.assigned_device_id||a.assigned_device_id===deviceId,assigned_to_this_device:!!a.assigned_device_id&&a.assigned_device_id===deviceId}))});
    } catch(error) {
      console.error("Merchant account list error:",error.message);
      return sendJson(res,500,{ok:false,message:"Unable to load approved payment accounts"});
    }
  }
  if (req.method === "GET" && String(req.query?.devices || "") === "1") {
    if (actor.role === "MERCHANT") return sendJson(res,403,{ok:false,message:"Admin device monitoring access required"});
    const scope = actor.role === "ADMIN" ? "AND u.parent_admin_id=$1" : "";
    const values = actor.role === "ADMIN" ? [actor.sub] : [];
    try {
      const result = await pool.query(
        `SELECT u.id AS merchant_id,u.user_id,u.display_name,
                d.device_id,d.device_name,d.device_model,d.app_version,d.source_package,d.account_id,a.account_name,a.provider_label,
                d.last_seen_at,d.last_ip,
                (d.last_seen_at >= now() - interval '3 minutes') AS online
         FROM sp_users u
         LEFT JOIN sp_merchant_devices d ON d.merchant_id=u.id
         LEFT JOIN sp_merchant_accounts a ON a.id=d.account_id
         WHERE u.role='MERCHANT' ${scope}
         ORDER BY u.display_name NULLS LAST,u.user_id`,
        values
      );
      return sendJson(res,200,{ok:true,devices:result.rows,online_count:result.rows.filter(x=>x.online).length});
    } catch (error) {
      console.error("Merchant device status read error:",error.message);
      return sendJson(res,500,{ok:false,message:"Unable to load merchant device status. Run the merchant-multi-device-dashboard.sql migration first."});
    }
  }


  if (req.method === "GET" && String(req.query?.review || "") === "1") {
    if (actor.role === "MERCHANT") return sendJson(res,403,{ok:false,message:"Admin review access required"});
    const scope = actor.role === "ADMIN" ? "WHERE u.parent_admin_id=$1" : "";
    const values = actor.role === "ADMIN" ? [actor.sub] : [];
    const result = await pool.query(
      `SELECT n.id,n.merchant_id,u.user_id,u.display_name,n.source_package,
              n.notification_title,n.notification_text,n.posted_at,n.received_at,
              n.status,n.review_note,n.reviewed_at,n.amount_inr,
              n.transaction_reference,n.ledger_entry_id,n.processing_note,
              n.device_id,n.device_name,n.account_id,a.account_name,a.provider_label
       FROM sp_payment_notifications n
       JOIN sp_users u ON u.id=n.merchant_id
       LEFT JOIN sp_merchant_accounts a ON a.id=n.account_id
       ${scope}
       ORDER BY n.received_at DESC LIMIT 300`,
      values
    );
    return sendJson(res,200,{ok:true,notifications:result.rows});
  }

  if (req.method === "POST" && body.action === "heartbeat") {
    if (actor.role !== "MERCHANT") return sendJson(res,403,{ok:false,message:"Only merchant APK sessions can send device heartbeat"});
    const deviceId=String(body.device_id||"").slice(0,80);
    const deviceName=String(body.device_name||"").trim().slice(0,80);
    const accountId=String(body.account_id||"").trim()||null;
    const deviceModel=String(body.device_model||"").slice(0,120);
    const appVersion=String(body.app_version||"").slice(0,40);
    if (!/^[a-zA-Z0-9._:-]{8,80}$/.test(deviceId)) return sendJson(res,400,{ok:false,message:"Invalid device identifier"});
    const forwarded=String(req.headers["x-forwarded-for"]||"").split(",")[0].trim();
    const ip=forwarded || String(req.socket?.remoteAddress||"").slice(0,64) || null;
    try {
      if(accountId) {
        if(!/^[0-9a-f-]{36}$/i.test(accountId)) return sendJson(res,400,{ok:false,message:"Invalid payment account"});
        const approved=await pool.query("SELECT id FROM sp_merchant_accounts WHERE id=$1 AND merchant_id=$2 AND status='APPROVED'",[accountId,actor.sub]);
        if(!approved.rowCount) return sendJson(res,403,{ok:false,message:"Choose an approved payment account belonging to this Merchant"});
      }
      await pool.query(
        `INSERT INTO sp_merchant_devices
          (merchant_id,device_id,device_name,device_model,app_version,source_package,account_id,last_seen_at,last_ip,updated_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,now(),$8,now())
         ON CONFLICT(merchant_id,device_id) DO UPDATE SET
           device_name=EXCLUDED.device_name,device_model=EXCLUDED.device_model,
           app_version=EXCLUDED.app_version,account_id=EXCLUDED.account_id,
           last_seen_at=now(),last_ip=EXCLUDED.last_ip,updated_at=now()`,
        [actor.sub,deviceId,deviceName,deviceModel,appVersion,null,accountId,ip]
      );
      return sendJson(res,200,{ok:true,online:true,account_id:accountId,last_seen_at:new Date().toISOString()});
    } catch(error) {
      if(error.code==="23505") return sendJson(res,409,{ok:false,message:"This payment account is already linked to another phone. Select a different account or unlink it from the other device first."});
      console.error("Merchant device heartbeat error:",error.message);
      return sendJson(res,500,{ok:false,message:"Unable to update merchant device status"});
    }
  }

  if (actor.role !== "MERCHANT") return sendJson(res, 403, { ok: false, message: "Only merchant devices can submit payment notifications" });

  const targetMerchantId = actor.sub;
  const deviceId=String(body.device_id||"").slice(0,80);

  const sourcePackage = String(body.source_package || "");
  const notificationKey = String(body.notification_key || "");
  const title = String(body.title || "").slice(0, 300);
  const notificationText = String(body.notification_text || "").trim().slice(0, 5000);
  const postedAt = Number(body.posted_at);

  if (!/^[a-zA-Z0-9._:-]{8,80}$/.test(deviceId)) return sendJson(res,400,{ok:false,message:"Device identity missing. Reopen the APK and reconnect this phone."});
  if (!ALLOWED_PACKAGES.has(sourcePackage)) {
    return sendJson(res, 400, { ok: false, message: "Unsupported payment app" });
  }
  if (!/^[a-f0-9]{64}$/i.test(notificationKey) || notificationText.length < 2) {
    return sendJson(res, 400, { ok: false, message: "Invalid notification details" });
  }
  if (!Number.isFinite(postedAt) || postedAt < 1) {
    return sendJson(res, 400, { ok: false, message: "Invalid notification time" });
  }

  const combinedText = (title + " " + notificationText).replace(/\s+/g, " ").trim();
  const incomingPayment = /\b(received|credited|money received|payment received|you got|got paid|paid you|paid to you|collect request paid|credited to your account)\b/i.test(combinedText);
  const outgoingOrReversal = /\b(debited|sent to|paid to (?!you\b)|payment to|transferred to|withdrawn|refund|reversed|failed|declined|cashback)\b/i.test(combinedText);
  const amountMatch = combinedText.match(/(?:₹|\bINR\s*|\bRs\.?\s*)([0-9][0-9,]*(?:\.[0-9]{1,2})?)|\b([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(?:INR|Rs\.?)(?![A-Za-z])/i);
  const amountInr = amountMatch ? Number((amountMatch[1] || amountMatch[2]).replace(/,/g, "")) : 0;
  const utrMatch = combinedText.match(/\b(?:UTR|RRN|UPI\s*REF(?:ERENCE)?|TXN(?:\s*ID)?|TRANSACTION\s*(?:ID|REF(?:ERENCE)?))\s*(?:NO\.?\s*)?[:#-]?\s*([A-Z0-9]{6,30})\b/i);
  const transactionReference = utrMatch ? utrMatch[1].toUpperCase() : null;
  const canClassifyPayment = incomingPayment && !outgoingOrReversal &&
    Number.isFinite(amountInr) && amountInr > 0 && amountInr <= 100000000000;
  const deviceResult=await pool.query(
    `SELECT d.device_name,d.account_id,a.account_name,a.provider_label,a.status AS account_status
     FROM sp_merchant_devices d
     LEFT JOIN sp_merchant_accounts a ON a.id=d.account_id AND a.merchant_id=d.merchant_id
     WHERE d.merchant_id=$1 AND d.device_id=$2 LIMIT 1`,
    [targetMerchantId,deviceId]
  );
  const linkedDevice=deviceResult.rows[0]||null;
  const accountId=linkedDevice?.account_status==="APPROVED"?linkedDevice.account_id:null;
  const deviceName=linkedDevice?.device_name||"Unregistered phone";
  // Never debit from a notification unless both the assigned approved account
  // and a stable transaction reference are present. Amount-only notifications
  // stay in review so notification refreshes cannot create repeated debits.
  const canAutoDebit=canClassifyPayment&&!!accountId&&!!transactionReference;
  const needsPaymentReview=canClassifyPayment&&(!accountId||!transactionReference);
  const initialStatus=needsPaymentReview?"NEEDS_REVIEW":"PENDING";
  const initialNote=canClassifyPayment&&!accountId
    ?"Phone is not assigned to an approved Merchant payment account; no debit posted"
    :canClassifyPayment&&!transactionReference
      ?"Incoming payment amount detected, but no reliable UTR/transaction reference was found; manual review required and no debit posted"
      :canAutoDebit?"Incoming payment detected with an approved account and transaction reference; checking Merchant balance"
      :(incomingPayment&&!outgoingOrReversal?"Incoming payment text found, but a clear INR amount was not detected":"Stored for review; not classified as an incoming payment");

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const inserted = await client.query(
      `INSERT INTO sp_payment_notifications
        (merchant_id,source_package,notification_key,notification_title,notification_text,posted_at,status,amount_inr,transaction_reference,processing_note,device_id,device_name,account_id)
       VALUES($1,$2,$3,$4,$5,to_timestamp($6/1000.0),$7,$8,$9,$10,$11,$12,$13)
       ON CONFLICT(merchant_id,notification_key) DO NOTHING
       RETURNING id,status,received_at`,
      [targetMerchantId,sourcePackage,notificationKey.toLowerCase(),title,notificationText,postedAt,
       initialStatus,canClassifyPayment?amountInr.toFixed(2):null,transactionReference,initialNote,
       deviceId,deviceName,accountId]
    );
    if (!inserted.rows.length) {
      await client.query("COMMIT");
      return sendJson(res,200,{ok:true,duplicate:true,message:"Notification already received"});
    }

    if (!canAutoDebit) {
      await client.query("COMMIT");
      return sendJson(res,201,{ok:true,duplicate:false,status:initialStatus,debit_created:false,reason:initialNote});
    }

    const merchant = await client.query(
      "SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' AND status='ACTIVE' FOR UPDATE",
      [targetMerchantId]
    );
    if (!merchant.rowCount) {
      await client.query(
        "UPDATE sp_payment_notifications SET status='NEEDS_REVIEW',processing_note='Merchant account is not active; no debit posted' WHERE id=$1",
        [inserted.rows[0].id]
      );
      await client.query("COMMIT");
      return sendJson(res,201,{ok:true,status:"NEEDS_REVIEW",debit_created:false});
    }

    const balance = await client.query(
      "SELECT COALESCE(SUM(amount_inr),0)::numeric AS balance FROM sp_ledger WHERE merchant_id=$1",
      [targetMerchantId]
    );
    const available = Number(balance.rows[0].balance);
    if (available + 0.000001 < amountInr) {
      await client.query(
        "UPDATE sp_payment_notifications SET status='INSUFFICIENT_BALANCE',processing_note=$2 WHERE id=$1",
        [inserted.rows[0].id,`Payment ₹${amountInr.toFixed(2)} detected, but available balance ₹${Math.max(0,available).toFixed(2)} is insufficient; no debit posted`]
      );
      await client.query(
        "INSERT INTO sp_notifications(user_id,title,message,category) VALUES($1,'Insufficient Paykassma balance', $2,'BALANCE')",
        [targetMerchantId,`A payment notification for ₹${amountInr.toFixed(2)} was received, but your available balance is insufficient. Contact your Admin.`]
      );
      await client.query("COMMIT");
      return sendJson(res,201,{ok:true,status:"INSUFFICIENT_BALANCE",debit_created:false,available_inr:available});
    }

    const appLabel = ({
      "com.google.android.apps.nbu.paisa.user":"Google Pay",
      "com.phonepe.app":"PhonePe",
      "com.bharatpe.app":"BharatPe",
      "com.paytm.business":"Paytm Business"
    })[sourcePackage] || sourcePackage;
    const safeReference = (transactionReference || notificationKey).replace(/[^A-Za-z0-9_-]/g,"").slice(0,64);
    const ledgerReference = `PUSH-${targetMerchantId}-${safeReference}`;
    let ledgerEntry;
    try {
      const saved = await client.query(
        `INSERT INTO sp_ledger(merchant_id,reference,entry_type,amount_inr,description,created_by,account_id)
         VALUES($1,$2,'PAYMENT',$3,$4,$5,$6)
         RETURNING id,merchant_id,reference,entry_type,amount_inr,description,created_at,account_id`,
        [targetMerchantId,ledgerReference,(-amountInr).toFixed(2),
         `Auto debit from ${appLabel} · ${linkedDevice.account_name}${transactionReference ? " · UTR "+transactionReference : ""}`,actor.sub,accountId]
      );
      ledgerEntry = saved.rows[0];
    } catch (error) {
      if (error.code !== "23505") throw error;
      await client.query(
        "UPDATE sp_payment_notifications SET status='DUPLICATE',processing_note='This transaction reference has already been debited; no second debit posted' WHERE id=$1",
        [inserted.rows[0].id]
      );
      await client.query("COMMIT");
      return sendJson(res,201,{ok:true,status:"DUPLICATE",debit_created:false,message:"Transaction reference already debited"});
    }

    await client.query(
      "UPDATE sp_payment_notifications SET status='AUTO_DEBITED',amount_inr=$2,transaction_reference=$3,ledger_entry_id=$4,processing_note='Merchant balance debited automatically from push notification' WHERE id=$1",
      [inserted.rows[0].id,amountInr.toFixed(2),transactionReference,ledgerEntry.id]
    );
    await client.query(
      "INSERT INTO sp_audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'PUSH_NOTIFICATION_AUTO_DEBIT','MERCHANT',$2,$3)",
      [actor.sub,targetMerchantId,JSON.stringify({source_package:sourcePackage,amount_inr:amountInr,transaction_reference:transactionReference,notification_id:inserted.rows[0].id,ledger_entry_id:ledgerEntry.id})]
    );
    await client.query("COMMIT");
    return sendJson(res,201,{ok:true,duplicate:false,status:"AUTO_DEBITED",debit_created:true,
      amount_inr:amountInr,transaction_reference:transactionReference,ledger_entry:ledgerEntry});
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Device event ingestion error:",error.message);
    return sendJson(res,500,{ok:false,message:"Unable to process payment notification"});
  } finally {
    client.release();
  }
};
