const crypto = require("crypto");
const { getPool } = require("./_lib/db");
const { sendJson, allowMethods } = require("./_lib/http");
const { verifyAdminToken, createToken } = require("./_lib/auth");

module.exports = async (req, res) => {
  if (!allowMethods(req,res,["POST"])) return;
  const pool=getPool();
  const exchange=String(req.query?.exchange||"")==="1";

  if (exchange) {
    const ticket=String((req.body||{}).ticket||"");
    if (!/^[a-f0-9]{64}$/i.test(ticket)) return sendJson(res,400,{ok:false,message:"Invalid dashboard link"});
    try {
      const hash=crypto.createHash("sha256").update(ticket).digest("hex");
      const claimed=await pool.query(
        `WITH claimed AS (
           UPDATE sp_app_dashboard_tickets
           SET used_at=now()
           WHERE ticket_hash=$1 AND used_at IS NULL AND expires_at>now()
           RETURNING merchant_id
         )
         SELECT u.id,u.user_id,u.display_name,u.role,u.status
         FROM claimed c JOIN sp_users u ON u.id=c.merchant_id
         WHERE u.role='MERCHANT' AND u.status='ACTIVE'`,
        [hash]
      );
      if (!claimed.rowCount) return sendJson(res,410,{ok:false,message:"Dashboard link expired or already used. Return to the APK and tap Open Merchant Dashboard again."});
      const user=claimed.rows[0];
      const token=createToken(user);
      return sendJson(res,200,{ok:true,token,user:{id:user.id,user_id:user.user_id,display_name:user.display_name,role:user.role}});
    } catch(error) {
      console.error("Dashboard ticket exchange error:",error.message);
      return sendJson(res,500,{ok:false,message:"Unable to open Merchant Dashboard"});
    }
  }

  const header=req.headers.authorization||"";
  const token=header.startsWith("Bearer ")?header.slice(7):"";
  if(!token)return sendJson(res,401,{ok:false,message:"Please sign in to the Merchant APK first"});
  let actor;
  try{actor=await verifyAdminToken(token)}catch{return sendJson(res,401,{ok:false,message:"Merchant session expired. Please sign in again."})}
  if(actor.role!=="MERCHANT")return sendJson(res,403,{ok:false,message:"Only Merchant accounts can open this dashboard"});
  try{
    const raw=crypto.randomBytes(32).toString("hex");
    const hash=crypto.createHash("sha256").update(raw).digest("hex");
    await pool.query(
      "INSERT INTO sp_app_dashboard_tickets(ticket_hash,merchant_id,expires_at) VALUES($1,$2,now()+interval '90 seconds')",
      [hash,actor.sub]
    );
    return sendJson(res,200,{ok:true,url:"https://swappaykassma-git-preview-staff-company-verification-siteseva.vercel.app/app-dashboard.html?ticket="+raw,expires_in_seconds:90});
  }catch(error){
    console.error("Dashboard ticket create error:",error.message);
    return sendJson(res,500,{ok:false,message:"Unable to create secure dashboard link"});
  }
};
