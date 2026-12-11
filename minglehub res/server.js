require("dotenv").config();
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
const db = new Database("minglehub.sqlite");
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL, age INTEGER, location TEXT, bio TEXT DEFAULT '',
 interests TEXT DEFAULT '', photo TEXT DEFAULT '', role TEXT DEFAULT 'member',
 active INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS payments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, provider TEXT NOT NULL,
 amount REAL NOT NULL, currency TEXT DEFAULT 'USD', reference TEXT, status TEXT DEFAULT 'pending',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS subscriptions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, status TEXT DEFAULT 'inactive',
 starts_at TEXT, ends_at TEXT, payment_id INTEGER, FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL, receiver_id INTEGER NOT NULL,
 body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const adminEmail = (process.env.ADMIN_EMAIL || "admin@minglehub.com").toLowerCase();
if (!db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail)) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || "ChangeThisAdminPassword123!", 12);
  db.prepare("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'admin')")
    .run(process.env.ADMIN_NAME || "MingleHub Administrator", adminEmail, hash);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: process.env.SESSION_SECRET || "development-only-change-this",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*24*60*60*1000 }
}));
app.use("/api/", rateLimit({ windowMs: 15*60*1000, limit: 300 }));
app.use(express.static(path.join(__dirname, "public")));

const PRICE = 4.99;
const safeUser = u => ({id:u.id,name:u.name,email:u.email,age:u.age,location:u.location,bio:u.bio,interests:u.interests,photo:u.photo,role:u.role});
const current = req => req.session.userId ? db.prepare("SELECT * FROM users WHERE id=? AND active=1").get(req.session.userId) : null;
function requireAuth(req,res,next){ const u=current(req); if(!u) return res.status(401).json({error:"Please log in first."}); req.user=u; next(); }
function requireAdmin(req,res,next){ const u=current(req); if(!u || u.role!=="admin") return res.status(403).json({error:"Administrator access required."}); req.user=u; next(); }
function premium(req,res,next){
 const sub=db.prepare("SELECT * FROM subscriptions WHERE user_id=? AND status='active' AND ends_at > datetime('now') ORDER BY id DESC LIMIT 1").get(req.user.id);
 if(!sub) return res.status(402).json({error:"A Premium subscription is required to send messages."});
 next();
}

app.get("/api/me",(req,res)=>{const u=current(req); if(!u)return res.json({user:null,premium:false}); const sub=db.prepare("SELECT * FROM subscriptions WHERE user_id=? AND status='active' AND ends_at > datetime('now') ORDER BY id DESC LIMIT 1").get(u.id); res.json({user:safeUser(u),premium:!!sub,subscription:sub||null});});

app.post("/api/register", async(req,res)=>{
 const {name,email,password,age,location}=req.body;
 if(!name||!email||!password||password.length<8) return res.status(400).json({error:"Enter your name, email and a password of at least 8 characters."});
 if(age && (+age<18 || +age>100)) return res.status(400).json({error:"MingleHub is for adults aged 18 and over."});
 try{
  const hash=await bcrypt.hash(password,12);
  const info=db.prepare("INSERT INTO users(name,email,password,age,location) VALUES(?,?,?,?,?)").run(name.trim(),email.toLowerCase().trim(),hash,age||null,location||"");
  req.session.userId=info.lastInsertRowid;
  res.json({ok:true});
 }catch(e){res.status(409).json({error:"That email address is already registered."});}
});
app.post("/api/login",async(req,res)=>{
 const u=db.prepare("SELECT * FROM users WHERE email=? AND active=1").get(String(req.body.email||"").toLowerCase().trim());
 if(!u || !(await bcrypt.compare(req.body.password||"",u.password))) return res.status(401).json({error:"Incorrect email or password."});
 req.session.userId=u.id; res.json({ok:true,user:safeUser(u)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.get("/api/profiles",requireAuth,(req,res)=>{
 const rows=db.prepare("SELECT id,name,age,location,bio,interests,photo FROM users WHERE role='member' AND active=1 AND id<>? ORDER BY created_at DESC LIMIT 100").all(req.user.id);
 res.json(rows);
});
app.get("/api/profiles/:id",requireAuth,(req,res)=>{
 const u=db.prepare("SELECT id,name,age,location,bio,interests,photo FROM users WHERE id=? AND active=1").get(req.params.id);
 if(!u)return res.status(404).json({error:"Profile not found."});res.json(u);
});
app.put("/api/profile",requireAuth,(req,res)=>{
 const {name,age,location,bio,interests,photo}=req.body;
 db.prepare("UPDATE users SET name=?,age=?,location=?,bio=?,interests=?,photo=? WHERE id=?")
 .run(name||req.user.name,age||null,location||"",bio||"",interests||"",photo||"",req.user.id);
 res.json({ok:true});
});

app.get("/api/messages/:id",requireAuth,premium,(req,res)=>{
 const id=Number(req.params.id);
 const rows=db.prepare(`SELECT m.*,u.name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id
 WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?) ORDER BY m.created_at ASC`)
 .all(req.user.id,id,id,req.user.id);
 res.json(rows);
});
app.post("/api/messages",requireAuth,premium,(req,res)=>{
 const {receiverId,body}=req.body;
 if(!body||body.length>2000)return res.status(400).json({error:"Message must be between 1 and 2,000 characters."});
 const receiver=db.prepare("SELECT id FROM users WHERE id=? AND active=1 AND role='member'").get(receiverId);
 if(!receiver||receiver.id===req.user.id)return res.status(400).json({error:"Invalid recipient."});
 db.prepare("INSERT INTO messages(sender_id,receiver_id,body) VALUES(?,?,?)").run(req.user.id,receiver.id,body.trim());
 res.json({ok:true});
});

app.get("/api/admin/overview",requireAdmin,(req,res)=>{
 res.json({
  members:db.prepare("SELECT COUNT(*) n FROM users WHERE role='member'").get().n,
  activeSubscriptions:db.prepare("SELECT COUNT(*) n FROM subscriptions WHERE status='active' AND ends_at>datetime('now')").get().n,
  pendingPayments:db.prepare("SELECT COUNT(*) n FROM payments WHERE status='pending'").get().n,
  revenue:db.prepare("SELECT COALESCE(SUM(amount),0) n FROM payments WHERE status='completed'").get().n
 });
});
app.get("/api/admin/users",requireAdmin,(req,res)=>{
 res.json(db.prepare("SELECT id,name,email,age,location,role,active,created_at FROM users ORDER BY created_at DESC").all());
});
app.patch("/api/admin/users/:id",requireAdmin,(req,res)=>{
 db.prepare("UPDATE users SET active=? WHERE id=? AND role='member'").run(req.body.active?1:0,req.params.id);res.json({ok:true});
});
app.get("/api/admin/payments",requireAdmin,(req,res)=>{
 res.json(db.prepare("SELECT p.*,u.name,u.email FROM payments p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 300").all());
});
app.post("/api/admin/payments/:id/approve",requireAdmin,(req,res)=>{
 const p=db.prepare("SELECT * FROM payments WHERE id=? AND status='pending'").get(req.params.id);
 if(!p)return res.status(404).json({error:"Pending payment not found."});
 db.prepare("UPDATE payments SET status='completed' WHERE id=?").run(p.id);
 db.prepare("INSERT INTO subscriptions(user_id,status,starts_at,ends_at,payment_id) VALUES(?,'active',datetime('now'),datetime('now','+30 days'),?)").run(p.user_id,p.id);
 res.json({ok:true});
});

// PayPal: creates a hosted checkout order. Configure credentials in .env.
app.post("/api/payments/paypal/create",requireAuth,async(req,res)=>{
 try{
  const base=process.env.PAYPAL_ENV==="live"?"https://api-m.paypal.com":"https://api-m.sandbox.paypal.com";
  if(!process.env.PAYPAL_CLIENT_ID||!process.env.PAYPAL_CLIENT_SECRET) return res.status(503).json({error:"PayPal is not configured yet. Add your PayPal API credentials to .env."});
  const tokenResp=await fetch(base+"/v1/oauth2/token",{method:"POST",headers:{Authorization:"Basic "+Buffer.from(process.env.PAYPAL_CLIENT_ID+":"+process.env.PAYPAL_CLIENT_SECRET).toString("base64"),"Content-Type":"application/x-www-form-urlencoded"},body:"grant_type=client_credentials"});
  const token=await tokenResp.json(); if(!token.access_token)throw new Error("Could not authenticate with PayPal.");
  const orderResp=await fetch(base+"/v2/checkout/orders",{method:"POST",headers:{Authorization:"Bearer "+token.access_token,"Content-Type":"application/json"},body:JSON.stringify({intent:"CAPTURE",purchase_units:[{amount:{currency_code:"USD",value:PRICE.toFixed(2)},description:"MingleHub Premium - 30 days"}],application_context:{return_url:process.env.BASE_URL+"/payment-success.html",cancel_url:process.env.BASE_URL+"/pricing.html"}})});
  const order=await orderResp.json(); if(!order.id)throw new Error("PayPal order could not be created.");
  db.prepare("INSERT INTO payments(user_id,provider,amount,currency,reference,status) VALUES(?,'PayPal',?,'USD',?,'pending')").run(req.user.id,PRICE,order.id);
  res.json({id:order.id,approve:order.links.find(x=>x.rel==="approve")?.href});
 }catch(e){res.status(500).json({error:e.message||"PayPal checkout failed."});}
});
app.post("/api/payments/paypal/capture",requireAuth,async(req,res)=>{
 try{
  const orderId=req.body.orderId;
  const p=db.prepare("SELECT * FROM payments WHERE reference=? AND user_id=? AND status='pending'").get(orderId,req.user.id);
  if(!p)return res.status(404).json({error:"Payment order not found."});
  const base=process.env.PAYPAL_ENV==="live"?"https://api-m.paypal.com":"https://api-m.sandbox.paypal.com";
  const tr=await fetch(base+"/v1/oauth2/token",{method:"POST",headers:{Authorization:"Basic "+Buffer.from(process.env.PAYPAL_CLIENT_ID+":"+process.env.PAYPAL_CLIENT_SECRET).toString("base64"),"Content-Type":"application/x-www-form-urlencoded"},body:"grant_type=client_credentials"});
  const t=await tr.json();
  const cr=await fetch(base+"/v2/checkout/orders/"+encodeURIComponent(orderId)+"/capture",{method:"POST",headers:{Authorization:"Bearer "+t.access_token,"Content-Type":"application/json"}});
  const captured=await cr.json();
  if(captured.status!=="COMPLETED")return res.status(400).json({error:"PayPal has not confirmed this payment."});
  db.prepare("UPDATE payments SET status='completed' WHERE id=?").run(p.id);
  db.prepare("INSERT INTO subscriptions(user_id,status,starts_at,ends_at,payment_id) VALUES(?,'active',datetime('now'),datetime('now','+30 days'),?)").run(req.user.id,p.id);
  res.json({ok:true});
 }catch(e){res.status(500).json({error:e.message||"Could not capture PayPal payment."});}
});

// M-Pesa STK Push. Amount is converted using an admin-configurable FX rate before production.
app.post("/api/payments/mpesa/stk",requireAuth,async(req,res)=>{
 try{
  const phone=String(req.body.phone||"").replace(/\D/g,"");
  if(!/^2547\d{8}$/.test(phone))return res.status(400).json({error:"Enter a Kenyan Safaricom number in format 2547XXXXXXXX."});
  const env=process.env.MPESA_ENV==="production"?"https://api.safaricom.co.ke":"https://sandbox.safaricom.co.ke";
  if(!process.env.MPESA_CONSUMER_KEY||!process.env.MPESA_CONSUMER_SECRET||!process.env.MPESA_PASSKEY) return res.status(503).json({error:"M-Pesa is not configured. Add Daraja credentials and callback URL to .env."});
  const auth=await fetch(env+"/oauth/v1/generate?grant_type=client_credentials",{headers:{Authorization:"Basic "+Buffer.from(process.env.MPESA_CONSUMER_KEY+":"+process.env.MPESA_CONSUMER_SECRET).toString("base64")}});
  const at=await auth.json(); if(!at.access_token)throw new Error("M-Pesa authentication failed.");
  const shortcode=process.env.MPESA_SHORTCODE;
  const timestamp=new Date().toISOString().replace(/[-:TZ.]/g,"").slice(0,14);
  const password=Buffer.from(shortcode+process.env.MPESA_PASSKEY+timestamp).toString("base64");
  // Illustrative KES amount. Set a current KES equivalent and pricing policy before going live.
  const amount=Number(process.env.MPESA_AMOUNT_KES||650);
  const push=await fetch(env+"/mpesa/stkpush/v1/processrequest",{method:"POST",headers:{Authorization:"Bearer "+at.access_token,"Content-Type":"application/json"},body:JSON.stringify({BusinessShortCode:shortcode,Password:password,Timestamp:timestamp,TransactionType:"CustomerPayBillOnline",Amount:amount,PartyA:phone,PartyB:shortcode,PhoneNumber:phone,CallBackURL:process.env.MPESA_CALLBACK_URL,AccountReference:"MingleHub",TransactionDesc:"MingleHub Premium 30 days"})});
  const result=await push.json();
  if(result.ResponseCode!=="0")return res.status(400).json({error:result.errorMessage||result.ResponseDescription||"M-Pesa request failed."});
  db.prepare("INSERT INTO payments(user_id,provider,amount,currency,reference,status) VALUES(?,'M-Pesa',?,'KES',?,'pending')").run(req.user.id,amount,result.CheckoutRequestID);
  res.json({ok:true,message:"STK Push sent. Complete the prompt on your phone. Your subscription activates after the payment callback is verified."});
 }catch(e){res.status(500).json({error:e.message||"M-Pesa request failed."});}
});
app.post("/api/payments/mpesa/callback",(req,res)=>{
 const data=req.body?.Body?.stkCallback;
 if(data){
  const p=db.prepare("SELECT * FROM payments WHERE reference=? AND status='pending'").get(data.CheckoutRequestID);
  if(p && data.ResultCode===0){
   db.prepare("UPDATE payments SET status='completed' WHERE id=?").run(p.id);
   db.prepare("INSERT INTO subscriptions(user_id,status,starts_at,ends_at,payment_id) VALUES(?,'active',datetime('now'),datetime('now','+30 days'),?)").run(p.user_id,p.id);
  }else if(p){db.prepare("UPDATE payments SET status='failed' WHERE id=?").run(p.id);}
 }
 res.json({ResultCode:0,ResultDesc:"Accepted"});
});

app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=process.env.PORT||3000;
app.listen(port,()=>console.log(`MingleHub running at http://localhost:${port}`));
