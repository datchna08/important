// Banking QA Security Lab - local-only training application
// Uses Node.js built-in modules only. No external services or accounts.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { URL } = require("url");

const HOST = "127.0.0.1";
const PORT = 4174;
const DATA_DIR = path.join(__dirname, "data");
const STORE = path.join(DATA_DIR, "customers.enc.json");
const MASTER_KEY = crypto.createHash("sha256").update("LOCAL-QA-TRAINING-KEY-CHANGE-ME").digest();

fs.mkdirSync(DATA_DIR, { recursive: true });

function encryptObject(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", MASTER_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
  return { iv: iv.toString("hex"), tag: cipher.getAuthTag().toString("hex"), data: encrypted.toString("hex") };
}
function decryptObject(record) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", MASTER_KEY, Buffer.from(record.iv, "hex"));
  decipher.setAuthTag(Buffer.from(record.tag, "hex"));
  const plain = Buffer.concat([decipher.update(Buffer.from(record.data, "hex")), decipher.final()]);
  return JSON.parse(plain.toString("utf8"));
}
const seedCustomers = [
  { id:"CUST-1001", name:"Alex Morgan", email:"alex.customer@example.test", role:"customer", accountNumber:"123456789012345", cardNumber:"4111111111111111", cardToken:"tok_demo_A1B2C3", phone:"+1-202-555-0142", address:"100 Demo Street", balance:2450.75, status:"ACTIVE", transactions:[{id:"TX-9001",date:"2026-11-28",description:"Grocery Store",amount:-82.40,status:"COMPLETED"},{id:"TX-9002",date:"2026-11-29",description:"Salary Credit",amount:3200,status:"COMPLETED"}] },
  { id:"CUST-1002", name:"Jordan Lee", email:"jordan.customer@example.test", role:"customer", accountNumber:"987654321098765", cardNumber:"5555555555554444", cardToken:"tok_demo_D4E5F6", phone:"+1-202-555-0177", address:"200 Sample Avenue", balance:980.20, status:"ACTIVE", transactions:[{id:"TX-9011",date:"2026-11-27",description:"Transport",amount:-24.50,status:"COMPLETED"}] }
];
if (!fs.existsSync(STORE)) fs.writeFileSync(STORE, JSON.stringify(encryptObject(seedCustomers), null, 2));

const users = [
  { username:"alex", passwordHash:crypto.scryptSync("DemoPass123!", "qa-lab-salt", 64).toString("hex"), role:"customer", customerId:"CUST-1001" },
  { username:"jordan", passwordHash:crypto.scryptSync("DemoPass123!", "qa-lab-salt", 64).toString("hex"), role:"customer", customerId:"CUST-1002" },
  { username:"qaadmin", passwordHash:crypto.scryptSync("AdminPass123!", "qa-lab-salt", 64).toString("hex"), role:"admin", customerId:null }
];
const sessions = new Map();
const attempts = new Map();
const audit = [];

function readCustomers() { return decryptObject(JSON.parse(fs.readFileSync(STORE, "utf8"))); }
function writeCustomers(rows) { fs.writeFileSync(STORE, JSON.stringify(encryptObject(rows), null, 2)); }
function maskCard(value) { return "•••• •••• •••• " + value.slice(-4); }
function maskAccount(value) { return "•••••••••••" + value.slice(-4); }
function safeCustomer(c) {
  return { id:c.id, name:c.name, email:c.email, role:"customer", accountNumber:maskAccount(c.accountNumber), cardNumber:maskCard(c.cardNumber), cardToken:c.cardToken, phone:"•••-•••-" + c.phone.slice(-4), address:"[REDACTED]", balance:c.balance, status:c.status, transactions:c.transactions };
}
function send(res, status, body, headers={}) {
  res.writeHead(status, { "Content-Type":"application/json; charset=utf-8", "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff", ...headers });
  res.end(JSON.stringify(body));
}
function cookieValue(req, name) {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  return item ? decodeURIComponent(item.slice(name.length+1)) : null;
}
function getSession(req) {
  const sid = cookieValue(req, "qa_session");
  return sid ? sessions.get(sid) : null;
}
function logEvent(event, username, detail) {
  // Deliberately excludes passwords, card numbers, account numbers and tokens.
  audit.push({ at:new Date().toISOString(), event, username:username || "anonymous", detail });
}
function readBody(req) {
  return new Promise((resolve,reject)=>{
    let raw=""; req.on("data",chunk=>{ raw+=chunk; if(raw.length>100000) reject(new Error("Body too large")); });
    req.on("end",()=>{ try { resolve(raw ? JSON.parse(raw) : {}); } catch(e) { reject(new Error("Invalid JSON")); } });
    req.on("error",reject);
  });
}
function serveStatic(res, pathname) {
  const file = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const full = path.normalize(path.join(__dirname, "public", file));
  if (!full.startsWith(path.join(__dirname, "public"))) return send(res,404,{error:"Not found"});
  fs.readFile(full,(err,data)=>{
    if(err) return send(res,404,{error:"Not found"});
    const ext=path.extname(full);
    const type=ext===".html"?"text/html; charset=utf-8":ext===".css"?"text/css":ext===".js"?"text/javascript":"application/octet-stream";
    res.writeHead(200,{"Content-Type":type,"X-Content-Type-Options":"nosniff","Cache-Control":"no-store"});
    res.end(data);
  });
}

const server = http.createServer(async (req,res)=>{
  const url = new URL(req.url, `http://${HOST}:${PORT}`);
  if (req.method==="GET" && !url.pathname.startsWith("/api/")) return serveStatic(res,url.pathname);

  if (req.method==="POST" && url.pathname==="/api/login") {
    try {
      const body=await readBody(req);
      const username=String(body.username||"").trim().toLowerCase();
      const password=String(body.password||"");
      const now=Date.now();
      const state=attempts.get(username)||{count:0,until:0};
      if(state.until>now) { logEvent("LOGIN_BLOCKED",username,"Temporary lockout"); return send(res,429,{error:"Too many attempts. Try again later."}); }
      const user=users.find(u=>u.username===username);
      const supplied=crypto.scryptSync(password,"qa-lab-salt",64);
      const expected=user ? Buffer.from(user.passwordHash,"hex") : Buffer.alloc(64);
      const valid=crypto.timingSafeEqual(supplied,expected) && !!user;
      if(!valid) {
        state.count++;
        if(state.count>=5){state.until=now+60000;state.count=0;}
        attempts.set(username,state);
        logEvent("LOGIN_FAILED",username,"Invalid credentials");
        return send(res,401,{error:"Invalid username or password"});
      }
      attempts.delete(username);
      const sid=crypto.randomBytes(24).toString("hex");
      sessions.set(sid,{username:user.username,role:user.role,customerId:user.customerId,createdAt:now});
      logEvent("LOGIN_SUCCESS",username,"Authenticated");
      return send(res,200,{message:"Login successful",user:{username:user.username,role:user.role}},{ "Set-Cookie":`qa_session=${sid}; HttpOnly; SameSite=Strict; Path=/` });
    } catch(e) { return send(res,400,{error:e.message}); }
  }

  const session=getSession(req);
  if(req.method==="POST" && url.pathname==="/api/logout") {
    const sid=cookieValue(req,"qa_session"); if(sid) sessions.delete(sid);
    return send(res,200,{message:"Logged out"},{ "Set-Cookie":"qa_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" });
  }
  if(req.method==="GET" && url.pathname==="/api/me") {
    if(!session) return send(res,401,{error:"Authentication required"});
    return send(res,200,{username:session.username,role:session.role});
  }
  if(req.method==="GET" && url.pathname==="/api/customer") {
    if(!session) return send(res,401,{error:"Authentication required"});
    const rows=readCustomers();
    if(session.role==="admin") return send(res,200,{customers:rows.map(safeCustomer)});
    const c=rows.find(x=>x.id===session.customerId);
    return c ? send(res,200,{customer:safeCustomer(c)}) : send(res,404,{error:"Customer not found"});
  }
  if(req.method==="GET" && url.pathname==="/api/transactions") {
    if(!session) return send(res,401,{error:"Authentication required"});
    const c=readCustomers().find(x=>x.id===session.customerId);
    return send(res,200,{transactions:c ? c.transactions : []});
  }
  if(req.method==="POST" && url.pathname==="/api/transfer") {
    if(!session || session.role!=="customer") return send(res,403,{error:"Access denied"});
    try {
      const body=await readBody(req);
      const amount=Number(body.amount);
      if(!Number.isFinite(amount) || amount<=0 || amount>500) return send(res,400,{error:"Amount must be greater than 0 and no more than 500"});
      const rows=readCustomers(); const c=rows.find(x=>x.id===session.customerId);
      if(!c || c.balance<amount) return send(res,400,{error:"Insufficient funds"});
      c.balance=Number((c.balance-amount).toFixed(2));
      c.transactions.unshift({id:"TX-"+crypto.randomBytes(3).toString("hex").toUpperCase(),date:new Date().toISOString().slice(0,10),description:"Demo transfer",amount:-amount,status:"COMPLETED"});
      writeCustomers(rows); logEvent("TRANSFER",session.username,"Demo transfer processed");
      return send(res,200,{message:"Transfer completed",balance:c.balance});
    } catch(e) { return send(res,400,{error:e.message}); }
  }
  if(req.method==="GET" && url.pathname==="/api/training/unsafe/customer") {
    // INTENTIONALLY VULNERABLE TRAINING ROUTE: demonstrates excessive data exposure.
    // Use only on localhost with fictional seed data. Never copy this pattern into production.
    if(!session) return send(res,401,{error:"Authentication required"});
    const c=readCustomers().find(x=>x.id===session.customerId);
    if(!c) return send(res,404,{error:"Customer not found"});
    logEvent("TRAINING_UNSAFE_ROUTE_USED",session.username,"Intentional data exposure demonstration");
    return send(res,200,{customer:{...c,role:session.role}});
  }
  if(req.method==="GET" && url.pathname==="/api/admin/audit") {
    if(!session || session.role!=="admin") return send(res,403,{error:"Admin access required"});
    return send(res,200,{events:audit});
  }
  if(req.method==="GET" && url.pathname==="/api/health") return send(res,200,{status:"ok",environment:"local-training"});
  return send(res,404,{error:"Endpoint not found"});
});

server.listen(PORT,HOST,()=>console.log(`Banking QA Security Lab running at http://${HOST}:${PORT}`));
