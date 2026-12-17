"use strict";
// Etihad Airways PTFS private staff API. Node.js 20+. Secrets belong in host environment variables only.
const http=require("node:http"),crypto=require("node:crypto");
const PORT=Number(process.env.PORT||3000),ORIGIN=process.env.ALLOWED_ORIGIN||"",SESSION_TTL=8*60*60*1000;
const sessions=new Map(),attempts=new Map();
const roles={
 "chief executive officer":{label:"Chief Executive Officer",links:[{label:"Team directory",href:"/team.html"}]},
 "founder":{label:"Founder",links:[{label:"Team directory",href:"/team.html"}]},
 "staff":{label:"Staff",links:[{label:"Team directory",href:"/team.html"}]},
 "vchm":{label:"VCHM",links:[{label:"Team directory",href:"/team.html"}]},
 "hr":{label:"Human Resources",links:[{label:"Team directory",href:"/team.html"}]}
};
function send(res,status,data,headers={}){res.writeHead(status,{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",...headers});res.end(JSON.stringify(data))}
function cookies(req){return Object.fromEntries((req.headers.cookie||"").split(";").map(x=>x.trim().split("=")).filter(x=>x.length===2))}
function hashes(){try{return JSON.parse(process.env.STAFF_PASSWORD_HASHES||"{}")}catch{return {}}}
function verify(password,stored){if(typeof stored!=="string")return false;const [salt,hash]=stored.split(":");if(!salt||!hash)return false;const expected=Buffer.from(hash,"hex"),actual=crypto.scryptSync(password,salt,expected.length);return expected.length===actual.length&&crypto.timingSafeEqual(expected,actual)}
function limited(ip){const now=Date.now(),entry=attempts.get(ip)||{count:0,until:now+600000};if(now>entry.until){entry.count=0;entry.until=now+600000}entry.count++;attempts.set(ip,entry);return entry.count<=8}
function body(req){return new Promise((resolve,reject)=>{let data="";req.on("data",c=>{data+=c;if(data.length>4096){reject(new Error("large"));req.destroy()}});req.on("end",()=>{try{resolve(JSON.parse(data||"{}"))}catch{reject(new Error("json"))}});req.on("error",reject)})}
const server=http.createServer(async(req,res)=>{
 const origin=req.headers.origin;if(ORIGIN&&origin&&origin!==ORIGIN)return send(res,403,{error:"Origin not allowed."});
 const cors=ORIGIN?{"Access-Control-Allow-Origin":ORIGIN,"Access-Control-Allow-Credentials":"true","Vary":"Origin"}:{};
 if(req.method==="OPTIONS"){res.writeHead(204,{...cors,"Access-Control-Allow-Headers":"Content-Type","Access-Control-Allow-Methods":"GET,POST,OPTIONS"});return res.end()}
 if(req.url==="/api/health"&&req.method==="GET")return send(res,200,{status:"online",service:"Etihad staff API"},cors);
 if(req.url==="/api/login"&&req.method==="POST"){
  const ip=req.socket.remoteAddress||"unknown";if(!limited(ip))return send(res,429,{error:"Too many attempts. Please wait before trying again."},cors);
  let input;try{input=await body(req)}catch{return send(res,400,{error:"Invalid request."},cors)}
  if(typeof input.password!=="string"||input.password.length<8||input.password.length>120)return send(res,400,{error:"Enter your assigned password."},cors);
  let matched=null;for(const [role,record] of Object.entries(hashes()))if(verify(input.password,record))matched=role;
  if(!matched||!roles[matched])return send(res,401,{error:"That access password was not recognised."},cors);
  const token=crypto.randomBytes(32).toString("base64url");sessions.set(token,{role:matched,expires:Date.now()+SESSION_TTL});
  const secure=process.env.NODE_ENV==="production"?"; Secure":"";
  res.setHeader("Set-Cookie","etihad_session="+token+"; HttpOnly; SameSite=None; Path=/; Max-Age=28800"+secure);
  return send(res,200,{role:matched,roleLabel:roles[matched].label,links:roles[matched].links},cors)
 }
 if(req.url==="/api/me"&&req.method==="GET"){
  const token=cookies(req).etihad_session,s=sessions.get(token);if(!s||s.expires<Date.now()){if(token)sessions.delete(token);return send(res,401,{error:"Not signed in."},cors)}
  const role=roles[s.role];return send(res,200,{role:s.role,roleLabel:role.label,links:role.links},cors)
 }
 if(req.url==="/api/logout"&&req.method==="POST"){const token=cookies(req).etihad_session;if(token)sessions.delete(token);res.setHeader("Set-Cookie","etihad_session=; HttpOnly; SameSite=None; Path=/; Max-Age=0; Secure");return send(res,200,{ok:true},cors)}
 return send(res,404,{error:"Not found."},cors)
});
setInterval(()=>{const now=Date.now();for(const [k,s] of sessions)if(s.expires<now)sessions.delete(k);for(const [k,a] of attempts)if(a.until<now)attempts.delete(k)},60000).unref();
server.listen(PORT,()=>console.log("Etihad staff API listening on port "+PORT));
