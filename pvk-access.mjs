// PVK: invitaciones firmadas de 24 horas. Nunca guardar PVK_DEMO_SECRET en Git.
const TTL=86400, COOKIE="__Host-pvk_demo", enc=new TextEncoder(), dec=new TextDecoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
function unb64(s){if(!/^[A-Za-z0-9_-]+$/.test(s)||s.length>512)throw Error("invalid");return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0))}
async function key(secret){return crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"])}
async function signature(k,msg){return crypto.subtle.sign("HMAC",k,enc.encode(msg))}
async function sign(secret){const iat=Math.floor(Date.now()/1000),exp=iat+TTL,p=b64(enc.encode(JSON.stringify({v:1,iat,exp,n:b64(crypto.getRandomValues(new Uint8Array(16)))})));return {token:p+"."+b64(await signature(await key(secret),"pvk-demo-v1:"+p)),exp}}
async function valid(secret,token){try{if(typeof token!=="string"||token.length>700)return null;const a=token.split(".");if(a.length!==2||!(await crypto.subtle.verify("HMAC",await key(secret),unb64(a[1]),enc.encode("pvk-demo-v1:"+a[0]))))return null;const p=JSON.parse(dec.decode(unb64(a[0]))),now=Math.floor(Date.now()/1000);if(p.v!==1||!Number.isSafeInteger(p.iat)||!Number.isSafeInteger(p.exp)||p.exp-p.iat!==TTL||p.iat>now||p.exp<=now||typeof p.n!=="string")return null;return p}catch{return null}}
async function adminOK(secret,supplied){if(typeof supplied!=="string"||supplied.length>512)return false;return crypto.subtle.verify("HMAC",await key(secret),await signature(await key(supplied||"invalid"),"pvk-admin-v1"),enc.encode("pvk-admin-v1"))}
function cookie(req){const m=(req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="));return m?m.slice(COOKIE.length+1):""}
function safe(res){const h=new Headers(res.headers);h.set("Cache-Control","private, no-store, max-age=0");h.set("Referrer-Policy","same-origin");h.set("X-Content-Type-Options","nosniff");h.set("X-Robots-Tag","noindex, nofollow");h.set("X-Frame-Options","DENY");return new Response(res.body,{status:res.status,statusText:res.statusText,headers:h})}
const style="body{font-family:system-ui,sans-serif;background:#edf4f3;color:#16434c;margin:0;padding:30px}main{max-width:560px;margin:8vh auto;background:white;border:1px solid #cbd8da;border-radius:12px;padding:28px}h1{font-size:25px}label,input,button,textarea{display:block;margin:12px 0;width:100%;box-sizing:border-box}input,textarea,button{padding:12px;font:inherit}button{border:0;border-radius:6px;background:#16434c;color:white;cursor:pointer}textarea{min-height:105px}small{color:#526a70}";
function html(title,body,status=200){return safe(new Response("<!doctype html><html lang='es'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>PVK | "+title+"</title><style>"+style+"</style><main><small>PVK · Inteligencia territorial</small><h1>"+title+"</h1>"+body+"</main></html>",{status,headers:{"Content-Type":"text/html; charset=utf-8","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}}))}
function admin(msg=""){return html("Generar invitación de 24 horas",msg+"<form method='post' action='/__pvk/admin'><label for='secret'>Clave privada de administración</label><input id='secret' name='secret' type='password' autocomplete='current-password' required maxlength='512'><button>Generar enlace de 24 horas</button></form><p>El enlace empieza a vencer desde su creación. Puede compartirse, por lo que debe enviarse solo al destinatario autorizado.</p>")}
async function body(req){const reader=req.body?.getReader();if(!reader)return "";let total=0,parts=[];while(true){const r=await reader.read();if(r.done)break;total+=r.value.length;if(total>4096){await reader.cancel();throw Error("oversize")}parts.push(r.value)}const bytes=new Uint8Array(total);let n=0;for(const p of parts){bytes.set(p,n);n+=p.length}return dec.decode(bytes)}
function sameOrigin(req,url){return req.headers.get("Origin")===url.origin}
function blocked(){return html("Acceso restringido","<p>Necesitas una invitación vigente de PVK. Si tu acceso venció, solicita un nuevo enlace al administrador.</p>",403)}
export default {async fetch(req,env){
 const url=new URL(req.url),path=url.pathname,secret=env.PVK_DEMO_SECRET;
 if(typeof secret!=="string"||secret.length<40)return html("Configuración pendiente","<p>El administrador debe configurar PVK_DEMO_SECRET en Cloudflare.</p>",503);
 if(path==="/__pvk/admin"){
   if(req.method==="GET")return admin();
   if(req.method!=="POST"||!sameOrigin(req,url))return blocked();
   let pass;try{pass=new URLSearchParams(await body(req)).get("secret")}catch{return blocked()}
   if(!await adminOK(secret,pass))return html("Acceso denegado","<p>Clave administrativa incorrecta.</p><a href='/__pvk/admin'>Volver</a>",403);
   const {token,exp}=await sign(secret),link=url.origin+"/__pvk/invitacion#"+token;
   return html("Invitación generada","<label for='link'>Enlace para compartir</label><textarea id='link' readonly>"+link+"</textarea><button onclick=\"const field=document.getElementById('link');field.select();navigator.clipboard.writeText(field.value).then(()=>this.textContent='Enlace copiado',()=>this.textContent='Presiona Ctrl + C para copiar')\">Copiar enlace</button><p>Vence: "+new Date(exp*1000).toLocaleString("es-PE",{timeZone:"America/Lima"})+" (hora de Perú).</p><a href='/__pvk/admin'>Generar otro enlace</a>");
 }
 if(path==="/__pvk/invitacion"&&req.method==="GET"){
   return html("Abriendo invitación",`
    <p id="state">Comprobando el enlace…</p>
    <form method="post" action="/__pvk/abrir" id="openDemo">
      <input type="hidden" name="token">
      <button hidden>Continuar al mapa</button>
    </form>
    <noscript>Activa JavaScript para abrir el visor.</noscript>
    <script>
      const token=location.hash.slice(1), form=document.getElementById('openDemo');
      history.replaceState(null,'',location.pathname);
      if(!token || token.length>700 || !/^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]{43}$/.test(token)){
        document.getElementById('state').textContent='Enlace incompleto. Vuelve a abrir la invitación original con todo el contenido después del signo #.';
      }else{
        form.elements.token.value=token;
        form.querySelector('button').hidden=false;
        form.requestSubmit();
      }
    </script>`);
 }
 if(path==="/__pvk/abrir"||path==="/__pvk/redeem"){
   if(req.method!=="POST"||!sameOrigin(req,url))return blocked();
   const navigate=path==="/__pvk/abrir";
   let t;
   try{
     const data=await body(req);
     t=navigate?new URLSearchParams(data).get('token'):JSON.parse(data).token;
   }catch{return blocked()}
   const p=await valid(secret,t);
   if(!p)return html("Invitación inválida o vencida","<p>Solicita al administrador un enlace nuevo y ábrelo completo.</p>",403);
   const headers=new Headers();
   headers.set("Set-Cookie",COOKIE+"="+t+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+Math.max(0,p.exp-Math.floor(Date.now()/1000)));
   if(navigate)headers.set("Location","/?pvk=entrada");
   return safe(new Response(navigate?null:"OK",{status:navigate?303:200,headers}));
 }
 if(path==="/__pvk/vencido")return html("Invitación vencida","<p>Solicita un enlace nuevo al administrador.</p>",403);
 if(path.startsWith("/__pvk/"))return blocked();
 if(req.method!=="GET"&&req.method!=="HEAD")return blocked();
 const p=await valid(secret,cookie(req));
 if(!p&&path==='/'&&url.searchParams.get('pvk')==='entrada'){
   return html("No se pudo iniciar la sesión","<p>PVK aceptó la invitación, pero no recibió una sesión válida al abrir el mapa. Permite las cookies de este sitio y vuelve a abrir el enlace original en Chrome o Edge.</p>",403);
 }
 if(!p)return blocked();
 const h=new Headers(req.headers);h.delete("If-None-Match");h.delete("If-Modified-Since");
 const res=await env.ASSETS.fetch(new Request(req,{headers:h}));
 if(req.method==="GET"&&res.ok&&(res.headers.get("Content-Type")||"").includes("text/html")){
   const script="<script>(()=>{if(location.search==='?pvk=entrada')history.replaceState(null,'','/');const end=Date.now()+"+Math.max(0,p.exp*1000-Date.now())+";const stop=()=>{if(Date.now()>=end)location.replace('/__pvk/vencido')};stop();setInterval(stop,1000);document.addEventListener('visibilitychange',stop)})()</script>";
   return safe(new HTMLRewriter().on("head",{element(e){e.append(script,{html:true})}}).transform(res));
 }
 return safe(res);
}};
