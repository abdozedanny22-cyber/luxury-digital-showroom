const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
const cookieName="maison_admin";
const enc=new TextEncoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function digest(s){return b64(await crypto.subtle.digest("SHA-256",enc.encode(s)));}
async function verifyPassword(password,stored){
 const [kind,rounds,salt,expected]=String(stored||"").split("$");
 if(kind!=="pbkdf2"||!rounds||!salt||!expected)return false;
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:unb64(salt),iterations:Number(rounds),hash:"SHA-256"},key,256);
 const got=b64(bits); if(got.length!==expected.length)return false;
 let diff=0; for(let i=0;i<got.length;i++)diff|=got.charCodeAt(i)^expected.charCodeAt(i); return diff===0;
}
async function hashPassword(password){
 const salt=crypto.getRandomValues(new Uint8Array(16));
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:310000,hash:"SHA-256"},key,256);
 return "pbkdf2$310000$"+b64(salt)+"$"+b64(bits);
}
function getCookie(request){return (request.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(cookieName+"="))?.slice(cookieName.length+1)||"";}
async function adminFor(request,DB){
 const token=getCookie(request); if(!token)return null;
 const tokenHash=await digest(token);
 return await DB.prepare("SELECT a.id,a.username FROM admin_sessions s JOIN admins a ON a.id=s.admin_id WHERE s.token_hash=? AND s.expires_at>? AND a.is_active=1").bind(tokenHash,new Date().toISOString()).first();
}
export async function onRequest({request,env}){
 const DB=env.DB; if(!DB)return json({error:"Database binding missing"},503);
 const url=new URL(request.url); const path=url.pathname.replace(/^\/api\/?/,""); const method=request.method;
 try{
  if(path==="health"&&method==="GET"){
   const row=await DB.prepare("SELECT COUNT(*) AS count FROM admins").first();
   return json({ok:true,database:"connected",admins:row.count});
  }
  if(path==="catalog"&&method==="GET"){
   const [cats,items,settings]=await Promise.all([
    DB.prepare("SELECT id,name_ar AS name,name_en AS en,slug AS id_slug FROM categories WHERE is_active=1 ORDER BY sort_order,name_ar").all(),
    DB.prepare("SELECT p.id,p.name_ar AS name,p.name_en AS nameEn,p.description_ar AS description,p.description_en AS descriptionEn,COALESCE(p.price_usd,p.price) AS price_usd,p.price_syp,COALESCE(p.price_usd,p.price) AS price,p.currency,p.stock,p.variants_json,p.is_featured AS featured,p.category_id AS category,p.sort_order, (SELECT image_url FROM product_images i WHERE i.product_id=p.id ORDER BY i.sort_order LIMIT 1) AS image FROM products p WHERE p.is_active=1 ORDER BY p.is_featured DESC,p.sort_order,p.created_at DESC").all(),
    DB.prepare("SELECT setting_key,setting_value FROM store_settings").all()
   ]);
   const setting=Object.fromEntries(settings.results.map(x=>[x.setting_key,x.setting_value]));
   const products=items.results.map(p=>{let variants={colors:[],sizes:[]};try{variants=JSON.parse(p.variants_json||"{}")}catch{}return {...p,variants};});
   return json({categories:cats.results,products,settings:setting});
  }
  if(path==="login"&&method==="POST"){
   const body=await request.json(); const username=String(body.username||"").trim(); const password=String(body.password||"");
   if(!username||password.length<8)return json({error:"اسم المستخدم أو كلمة المرور غير صحيحة"},401);
   const admin=await DB.prepare("SELECT id,username,password_hash FROM admins WHERE username=? AND is_active=1").bind(username).first();
   if(!admin||!await verifyPassword(password,admin.password_hash))return json({error:"اسم المستخدم أو كلمة المرور غير صحيحة"},401);
   const token=b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
   const tokenHash=await digest(token); const id=crypto.randomUUID(); const expiry=new Date(Date.now()+7*86400000).toISOString();
   await DB.prepare("INSERT INTO admin_sessions(id,admin_id,token_hash,expires_at) VALUES(?,?,?,?)").bind(id,admin.id,tokenHash,expiry).run();
   return json({ok:true,username:admin.username},200,{"set-cookie":cookieName+"="+token+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=604800"});
  }
  if(path==="logout"&&method==="POST"){
   const token=getCookie(request); if(token)await DB.prepare("DELETE FROM admin_sessions WHERE token_hash=?").bind(await digest(token)).run();
   return json({ok:true},200,{"set-cookie":cookieName+"=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"});
  }
  if(path==="admin/me"&&method==="GET"){
   const admin=await adminFor(request,DB); return admin?json({ok:true,username:admin.username}):json({error:"Unauthorized"},401);
  }
  const admin=await adminFor(request,DB); if(!admin)return json({error:"Unauthorized"},401);
  if(path==="admin/products"&&method==="POST"){
   const b=await request.json(); const id=String(b.id||crypto.randomUUID());
   const variants={colors:Array.isArray(b.colors)?b.colors:[],sizes:Array.isArray(b.sizes)?b.sizes:[],pipeline:b.pipeline&&typeof b.pipeline==="object"?{method:"hybrid",quality:"premium-realistic",status:String(b.pipeline.status||"references"),notes:String(b.pipeline.notes||""),angle1:String(b.pipeline.angle1||""),angle2:String(b.pipeline.angle2||"")}: {},model:b.model&&typeof b.model==="object"?{src:String(b.model.src||""),openAnimation:String(b.model.openAnimation||""),closeAnimation:String(b.model.closeAnimation||"")}: {},media:b.media&&typeof b.media==="object"?{front:String(b.media.front||""),back:String(b.media.back||""),inside:String(b.media.inside||"")}: {},liningMaterial:String(b.liningMaterial||""),insideDescription:String(b.insideDescription||"") };
   await DB.prepare("INSERT INTO products(id,category_id,name_ar,name_en,description_ar,description_en,price,price_usd,price_syp,currency,sku,stock,is_featured,is_active,sort_order,variants_json,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET category_id=excluded.category_id,name_ar=excluded.name_ar,name_en=excluded.name_en,description_ar=excluded.description_ar,description_en=excluded.description_en,price=excluded.price,price_usd=excluded.price_usd,price_syp=excluded.price_syp,currency=excluded.currency,sku=excluded.sku,stock=excluded.stock,is_featured=excluded.is_featured,is_active=excluded.is_active,sort_order=excluded.sort_order,variants_json=excluded.variants_json,updated_at=CURRENT_TIMESTAMP").bind(id,b.category||null,String(b.name||""),b.nameEn||"",b.description||"",b.descriptionEn||"",b.priceUSD===""||b.priceUSD==null?null:Number(b.priceUSD),b.priceUSD===""||b.priceUSD==null?null:Number(b.priceUSD),b.priceSYP===""||b.priceSYP==null?null:Number(b.priceSYP),"USD",b.sku||"",Number(b.stock||0),b.featured?1:0,b.active===false?0:1,Number(b.sortOrder||0),JSON.stringify(variants)).run();
   await DB.prepare("DELETE FROM product_images WHERE product_id=?").bind(id).run();
   if(b.image)await DB.prepare("INSERT INTO product_images(id,product_id,image_url,alt_text,sort_order) VALUES(?,?,?,?,0)").bind(crypto.randomUUID(),id,String(b.image),String(b.name||"")).run();
   return json({ok:true,id});
  }
  if(path==="admin/products/delete"&&method==="POST"){
   const b=await request.json(); await DB.prepare("DELETE FROM products WHERE id=?").bind(String(b.id||"")).run(); return json({ok:true});
  }
  if(path==="admin/settings"&&method==="POST"){
   const b=await request.json(); const number=String(b.whatsapp||"").replace(/[^0-9]/g,"");
   await DB.prepare("INSERT INTO store_settings(setting_key,setting_value) VALUES('whatsapp_number',?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=CURRENT_TIMESTAMP").bind(number).run();
   return json({ok:true});
  }
  return json({error:"Not found"},404);
 }catch(e){return json({error:"Server error",detail:String(e?.message||e)},500);}
}