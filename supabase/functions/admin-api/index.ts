import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const corsHeaders={"Access-Control-Allow-Origin":"https://sadeeque0.github.io","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
function json(body:unknown,status=200){return new Response(JSON.stringify(body),{status,headers:{...corsHeaders,"Content-Type":"application/json"}})}
async function sha256(value:string){const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value.trim().toUpperCase()));return Array.from(new Uint8Array(digest)).map(b=>b.toString(16).padStart(2,"0")).join("")}
function base64UrlEncode(bytes:Uint8Array){let binary="";for(const byte of bytes)binary+=String.fromCharCode(byte);return btoa(binary).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")}
function base64UrlDecode(value:string){const normalized=value.replace(/-/g,"+").replace(/_/g,"/");const binary=atob(normalized+"=".repeat((4-normalized.length%4)%4));return Uint8Array.from(binary,c=>c.charCodeAt(0))}
async function codeCryptoKey(usages:KeyUsage[]){const encoded=Deno.env.get("CONFIRMATION_CODE_ENCRYPTION_KEY");if(!encoded)throw new Error("Confirmation code recovery is not configured.");const raw=base64UrlDecode(encoded);if(raw.length!==32)throw new Error("Confirmation code encryption key is invalid.");return crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,usages)}
async function encryptCode(code:string){const iv=crypto.getRandomValues(new Uint8Array(12));const key=await codeCryptoKey(["encrypt"]);const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(code));return base64UrlEncode(iv)+"."+base64UrlEncode(new Uint8Array(encrypted))}
async function decryptCode(value:string){const [ivPart,dataPart]=value.split(".");if(!ivPart||!dataPart)throw new Error("Saved code data is invalid.");const key=await codeCryptoKey(["decrypt"]);const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:base64UrlDecode(ivPart)},key,base64UrlDecode(dataPart));return new TextDecoder().decode(plain)}
function makeCode(){const alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";const bytes=crypto.getRandomValues(new Uint8Array(9));return "DH-"+Array.from(bytes,b=>alphabet[b%alphabet.length]).join("")}
function startOfLagosDay(){const d=new Intl.DateTimeFormat("en-CA",{timeZone:"Africa/Lagos",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date());return new Date(d+"T00:00:00+01:00").toISOString()}
Deno.serve(async(req:Request)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:corsHeaders});
 if(req.method!=="POST")return json({error:"Method not allowed."},405);
 try{
  const projectUrl=Deno.env.get("SUPABASE_URL");
  const secretKey=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")??(()=>{const all=JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")??"{}");return all.default as string|undefined})();
  const token=req.headers.get("Authorization")?.replace(/^Bearer\s+/i,"");
  if(!projectUrl||!secretKey||!token)return json({error:"Please sign in as an administrator."},401);
  const admin=createClient(projectUrl,secretKey,{auth:{autoRefreshToken:false,persistSession:false}});
  const {data:userData,error:userError}=await admin.auth.getUser(token);
  if(userError||!userData.user)return json({error:"Your session is invalid. Please sign in again."},401);
  const {data:allowed,error:accessError}=await admin.rpc("admin_is_user",{p_user_id:userData.user.id});
  if(accessError||allowed!==true)return json({error:"Administrator access is required."},403);
  const body=await req.json();const action=String(body.action??"");
  if(action==="create_code"){
   const days=Math.max(1,Math.min(365,Number(body.valid_days)||30));
   const quantity=Number(body.quantity??1);
   if(!Number.isInteger(quantity)||quantity<1||quantity>50)return json({error:"You can generate between 1 and 50 codes at a time."},400);
   const codes:{code:string;id?:string}[]=[];
   const expiresAt=new Date(Date.now()+days*86400000).toISOString();
   for(let i=0;i<quantity;i++){
    let created=false;
    for(let attempt=0;attempt<3&&!created;attempt++){
     const code=makeCode();
     const encryptedCode=await encryptCode(code);
     const {data:createdRows,error}=await admin.rpc("admin_create_confirmation_code",{p_code_hash:await sha256(code),p_expires_at:expiresAt,p_created_by:userData.user.id,p_encrypted_code:encryptedCode});
     if(!error){codes.push({code,id:createdRows?.[0]?.id});created=true}
     else if(!String(error.message??"").toLowerCase().includes("duplicate")&&!String(error.code??"").startsWith("23"))throw error;
    }
    if(!created)throw new Error("Could not generate a unique code. Please retry.");
   }
   return json({success:true,codes:codes.map(x=>x.code),code_ids:codes.map(x=>x.id),quantity:codes.length,expires_at:expiresAt});
  }
  if(action==="list_codes"){const {data,error}=await admin.rpc("admin_list_confirmation_codes");if(error)throw error;return json({success:true,codes:data??[]})}
  if(action==="get_code"){
   const id=String(body.id??"").trim();
   if(!/^[0-9a-f-]{36}$/i.test(id))return json({error:"Invalid confirmation code record."},400);
   const {data,error}=await admin.rpc("admin_list_confirmation_codes");
   if(error)throw error;
   const record=(data??[]).find((item:Record<string,unknown>)=>item.id===id);
   if(!record||typeof record.code!=="string"||!record.code)return json({error:"Ba a iya dawo da wannan code ba. Wataƙila an ƙirƙire shi kafin a fara adana ainihin code."},404);
   return json({success:true,code:record.code});
  }
  if(action==="disable_code"){const {data,error}=await admin.rpc("admin_disable_confirmation_code",{p_id:body.id});if(error)throw error;return json({success:data===true})}
  if(action==="set_codes_active"||action==="set_codes_inactive"){
   const all=body.all===true;
   const ids=Array.isArray(body.ids)?body.ids.filter((id:string)=>/^[0-9a-f-]{36}$/i.test(id)):null;
   if(!all&&(!ids||!ids.length))return json({error:"Select at least one code."},400);
   const {data,error}=await admin.rpc("admin_set_confirmation_codes",{p_ids:all?null:ids,p_active:action==="set_codes_active"});
   if(error)throw error;
   return json({success:true,changed:data??0,message:(data??0)+" code(s) updated."});
  }
  if(action==="delete_codes"){
   const all=body.all===true;
   const ids=Array.isArray(body.ids)?body.ids.filter((id:string)=>/^[0-9a-f-]{36}$/i.test(id)):null;
   if(!all&&(!ids||!ids.length))return json({error:"Select at least one code."},400);
   const {data,error}=await admin.rpc("admin_delete_confirmation_codes",{p_ids:all?null:ids});
   if(error)throw error;
   return json({success:true,deleted:data??0,message:(data??0)+" code(s) permanently deleted."});
  }
  if(action==="search_students"){
   const term=String(body.query??"").trim().replace(/[,%()]/g,"");const offset=Math.max(0,Math.min(100000,Number(body.offset)||0));
   let query=admin.from("students").select("id,student_id,student_name,father_name,gender,age,country,phone,parent_phone,email,course,residential_address,passport_path,status,created_at").order("created_at",{ascending:false}).range(offset,offset+99);
   if(term)query=query.or(`student_id.ilike.%${term}%,student_name.ilike.%${term}%,phone.ilike.%${term}%`);
   const {data,error}=await query;if(error)throw error;return json({success:true,students:data??[],has_more:(data??[]).length===100,next_offset:offset+100});
  }
  if(action==="today_students"){
   const {data,error}=await admin.from("students").select("id,student_id,student_name,father_name,gender,age,country,phone,parent_phone,email,course,residential_address,passport_path,status,created_at").gte("created_at",startOfLagosDay()).order("created_at",{ascending:false}).limit(100);
   if(error)throw error;return json({success:true,students:data??[]});
  }
  if(action==="passport_url"){
   const path=String(body.path??"");if(!path.startsWith("registrations/")||path.includes(".."))return json({error:"Invalid passport path."},400);
   const {data,error}=await admin.storage.from("student-passports").createSignedUrl(path,300);if(error)throw error;return json({success:true,url:data.signedUrl,expires_in:300});
  }
  if(action==="dashboard_stats"){
   const start=startOfLagosDay();const [{count:total,error:totalError},{count:today,error:todayError}]=await Promise.all([
    admin.from("students").select("*",{count:"exact",head:true}),
    admin.from("students").select("*",{count:"exact",head:true}).gte("created_at",start)
   ]);
   if(totalError||todayError)throw totalError??todayError;return json({success:true,total_registered:total??0,today_registered:today??0});
  }
  if(action==="update_student"){
   const id=String(body.id??"").trim();
   if(!/^[0-9a-f-]{36}$/i.test(id))return json({error:"Invalid student record."},400);
   const input=body.student??{};
   const allowedFields=["student_name","father_name","gender","age","country","phone","parent_phone","email","course","residential_address","status"];
   const update:Record<string,unknown>={};
   for(const key of allowedFields){if(Object.prototype.hasOwnProperty.call(input,key))update[key]=input[key]}
   if(!Object.keys(update).length)return json({error:"No changes were supplied."},400);
   if(update.student_name!==undefined&&(!String(update.student_name).trim()||String(update.student_name).length>120))return json({error:"Enter a valid student name."},400);
   if(update.father_name!==undefined&&(!String(update.father_name).trim()||String(update.father_name).length>120))return json({error:"Enter a valid father name."},400);
   if(update.gender!==undefined&&!["Male","Female"].includes(String(update.gender)))return json({error:"Invalid gender."},400);
   if(update.age!==undefined&&(!Number.isInteger(Number(update.age))||Number(update.age)<3||Number(update.age)>100))return json({error:"Age must be between 3 and 100."},400);
   if(update.phone!==undefined&&!/^[0-9]{7,14}$/.test(String(update.phone)))return json({error:"Phone number must contain 7 to 14 digits."},400);
   if(update.parent_phone!==undefined&&!/^[0-9]{7,14}$/.test(String(update.parent_phone)))return json({error:"Parent phone number must contain 7 to 14 digits."},400);
   if(update.email!==undefined&&update.email!==null&&String(update.email).trim()!==""&&!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(String(update.email)))return json({error:"Enter a valid email address."},400);
   if(update.course!==undefined&&!["Qur’an Memorisation (Hifz)","Qur’an Recitation","Qur’an Reading (Beginner)"].includes(String(update.course)))return json({error:"Invalid course."},400);
   if(update.status!==undefined&&!["registered","active","suspended","completed"].includes(String(update.status)))return json({error:"Invalid student status."},400);
   if(update.country!==undefined&&(!String(update.country).trim()||String(update.country).length>100))return json({error:"Enter a valid country."},400);
   if(update.residential_address!==undefined&&(!String(update.residential_address).trim()||String(update.residential_address).length>1000))return json({error:"Enter a valid residential address."},400);
   if(update.email!==undefined&&String(update.email).trim()==="")update.email=null;
   if(update.age!==undefined)update.age=Number(update.age);
   for(const key of ["student_name","father_name","country","residential_address"]){if(update[key]!==undefined)update[key]=String(update[key]).trim()}
   const {data:updated,error:updateError}=await admin.from("students").update(update).eq("id",id).select("id,student_id,student_name,father_name,gender,age,country,phone,parent_phone,email,course,residential_address,passport_path,status,created_at").single();
   if(updateError)throw updateError;
   await admin.from("admin_audit_log").insert({admin_user_id:userData.user.id,action:"update_student",details:{student_id:updated.student_id,changed_fields:Object.keys(update)}});
   return json({success:true,student:updated});
  }
  if(action==="delete_student"){
   const id=String(body.id??"").trim();
   const confirmation=String(body.confirm_student_id??"").trim().toUpperCase();
   if(!/^[0-9a-f-]{36}$/i.test(id))return json({error:"Invalid student record."},400);
   const {data:student,error:findError}=await admin.from("students").select("id,student_id,student_name,passport_path").eq("id",id).maybeSingle();
   if(findError)throw findError;
   if(!student)return json({error:"Student record was not found; it may already have been deleted."},404);
   if(confirmation!==String(student.student_id).toUpperCase())return json({error:"The Student ID confirmation does not match."},400);
   const {data:deleted,error:deleteError}=await admin.from("students").delete().eq("id",id).select("id").maybeSingle();
   if(deleteError)throw deleteError;
   if(!deleted)return json({error:"Student record could not be deleted."},409);
   let photoRemoved=true;
   if(student.passport_path){const {error:photoError}=await admin.storage.from("student-passports").remove([student.passport_path]);if(photoError){photoRemoved=false;console.error("Deleted student passport cleanup failed:",photoError.message)}}
   const {error:auditError}=await admin.from("admin_audit_log").insert({admin_user_id:userData.user.id,action:"delete_student",details:{student_id:student.student_id,student_name:student.student_name,passport_removed:photoRemoved}});
   if(auditError)console.error("Student deletion audit log failed:",auditError.message);
   return json({success:true,student_id:student.student_id,photo_removed:photoRemoved,audit_logged:!auditError});
  }
  if(action==="update_admin_credentials"){
   const newEmail=String(body.new_email??"").trim().toLowerCase();
   const newPassword=String(body.new_password??"");
   const currentPassword=String(body.current_password??"");
   if(!currentPassword)return json({error:"Enter your current password to authorize this change."},400);
   if(!newEmail&&!newPassword)return json({error:"Enter a new email address or a new password."},400);
   if(newEmail&&!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(newEmail))return json({error:"Enter a valid new email address."},400);
   if(newPassword&&newPassword.length<10)return json({error:"New password must be at least 10 characters."},400);
   const publicKey=req.headers.get("apikey");
   if(!publicKey)return json({error:"Could not verify this request. Please sign in again."},401);
   const verifier=createClient(projectUrl,publicKey,{auth:{autoRefreshToken:false,persistSession:false}});
   const {data:verified,error:verifyError}=await verifier.auth.signInWithPassword({email:userData.user.email??"",password:currentPassword});
   if(verifyError||verified.user?.id!==userData.user.id)return json({error:"Current password is incorrect."},401);
   const attributes:Record<string,unknown>={};
   if(newEmail){attributes.email=newEmail;attributes.email_confirm=true}
   if(newPassword)attributes.password=newPassword;
   const {data:changed,error:changeError}=await admin.auth.admin.updateUserById(userData.user.id,attributes);
   if(changeError)throw changeError;
   const {error:auditError}=await admin.from("admin_audit_log").insert({admin_user_id:userData.user.id,action:"update_admin_credentials",details:{email_changed:!!newEmail,password_changed:!!newPassword}});
   if(auditError)console.error("Admin credentials audit log failed:",auditError.message);
   return json({success:true,email:changed.user?.email??userData.user.email,email_changed:!!newEmail,password_changed:!!newPassword,audit_logged:!auditError});
  }
  return json({error:"Unknown admin action."},400);
 }catch(error){console.error("Admin API error:",error instanceof Error?error.message:String(error));return json({error:"The admin request could not be completed."},500)}
});