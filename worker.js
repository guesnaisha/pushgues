/* PushGues notifications Worker. Paste into a Cloudflare Worker, bind a D1 database named DB,
   and add a Cron Trigger "* * * * *". It makes its own push keys on first run. */
const H={'content-type':'application/json','access-control-allow-origin':'*','access-control-allow-headers':'content-type','access-control-allow-methods':'GET,POST,OPTIONS'};
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:H});
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb=s=>{s=String(s).replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};
const cat=(...a)=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let p=0;a.forEach(x=>{o.set(x,p);p+=x.length});return o};
const enc=new TextEncoder();
let ready=false;
async function init(env){if(ready)return;
 await env.DB.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);CREATE TABLE IF NOT EXISTS dev (id TEXT PRIMARY KEY, sub TEXT, cfg TEXT, tz TEXT, seen INTEGER, st TEXT);CREATE TABLE IF NOT EXISTS trip (id TEXT, k TEXT, data TEXT, st TEXT, PRIMARY KEY (id,k))");ready=true}
async function keys(env){const r=await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('vapid').first();if(r)return JSON.parse(r.v);
 const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const o={pub:b64u(await crypto.subtle.exportKey('raw',kp.publicKey)),jwk:await crypto.subtle.exportKey('jwk',kp.privateKey)};
 await env.DB.prepare('INSERT OR IGNORE INTO kv (k,v) VALUES (?,?)').bind('vapid',JSON.stringify(o)).run();
 const r2=await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('vapid').first();return JSON.parse(r2.v)}
async function jwt(env,aud,sb){const k=await keys(env),key=await crypto.subtle.importKey('jwk',k.jwk,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const h=b64u(enc.encode(JSON.stringify({typ:'JWT',alg:'ES256'}))),p=b64u(enc.encode(JSON.stringify({aud,exp:Math.floor(Date.now()/1e3)+12*3600,sub:sb}))),
  sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,enc.encode(h+'.'+p));return h+'.'+p+'.'+b64u(sig)}
async function hk(salt,ikm,info,len){const k=await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info},k,len*8))}
async function encrypt(sub,text){const ua=unb(sub.keys.p256dh),auth=unb(sub.keys.auth);
 const eph=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']),asPub=new Uint8Array(await crypto.subtle.exportKey('raw',eph.publicKey)),
  uaKey=await crypto.subtle.importKey('raw',ua,{name:'ECDH',namedCurve:'P-256'},false,[]),ecdh=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:uaKey},eph.privateKey,256)),
  prk=await hk(auth,ecdh,cat(enc.encode('WebPush: info\0'),ua,asPub),32),salt=crypto.getRandomValues(new Uint8Array(16)),
  cek=await hk(salt,prk,enc.encode('Content-Encoding: aes128gcm\0'),16),nonce=await hk(salt,prk,enc.encode('Content-Encoding: nonce\0'),12),
  ck=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['encrypt']),
  ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},ck,cat(enc.encode(text),new Uint8Array([2]))));
 return cat(salt,new Uint8Array([0,0,16,0,65]),asPub,ct)}
async function push(env,sub,obj){const u=new URL(sub.endpoint),k=await keys(env),body=await encrypt(sub,JSON.stringify(obj));
 const S=String(env.VAPID_SUB||'').trim(),sb=/^(mailto:[^\s@]+@[^\s@]+\.[^\s@]+|https:\/\/\S+)$/.test(S)?S:'mailto:pushgues@gmail.com';
 const t=await jwt(env,u.origin,sb),base={'Content-Encoding':'aes128gcm','Content-Type':'application/octet-stream',TTL:'3600',Urgency:'normal'};
 let r=await fetch(sub.endpoint,{method:'POST',headers:{...base,Authorization:'vapid t='+t+', k='+k.pub},body});
 if(r.status===403||r.status===401){const r2=await fetch(sub.endpoint,{method:'POST',headers:{...base,Authorization:'WebPush '+t,'Crypto-Key':'p256ecdsa='+k.pub},body});if(r2.status<300||r2.status!==r.status)r=r2}
 try{push.last=(await r.text()).slice(0,160)+' | sub='+sb.replace(/(.).*@/,'$1***@')}catch(e){push.last=''}return r.status}
function local(tz,now){let f;try{f=new Intl.DateTimeFormat('en-CA',{timeZone:tz,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',weekday:'short',hourCycle:'h23'})}catch(e){f=new Intl.DateTimeFormat('en-CA',{timeZone:'UTC',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',weekday:'short',hourCycle:'h23'})}
 const p={};f.formatToParts(new Date(now)).forEach(x=>p[x.type]=x.value);return{date:p.year+'-'+p.month+'-'+p.day,min:(+p.hour%24)*60+(+p.minute),dow:['Sun','Mon','Tue','Wed','Thu','Fri','Sat'].indexOf(p.weekday)}}
function inQuiet(q,m){if(!q||q.length<2||q[0]===q[1])return false;return q[0]<q[1]?(m>=q[0]&&m<q[1]):(m>=q[0]||m<q[1])}
const WIN=180;
function dueItems(d,now){const c=d.cfg,st=d.st,L=local(d.tz,now),out=[];
 (c.items||[]).forEach(it=>{if(it.off)return;const fk=it.at?'at:'+it.at:it.k;let ok=false;
  if(it.at)ok=now>=it.at&&now-it.at<=WIN*6e4;
  else{const dayok=it.dt?it.dt===L.date:(!it.d||!it.d.length||it.d.includes(L.dow));ok=dayok&&L.min>=it.h&&L.min-it.h<=WIN;
   if(ok&&it.aw)ok=(now-(d.seen||0))>it.aw*36e5}
  if(!ok)return;const fv=it.at?'x':L.date;if(st.fired[fk]===fv)return;
  if(!it.at&&c.done&&c.done[it.k]===L.date){st.fired[fk]=fv;st.dirty=1;return}
  out.push({it,fk,fv})});
 out.sort((a,b)=>(a.it.p||5)-(b.it.p||5));return{out,L}}
async function runDev(env,row,now){const d={id:row.id,sub:JSON.parse(row.sub),cfg:JSON.parse(row.cfg),tz:row.tz,seen:row.seen,st:JSON.parse(row.st||'{}')};d.st.fired=d.st.fired||{};d.st.sent=d.st.sent||{};
 const{out,L}=dueItems(d,now);let sent=0,gone=0;const cap=d.cfg.cap||0;
 if(!inQuiet(d.cfg.quiet,L.min))for(const x of out){if(cap&&(d.st.sent[L.date]||0)>=cap)break;
  let s;try{s=await push(env,d.sub,{t:'PushGues',b:x.it.m,k:x.it.k})}catch(e){s=0}
  if(s===404||s===410){gone=1;break}
  if(s>=200&&s<300){d.st.fired[x.fk]=x.fv;d.st.sent[L.date]=(d.st.sent[L.date]||0)+1;d.st.dirty=1;sent++;if(x.it.dt){d.cfg.items=d.cfg.items.filter(i=>i!==x.it);(d.st.once=d.st.once||{})[x.it.k+'|'+x.it.dt]=1;d.st.cfgDirty=1}}}
 if(gone){await env.DB.prepare('DELETE FROM dev WHERE id=?').bind(d.id).run();return sent}
 const live=new Set((d.cfg.items||[]).map(i=>i.at?'at:'+i.at:i.k));for(const k in d.st.fired)if(!live.has(k)||(d.st.fired[k]!==L.date&&d.st.fired[k]!=='x')){delete d.st.fired[k];d.st.dirty=1}
 for(const k in d.st.sent)if(k!==L.date){delete d.st.sent[k];d.st.dirty=1}
 for(const k in (d.st.once||{}))if(k.split('|')[1]<L.date){delete d.st.once[k];d.st.dirty=1}
 const dirty=d.st.dirty,cd=d.st.cfgDirty;delete d.st.dirty;delete d.st.cfgDirty;
 if(dirty||cd)await env.DB.prepare('UPDATE dev SET st=?,cfg=? WHERE id=?').bind(JSON.stringify(d.st),JSON.stringify(d.cfg),d.id).run();return sent}
const str=(s,n)=>String(s==null?'':s).slice(0,n);
function cleanCfg(c){const o={items:[],quiet:null,cap:Math.max(0,Math.min(30,+c.cap||0)),done:{}};
 if(Array.isArray(c.quiet)&&c.quiet.length===2)o.quiet=[+c.quiet[0]|0,+c.quiet[1]|0];
 (Array.isArray(c.items)?c.items:[]).slice(0,200).forEach(i=>{if(!i||!i.k||!i.m)return;const x={k:str(i.k,60),m:str(i.m,140),p:+i.p||5};
  if(i.at)x.at=+i.at;else{x.h=Math.max(0,Math.min(1439,+i.h|0));if(Array.isArray(i.d)&&i.d.length)x.d=i.d.map(n=>+n|0).filter(n=>n>=0&&n<7);if(/^\d{4}-\d\d-\d\d$/.test(i.dt||''))x.dt=i.dt;if(i.aw)x.aw=Math.max(1,Math.min(240,+i.aw))}
  if(i.off)x.off=1;o.items.push(x)});
 if(c.done&&typeof c.done==='object')Object.keys(c.done).slice(0,200).forEach(k=>{if(/^\d{4}-\d\d-\d\d$/.test(c.done[k]))o.done[str(k,60)]=c.done[k]});return o}

/* ---- trips: Mapbox search, traffic ETA, map image, alerts ---- */
const MB='https://api.mapbox.com';
async function rl(env,id,max){const k='rl:'+id+':'+new Date().toISOString().slice(0,10),r=await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind(k).first(),n=r?+r.v:0;if(n>=max)return false;await env.DB.prepare('INSERT OR REPLACE INTO kv (k,v) VALUES (?,?)').bind(k,String(n+1)).run();return true}
const ll=a=>Array.isArray(a)&&a.length===2&&isFinite(a[0])&&isFinite(a[1])&&Math.abs(a[0])<=180&&Math.abs(a[1])<=90;
const prof=m=>m==='walking'?'walking':m==='cycling'?'cycling':'driving-traffic';
async function etaOf(env,o,d,mode){const t=env.MAPBOX_TOKEN;if(!t)return {err:'nokey'};
 const r=await fetch(MB+'/directions/v5/mapbox/'+prof(mode)+'/'+o[0]+','+o[1]+';'+d[0]+','+d[1]+'?overview=simplified&geometries=polyline&access_token='+encodeURIComponent(t));
 if(!r.ok)return {err:'mb'+r.status};const j=await r.json(),rt=j.routes&&j.routes[0];if(!rt)return {err:'noroute'};
 return {dur:Math.round(rt.duration),typ:rt.duration_typical?Math.round(rt.duration_typical):null,dist:Math.round(rt.distance),geom:rt.geometry}}

/* ---- iCal reader (read only, nothing stored) ---- */
function icsEvents(txt,devTz,from,to){
 const lines=txt.replace(/\r/g,'').replace(/\n[ \t]/g,'').split('\n'),ev=[];let cur=null;
 for(const ln of lines){if(ln==='BEGIN:VEVENT'){cur={ex:[]};continue}if(ln==='END:VEVENT'){if(cur&&cur.ds)ev.push(cur);cur=null;continue}if(!cur)continue;
  const i=ln.indexOf(':');if(i<1)continue;const head=ln.slice(0,i).split(';'),name=head[0].toUpperCase(),val=ln.slice(i+1),par={};head.slice(1).forEach(x=>{const j=x.indexOf('=');if(j>0)par[x.slice(0,j).toUpperCase()]=x.slice(j+1)});
  if(name==='SUMMARY')cur.n=val.replace(/\\,/g,',').replace(/\\n/gi,' ').replace(/\\;/g,';').slice(0,120);else if(name==='LOCATION')cur.l=val.replace(/\\,/g,',').replace(/\\n/gi,', ').replace(/\\;/g,';').slice(0,160);
  else if(name==='DTSTART'){cur.ds=val;cur.dsp=par}else if(name==='DTEND'){cur.de=val;cur.dep=par}else if(name==='RRULE')cur.rr=val;else if(name==='EXDATE')val.split(',').forEach(x=>cur.ex.push({v:x,p:par}));else if(name==='UID')cur.uid=val;else if(name==='RECURRENCE-ID'){cur.rid=val;cur.ridp=par}else if(name==='STATUS')cur.st=val}
 const pd=(v,par)=>{const m=/^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)?(Z)?)?$/.exec(v||'');if(!m)return null;const date=m[1]+'-'+m[2]+'-'+m[3];if(m[4]==null)return{date,min:0,allDay:1,ts:tsOf(devTz,date,0)};const min=+m[4]*60+ +m[5];
  if(m[7])return{date,min,ts:Date.UTC(+m[1],+m[2]-1,+m[3],+m[4],+m[5])};const tz=par&&par.TZID||devTz;let ts;try{ts=tsOf(tz,date,min)}catch(e){ts=tsOf(devTz,date,min)}return{date,min,ts,tz}};
 const out=[],skip=new Set();
 for(const e of ev)if(e.rid){const r=pd(e.rid,e.ridp);if(r)skip.add((e.uid||'')+'|'+r.ts)}
 for(const e of ev){if(e.st==='CANCELLED')continue;const s0=pd(e.ds,e.dsp);if(!s0)continue;const e0=pd(e.de,e.dep),dur=e0?Math.max(0,e0.ts-s0.ts):(s0.allDay?864e5:36e5),base={n:e.n||'(No title)',l:e.l||'',a:s0.allDay?1:0};
  const push=ts=>{if(ts+dur<from||ts>to)return;out.push(Object.assign({s:ts,e:ts+dur},base))};
  if(!e.rr){if(!(e.rid)||true)push(s0.ts);continue}
  const R={};e.rr.split(';').forEach(x=>{const j=x.indexOf('=');R[x.slice(0,j)]=x.slice(j+1)});const fr=R.FREQ,iv=Math.max(1,+R.INTERVAL||1),cnt=R.COUNT?+R.COUNT:0,un=R.UNTIL?pd(R.UNTIL,{}):null;
  const days=R.BYDAY?R.BYDAY.split(',').map(x=>['SU','MO','TU','WE','TH','FR','SA'].indexOf(x.slice(-2))).filter(x=>x>=0):null,bmd=R.BYMONTHDAY?R.BYMONTHDAY.split(',').map(Number):null;
  const exs=new Set(e.ex.map(x=>{const d=pd(x.v,x.p);return d?d.date:''}));const [y0,m0,d0]=s0.date.split('-').map(Number),st0=Date.UTC(y0,m0-1,d0);let n=0;
  const end=Math.min(to+864e5,st0+4000*864e5);
  for(let t=st0;t<=end;t+=864e5){const D=new Date(t),dy=D.getUTCFullYear(),dm=D.getUTCMonth(),dd=D.getUTCDate(),dow=D.getUTCDay(),dif=Math.round((t-st0)/864e5);let ok=false;
   if(fr==='DAILY')ok=dif%iv===0;else if(fr==='WEEKLY'){const wk=Math.floor((dif+new Date(st0).getUTCDay())/7);ok=wk%iv===0&&(days?days.includes(dow):dow===new Date(st0).getUTCDay())}
   else if(fr==='MONTHLY'){const mo=(dy-y0)*12+dm-m0;ok=mo>=0&&mo%iv===0&&(bmd?bmd.includes(dd):dd===d0)&&(!days||days.includes(dow))}else if(fr==='YEARLY')ok=(dy-y0)%iv===0&&dm===m0-1&&dd===d0;
   if(!ok)continue;const date=dy+'-'+String(dm+1).padStart(2,'0')+'-'+String(dd).padStart(2,'0');n++;if(cnt&&n>cnt)break;
   let ts;try{ts=s0.allDay?tsOf(devTz,date,0):(s0.tz?tsOf(s0.tz,date,s0.min):tsOf(devTz,date,s0.min))}catch(x){ts=tsOf(devTz,date,s0.min)}if(s0.tz==null&&/Z$/.test(e.ds))ts=Date.UTC(dy,dm,dd,Math.floor(s0.min/60),s0.min%60);
   if(un&&ts>un.ts+864e5)break;if(exs.has(date)||skip.has((e.uid||'')+'|'+ts))continue;push(ts)}}
 return out}
async function tripApi(env,u,b,id){
 if(u.pathname==='/geo'){if(!env.MAPBOX_TOKEN)return J({err:'nokey'});if(!await rl(env,id,300))return J({err:'limit'},429);const q=str(b.q,120).trim();if(q.length<2)return J({res:[]});
  const px=ll(b.near)?'&proximity='+b.near[0]+','+b.near[1]:'';const r=await fetch(MB+'/geocoding/v5/mapbox.places/'+encodeURIComponent(q)+'.json?autocomplete=true&limit=5'+px+'&access_token='+encodeURIComponent(env.MAPBOX_TOKEN));
  if(!r.ok)return J({err:'mb'+r.status});const j=await r.json();return J({res:(j.features||[]).map(f=>({n:str(f.place_name,160),lng:f.center[0],lat:f.center[1]}))})}
 if(u.pathname==='/eta'){if(!ll(b.o)||!ll(b.d))return J({err:'pts'},400);if(!env.MAPBOX_TOKEN)return J({err:'nokey'});if(!await rl(env,id,600))return J({err:'limit'},429);return J(await etaOf(env,b.o,b.d,b.mode))}
 if(u.pathname==='/map'){if(!ll(b.o)||!ll(b.d)||!env.MAPBOX_TOKEN)return J({err:'nokey'},400);if(!await rl(env,id,300))return J({err:'limit'},429);
  const g=str(b.geom,6000),sty=b.style==='light'?'light-v11':'dark-v11',ov='pin-s+ffffff('+b.o[0]+','+b.o[1]+'),pin-l+e0a24a('+b.d[0]+','+b.d[1]+')'+(g?',path-5+3fbf92-0.9('+encodeURIComponent(g)+')':'');
  const r=await fetch(MB+'/styles/v1/mapbox/'+sty+'/static/'+ov+'/auto/600x320@2x?padding=44&access_token='+encodeURIComponent(env.MAPBOX_TOKEN));if(!r.ok)return J({err:'mb'+r.status},502);
  return new Response(r.body,{headers:{'content-type':'image/png','access-control-allow-origin':'*','cache-control':'no-store'}})}

 if(u.pathname==='/ical'){if(!await rl(env,id,80))return J({err:'limit'},429);const urls=(Array.isArray(b.urls)?b.urls:[]).slice(0,5).map(x=>String(x||'').trim().replace(/^webcal/i,'https')).filter(x=>/^https:\/\/[^\/\s]+\//i.test(x)&&!/^https:\/\/(localhost|\d+\.\d+\.\d+\.\d+|\[)/i.test(x));
  const tz=str(b.tz,60)||'UTC',from=Math.max(0,+b.from||Date.now()-864e5),to=Math.min(from+62*864e5,+b.to||from+14*864e5),out=[],errs=[];
  for(let i=0;i<urls.length;i++){try{const c=new AbortController(),tm=setTimeout(()=>c.abort(),9000);const r=await fetch(urls[i],{signal:c.signal,headers:{accept:'text/calendar,*/*'}});clearTimeout(tm);if(!r.ok){errs.push(i+':'+r.status);continue}
    const txt=(await r.text()).slice(0,3000000);for(const e of icsEvents(txt,tz,from,to))out.push(Object.assign(e,{c:i}))}catch(e){errs.push(i+':net')}}
  out.sort((a,b)=>a.s-b.s);return J({ev:out.slice(0,150),errs})}
 if(u.pathname==='/trips'){const L=(Array.isArray(b.trips)?b.trips:[]).slice(0,20),keep=[];
  for(const t of L){const k=str(t.k,40);const ats=(Array.isArray(t.ats)?t.ats:[]).map(Number).filter(n=>n>1e12&&n<4e12).slice(0,24);if(!k||!ll(t.d)||(!ats.length&&!/^\d{1,2}:\d{2}$/.test(t.arrive||'')))continue;
   const o={k,title:str(t.title,60)||'your trip',d:t.d,o:ll(t.o)?t.o:null,arrive:/^\d{1,2}:\d{2}$/.test(t.arrive||'')?t.arrive:'00:00',ats,smart:t.smart?1:0,days:Array.isArray(t.days)?t.days.map(n=>+n|0).filter(n=>n>=0&&n<7):[],dt:/^\d{4}-\d\d-\d\d$/.test(t.dt||'')?t.dt:'',buf:Math.max(0,Math.min(240,+t.buf||0)),rm:Math.max(0,Math.min(600,+t.rm||0)),mode:['walking','cycling'].includes(t.mode)?t.mode:'driving'};
   keep.push(k);const ex=await env.DB.prepare('SELECT st FROM trip WHERE id=? AND k=?').bind(id,k).first();
   await env.DB.prepare('INSERT INTO trip (id,k,data,st) VALUES (?,?,?,?) ON CONFLICT(id,k) DO UPDATE SET data=excluded.data').bind(id,k,JSON.stringify(o),ex?ex.st:'{}').run()}
  const all=await env.DB.prepare('SELECT k FROM trip WHERE id=?').bind(id).all();for(const r of(all.results||[]))if(!keep.includes(r.k))await env.DB.prepare('DELETE FROM trip WHERE id=? AND k=?').bind(id,r.k).run();
  return J({ok:1,n:keep.length})}
 return null}
function tsOf(tz,date,min){const [y,m,d]=date.split('-').map(Number),want=Date.UTC(y,m-1,d,0,0)+min*60000;let g=want;for(let i=0;i<2;i++){const L=local(tz,g),[ly,lm,ld]=L.date.split('-').map(Number);g+=want-(Date.UTC(ly,lm-1,ld,0,0)+L.min*60000)}return g}
const hm=(tz,ts)=>new Date(ts).toLocaleTimeString('en-US',{timeZone:tz,hour:'numeric',minute:'2-digit'});
async function runTrip(env,row,now){const t=JSON.parse(row.data),st=JSON.parse(row.st||'{}'),sub=JSON.parse(row.sub),tz=row.tz||'UTC',L=local(tz,now);let arrive=0;
 const [h,m]=t.arrive.split(':').map(Number),min=h*60+m;
 if(t.ats&&t.ats.length){arrive=t.ats.filter(x=>x>now-20*6e4).sort((a,b)=>a-b)[0]||0}
 else for(let k=0;k<2&&!arrive;k++){const dd=new Date(now+k*864e5+ (k?0:0));const L2=local(tz,now+k*864e5);if(t.dt?L2.date!==t.dt:(t.days.length&&!t.days.includes(L2.dow)))continue;const ts=tsOf(tz,L2.date,min);if(ts>now-20*6e4)arrive=ts}
 if(!arrive||arrive-now>6*36e5||!t.o)return 0;
 if(st.occ!==arrive){st={occ:arrive,sent:{}}}
 let dirty=0,eta=st.eta;const lead=(arrive-now)/6e4,every=lead<90?2.5:8;
 if(!eta||(now-eta.t)/6e4>=every){const e=await etaOf(env,t.o,t.d,t.mode);if(e&&e.dur){eta={t:now,dur:e.dur,typ:e.typ};st.eta=eta;dirty=1}}
 if(!eta)return 0;
 const dur=t.smart?Math.max(eta.dur,eta.typ||0):eta.dur,leaveBy=arrive-dur*1000-t.buf*6e4,startBy=leaveBy-t.rm*6e4,say=async(key,msg)=>{if(st.sent[key])return;const s=await push(env,sub,{t:'PushGues',b:msg,k:'trip_'+row.k+'_'+key});if(s===404||s===410){await env.DB.prepare('DELETE FROM dev WHERE id=?').bind(row.id).run();return}if(s>=200&&s<300){st.sent[key]=1;dirty=1}};
 if(now>=startBy&&now<leaveBy&&t.rm>0)await say('start','Time to start getting ready for '+t.title+'. Leave by '+hm(tz,leaveBy)+'.');
 if(now>=leaveBy-10*6e4&&now<leaveBy)await say('pre','Leave in 10 minutes for '+t.title+'.');
 if(now>=leaveBy&&now<arrive)await say('leave','Time to leave for '+t.title+'. About '+Math.round(dur/60)+' min away.');
 if(st.last&&leaveBy<st.last-5*6e4&&now<leaveBy&&(now-(st.chg||0))>10*6e4&&now>=startBy-30*6e4){const s=await push(env,sub,{t:'PushGues',b:'Traffic changed. Leave by '+hm(tz,leaveBy)+' for '+t.title+' (was '+hm(tz,st.last)+').',k:'trip_'+row.k+'_chg'});if(s>=200&&s<300){st.chg=now;st.last=leaveBy;dirty=1}}
 else if(!st.last||Math.abs(leaveBy-st.last)>=5*6e4&&leaveBy>st.last){st.last=leaveBy;dirty=1}
 if(dirty)await env.DB.prepare('UPDATE trip SET st=? WHERE id=? AND k=?').bind(JSON.stringify(st),row.id,row.k).run();return 1}
async function api(env,req){const u=new URL(req.url);
 if(req.method==='OPTIONS')return new Response(null,{headers:H});
 await init(env);
 if(u.pathname==='/pub')return J({pub:(await keys(env)).pub});
 if(req.method!=='POST')return J({ok:1,name:'PushGues notifications'});
 let b;try{const t=await req.text();if(t.length>60000)return J({err:'big'},413);b=JSON.parse(t)}catch(e){return J({err:'json'},400)}
 const id=String(b.id||'');if(!/^[A-Za-z0-9_-]{22,64}$/.test(id))return J({err:'id'},400);
 {const tr=await tripApi(env,u,b,id);if(tr)return tr}
 if(u.pathname==='/reg'){const s=b.sub;if(!s||!/^https:\/\//.test(s.endpoint||'')||!s.keys||!s.keys.p256dh||!s.keys.auth)return J({err:'sub'},400);
  const ex=await env.DB.prepare('SELECT id,st FROM dev WHERE id=?').bind(id).first();
  if(!ex){const n=await env.DB.prepare('SELECT COUNT(*) AS n FROM dev').first();if(n.n>=(+env.MAX_DEVICES||100))return J({err:'full'},429)}
  const cfg=cleanCfg(b.cfg||{}),once=ex?(JSON.parse(ex.st||'{}').once||{}):{};cfg.items=cfg.items.filter(i=>!(i.dt&&once[i.k+'|'+i.dt]));const tz=str(b.tz,60)||'UTC',now=Date.now();
  await env.DB.prepare('INSERT INTO dev (id,sub,cfg,tz,seen,st) VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sub=excluded.sub,cfg=excluded.cfg,tz=excluded.tz,seen=excluded.seen').bind(id,JSON.stringify({endpoint:s.endpoint,keys:{p256dh:s.keys.p256dh,auth:s.keys.auth}}),JSON.stringify(cfg),tz,now,'{}').run();
  return J({ok:1,items:cfg.items.length})}
 if(u.pathname==='/dbg'){const r=await env.DB.prepare('SELECT id,sub,cfg,tz,seen,st FROM dev WHERE id=?').bind(id).first();if(!r)return J({err:'unknown'},404);
  const d={id,sub:{},cfg:JSON.parse(r.cfg),tz:r.tz,seen:r.seen,st:JSON.parse(r.st||'{}')};d.st.fired=d.st.fired||{};const now=Date.now(),L=local(d.tz,now),due=dueItems(d,now).out.length;
  const cr=await env.DB.prepare("SELECT v FROM kv WHERE k='cron'").first(),er=await env.DB.prepare("SELECT v FROM kv WHERE k='err'").first();
  const up=(d.cfg.items||[]).filter(i=>!i.off&&!i.at&&(i.h>L.min)&&(!i.d||!i.d.length||i.d.includes(L.dow))).sort((a,b)=>a.h-b.h).slice(0,4).map(i=>i.k+' '+i.h);
  return J({ok:1,cron:cr?Math.round((now-(+cr.v))/6e4):null,err:er?er.v:'',tz:d.tz,date:L.date,min:L.min,n:(d.cfg.items||[]).length,due,quiet:d.cfg.quiet,cap:d.cfg.cap,sent:(d.st.sent||{})[L.date]||0,fired:Object.keys(d.st.fired||{}).length,up})}
 if(u.pathname==='/unreg'){await env.DB.prepare('DELETE FROM dev WHERE id=?').bind(id).run();return J({ok:1})}
 if(u.pathname==='/test'){const r=await env.DB.prepare('SELECT sub FROM dev WHERE id=?').bind(id).first();if(!r)return J({err:'unknown'},404);
  let s=0;try{s=await push(env,JSON.parse(r.sub),{t:'PushGues',b:'Notifications are working.',k:'test'})}catch(e){}return J({ok:s>=200&&s<300,status:s,reason:push.last||''})}
 return J({err:'path'},404)}
export default{
 async fetch(req,env){try{return await api(env,req)}catch(e){return J({err:'server'},500)}},
 async scheduled(ev,env,ctx){await init(env);const now=Date.now();try{await env.DB.prepare("INSERT OR REPLACE INTO kv (k,v) VALUES ('cron',?)").bind(String(now)).run()}catch(e){}const rs=await env.DB.prepare('SELECT id,sub,cfg,tz,seen,st FROM dev').all();
  for(const r of(rs.results||[])){try{await runDev(env,r,now)}catch(e){try{await env.DB.prepare("INSERT OR REPLACE INTO kv (k,v) VALUES ('err',?)").bind(String(e&&e.message||e).slice(0,200)).run()}catch(x){}}}
  if(env.MAPBOX_TOKEN){try{const ts=await env.DB.prepare('SELECT t.id,t.k,t.data,t.st,d.sub,d.tz FROM trip t JOIN dev d ON d.id=t.id').all();for(const r of(ts.results||[])){try{await runTrip(env,r,now)}catch(e){try{await env.DB.prepare("INSERT OR REPLACE INTO kv (k,v) VALUES ('err',?)").bind('trip:'+String(e&&e.message||e).slice(0,180)).run()}catch(x){}}}}catch(e){}}}};
