// Сборка для GitHub: всё содержимое сайта сжимается и шифруется, открытой остаётся только страница с паролем и шрифт.
import {webcrypto as C,randomBytes,createHmac} from 'node:crypto'; import {gzipSync} from 'node:zlib'; import fs from 'node:fs'; import path from 'node:path';
const src='site', out='repo2', keyFile='secret/password.txt';
fs.mkdirSync('secret',{recursive:true});
const AB='abcdefghjkmnpqrstuvwxyz23456789';
if(!fs.existsSync(keyFile)){let s='';while(s.length<20){const b=randomBytes(1)[0];if(b<248)s+=AB[b%31]}fs.writeFileSync(keyFile,s.match(/.{5}/g).join('-')+'\n',{mode:0o600})}
const pass=fs.readFileSync(keyFile,'utf8').trim(), ITER=600000;
const K='secret/content.key'; if(!fs.existsSync(K))fs.writeFileSync(K,randomBytes(64).toString('hex'),{mode:0o600});
const raw=Buffer.from(fs.readFileSync(K,'utf8').trim(),'hex'), enc=raw.subarray(0,32), nameKey=raw.subarray(32);
const key=await C.subtle.importKey('raw',enc,'AES-GCM',false,['encrypt']);
const seal=async(k,buf)=>{const iv=randomBytes(12);return Buffer.concat([iv,Buffer.from(await C.subtle.encrypt({name:'AES-GCM',iv},k,buf))])};
const name=p=>createHmac('sha256',nameKey).update(p).digest('hex').slice(0,24);
fs.mkdirSync(out+'/d',{recursive:true}); fs.mkdirSync(out+'/font',{recursive:true});
const put=async(p,buf)=>fs.writeFileSync(`${out}/d/${name(p)}`,await seal(key,gzipSync(buf,{level:9})));
const html=fs.readFileSync(src+'/index.html','utf8');
const body=html.match(/<body>([\s\S]*)<\/body>/)[1].replace(/<script src="site\.js"><\/script>/,'').replace(/<noscript>[\s\S]*?<\/noscript>/,'');
await put('app',Buffer.from(JSON.stringify({title:html.match(/<title>(.*?)<\/title>/)[1],css:fs.readFileSync(src+'/site.css','utf8'),js:fs.readFileSync(src+'/site.js','utf8'),body})));
let n=1; for(const d of ['data','tr','c'])for(const f of fs.readdirSync(`${src}/${d}`)){await put(`${d}/${f}`,fs.readFileSync(`${src}/${d}/${f}`));n++}
const salt=randomBytes(16);
const pk=await C.subtle.importKey('raw',Buffer.from(pass.replace(/[^a-z0-9]/gi,'').toLowerCase()),'PBKDF2',false,['deriveKey']);
const wk=await C.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:ITER},pk,{name:'AES-GCM',length:256},false,['encrypt']);
fs.writeFileSync(out+'/key.json',JSON.stringify({v:1,iter:ITER,salt:salt.toString('base64'),key:(await seal(wk,raw)).toString('base64')}));
for(const f of fs.readdirSync(src+'/font'))fs.copyFileSync(`${src}/font/${f}`,`${out}/font/${f}`);
fs.copyFileSync('build/lock.html',out+'/index.html'); fs.writeFileSync(out+'/.nojekyll',''); fs.writeFileSync(out+'/robots.txt','User-agent: *\nDisallow: /\n');
fs.copyFileSync('build/README.md',out+'/README.md');
console.log('файлов',n);
