const express=require('express'),crypto=require('crypto'),path=require('path'),{DatabaseSync}=require('node:sqlite');
const app=express(),http=require('http').createServer(app);
const publicDir=path.join(__dirname,'public');
const io=require('socket.io')(http,{maxHttpBufferSize:2e6});
app.use(express.static(publicDir));
app.get('/',(req,res)=>res.sendFile(path.join(publicDir,'index.html')));
app.get('/health',(req,res)=>res.status(200).send('NexTalk is running'));
const db=new DatabaseSync(__dirname+'/nextalk.db');
db.exec(`
CREATE TABLE IF NOT EXISTS u(id INTEGER PRIMARY KEY,name TEXT UNIQUE COLLATE NOCASE,pass TEXT,salt TEXT,display TEXT,status TEXT DEFAULT '',mode TEXT DEFAULT 'online',bio TEXT DEFAULT '',avatar TEXT DEFAULT '',color TEXT DEFAULT '#1b87d6',created INTEGER);
CREATE TABLE IF NOT EXISTS s(token TEXT PRIMARY KEY,uid INTEGER);
CREATE TABLE IF NOT EXISTS f(a INTEGER,b INTEGER,ok INTEGER,UNIQUE(a,b));
CREATE TABLE IF NOT EXISTS c(id INTEGER PRIMARY KEY,name TEXT,owner INTEGER,code TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS m(cid INTEGER,uid INTEGER,UNIQUE(cid,uid));
CREATE TABLE IF NOT EXISTS ch(id INTEGER PRIMARY KEY,cid INTEGER,name TEXT,type TEXT);
CREATE TABLE IF NOT EXISTS msg(id INTEGER PRIMARY KEY,room TEXT,uid INTEGER,body TEXT,img TEXT,at INTEGER);`);
const q=(sql,...a)=>db.prepare(sql).all(...a),one=(sql,...a)=>db.prepare(sql).get(...a),run=(sql,...a)=>db.prepare(sql).run(...a);
const str=(v,n)=>String(v??'').trim().slice(0,n);
const image=v=>typeof v==='string'&&v.length<1.4e6&&/^data:image\/(png|jpeg|gif);base64,[A-Za-z0-9+/]+=*$/.test(v)?v:'';
const sha=t=>crypto.createHash('sha256').update(String(t)).digest('hex');
const online=new Map(),voice=new Map(),tries=new Map();
const user=id=>{const r=one('SELECT id,name,display,status,mode,bio,avatar,color,created FROM u WHERE id=?',id);
  return r&&{...r,presence:online.get(id)&&r.mode!=='invisible'?r.mode:'offline'};};
const friends=(a,b)=>one('SELECT 1 x FROM f WHERE ok=1 AND ((a=? AND b=?) OR (a=? AND b=?))',a,b,b,a);
const member=(cid,uid)=>one('SELECT 1 x FROM m WHERE cid=? AND uid=?',cid,uid);
// Returns who may see a room, or null if this user may not.
function targets(room,uid){
  let x=/^c(\d+)$/.exec(room);
  if(x){const ch=one("SELECT cid FROM ch WHERE id=? AND type='text'",+x[1]);
    return ch&&member(ch.cid,uid)?q('SELECT uid FROM m WHERE cid=?',ch.cid).map(r=>r.uid):null;}
  x=/^d(\d+)-(\d+)$/.exec(room);
  if(x){const a=+x[1],b=+x[2];return a<b&&(a===uid||b===uid)&&friends(a,b)?[a,b]:null;}
  return null;
}
const emit=(ids,ev,data)=>ids.forEach(i=>io.to('u'+i).emit(ev,data));
function state(uid){
  return{me:user(uid),
    friends:q('SELECT * FROM f WHERE a=? OR b=?',uid,uid).map(r=>({...user(r.a===uid?r.b:r.a),ok:r.ok,incoming:!r.ok&&r.b===uid})),
    communities:q('SELECT c.* FROM c JOIN m ON m.cid=c.id WHERE m.uid=?',uid).map(c=>({...c,
      members:q('SELECT uid FROM m WHERE cid=?',c.id).map(r=>user(r.uid)),
      channels:q('SELECT * FROM ch WHERE cid=?',c.id).map(h=>({...h,voice:[...voice.values()].filter(v=>v.ch===h.id).map(v=>user(v.uid).display)}))}))};
}
const ops={
  state:(d,me)=>state(me),
  view:d=>({user:user(+d.id)}),
  history:(d,me)=>{if(!targets(d.room,me))throw'No access';
    return{messages:q('SELECT * FROM msg WHERE room=? ORDER BY id DESC LIMIT 100',d.room).reverse().map(r=>({...r,user:user(r.uid)}))};},
  send:(d,me)=>{const t=targets(d.room,me),body=str(d.body,2000),img=image(d.img);
    if(!t)throw'No access';if(!body&&!img)throw'Empty message, or image is not a PNG, JPG or GIF under 1 MB';
    const at=Date.now(),id=Number(run('INSERT INTO msg(room,uid,body,img,at) VALUES(?,?,?,?,?)',d.room,me,body,img,at).lastInsertRowid);
    emit(t,'msg',{id,room:d.room,uid:me,body,img,at,user:user(me)});},
  del:(d,me)=>{const r=one('SELECT * FROM msg WHERE id=? AND uid=?',+d.id,me);if(!r)throw'Not your message';
    run('DELETE FROM msg WHERE id=?',r.id);emit(targets(r.room,me)||[me],'gone',r.id);},
  typing:(d,me)=>{const t=targets(d.room,me);if(t)emit(t.filter(i=>i!==me),'typing',{room:d.room,name:user(me).display});},
  profile:(d,me)=>{const o=user(me),name=str(d.name,20);
    if(!/^\w{3,20}$/.test(name))throw'Username: 3-20 letters, numbers or _';
    if(one('SELECT 1 x FROM u WHERE name=? AND id<>?',name,me))throw'Username taken';
    run('UPDATE u SET name=?,display=?,status=?,mode=?,bio=?,avatar=?,color=? WHERE id=?',name,str(d.display,32)||name,str(d.status,100),
      ['online','idle','dnd','invisible'].includes(d.mode)?d.mode:'online',str(d.bio,500),d.avatar===''?'':image(d.avatar)||o.avatar,
      /^#[0-9a-f]{6}$/i.test(d.color)?d.color:o.color,me);},
  password:(d,me,s)=>{const r=one('SELECT * FROM u WHERE id=?',me);
    if(hash(d.old,r.salt)!==r.pass)throw'Current password is wrong';if(String(d.next).length<8)throw'Use at least 8 characters';
    const salt=crypto.randomBytes(16).toString('hex');run('UPDATE u SET pass=?,salt=? WHERE id=?',hash(d.next,salt),salt,me);
    run('DELETE FROM s WHERE uid=? AND token<>?',me,s.token);
    for(const x of io.sockets.sockets.values())if(x.uid===me&&x!==s)x.disconnect(true);},
  friend:(d,me)=>{const o=one('SELECT id FROM u WHERE name=?',str(d.name,20));if(!o||o.id===me)throw'User not found';
    if(one('SELECT 1 x FROM f WHERE a=? AND b=?',o.id,me))run('UPDATE f SET ok=1 WHERE a=? AND b=?',o.id,me);
    else run('INSERT OR IGNORE INTO f VALUES(?,?,0)',me,o.id);},
  unfriend:(d,me)=>{run('DELETE FROM f WHERE (a=? AND b=?) OR (a=? AND b=?)',me,+d.id,+d.id,me);},
  create:(d,me)=>{const name=str(d.name,40);if(!name)throw'Name required';
    const id=Number(run('INSERT INTO c(name,owner,code) VALUES(?,?,?)',name,me,crypto.randomBytes(5).toString('hex')).lastInsertRowid);
    run('INSERT INTO m VALUES(?,?)',id,me);run("INSERT INTO ch(cid,name,type) VALUES(?,'general','text'),(?,'Lounge','voice')",id,id);},
  join:(d,me)=>{const c=one('SELECT id FROM c WHERE code=?',str(d.code,20));if(!c)throw'Invalid invite code';run('INSERT OR IGNORE INTO m VALUES(?,?)',c.id,me);},
  rename:(d,me)=>{if(!str(d.name,40))throw'Name required';run('UPDATE c SET name=? WHERE id=? AND owner=?',str(d.name,40),+d.id,me);},
  leave:(d,me)=>{const c=one('SELECT * FROM c WHERE id=?',+d.id);if(!c)return;
    if(c.owner===me)throw'Owners cannot leave their own community';run('DELETE FROM m WHERE cid=? AND uid=?',c.id,me);},
  kick:(d,me)=>{if(!one('SELECT 1 x FROM c WHERE id=? AND owner=?',+d.id,me)||+d.uid===me)throw'Not allowed';run('DELETE FROM m WHERE cid=? AND uid=?',+d.id,+d.uid);},
  channel:(d,me)=>{const name=str(d.name,30);if(!one('SELECT 1 x FROM c WHERE id=? AND owner=?',+d.id,me)||!name)throw'Only the owner can add channels';
    run('INSERT INTO ch(cid,name,type) VALUES(?,?,?)',+d.id,name,d.type==='voice'?'voice':'text');},
  voice:(d,me,s)=>{voice.delete(s.id);if(!d.ch)return{peers:[]};
    const ch=one("SELECT * FROM ch WHERE id=? AND type='voice'",+d.ch);if(!ch||!member(ch.cid,me))throw'No access';
    const peers=[...voice].filter(([,v])=>v.ch===ch.id).map(([id])=>id);voice.set(s.id,{uid:me,ch:ch.id});return{peers};},
  signal:(d,me,s)=>{const a=voice.get(s.id),b=voice.get(d.to);if(a&&b&&a.ch===b.ch)io.to(d.to).emit('signal',{from:s.id,data:d.data});}
};
const hash=(p,salt)=>crypto.scryptSync(String(p),salt,64).toString('hex');
const changes=['profile','friend','unfriend','create','join','rename','leave','kick','channel','voice'];
function prune(){for(const[id,v]of voice){const ch=one('SELECT cid FROM ch WHERE id=?',v.ch);
  if(!member(ch.cid,v.uid)){voice.delete(id);io.to(id).emit('voicekick');}}}
io.on('connection',s=>{
  const start=(uid,token)=>{s.uid=uid;s.token=token;s.join('u'+uid);online.set(uid,(online.get(uid)||0)+1);io.emit('refresh');};
  s.on('auth',(d,ack)=>{if(typeof ack!=='function'||s.uid)return;try{
    if(d.token){const r=one('SELECT uid FROM s WHERE token=?',sha(d.token));if(!r)throw'Session expired';start(r.uid,sha(d.token));return ack({token:d.token});}
    const ip=s.handshake.address,t=tries.get(ip)||{n:0,at:Date.now()};
    if(Date.now()-t.at>6e4){t.n=0;t.at=Date.now();}tries.set(ip,t);if(++t.n>20)throw'Too many attempts. Wait a minute.';
    const name=str(d.name,20),pass=String(d.pass||'');let r=one('SELECT * FROM u WHERE name=?',name);
    if(d.register){if(!/^\w{3,20}$/.test(name)||pass.length<8||pass.length>200)throw'Username 3-20 characters; password 8 or more';
      if(r)throw'Username taken';const salt=crypto.randomBytes(16).toString('hex');
      r={id:Number(run('INSERT INTO u(name,pass,salt,display,created) VALUES(?,?,?,?,?)',name,hash(pass,salt),salt,name,Date.now()).lastInsertRowid)};
    }else if(!r||hash(pass,r.salt)!==r.pass)throw'Wrong username or password';
    const token=crypto.randomBytes(32).toString('hex');run('INSERT INTO s VALUES(?,?)',sha(token),r.id);start(r.id,sha(token));ack({token});
  }catch(e){ack({error:typeof e==='string'?e:'Server error'});}});
  s.on('rpc',(op,d,ack)=>{if(!s.uid||typeof ack!=='function'||!Object.hasOwn(ops,op))return;try{
    ack(ops[op](d||{},s.uid,s)||{});if(changes.includes(op)){prune();io.emit('refresh');}
  }catch(e){ack({error:typeof e==='string'?e:'Server error'});}});
  s.on('logout',()=>{if(s.token)run('DELETE FROM s WHERE token=?',s.token);s.disconnect(true);});
  s.on('disconnect',()=>{voice.delete(s.id);if(s.uid){const n=online.get(s.uid)-1;n?online.set(s.uid,n):online.delete(s.uid);io.emit('refresh');}});
});
http.listen(process.env.PORT||3000,()=>console.log('NexTalk on http://localhost:'+(process.env.PORT||3000)));
