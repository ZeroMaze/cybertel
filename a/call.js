window.CTE=function(X){
'use strict';
var S=X.S,$=X.$,t=X.t,N=navigator,W=window,D=document,api=X.api,rnd=X.rnd,fail=X.fail,LOW=X.LOW,CFG=X.CFG,DBG=X.DBG,CL=X.CL,FORCE=X.FORCE,CS=X.CS,TE=X.TE,TD=X.TD,SS=X.SS,LS=X.LS,PHONE=X.PHONE,UA=X.UA,Q=X.Q,BR=X.BR,render=X.render,show=X.show,shareBox=X.shareBox;
// ---- media ----
var VW=LOW?640:1280,VH=LOW?480:720,ls=null,aTrack=null,vTrack=null,facing='user',camOn=false,micOn=true,spkOn=true,rs=null,cams=0;
function gum(video){var c={audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true,channelCount:1}};if(video)c.video={width:{ideal:VW},height:{ideal:VH},frameRate:{ideal:24,max:30},facingMode:facing};return N.mediaDevices.getUserMedia(c)}
function join(video){S.perr='';render();var b=$(video?'jv':'ja');b.disabled=true;S.want=!!video;X.stg('mic');
 gum(video).catch(function(e){if(video)return gum(false).then(function(s){S.want=false;return s});throw e}).then(function(s){ls=s;aTrack=s.getAudioTracks()[0];vTrack=s.getVideoTracks()[0]||null;camOn=!!vTrack;b.disabled=false;X.stg('media');if(camOn)cnoT=Date.now()+15000;
   N.mediaDevices.enumerateDevices().then(function(d){cams=d.filter(function(x){return x.kind=='videoinput'}).length;paint()}).catch(function(){});enter()},
  function(e){b.disabled=false;X.stg('nomic');S.perr=e&&(e.name=='NotFoundError'||e.name=='OverconstrainedError')?'e_nomic':'e_mic';render()})}
// ---- call setup over meeting points ----
// ONE data block. Both sides connect to all of these at once, send every setup message on every open path and use the
// first copy that arrives. m = MQTT broker, n = Nostr relay, t = WebTorrent tracker; our own server is one more path.
// A dead entry costs nothing: it is retried in the background and never waited for. (The server builds its
// connect-src allowlist from the wss:// addresses in this file.)
var MP=[['m','wss://broker.emqx.io:8084/mqtt'],['m','wss://broker.hivemq.com:8884/mqtt'],['m','wss://test.mosquitto.org:8081/mqtt'],['m','wss://broker-cn.emqx.io:8084/mqtt'],
 ['n','wss://nos.lol'],['n','wss://relay.primal.net'],['n','wss://nostr.mom'],['n','wss://offchain.pub'],['n','wss://relay.snort.social'],
 ['t','wss://tracker.openwebtorrent.com'],['t','wss://tracker.novage.com.ua']],
 STUN=['91.195.254.182:3478','stun.l.google.com:19302','stun.cloudflare.com:3478','global.stun.twilio.com:3478'];
var MPQ=Q.get('mp'),pid='',polling=false,gone=true,key=null,room='',nsk=null,npk='',ETAG=null,sq=Promise.resolve(),mq=Promise.resolve(),myN='',peerPid='',peerN='',seq=0,seen={},hiAt={},hiT=0,peerSeen=0,lastUp=0,enterAt=0,beatT=0,beatN=0,pf=0,paths=[],srvBusy=false,REJ={bad:0,dup:0,old:0},SENT=[];
var srv={c:'s',u:'',up:false,tx:function(e){post1(e,0)}};
function okc(c){return !MPQ||MPQ.indexOf(c)>=0}
function nUp(){return paths.filter(function(p){return p.up}).length}
function b64(buf){var s='',a=new Uint8Array(buf);for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s)}
function unb64(s){var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a}
function sha(x){return CS.digest('SHA-256',typeof x=='string'?TE.encode(x):x).then(function(b){return new Uint8Array(b)})}
function hex(a){for(var s='',i=0;i<a.length;i++)s+=(a[i]+256).toString(16).slice(1);return s}
function unhex(s){for(var a=new Uint8Array(s.length/2),i=0;i<a.length;i++)a[i]=parseInt(s.substr(i*2,2),16);return a}
function chars(s){for(var o=[],i=0;i<s.length;i++)o.push(s.charCodeAt(i));return o}
// everything a meeting point carries is sealed with a key made from the secret in the link (AES-GCM): it sees a
// meaningless room name, timing and sizes. Room name, key and the Nostr signing key all come from the link.
function keys(){var b='ct1|'+S.id+'|'+S.sec+'|';return Promise.all([sha(b+'k'),sha(b+'r'),sha(b+'n'),sha('BIP0340/challenge')]).then(function(x){room=hex(x[1]).slice(0,40);ETAG=x[3];nsk=null;npk='';
  if(BI)try{nsk=md(BI('0x'+hex(x[2])),EN);var P=ecMul(nsk);if(P[1]&B1)nsk=EN-nsk;npk=h64(P[0])}catch(e){nsk=null}
  return CS.importKey('raw',x[0],'AES-GCM',false,['encrypt','decrypt'])}).then(function(k){key=k})}
function seal(o){var iv=crypto.getRandomValues(new Uint8Array(12));return CS.encrypt({name:'AES-GCM',iv:iv},key,TE.encode(JSON.stringify(o))).then(function(c){c=new Uint8Array(c);var a=new Uint8Array(12+c.length);a.set(iv);a.set(c,12);return b64(a)})}
function unseal(s){var a=unb64(s);return CS.decrypt({name:'AES-GCM',iv:a.subarray(0,12)},key,a.subarray(12)).then(function(p){return JSON.parse(TD.decode(p))})}
// Nostr events must be signed (secp256k1 Schnorr): small big-number code, used only for that
var BI=W.BigInt,B0,B1,EP,EN,EG;if(BI){B0=BI(0);B1=BI(1);EP=BI('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');EN=BI('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');EG=[BI('0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798'),BI('0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8')]}
function md(a,m){a%=m;return a<B0?a+m:a}
function inv(a,m){var t=B0,nt=B1,r=m,nr=md(a,m),q,x;while(nr){q=r/nr;x=nt;nt=t-q*nt;t=x;x=nr;nr=r-q*nr;r=x}return md(t,m)}
function ecAdd(A,C){if(!A)return C;if(!C)return A;var l;if(A[0]==C[0]){if(A[1]!=C[1])return null;l=md(BI(3)*A[0]*A[0]*inv(BI(2)*A[1],EP),EP)}else l=md((C[1]-A[1])*inv(C[0]-A[0],EP),EP);var x=md(l*l-A[0]-C[0],EP);return[x,md(l*(A[0]-x)-A[1],EP)]}
function ecMul(k){var R=null,G=EG;while(k){if(k&B1)R=ecAdd(R,G);G=ecAdd(G,G);k>>=B1}return R}
function h64(n){n=n.toString(16);while(n.length<64)n='0'+n;return n}
function nEv(e){var ev={pubkey:npk,created_at:Math.floor((Date.now()+X.skew())/1000),kind:21059,tags:[],content:e};
 return sha(JSON.stringify([0,npk,ev.created_at,21059,[],e])).then(function(id){ev.id=hex(id);var k=md(BI('0x'+hex(crypto.getRandomValues(new Uint8Array(32)))),EN)||B1,R=ecMul(k);if(R[1]&B1)k=EN-k;
  var m=new Uint8Array(160);m.set(ETAG);m.set(ETAG,32);m.set(unhex(h64(R[0])),64);m.set(unhex(npk),96);m.set(id,128);
  return sha(m).then(function(c){ev.sig=h64(R[0])+h64(md(k+BI('0x'+hex(c))*nsk,EN));return JSON.stringify(['EVENT',ev])})})}
// one message out: sealed once, sent on every open path. p = who, n = this session, q = counter, r = the session it is for
function send(o,h){o.p=pid;o.n=myN;o.q=++seq;if(!h)o.r=peerN;sq=sq.then(function(){return seal(o)}).then(function(e){seen[e.slice(0,16)]=1;if(CFG.dbg){SENT.push(e);if(SENT.length>80)SENT.shift()}var ev=null;
  paths.forEach(function(p){if(!p.up)return;try{if(p.c=='n'){ev=ev||nEv(e);ev.then(function(j){if(p.up)p.ws.send(j)},function(){})}else p.tx(e)}catch(x){}})}).catch(function(){});return sq}
// one message in, from any path: copies and replays are dropped, anything not sealed with the link's key is dropped
function mpIn(e){if(typeof e!='string'||e.length<40||e.length>40000||gone||!key)return;var k=e.slice(0,16);if(seen[k]){REJ.dup++;return}
 unseal(e).then(function(o){if(seen[k]){REJ.dup++;return}seen[k]=1;mq=mq.then(function(){return route(o)}).catch(function(x){dbg({k:'err',e:''+x})})},function(){REJ.bad++})}
// "hi" finds the other side. A session counts as present only after it has echoed OUR fresh session id (r), so an old
// recorded message proves nothing; every later message must carry both session ids.
function hi(){if(gone||hiT)return;hiT=setTimeout(function(){hiT=0;if(!gone)send({t:'hi',r:peerN,cl:CL,low:!!LOW,sb:sbOff?0:1},1)},120)}
function route(o){if(!o||gone||o.p==pid&&o.n==myN)return;
 if(o.t=='hi'){preIce();if(DBG)dbg({k:'hi',r:o.r==myN?'me':o.r?'other':'none',known:o.n==peerN,peer:S.peer,sw:Date.now()-swapAt});if(o.r!=myN){if(Date.now()-(hiAt[o.n]||0)>1000){hiAt[o.n]=Date.now();send({t:'hi',r:o.n,cl:CL,low:!!LOW,sb:sbOff?0:1},1)}return}
  if(o.n==peerN){peerSeen=Date.now();return}
  if(S.peer&&o.p!=peerPid&&Date.now()-swapAt>15000&&(live()?srv.up||Date.now()-peerAt<4000:Date.now()-peerSeen<8000)){if(okc('s'))return;send({t:'full',r:o.n},1);return}   // with our server up it decides seats: wait for its swap (the newcomer says hello again)
  peerPid=o.p;peerN=o.n;peerSeen=Date.now();peerInfo=o;S.role=pid+myN<o.p+o.n?'a':'b';closePc();sbClose();sbTry=0;send({t:'hi',r:o.n,cl:CL,low:!!LOW,sb:sbOff?0:1},1);return peerIn()}
 if(o.t=='full'){if(o.r==myN&&!live()&&!srv.up&&!okc('s')){gone=true;hang(1);fail('e_full')}return}   // with our server, it alone decides seats
 if(o.r!=myN||o.n!=peerN){REJ.old++;return}
 peerSeen=Date.now();if(DBG)dbg({k:'rx',t:o.t,e:o.e});if(o.t=='bye')return peerOut('bye');if(o.t=='m')return chatIn(o,0);if(o.t=='k')return chatAck(o.i);return onMsg(o)}
// ---- the paths ----
function mStr(s){return[s.length>>8,s.length&255].concat(chars(s))}
function mPkt(h,b){var n=b.length,l=[],x;do{x=n%128;n=n>>7;l.push(n?x|128:x)}while(n);return new Uint8Array([h].concat(l,b))}
function wsPath(p){if(gone||p.ws)return;var ws;try{ws=p.c=='m'?new WebSocket(p.u,'mqtt'):new WebSocket(p.u)}catch(e){return}
 p.ws=ws;p.b=null;ws.binaryType='arraybuffer';var topic='ct1/'+room,tid=rnd(20);
 function up(){p.up=true;p.f=0;lastUp=Date.now();hi();paint()}
 function ann(x){x.action='announce';x.info_hash=room.slice(0,20);x.peer_id=tid;x.uploaded=x.downloaded=0;x.left=1;ws.send(JSON.stringify(x))}
 ws.onopen=function(){if(p.c=='m')ws.send(mPkt(16,mStr('MQTT').concat([4,2,0,60],mStr('ct'+rnd(12)))));
  else if(p.c=='n'){ws.send(JSON.stringify(['REQ','c',{kinds:[21059],authors:[npk],limit:0}]));up()}
  else{ann({numwant:0,event:'started'});up()}
  p.k=setInterval(function(){try{if(p.c=='m')ws.send(mPkt(192,[]));else if(p.c=='t')ann({numwant:0})}catch(e){}},p.c=='m'?25000:50000)};
 ws.onmessage=function(e){try{if(p.c!='m'){var m=JSON.parse(e.data);if(p.c=='n'){if(m[0]=='EVENT'&&m[2]&&m[2].pubkey==npk)mpIn(m[2].content)}else if(m.offer)mpIn(m.offer.sdp);return}
   var b=new Uint8Array(e.data);if(p.b){var c=new Uint8Array(p.b.length+b.length);c.set(p.b);c.set(b,p.b.length);b=c}
   for(;;){if(b.length<2)break;var i=1,n=0,sh=0,x;do{x=b[i++];n+=(x&127)<<sh;sh+=7}while(x&128&&i<b.length);if(x&128||b.length<i+n)break;var t=b[0]>>4;
    if(t==2){if(b[i+1])ws.close();else ws.send(mPkt(130,[0,1].concat(mStr(topic),[0])))}else if(t==9)up();
    else if(t==3){var s='';for(var j=i+2+(b[i]<<8|b[i+1]);j<i+n;j++)s+=String.fromCharCode(b[j]);mpIn(s)}
    b=b.subarray(i+n)}
   p.b=b.length?b:null}catch(x){}};
 ws.onclose=ws.onerror=function(){if(p.ws!==ws)return;clearInterval(p.k);p.ws=null;p.up=false;p.f=(p.f||0)+1;try{ws.close()}catch(e){}if(!gone)p.r=setTimeout(function(){wsPath(p)},Math.min(60000,2000*p.f*p.f));paint()};
 p.tx=function(e){if(p.c=='m')ws.send(mPkt(48,mStr(topic).concat(chars(e))));else ann({numwant:2,offers:[0,1].map(function(){return{offer_id:rnd(20),offer:{type:'offer',sdp:e}}})})}}
function closeP(p){clearTimeout(p.r);clearInterval(p.k);p.up=false;if(p.ws){var w=p.ws;p.ws=null;try{w.close()}catch(e){}}}
// our own server: same sealed messages over HTTPS long-poll; it also hands out the relay and keeps the limits
function post1(d,n){return api('/api/send',{id:S.id,pid:pid,d:d}).then(function(r){if(r.s==410){srv.up=false;srvJoin()}else if(r.s>=500)throw 0},function(){if(n<3&&!gone)return new Promise(function(r){setTimeout(r,800)}).then(function(){return post1(d,n+1)})})}
function devId(){try{return X.LS['ctd'+S.id]||(X.LS['ctd'+S.id]=X.rnd(16))}catch(e){return''}}
var swapAt=0;
function srvJoin(){if(gone||srvBusy||srv.up||!okc('s'))return;srvBusy=true;api('/api/join',{id:S.id,pid:pid,dev:devId(),tok:S.tok||'',again:S.again?1:0},9000).then(function(r){srvBusy=false;if(gone)return;
  if(r.s==200){srv.up=true;S.again=0;X.stg('room');if(r.j.sw){swapAt=Date.now();if(S.peer){S.peer=false;peerPid=peerN='';closePc()}}pf=0;lastUp=Date.now();hi();poll();paint();if(r.j.peer)preIce()}
  else if(r.s==409&&!S.peer){gone=true;hang(1);fail(r.j&&r.j.err=='taken'?'e_taken':'e_full',r.j&&r.j.err=='taken'?'i-tel':'')}
  else if(r.s==410||r.s==404){gone=true;hang(1);fail(r.s==410?'e_expired':'e_invalid')}
  else setTimeout(srvJoin,r.s==429?60000:8000)},function(){srvBusy=false;setTimeout(srvJoin,8000)})}
// our seat was given to a newer session of this call (same browser reopened, or another device): stop quietly, no
// goodbye to the other person (they keep the call), and offer to bring it back here
function taken(){if(gone)return;if(dc){dc.onmessage=dc.onopen=null;try{dc.close()}catch(e){}dc=null}S.peer=false;gone=true;hang(1);fail('e_taken','i-tel')}
function poll(){if(gone||polling||!srv.up)return;polling=true;api('/api/poll?id='+S.id+'&pid='+pid,null,40000).then(function(r){polling=false;if(gone)return;pf=0;
  if(r.s==410){srv.up=false;return srvJoin()}
  if(r.s==200&&r.j.length)r.j.forEach(function(m){if(m.t=='msg')mpIn(m.d);else if(m.t=='joined'){hi();preIce()}else if(m.t=='left'&&m.why=='bye')mq=mq.then(function(){peerOut('bye')});
   else if(m.t=='left'){swapAt=Date.now();hi()}
   else if(m.t=='swap'){swapAt=Date.now();if(DBG)dbg({k:'swap'});hi()}
   else if(m.t=='taken')taken()});
  if(r.s!=200)return setTimeout(poll,1500);poll()},function(){polling=false;if(gone)return;if(++pf>1){srv.up=false;paint();setTimeout(srvJoin,8000)}else setTimeout(poll,1500)})}
function kick(){if(gone)return;if(srv.up)poll();else srvJoin();paths.forEach(function(p){if(p.c!='s'&&!p.ws){clearTimeout(p.r);wsPath(p)}})}
// every few seconds while not in a live call: say hi again, notice a peer that went silent, notice that no path is open
function beat(){clearTimeout(beatT);if(gone)return;var u=nUp();if(u)lastUp=Date.now();
 if(live())peerSeen=Date.now();else{if(!u&&Date.now()-lastUp>15000){gone=true;hang(1);return fail('e_nomp')}
  if(S.peer&&Date.now()-peerSeen>30000){S.peer=false;peerPid=peerN='';closePc();S.st=everConn?'left':'';everConn=false}hi();paint()}
 beatT=setTimeout(beat,++beatN<24?2500:beatN<90?5000:10000)}
function enter(){try{SS['cti'+S.id]=S.want?'v':'a'}catch(e){}gone=false;S.st='';S.peer=false;peerPid=peerN='';myN=rnd(10);seq=0;seen={};tPeer=0;attDone=false;CAND={h:0,s:0,r:0};hiAt={};beatN=0;lastUp=enterAt=Date.now();srv.up=false;paths=okc('s')?[srv]:[];show('call');wake();try{pid=SS['ctp'+S.id]||(SS['ctp'+S.id]=rnd(16))}catch(e){pid=pid||rnd(16)}
 keys().then(function(){if(gone)return;srvJoin();MP.forEach(function(m){if(okc(m[0])&&(m[0]!='n'||nsk)){var p={c:m[0],u:m[1],up:false};paths.push(p);wsPath(p)}});beat();chLoad();setTimeout(function(){if(!gone&&!S.peer)X.poke('join')},6000)},function(){gone=true;hang(1);fail('e_old')})}
// ---- peer connection ----
var pc=null,dc=null,ep=0,ICE=null,mode='udp',cq=[],cb=[],cbT=0,rdSet=false,peerInfo={cl:'c',low:false},tBuild=0,tConn=0,connAt=0,everConn=false,fails=0,aTr=null,vTr=null,capped=false,timers=[];
function later(f,ms){var x=setTimeout(f,ms);timers.push(x);return x}
function creds(){return!!(ICE&&ICE.ice.some(function(x){return x.k}))}
// relay credentials come from our server only: without it the call can only go direct (and the page says so)
function getIce(){if(ICE)return Promise.resolve();if(iceP)return iceP.then(function(){if(!ICE)return getIce()});if(!srv.up){ICE={ice:[]};return Promise.resolve()}return api('/api/ice',{id:S.id,pid:pid},5000).then(function(r){ICE=r.s==200&&r.j.ice?r.j:{ice:[]}},function(){ICE={ice:[]}})}
// fetched early, the moment we learn the other person is here (server says so, or their first hello), so neither side
// waits for it when the offer is made or answered. Kept only if it carries relay credentials.
var iceP=null,iceAt=0;function preIce(){if(gone||iceP||creds()||!srv.up||!S.id||Date.now()-iceAt<20000)return;iceAt=Date.now();iceP=api('/api/ice',{id:S.id,pid:pid},5000).then(function(r){iceP=null;if(!gone&&r.s==200&&r.j.ice&&r.j.ice.some(function(x){return x.k})&&!creds())ICE=r.j;dbg({k:'preice',ok:creds()})},function(){iceP=null})}
function peerIn(){X.stg('peer');if(!S.peer){if(!tPeer)tPeer=Date.now();try{N.vibrate&&N.vibrate([90,70,90])}catch(e){}if(D.hidden)D.title=t('joined')+' | CyberTel+'}S.peer=true;S.st='';fails=0;paint();chatFlush();if(S.role=='a')return build(0)}
function live(){var s=pc?pc.iceConnectionState:'';return s=='connected'||s=='completed'}

// ---- standby (preview): a second, audio-only connection through our relay. Both sides send the microphone on both
// ("hot"), so the receiver alone decides which copy to play and a switch needs no message over a path that may be dead.
// One rule for both connections: no sound packets on a path for a while = that path is dead. Playback moves to the other
// copy after 0.9 s; the primary is repaired by the normal recovery (2 s); playback returns after 2 s of clean primary.
// ?sb=0 off, ?sb=1 forced on. Default on, except iPhone/iPad (not checked there yet), weak devices, a TCP relay path, or
// a line or device that cannot keep up (then it closes itself and the call carries on as a single connection).
var IOS=/iP(hone|ad|od)/.test(UA)||(/Macintosh/.test(UA)&&N.maxTouchPoints>1),SBQ=Q.get('sb'),sbOff=SBQ=='0'||(SBQ!='1'&&(IOS||LOW)),
 sb=null,sbE=0,sbT=0,sbTry=0,sbIn=0,sbPk=0,pPk=0,pIn=0,pRun=0,sbUse=false,sbPoll=0,sbWhy='',sbCq=[],sbEarly={},sbRd=false,sbOkAt=0;
function sbWant(){return !sbOff&&!gone&&S.peer&&peerInfo.sb==1&&creds()&&(SBQ=='1'||!(P.cpu||P.path=='tcp'||P.path=='tls'||(P.av&&P.av<100)))}
function sbKick(){clearTimeout(sbT);sbT=0;if(S.role!='a'||sb||sbTry>=3||!sbWant())return;sbT=setTimeout(sbMake,2000)}
function sbPc(){var l=[];((ICE&&ICE.ice)||[]).forEach(function(x){if(x.k=='udp')l.push({urls:x.urls,username:x.username,credential:x.credential})});
 var p=new RTCPeerConnection({iceServers:l,iceTransportPolicy:S.role=='a'||FORCE?'relay':'all',bundlePolicy:'max-bundle'}),e0=sbE;sb=p;sbRd=false;sbCq=[];sbIn=0;sbPk=0;sbOkAt=0;
 p.onicecandidate=function(e){if(p===sb&&e.candidate&&e.candidate.candidate)send({t:'sc',e:e0,c:[e.candidate.toJSON?e.candidate.toJSON():e.candidate]})};
 p.ontrack=function(e){if(p!==sb)return;var a=$('sa');a.srcObject=new MediaStream([e.track]);a.muted=true;var x=a.play();if(x&&x.catch)x.catch(function(){})};
 p.oniceconnectionstatechange=function(){if(p!==sb)return;var s=p.iceConnectionState;dbg({k:'sbice',s:s});if(s=='connected'||s=='completed'){sbTry=0;if(!sbOkAt)sbOkAt=Date.now()}else if(s=='failed')sbDrop('failed')};
 setTimeout(function(){if(p===sb&&!sbOkAt)sbDrop('timeout')},12000);
 if(!sbPoll)sbPoll=setInterval(sbCheck,250);return p}
function sbMake(){sbT=0;if(sb||!sbWant())return;sbTry++;sbE++;var p=sbPc();p.addTransceiver(aTrack||'audio',{direction:'sendrecv'});
 p.createOffer().then(function(o){return p.setLocalDescription(o)}).then(function(){if(p===sb)send({t:'so',e:sbE,sdp:p.localDescription})}).catch(function(){sbDrop('offer')})}
function sbMunge(d){d=munge(d);return{type:d.type,sdp:d.sdp.replace(/maxaveragebitrate=\d+/,'maxaveragebitrate=20000')}}
function sbAdd(p,c){if(sbRd)p.addIceCandidate(c).catch(function(){});else sbCq.push(c)}
function sbMsg(o){
 if(o.t=='so'){if(sbOff||gone||!S.peer||!(SBQ=='1'||!P.cpu))return;sbClose();sbE=o.e;var p=sbPc(),early=sbEarly[o.e]||[];sbEarly={};
  return p.setRemoteDescription(sbMunge(o.sdp)).then(function(){if(p!==sb)return;sbRd=true;p.getTransceivers().forEach(function(tr){tr.direction='sendrecv';tr.sender.replaceTrack(aTrack)});early.concat(sbCq).forEach(function(c){p.addIceCandidate(c).catch(function(){})});sbCq=[];return p.createAnswer()})
   .then(function(a){if(p===sb&&a)return p.setLocalDescription(a)}).then(function(){if(p===sb)send({t:'sa',e:sbE,sdp:p.localDescription})}).catch(function(){sbDrop('answer')})}
 if(o.t=='sc'&&o.e>sbE){var q=sbEarly[o.e]=sbEarly[o.e]||[];[].concat(o.c).forEach(function(c){q.push(c)});return}
 if(o.e!=sbE||!sb)return;var p=sb;
 if(o.t=='sa'){if(p.signalingState!='have-local-offer')return;return p.setRemoteDescription(sbMunge(o.sdp)).then(function(){sbRd=true;sbCq.forEach(function(c){p.addIceCandidate(c).catch(function(){})});sbCq=[]}).catch(function(){})}
 if(o.t=='sc')[].concat(o.c).forEach(function(c){sbAdd(p,c)})}
function sbClose(){clearTimeout(sbT);sbT=0;if(sb){var p=sb;sb=null;p.onicecandidate=p.ontrack=p.oniceconnectionstatechange=null;try{p.close()}catch(e){}}sbRd=false;sbIn=0;sbPk=0;sbOkAt=0;if(sbUse)sbPlay(false);var a=$('sa');if(a)a.srcObject=null}
function sbDrop(why){sbWhy=why;dbg({k:'sbdrop',why:why});sbClose();if(S.role=='a'&&!gone&&S.peer)sbT=setTimeout(sbKick,why=='weak'?60000:15000)}
function sbPlay(on){sbUse=on;var v=$('rv'),a=$('sa');v.muted=!spkOn||on;a.muted=!spkOn||!on;if(a.setSinkId&&v.sinkId&&a.sinkId!==v.sinkId)a.setSinkId(v.sinkId).catch(function(){});if(on){var x=a.play();if(x&&x.catch)x.catch(function(){})}dbg({k:'sbuse',on:on})}
function rxN(p){var r=p&&p.getReceivers().filter(function(x){return x.track&&x.track.kind=='audio'})[0];if(!r||!r.getStats)return Promise.resolve(-1);return r.getStats().then(function(st){var n=-1;st.forEach(function(x){if(x.type=='inbound-rtp')n=x.packetsReceived||0});return n},function(){return -1})}
function sbCheck(){if(gone||!sb){if(sbUse)sbPlay(false);if(sbPoll&&!sb){clearInterval(sbPoll);sbPoll=0}return}
 Promise.all([rxN(pc),rxN(sb)]).then(function(n){var t=Date.now();
  if(n[0]>pPk){pPk=n[0];pIn=t;if(pIn>lastAin)lastAin=pIn}else if(n[0]>=0&&n[0]<pPk)pPk=n[0];
  if(n[1]>sbPk){sbPk=n[1];sbIn=t}
  var pOk=t-pIn<900,sOk=sbIn&&t-sbIn<500;if(!pOk)pRun=0;else if(!pRun)pRun=t;
  if(!sbUse&&!pOk&&sOk)sbPlay(true);else if(sbUse&&((pOk&&t-pRun>2000)||(!sOk&&pOk)))sbPlay(false);
  if(sbOkAt&&t-sbOkAt>8000&&(!sbIn||t-sbIn>6000)&&pOk)sbDrop('silent');
  else if(SBQ!='1'&&(P.cpu||(P.av&&P.av<100)))sbDrop('weak')})}
function addT(tk){if(!rs){rs=new MediaStream()}rs.getTracks().forEach(function(x){if(x.kind==tk.kind)rs.removeTrack(x)});rs.addTrack(tk);var v=$('rv');if(v.srcObject!==rs)v.srcObject=rs;v.muted=!spkOn||sbUse;var p=v.play();if(p&&p.catch)p.catch(sndBlocked)}
var cnoT=0;function sndBlocked(e){if(e&&e.name=='NotAllowedError'){$('sndt').textContent=t('tapSnd');$('snd').hidden=false}}
$('snd').onclick=function(){$('snd').hidden=true;[$('rv'),$('sa')].forEach(function(x){var p=x.play();if(p&&p.catch)p.catch(function(){})})};
var noteT=0,noteK='';function note(k){noteK=k;noteT=Date.now()+6000;paint()}
$('cno').onclick=function(){var n=Date.now()<noteT;cnoT=0;noteT=0;$('cno').hidden=true;if(camOn&&!n)$('bc').click()};
function peerOut(why){S.peer=false;peerPid=peerN='';S.st='left';closePc();sbClose();sbTry=0;everConn=false;paint()}
function servers(){var l=[],f=FORCE=='1'?'udp':FORCE;if(!f)l.push({urls:STUN.map(function(x){return'stun:'+x})});((ICE&&ICE.ice)||[]).forEach(function(s){if(s.k&&(f?s.k==f:(s.k=='udp'||mode=='all')))l.push({urls:s.urls,username:s.username,credential:s.credential})});return l}
var oldPc=null,oldT=0,pend=[],lastAin=0,silN=0,silAt=0,rbT=0;
function oldIce(){var o=this,s=o.iceConnectionState;if(o!==oldPc)return;dbg({k:'oldice',s:s});if((s=='connected'||s=='completed')&&S.peer&&!gone&&!live()){lastAin=Date.now();clearTimeout(rbT);rbT=0;tBuild=0;if(S.role=='a')build(0);else send({t:'need',hard:1,m:mode,s:1})}}
function dropOld(){clearTimeout(oldT);oldT=0;if(oldPc){try{oldPc.close()}catch(e){}oldPc=null}}
function closePc(keep){timers.forEach(clearTimeout);timers=[];clearTimeout(cbT);cbT=0;cb=[];pend=[];clearTimeout(rbT);rbT=0;if(dc){dc.onmessage=dc.onopen=null;try{dc.close()}catch(e){}}if(pc){pc.onicecandidate=pc.ontrack=pc.oniceconnectionstatechange=null;if(keep&&pc.ok){dropOld();oldPc=pc;oldPc.oniceconnectionstatechange=oldIce;oldT=setTimeout(dropOld,60000)}else try{pc.close()}catch(e){}}if(!keep)dropOld();pc=dc=aTr=vTr=null;cq=[];rdSet=false;P={};peerRep=null;hist=[];vSent=false}
function mkPc(){X.stg('ice');closePc(everConn&&!gone);tBuild=Date.now();connAt=0;
 pc=new RTCPeerConnection({iceServers:servers(),iceTransportPolicy:FORCE?'relay':'all',bundlePolicy:'max-bundle'});var me=pc,e0=ep;
 var nb=0;pc.onicecandidate=function(e){if(e.candidate&&e.candidate.candidate){var cc=e.candidate.candidate,m=cc.match(/ (\d+\.\d+\.\d+\.\d+) \d+ typ (host|srflx|relay)/);if(m){if(m[2]=='srflx')farCheck(m[1]);candSeen(m[1],m[2])}else if(/ typ host/.test(cc))CAND.h++;cb.push(e.candidate.toJSON?e.candidate.toJSON():e.candidate);if(!cbT)cbT=setTimeout(function(){cbT=0;var x=cb;cb=[];if(me===pc)send({t:'c',e:e0,c:x})},nb++?250:60)}};
 pc.ontrack=function(e){if(oldPc)pend.push(e.track);else addT(e.track)};
 pc.oniceconnectionstatechange=function(){if(me!==pc)return;var s=pc.iceConnectionState;dbg({k:'ice',s:s,ms:Date.now()-tBuild});
  if(s=='connected'||s=='completed'){pc.ok=1;sbKick();X.stg('ok');if(!connAt){connAt=Date.now();if(!tConn)tConn=connAt;everConn=true;fails=0;S.st='';later(startVideo,5000);att(1)}lastAin=Date.now();silN=0;if(pend.length){pend.forEach(addT);pend=[]}dropOld();clearTimeout(rT);rT=0;hardN=0;paint()}
  else if(s=='disconnected'){later(function(){if(me===pc&&pc.iceConnectionState=='disconnected')recover(0)},DISC);paint()}
  else if(s=='failed')recover(1)};
 dc=pc.createDataChannel('s',{negotiated:true,id:0});dc.onmessage=function(e){var o;try{o=JSON.parse(e.data)}catch(x){return}if(o.m)chatIn(o.m,1);else if(o.k)chatAck(o.k);else if(o.r){peerRep=o.r;peerAt=Date.now()}else if(o.bye)peerOut('bye');else if(o.st){peerSt=o.st;paint()}};
 dc.onopen=function(){tell();chatFlush()};
 later(function(){if(me===pc&&!connAt)recover(1)},mode=='all'?(everConn?12000:20000):everConn?6000:9000)}
function tell(){if(dc&&dc.readyState=='open')try{dc.send(JSON.stringify({st:{mic:micOn,cam:camOn&&vSent}}))}catch(e){}}
function prefs(){if(!vTr||!vTr.setCodecPreferences||!W.RTCRtpReceiver||!RTCRtpReceiver.getCapabilities)return;var c=RTCRtpReceiver.getCapabilities('video');if(!c)return;c=c.codecs;
 var h=CL!='c'||peerInfo.cl!='c',want=h?'h264':(CFG.vp9&&!LOW&&!peerInfo.low?'vp9':'vp8');
 function is(x,n){return x.mimeType.toLowerCase()=='video/'+n}
 var first=c.filter(function(x){return is(x,want)&&(want!='h264'||/42e01f|42001f/i.test(x.sdpFmtpLine||''))});if(!first.length)first=c.filter(function(x){return is(x,want)});if(!first.length)return;
 try{vTr.setCodecPreferences(first.concat(c.filter(function(x){return first.indexOf(x)<0})))}catch(e){}}
function aprefs(){if(CFG.red=='off'||CL!='c'||peerInfo.cl!='c'||!aTr||!aTr.setCodecPreferences||!W.RTCRtpReceiver||!RTCRtpReceiver.getCapabilities)return;var c=RTCRtpReceiver.getCapabilities('audio');if(!c)return;c=c.codecs;
 var r=c.filter(function(x){return /red$/i.test(x.mimeType)}),o=c.filter(function(x){return /opus$/i.test(x.mimeType)});if(!r.length||!o.length)return;
 try{aTr.setCodecPreferences(r.concat(o,c.filter(function(x){return r.indexOf(x)<0&&o.indexOf(x)<0})))}catch(e){}}
function munge(d){var s=d.sdp,m=s.match(/a=rtpmap:(\d+) opus\/48000\/2/i);if(!m)return d;var pt=m[1],re=new RegExp('a=fmtp:'+pt+' ([^\\r\\n]*)'),f=s.match(re),kv={};
 if(f)f[1].split(';').forEach(function(x){var i=x.indexOf('=');if(i>0)kv[x.slice(0,i).trim()]=x.slice(i+1).trim()});
 kv.useinbandfec=1;kv.usedtx=1;kv.stereo=0;kv['sprop-stereo']=0;kv.maxaveragebitrate=32000;kv.minptime=10;
 var line='a=fmtp:'+pt+' '+Object.keys(kv).map(function(k){return k+'='+kv[k]}).join(';');
 s=f?s.replace(re,line):s.replace(m[0],m[0]+'\r\n'+line);return{type:d.type,sdp:s}}
function build(restart){if(!S.peer)return Promise.resolve();
 if(restart&&pc&&pc.signalingState=='stable'){return pc.createOffer({iceRestart:true}).then(function(o){return pc.setLocalDescription(o)}).then(function(){return send({t:'o',e:ep,ir:1,sdp:pc.localDescription})}).catch(function(){return build(0)})}
 var gap=Date.now()-tBuild;if(DBG)dbg({k:'build',restart:restart,gap:gap,pc:!!pc});if(pc&&everConn&&gap<10000){if(!rbT)rbT=setTimeout(function(){rbT=0;if(S.peer&&!gone&&broken())build(0)},10000-gap);return Promise.resolve()}
 return getIce().then(function(){if(!S.peer)return;ep++;mkPc();aTr=pc.addTransceiver(aTrack||'audio',{direction:'sendrecv'});aprefs();
 vTr=pc.addTransceiver('video',{direction:'sendrecv'});prefs();
 return pc.createOffer().then(function(o){return pc.setLocalDescription(o)}).then(function(){return send({t:'o',e:ep,m:mode,sdp:pc.localDescription})})}).catch(function(e){dbg({k:'err',e:'offer '+e})})}
function onMsg(o){
 if(o.t=='so'||o.t=='sa'||o.t=='sc')return sbMsg(o);
 if(o.t=='need'){if(S.role=='a'&&Date.now()-tBuild>2500&&(o.s||!live())){if(o.m)mode=o.m;return build(o.hard?0:1)}return}
 if(o.t=='o'){if(o.ir&&(!pc||o.e!=ep||pc.signalingState=='closed')){send({t:'need',hard:1});return}var p=Promise.resolve();
  if(!o.ir){ep=o.e;if(o.m)mode=o.m;if(!creds())ICE=null;p=getIce().then(function(){mkPc()})}
  return p.then(function(){var me=pc;return pc.setRemoteDescription(munge(o.sdp)).then(function(){if(me!==pc)return;rdSet=true;
   pc.getTransceivers().forEach(function(tr){var k=tr.receiver.track.kind;if(k=='audio'&&!aTr){aTr=tr;tr.direction='sendrecv';tr.sender.replaceTrack(aTrack);aprefs()}else if(k=='video'&&!vTr){vTr=tr;tr.direction='sendrecv';prefs()}});
   flush();return pc.createAnswer()}).then(function(a){if(me===pc)return pc.setLocalDescription(a)}).then(function(){if(me===pc)return send({t:'a',e:ep,sdp:pc.localDescription})})})}
 if(o.t=='a'){if(o.e!=ep||!pc||pc.signalingState!='have-local-offer')return;return pc.setRemoteDescription(munge(o.sdp)).then(function(){rdSet=true;flush()})}
 if(o.t=='c'){if(o.e!=ep||!pc)return;[].concat(o.c).forEach(function(c){if(rdSet)pc.addIceCandidate(c).catch(function(){});else cq.push(c)})}}
function flush(){cq.forEach(function(c){pc.addIceCandidate(c).catch(function(){})});cq=[]}
// A line that drops: 'disconnected' (the browser has had no answer for a few seconds) -> after DISC more, a quick ICE
// restart on the same connection (harmless if the line is already back: media stays on the old pair until a new one
// is chosen). If that has not brought the call back in RST, the connection is rebuilt instead of waiting for the
// browser to declare 'failed' (about 30 s). A rebuild of a call that worked gets 6 s to connect (first connect: 9 s).
// TCP relay is added only for a call that never connected, or after 3 rebuilds: on Iranian lines it is far worse than UDP
// and a call that falls to it during a short outage would stay there.
// Also a break: connected, but no sound packet from them for 2 s (Opus sends one at least every 0.4 s even in
// silence or when muted), at most once per 10 s. A connection that came back by itself is never thrown away.
var DISC=1500,RST=5000,rT=0,hardN=0;
function broken(){return !live()||Date.now()-lastAin>3000}
function recover(hard,sil){if(!S.peer||capped||(!sil&&live()&&Date.now()-lastAin<3000))return;fails++;if(hard)hardN++;if(everConn)S.st='recon';if(hard&&!creds())ICE=null;paint();dbg({k:'rec',hard:hard,fails:fails});
 clearTimeout(rT);if(!hard)rT=setTimeout(function(){rT=0;if(S.peer&&!gone&&!capped&&pc&&broken())recover(1,1)},RST);
 if(hard&&(!everConn&&fails>=2||hardN>=3)&&!FORCE){mode=mode=='udp'&&ICE&&ICE.ice.some(function(s){return s.k=='tcp'||s.k=='tls'})?'all':mode}
 if(fails>=4&&!everConn){S.st='fail';att(0);paint()}
 if(S.role=='a')build(hard?0:1);else send({t:'need',hard:hard,m:mode,s:sil?1:0})}
W.addEventListener('online',function(){kick();if(pc&&S.peer&&pc.iceConnectionState!='connected'&&pc.iceConnectionState!='completed')recover(0)});
// ---- video ----
var vSent=false,vStep=2,vMax=6,vHold=0,vWhy='',aIdx=1,ABR=[32000,24000,16000,12000],VL=[[60,10,120],[150,15,180],[300,15,270],[600,20,360],[1200,24,480],[2500,30,720]]   // kbit, fps, picture height. Steps 5-6 only on a direct path;
function setV(){if(!vTr||!vSent)return;var s=vTr.sender,p=s.getParameters(),L=VL[vStep-1];if(!p.encodings||!p.encodings.length)p.encodings=[{}];
 var kb=L[0];if(onRelay()&&ICE&&ICE.videoKbit)kb=Math.min(kb,ICE.videoKbit);p.encodings[0].maxBitrate=kb*1000;p.encodings[0].priority='low';p.encodings[0].networkPriority='low';p.encodings[0].maxFramerate=L[1];var cs=vTrack&&vTrack.getSettings?vTrack.getSettings():{},ch=Math.min(cs.width||640,cs.height||480);p.encodings[0].scaleResolutionDownBy=Math.max(1,ch/L[2]);try{p.degradationPreference='balanced'}catch(e){}
 s.setParameters(p).catch(function(){})}
function setA(){if(!aTr)return;var s=aTr.sender,p=s.getParameters();if(!p.encodings||!p.encodings.length)return;p.encodings[0].maxBitrate=ABR[aIdx];p.encodings[0].priority='high';p.encodings[0].networkPriority='high';s.setParameters(p).catch(function(){})}
function startVideo(){if(!vTr||!camOn||!vTrack||vSent||Date.now()<vHold||!videoOk())return;vTr.sender.replaceTrack(vTrack).then(function(){vSent=true;vWhy='';setV();setA();tell();paint()}).catch(function(){})}
function stopVideo(why,hold){if(vTr&&vSent){vTr.sender.replaceTrack(null).catch(function(){});vSent=false}vWhy=why||'';vHold=Date.now()+(hold||0);vStep=1;tell();paint()}
function onRelay(){return P.path=='udp'||P.path=='tcp'||P.path=='tls'}
function videoOk(){if(P.path=='tcp'||P.path=='tls')return false;if(onRelay()&&ICE&&ICE.relayVideo===false)return false;return true}
function selfView(){var v=$('sv');if(camOn&&vTrack){if(!v.srcObject||v.srcObject.getVideoTracks()[0]!==vTrack)v.srcObject=new MediaStream([vTrack]);v.hidden=false;v.className=facing=='user'?'mir':'';var p=v.play();if(p&&p.catch)p.catch(function(){})}else{v.hidden=true;v.srcObject=null}}
$('bm').onclick=function(){micOn=!micOn;if(aTrack)aTrack.enabled=micOn;tell();paint()};
$('bc').onclick=function(){if(camOn){camOn=false;stopVideo('',0);if(vTrack){vTrack.stop();vTrack=null}paint()}
 else N.mediaDevices.getUserMedia({video:{width:{ideal:VW},height:{ideal:VH},frameRate:{ideal:24,max:30},facingMode:facing}}).then(function(s){vTrack=s.getVideoTracks()[0];camOn=true;vHold=0;paint();if(connAt){if(!videoOk())note('camWeak');startVideo()}}).catch(function(){note('camNo')})};
$('bs').onclick=function(){if(!camOn)return;var f=facing=='user'?'environment':'user',old=vTrack;if(old)old.stop();
 N.mediaDevices.getUserMedia({video:{width:{ideal:VW},height:{ideal:VH},frameRate:{ideal:24,max:30},facingMode:{ideal:f}}}).then(function(s){facing=f;vTrack=s.getVideoTracks()[0];if(vTr&&vSent)vTr.sender.replaceTrack(vTrack).catch(function(){});paint()},function(){camOn=false;vTrack=null;stopVideo('',0)})};
var outs=[],outI=0;
$('bk').onclick=function(){var v=$('rv');if(v.setSinkId&&outs.length>1&&spkOn){outI=(outI+1)%outs.length;if(outI){v.setSinkId(outs[outI].deviceId).catch(function(){});return paint()}v.setSinkId(outs[0].deviceId).catch(function(){})}spkOn=!spkOn;v.muted=!spkOn;sbPlay(sbUse);paint()};
$('bh').onclick=function(){try{delete SS['cti'+S.id]}catch(e){}hang(0);fail('ended','i-end')};
$('pill').onclick=function(){if(S.st=='cap'){capped=false;S.st='';api('/api/ice',{id:S.id,pid:pid,again:1}).then(function(r){if(r.s==200)ICE=r.j;if(S.role=='a')build(0);else send({t:'need',hard:1})});return paint()}$('det').hidden=!$('det').hidden;paint()};
function hang(silent){att(0);chOpen=false;$('chat').hidden=true;if(S.peer&&myN)send({t:'bye'});gone=true;clearTimeout(beatT);var old=paths,su=srv.up;paths=[];srv.up=false;sq.then(function(){old.forEach(closeP)});S.peer=false;peerPid=peerN='';if(dc&&dc.readyState=='open')try{dc.send('{"bye":1}')}catch(e){}closePc();sbClose();sbTry=0;clearInterval(statT);statT=0;
 if(ls)ls.getTracks().forEach(function(x){x.stop()});if(vTrack)vTrack.stop();ls=aTrack=vTrack=rs=null;camOn=false;micOn=true;$('rv').srcObject=null;$('sv').srcObject=null;tConn=0;everConn=false;ep=0;ICE=null;mode='udp';fails=0;hardN=0;clearTimeout(rT);rT=0;
 if(pid&&su)api('/api/leave',{id:S.id,pid:pid}).catch(function(){});if(wl){try{wl.release()}catch(e){}wl=null}}
W.addEventListener('pagehide',function(){att(0,1);if(pid&&!gone&&srv.up&&S.view=='call'&&N.sendBeacon)N.sendBeacon(CFG.api[X.apiI()]+'/api/leave',JSON.stringify({id:S.id,pid:pid}))});
var wl=null;function wake(){if(N.wakeLock&&N.wakeLock.request)N.wakeLock.request('screen').then(function(x){wl=x},function(){})}
D.addEventListener('visibilitychange',function(){if(!D.hidden){D.title='CyberTel+';if(S.view=='call'&&!gone){wake();kick()}}});
// ---- "what is wrong right now" ----
var P={},prev={},hist=[],peerRep=null,peerAt=0,peerSt={mic:true,cam:false},statT=0,far=false,farDone=false,silent=0,minAcc=null,minN=0,qT=0,cpuN=0,cleanN=0,upNeed=4;
// the family's privacy app on during a call: our own exit address as this side's public address, or the tunnel's
// adapter (172.19.0.x Hiddify, 10.66.66.x our AWG) among its own addresses. Shown at once; the call still goes on.
function candSeen(ip,typ){CAND[typ[0]]++;var s=X.tunOf(ip,typ);if(s&&X.tun()!=s){X.setTun(s);paint()}else if(!s&&typ=='srflx'&&X.tun()=='ns'){X.setTun('');paint()}}   // 'ns' was only a guess: a real public address clears it
// ONE anonymous row per join attempt (no address, no name): did it connect, how long after the other person appeared,
// which candidate types this side had, which tunnel sign, which setup paths were open. Explains the next failed call.
var CAND={h:0,s:0,r:0},tPeer=0,attDone=false;
function att(ok,beacon){if(attDone||!S.id)return;attDone=true;function go(){var b={id:S.id,pid:pid,ok:ok?1:0,stg:X.stage(),ms:!tPeer?0:ok?connAt-tPeer:Date.now()-tPeer,tun:X.tun()||'',h:CAND.h,s:CAND.s,r:CAND.r,ice:creds()?1:0,mode:mode,fails:fails,mp:nUp(),srv:srv.up?1:0,path:P.path||'',br:BR,dev:LOW?'lite':PHONE?'phone':'desktop',lang:X.lng()};
 if(beacon&&N.sendBeacon)N.sendBeacon(CFG.api[X.apiI()]+'/api/att',JSON.stringify(b));else api('/api/att',b,8000).catch(function(){})}if(ok)setTimeout(go,3000);else go()}
function farCheck(ip){if(farDone)return;farDone=true;var tz='';try{tz=Intl.DateTimeFormat().resolvedOptions().timeZone}catch(e){}if(tz!='Asia/Tehran')return;
 api('/api/geo',{ip:ip}).then(function(r){far=r.s==200&&r.j.known&&!r.j.ir;paint()},function(){})}
function dlt(k,v){var o=prev[k];prev[k]=v;return o==null||v==null?null:v-o}
function tick(){if(!pc||gone)return;var me=pc;pc.getStats().then(function(rep){if(me!==pc)return;var by={},r={t:Date.now(),path:''},pair=null,tr=null;
 rep.forEach(function(x){by[x.id]=x;if(x.type=='transport'&&x.selectedCandidatePairId)tr=x});
 if(tr)pair=by[tr.selectedCandidatePairId];
 rep.forEach(function(x){var k=x.kind||x.mediaType;
  if(x.type=='candidate-pair'&&!pair&&(x.selected||(x.nominated&&x.state=='succeeded')))pair=x;
  else if(x.type=='inbound-rtp'&&k=='audio'){var dl=dlt('al',x.packetsLost),dr=dlt('ar',x.packetsReceived),dc_=dlt('ac',(x.concealedSamples||0)-(x.silentConcealedSamples||0)),ds=dlt('as',x.totalSamplesReceived),dj=dlt('aj',x.jitterBufferDelay),de=dlt('ae',x.jitterBufferEmittedCount),db=dlt('ab',x.bytesReceived);
   r.ar=dr;r.li=dl!=null&&dr!=null&&dl+dr>0?Math.max(0,100*dl/(dl+dr)):0;r.con=ds>0?Math.max(0,100*dc_/ds):0;r.jb=de>0?1000*dj/de:0;r.ak=db!=null?db*8/1000:0;r.lvl=x.audioLevel}
  else if(x.type=='inbound-rtp'&&k=='video'){var dfz=dlt('vz',x.freezeCount),dfd=dlt('vd',x.framesDecoded),dfx=dlt('vx',x.framesDropped),dvb=dlt('vb',x.bytesReceived),dvl=dlt('vl',x.packetsLost),dvr=dlt('vr',x.packetsReceived);
   r.fz=dfz||0;r.fps=dfd||0;r.drop=dfd>0?100*(dfx||0)/(dfd+(dfx||0)):0;r.vk=dvb!=null?dvb*8/1000:0;r.vli=dvl!=null&&dvr!=null&&dvl+dvr>0?Math.max(0,100*dvl/(dvl+dvr)):0;r.vw=x.frameWidth;r.vh=x.frameHeight}
  else if(x.type=='outbound-rtp'&&k=='video'){var det=dlt('ve',x.totalEncodeTime),dfe=dlt('vf',x.framesEncoded),dob=dlt('vo',x.bytesSent);r.vok=dob!=null?dob*8/1000:0;r.enc=dfe>0?1000*det/dfe:0;r.ql=x.qualityLimitationReason;r.ofps=dfe||0}
  else if(x.type=='outbound-rtp'&&k=='audio'){var dao=dlt('ao',x.bytesSent);r.aok=dao!=null?dao*8/1000:0}
  else if(x.type=='remote-inbound-rtp'&&k=='audio'){if(x.roundTripTime!=null)r.rrtt=x.roundTripTime*1000;if(x.fractionLost!=null)r.fl=x.fractionLost*100}
  else if(x.type=='media-source'&&k=='audio'&&x.audioLevel!=null)r.mic=x.audioLevel});
 if(pair){var lc=by[pair.localCandidateId]||{},rc=by[pair.remoteCandidateId]||{};r.rtt=pair.currentRoundTripTime!=null?pair.currentRoundTripTime*1000:r.rrtt;if(pair.availableOutgoingBitrate)r.av=pair.availableOutgoingBitrate/1000;
  r.path=lc.candidateType=='relay'?(lc.relayProtocol||'udp'):rc.candidateType=='relay'?'udp':'p2p';r.lt=lc.candidateType;r.rt=rc.candidateType}else r.rtt=r.rrtt;
 if(!r.path&&peerRep&&peerRep.path)r.path=peerRep.path;if(peerRep&&(peerRep.path=='tcp'||peerRep.path=='tls')&&r.path!='tcp'&&r.path!='tls')r.path=peerRep.path;
 if(r.ar>0)lastAin=Date.now();if(connAt&&live()&&Date.now()-connAt>4000&&r.ar===0){if(++silN>=2&&Date.now()-silAt>10000){silAt=Date.now();silN=0;dbg({k:'silent'});recover(0,1)}}else silN=0;
 P=r;hist.push(r);if(hist.length>6)hist.shift();judge();if(dc&&dc.readyState=='open')try{dc.send(JSON.stringify({r:{bad:P.inBad,li:rd(P.mli),con:rd(P.mcon),jb:rd(P.mjb),fz:r.fz||0,vli:rd(r.vli||0),cpu:P.cpu,path:r.path,rtt:rd(r.rtt||0)}}))}catch(e){}
 paint();minute();dbg({k:'s',ep:ep,st:status()[0],me:r,peer:peerRep,v:{sent:vSent,step:vStep,why:vWhy,a:ABR[aIdx]},m:{li:rd(P.mli),con:rd(P.mcon),jb:rd(P.mjb),rtt:rd(P.mrtt)}})}).catch(function(){})}
function rd(x){return Math.round((x||0)*10)/10}
function mean(k){var s=0,n=0;hist.slice(-5).forEach(function(h){if(h[k]!=null){s+=h[k];n++}});return n?s/n:0}
function judge(){if(!connAt||hist.length<3)return;P.mli=mean('li');P.mcon=mean('con');P.mjb=mean('jb');P.mrtt=mean('rtt');
 P.inBad=P.mli>8||P.mcon>8||P.mjb>400;var pr=peerRep&&Date.now()-peerAt<4000?peerRep:null;P.outBad=!!(pr&&pr.bad)||mean('fl')>8;P.slow=P.mrtt>600;
 // device: encoder or decoder cannot keep up
 var cpu=vSent&&(P.ql=='cpu'||(P.enc>0&&P.ofps>0&&P.enc>600/Math.max(P.ofps,8)))||(P.fps>0&&P.drop>20);cpuN=cpu?cpuN+1:Math.max(0,cpuN-1);P.cpu=cpuN>=5;if(P.cpu&&vMax>2&&cpuN==5){vMax--;if(vStep>vMax){vStep=vMax;setV()}}
 // microphone silent while unmuted
 silent=micOn&&P.mic!=null&&P.mic<0.0005?silent+1:0;
 // audio first
 var tcp=P.path=='tcp'||P.path=='tls',trouble=P.outBad||(pr&&(pr.con>5||pr.vli>10||pr.fz>0))||(P.av&&P.av<80);
 if(vSent&&(tcp||(pr&&pr.con>5&&P.outBad)||(P.av&&P.av<80&&hist.length>=5)||!videoOk()))stopVideo(tcp?'tcp':!videoOk()?'busy':'audio',20000);
 else if(!vSent&&camOn&&vTr&&vTrack&&connAt&&Date.now()-connAt>5000&&Date.now()>vHold&&!trouble)startVideo();
 cleanN=trouble?0:cleanN+1;
 if(vSent){var top=Math.min(vMax,LOW||peerInfo.low?3:onRelay()?4:6);if(trouble&&vStep>1&&cleanN==0&&(hist.length%3==0)){vStep--;upNeed=Math.min(30,upNeed*2);setV()}else if(cleanN>=upNeed&&vStep<top){vStep++;cleanN=0;setV()}else if(vStep>top){vStep=top;setV()}}
 if(P.outBad&&aIdx<3&&hist.length%4==0){aIdx++;setA()}else if(cleanN>=20&&aIdx>1&&!P.outBad){aIdx--;setA();cleanN=10}}
function status(){var ic=pc?pc.iceConnectionState:'';
 if(S.st=='cap')return['cap','r'];if(!S.peer)return[S.st=='left'?'left':'waiting','w'];if(S.st=='fail')return[creds()?'e_fail':'e_direct','r'];
 if(ic!='connected'&&ic!='completed')return[everConn||S.st=='recon'?'recon':'connecting',everConn?'r':'w'];
 if(P.inBad&&P.outBad||P.slow)return['both','r'];if(P.outBad)return['you','r'];if(P.inBad)return['they','r'];
 if(P.path=='tcp'||P.path=='tls')return['tcp','w'];if(vWhy=='audio'&&camOn)return['vpaused','w'];if(vWhy=='busy'&&camOn)return['relayBusy','w'];
 if(P.cpu)return['cpuMe','w'];if(peerRep&&peerRep.cpu)return['cpuThey','w'];if(silent>=8)return['micSilent','w'];if(X.tun())return['tunIn','w'];if(far)return['far','w'];if(!peerSt.mic)return['peerMuted',''];
 return[onRelay()?'relay':'ok','']}
function paint(){if(S.view!='call')return;var s=status(),ic=pc?pc.iceConnectionState:'',on=ic=='connected'||ic=='completed';
 $('pill').className=s[1];$('pl').textContent=t(s[0]);$('pill').style.visibility=s[0]=='waiting'?'hidden':'';
 var rvOn=on&&peerSt.cam&&P.fps>0||on&&peerSt.cam&&P.vk>0;$('rv').style.visibility=rvOn?'visible':'hidden';$('ava').hidden=!!rvOn;$('ava').className=on?'':'wait';
 $('at').textContent=on?'':t(S.peer?(everConn?'recon':'connecting'):S.st=='left'?'left':'waiting');var ns=!srv.up&&!on&&Date.now()-enterAt>8000?t('noSrv'):'';$('as').textContent=on?'':X.tun()?t('tunWait'):S.peer?ns:t('waitSub')+(ns?' '+ns:'');
 var o=D.querySelector('.orb');if(o)o.style.boxShadow=on&&P.lvl>0.01?'0 0 0 '+Math.min(26,Math.round(P.lvl*90))+'px rgba(196,214,247,.18)':'none';
 if(!S.peer&&!on){if($('wsh').hidden||$('wsh').getAttribute('data-l')!=X.lng()){shareBox($('wsh'),S.creator?2:1);$('wsh').setAttribute('data-l',X.lng())}}else $('wsh').hidden=true;$('call').className=$('wsh').hidden?'':'sh';
 $('tm').hidden=!tConn;if(tConn){var d=Math.floor((Date.now()-tConn)/1000);$('tm').textContent=Math.floor(d/60)+':'+('0'+d%60).slice(-2)}
 $('bm').className=micOn?'':'off';$('bm').firstChild.firstChild.setAttribute('href',micOn?'#i-mic':'#i-micx');
 var nt=Date.now()<noteT;$('cno').hidden=!(nt||camOn&&Date.now()<cnoT);if(!$('cno').hidden)$('cno').textContent=t(nt?noteK:'camOnT');$('bc').hidden=!S.video&&!vTr;$('bc').className=camOn?'':'off';$('bc').firstChild.firstChild.setAttribute('href',camOn?'#i-cam':'#i-camx');$('bs').hidden=!(camOn&&(cams>1||PHONE));
 $('bk').className=spkOn?'':'off';$('bk').firstChild.firstChild.setAttribute('href',spkOn?'#i-spk':'#i-spkx');selfView();
 if(!$('det').hidden){$('det').style.top=($('pill').offsetTop+$('pill').offsetHeight+8)+'px'}if(!$('det').hidden)$('det').innerHTML=[[t('dPath'),P.path?(P.path=='p2p'?t('p2p'):t('prelay')+' '+P.path):'-'],[t('dDelay'),P.rtt!=null?Math.round(P.rtt)+' ms':'-'],[t('dIn'),rd(P.mli)+' %'],[t('dOut'),(peerRep?rd(peerRep.li):0)+' %'],[t('dA'),Math.round(P.aok||0)+' / '+Math.round(P.ak||0)+' kbit'],[t('dV'),Math.round(P.vok||0)+' / '+Math.round(P.vk||0)+' kbit'],[t('dSet'),nUp()+' / '+paths.length]].map(function(x){return '<div>'+x[0]+'<span>'+x[1]+'</span></div>'}).join('');
 if(!statT&&S.peer){statT=setInterval(tick,1000)}
 if(N.mediaDevices.enumerateDevices&&!outs.length&&on&&$('rv').setSinkId){outs=[0];N.mediaDevices.enumerateDevices().then(function(d){outs=d.filter(function(x){return x.kind=='audiooutput'});if(!outs.length)outs=[0]}).catch(function(){})}}
// once a minute: anonymous numbers for us (no address, no name); every 20 s: tell the server which path the call is on
function minute(){if(!connAt)return;var k=status()[0];if(!minAcc)minAcc={rtt:[],li:0,lo:0,c:0,ak:0,vk:0,fz:0,n:0,ind:{}};var a=minAcc;a.n++;a.rtt.push(P.rtt||0);a.li+=P.li||0;a.lo+=peerRep?peerRep.li||0:0;a.c+=P.con||0;a.ak+=P.aok||0;a.vk+=P.vok||0;a.fz+=P.fz||0;a.ind[k]=(a.ind[k]||0)+1;
 var now=Date.now();if(now-qT<20000||!srv.up)return;qT=now;var b={id:S.id,pid:pid,path:P.path||''};
 if(a.n>=60){a.rtt.sort(function(x,y){return x-y});var top='ok';Object.keys(a.ind).forEach(function(i){if(i!='ok'&&i!='relay'&&a.ind[i]>=a.n/5&&(top=='ok'||a.ind[i]>a.ind[top]))top=i});
  b.min=minN++;b.rtt=Math.round(a.rtt[a.rtt.length>>1]);b.li=rd(a.li/a.n);b.lo=rd(a.lo/a.n);b.c=rd(a.c/a.n);b.ak=Math.round(a.ak/a.n);b.vk=Math.round(a.vk/a.n);b.fz=a.fz;b.ind=top;b.br=BR;b.dev=LOW?'lite':PHONE?'phone':'desktop';b.lang=X.lng();minAcc=null}
 api('/api/q',b).then(function(r){if(r.s!=200)return;if(ICE)ICE.relayVideo=r.j.relayVideo;if(r.j.relayLeft===0&&onRelay()&&!capped){capped=true;S.st='cap';closePc();paint()}},function(){})}
function dbg(o){if(!DBG)return;o.at=Date.now();o.role=S.role;o.up=nUp();if(DBG=='log'){try{console.log('CTDBG '+JSON.stringify(o))}catch(e){}return}try{fetch(CFG.api[X.apiI()]+'/api/dbg?tag='+encodeURIComponent(DBG),{method:'POST',body:JSON.stringify(o)}).catch(function(){})}catch(e){}}
if(CFG.dbg)W.__ct={sb:function(){return{off:sbOff,on:!!sb,ice:sb?sb.iceConnectionState:'',use:sbUse,why:sbWhy,tries:sbTry}},S:S,st:status,P:function(){return P},peer:function(){return peerRep},v:function(){return{sent:vSent,step:vStep,why:vWhy,a:ABR[aIdx],mode:mode,ep:ep,far:far}},set:function(k,v){if(k=='far')far=v;paint()},mp:function(){return paths.map(function(p){return[p.c,p.u,p.up]})},rej:REJ,sent:SENT,inj:function(e){mpIn(e)},ses:function(){return[myN,peerN,S.role,srv.up]},chat:function(){return CH},say:function(x){$('chi').value=x;chSend()},kill:function(){if(pc){pc.onicecandidate=pc.oniceconnectionstatechange=null;try{pc.close()}catch(e){}}}};
if(DBG)setTimeout(function(){var n=(performance.getEntriesByType('navigation')||[])[0]||{},t0=performance.now();fetch('/a/og.png?'+t0,{cache:'no-store'}).then(function(r){return r.arrayBuffer()}).then(function(x){return{n:x.byteLength,ms:Math.round(performance.now()-t0)}},function(e){return{err:''+e}}).then(function(big){dbg({k:'boot',ttfb:Math.round(n.responseStart),dcl:Math.round(n.domContentLoadedEventEnd),load:Math.round(n.loadEventEnd),wire:n.transferSize,body:n.decodedBodySize,proto:n.nextHopProtocol,big:big,ua:UA})})},2500);

// ---- chat ----
// Text between the two people of this link. Connected: over the call's own data channel. Both here but not connected:
// sealed, over the meeting points. Alone: kept on this device and sent when the other person next opens the link.
// Kept only in the two browsers (localStorage, last 200 messages of the link); no server or relay ever holds one.
var CH=[],chOpen=false,chUnread=0;
function chLoad(){CH=[];try{CH=JSON.parse(LS['ctm'+S.id]||'[]')}catch(e){}chUnread=0;chDraw()}
function chSave(){try{LS['ctm'+S.id]=JSON.stringify(CH.slice(-200))}catch(e){}}
function chDraw(){var l=$('chl');l.textContent='';if(!CH.length){var e=D.createElement('p');e.className='che';e.textContent=t('chatEmpty');l.appendChild(e)}
 CH.forEach(function(m){var d=D.createElement('div');d.className='cm'+(m.me?' me':'')+(m.me&&!m.ok?' pd':'');d.dir='auto';d.textContent=m.x;l.appendChild(d)});
 var last=CH[CH.length-1];$('chw').hidden=!(last&&last.me&&!last.ok&&!S.peer);l.scrollTop=l.scrollHeight;$('chn').hidden=!chUnread;$('chn').textContent=chUnread}
function chatIn(m,viaDc){if(!m||typeof m.x!='string'||!m.i)return;var id=(''+m.i).slice(0,16);
 if(viaDc){try{dc.send(JSON.stringify({k:id}))}catch(e){}}else send({t:'k',i:id});
 if(CH.some(function(c){return c.i==id&&!c.me}))return;CH.push({i:id,x:m.x.slice(0,1000),at:Date.now()});chSave();if(!chOpen)chUnread++;chDraw()}
function chatAck(id){var ch=0;CH.forEach(function(c){if(c.me&&c.i==id&&!c.ok){c.ok=1;ch=1}});if(ch){chSave();chDraw()}}
function chDeliver(m){if(dc&&dc.readyState=='open'){try{dc.send(JSON.stringify({m:{i:m.i,x:m.x}}));return}catch(e){}}if(S.peer)send({t:'m',i:m.i,x:m.x});else X.poke('msg')}
function chatFlush(){if(S.peer)CH.forEach(function(m){if(m.me&&!m.ok)chDeliver(m)})}
function chSend(){var i=$('chi'),x=i.value.trim();if(!x)return;i.value='';var m={i:rnd(10),x:x.slice(0,1000),at:Date.now(),me:1,ok:0};CH.push(m);chSave();chDraw();chDeliver(m)}
$('bx').onclick=function(){chOpen=!chOpen;$('chat').hidden=!chOpen;if(chOpen){chUnread=0;chDraw()}};
$('chx').onclick=function(){chOpen=false;$('chat').hidden=true};
$('chs').onclick=chSend;$('chi').onkeydown=function(e){if(e.key=='Enter'){e.preventDefault();chSend()}};
return{join:join,paint:paint,chat:chDraw};
};
