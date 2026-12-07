(()=>{
// 隔离上下文内的 API；没有 require、文件系统或系统环境变量。
// 宿主函数先收进闭包再从全局删除，脚本无法直接调用或替换它们。
const __host_call = __host, __finish_call = __finish, __store_r = __store_read, __store_w = __store_write, __enc = __utf8encode, __dec = __utf8decode, __ungz = __ungzip, __gz = __gzip, __inf = __inflate, __def = __deflate, __b64 = __base64, __b64b = __b64_bytes, __b64d = __b64_decode_bytes, __rand = __random_bytes;
// 锁定宿主协议依赖的内建函数，防止脚本改写 JSON.stringify / Date.now / Promise / Object.prototype.toJSON 伪造协议。
const _jsonStringify = JSON.stringify, _jsonParse = JSON.parse, _dateNow = Date.now, _promiseResolve = Promise.resolve.bind(Promise), _objCreate = Object.create, _objAssign = Object.assign, _defProp = Object.defineProperty;
const _nullObj = props => _objAssign(_objCreate(null), props);
const _noToJSON = v => (_defProp(v, 'toJSON', { value: undefined, configurable: true }), v);
const input = _jsonParse(__input);
const __rb = typeof __req_body === 'undefined' ? undefined : __req_body;
const __sb = typeof __res_body === 'undefined' ? undefined : __res_body;
for (const k of ['__host','__finish','__store_read','__store_write','__utf8encode','__utf8decode','__ungzip','__gzip','__inflate','__deflate','__base64','__b64_bytes','__b64_decode_bytes','__random_bytes','__input','__req_body','__res_body']) delete globalThis[k];
const __start_ms = _dateNow();
let finished = false, nextID = 1, totalRequests = 0, esmError = null;
let requests = [], callbacks = new Map(), timers = new Map(), logs = [], notifications = [];

// 兼容经典脚本依赖的 RegExp.$1..$9 与静态匹配属性（QuickJS 默认未实现 Annex B 扩展）。
(() => {
 const groups = ['', '', '', '', '', '', '', '', ''];
 const st = { input: '', index: 0, match: '', lastParen: '' };
 const origExec = RegExp.prototype.exec;
 RegExp.prototype.exec = function(str) {
  const s = String(str);
  const m = origExec.call(this, s);
  if (m) {
   let lp = '';
   for (let i = 0; i < 9; i++) groups[i] = '';
   for (let i = 1; i < m.length; i++) {
    const v = m[i];
    if (v !== undefined) {
     if (i <= 9) groups[i - 1] = v;
     lp = v;
    }
   }
   st.input = s;
   st.index = m.index;
   st.match = m[0];
   st.lastParen = lp;
  }
  return m;
 };
 const props = {
  input: { get: () => st.input, configurable: true },
  $_: { get: () => st.input, configurable: true },
  lastMatch: { get: () => st.match, configurable: true },
  '$&': { get: () => st.match, configurable: true },
  lastParen: { get: () => st.lastParen, configurable: true },
  '$+': { get: () => st.lastParen, configurable: true },
  leftContext: { get: () => st.input.slice(0, st.index), configurable: true },
  '$`': { get: () => st.input.slice(0, st.index), configurable: true },
  rightContext: { get: () => st.input.slice(st.index + st.match.length), configurable: true },
  "$'": { get: () => st.input.slice(st.index + st.match.length), configurable: true },
 };
 for (let i = 1; i <= 9; i++) {
  const idx = i - 1;
  props['$' + i] = { get: () => groups[idx], configurable: true };
 }
 Object.defineProperties(RegExp, props);
})();

function toUint8(data) {
 if (data instanceof Uint8Array) return data;
 if (data instanceof ArrayBuffer) return new Uint8Array(data);
 if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
 if (typeof data === 'string') return __enc(data);
 return new Uint8Array(data || 0);
}

// 轻量标准 Fetch Headers，供 Egern 原生 ctx.request/response/http 及现代脚本使用。
class Headers {
 constructor(init) {
  this._map = new Map();
  if (!init) return;
  if (init instanceof Headers) {
   for (const [k, v] of init._map.values()) this.append(k, v);
  } else if (Array.isArray(init)) {
   for (const pair of init) {
    if (Array.isArray(pair) && pair.length >= 2) this.append(pair[0], pair[1]);
   }
  } else if (typeof init === 'object') {
   for (const k of Object.keys(init)) {
    const v = init[k];
    if (v !== undefined && v !== null) this.set(k, v);
   }
  }
 }
 append(name, value) {
  const k = String(name), low = k.toLowerCase(), v = String(value);
  const existing = this._map.get(low);
  if (existing) existing[1] = existing[1] + ', ' + v;
  else this._map.set(low, [k, v]);
 }
 delete(name) { this._map.delete(String(name).toLowerCase()); }
 get(name) { const e = this._map.get(String(name).toLowerCase()); return e ? e[1] : null; }
 has(name) { return this._map.has(String(name).toLowerCase()); }
 set(name, value) { const k = String(name); this._map.set(k.toLowerCase(), [k, String(value)]); }
 forEach(cb, thisArg) { for (const [low, [, v]] of this._map) cb.call(thisArg, v, low, this); }
 keys() { return Array.from(this._map.keys())[Symbol.iterator](); }
 values() { return Array.from(this._map.values(), e => e[1])[Symbol.iterator](); }
 entries() { return Array.from(this._map.entries(), ([low, [, v]]) => [low, v])[Symbol.iterator](); }
 [Symbol.iterator]() { return this.entries(); }
 toObject() {
  const out = {};
  for (const [, [orig, v]] of this._map) out[orig] = v;
  return out;
 }
}
function flattenHeaders(h) {
 if (h instanceof Headers) return h.toObject();
 return h;
}

const $request = ['http-request','http-response','rule'].includes(input.kind) && input.request && typeof input.request === 'object' ? input.request : undefined;
const $response = input.response && typeof input.response === 'object' ? input.response : undefined;
if ($request && __rb !== undefined) {
 $request.body = __rb;
 if (__rb instanceof Uint8Array) $request.bodyBytes = __rb;
}
if ($response) {
 if ($response.status !== undefined && $response.statusCode === undefined) $response.statusCode = $response.status;
 if (__sb !== undefined) {
  $response.body = __sb;
  if (__sb instanceof Uint8Array) $response.bodyBytes = __sb;
 }
}
const $argument = (input.argument === null || input.argument === undefined) ? undefined : input.argument;
const $script = {name: input.name, type: input.kind, binaryBodyMode: input.binary, startTime: input.loon ? __start_ms : __start_ms / 1000};
const $environment = {
 "surge-version": "5.11.0",
 "surge-build": "3000",
 "version": "5.11.0",
 "system": "iOS",
 "system-version": "18.0",
 "device-model": "iPhone",
 "language": "zh-Hans",
 "oryn-version": "0.0.1",
 "params": {}
};
const $loon = input.loon ? "iPhone, iOS 18.0, Loon 3.2.0 (Oryn)" : undefined;
const control = (name,extra={}) => {const payload=_objAssign(_objCreate(null),extra,{control:name});const r=_jsonParse(__host_call(_jsonStringify(payload)));if(r.error)throw Error(r.error);return r;};
const $surge = {
 selectGroupDetails:()=>control('groups'),
 setSelectGroupPolicy:(group,name)=>!!control('select',{group,name}).ok,
 setOutboundMode:mode=>!!control('mode',{mode}).ok,
 logbook:(...v)=>console.log(...v)
};
const $config = {
 getConfig:()=>JSON.stringify(control('groups')),
 setSelectPolicy:(group,name)=>!!control('select',{group,name}).ok,
 getSelectedPolicy:group=>control('groups').decisions[group]||null,
 getSubPolicies:(group,cb)=>cb(JSON.stringify(control('groups').groups[group]||[])),
 setRunningModel:mode=>!!control('mode',{mode:['direct','rule','global-proxy'][mode]}).ok
};
// 不伪造 Surge HTTP API 的响应结构；未实现的接口明确返回错误。
const $httpAPI=(method,path,body,cb)=>cb({error:'Unsupported HTTP API endpoint: '+method+' '+path});
class TextEncoder {get encoding(){return 'utf-8'} encode(text=''){return __enc(String(text));}}
class TextDecoder {
 constructor(label='utf-8',options={}){
  const l=String(label||'utf-8').trim().toLowerCase();
  if(['utf-8','utf8','unicode-1-1-utf-8'].includes(l)){this._mode='utf8';this.encoding='utf-8';}
  else if(['ascii','us-ascii','latin1','iso-8859-1','windows-1252'].includes(l)){this._mode='latin1';this.encoding='windows-1252';}
  else throw Error('Unsupported text encoding: '+label);
  this.fatal=!!options.fatal;
 }
 decode(bytes){
  if(bytes===undefined||bytes===null)return '';
  return __dec(toUint8(bytes),this.fatal,this._mode==='latin1');
 }
}
const atob=text=>__b64(String(text),false), btoa=text=>__b64(String(text),true);
const $utils = {
 ungzip:bytes=>__ungz(toUint8(bytes)),
 gzip:bytes=>__gz(toUint8(bytes)),
 inflate:bytes=>__inf(toUint8(bytes)),
 deflate:bytes=>__def(toUint8(bytes)),
 base64Encode:data=>typeof data==='string'?__b64b(__enc(data)):__b64b(toUint8(data)),
 base64Decode:text=>__b64d(String(text))
};
const crypto = {
 getRandomValues(arr) {
  if (!ArrayBuffer.isView(arr) || arr instanceof DataView || arr instanceof Float32Array || arr instanceof Float64Array) {
   throw new TypeError('Expected integer TypedArray');
  }
  const n = arr.byteLength;
  if (n > 65536) throw new RangeError('QuotaExceededError');
  if (n > 0) {
   new Uint8Array(arr.buffer, arr.byteOffset, n).set(__rand(n));
  }
  return arr;
 },
 randomUUID() {
  const b = __rand(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  let hex = '';
  for (let i = 0; i < 16; i++) {
   if (i === 4 || i === 6 || i === 8 || i === 10) hex += '-';
   hex += b[i].toString(16).padStart(2, '0');
  }
  return hex;
 }
};
const performance = { now: () => _dateNow() - __start_ms };
const queueMicrotask = fn => _promiseResolve().then(fn);
const $network = {
 wifi: { ssid: null, bssid: null },
 v4: { primaryAddress: null, primaryInterface: null, primaryRouter: null },
 v6: { primaryAddress: null, primaryInterface: null, primaryRouter: null },
 dns: []
};
const $event = (input.event === null || input.event === undefined) ? undefined : input.event;
const $cronexp = (input.cron === null || input.cron === undefined) ? undefined : input.cron;

// 轻量标准 URL / URLSearchParams，覆盖 iRingo / BiliUniverse / DualSubs / Script-Hub 等脚本依赖。
function __safeDecode(s){try{return decodeURIComponent(s.replace(/\+/g,' '));}catch(_){return s;}}
function __encodeParam(s){return encodeURIComponent(String(s)).replace(/%20/g,'+');}
class URLSearchParams {
 constructor(init='',onChange){
  this._list=[];
  this._onChange=onChange||null;
  if(init instanceof URLSearchParams){for(const [k,v] of init._list)this._list.push([k,v]);}
  else if(Array.isArray(init)){for(const p of init)if(Array.isArray(p)&&p.length>=2)this._list.push([String(p[0]),String(p[1])]);}
  else if(init&&typeof init==='object'){for(const k of Object.keys(init))this._list.push([String(k),String(init[k])]);}
  else if(typeof init==='string'&&init.length>0){
   const s=init.charAt(0)==='?'?init.slice(1):init;
   if(s.length>0){for(const part of s.split('&')){if(!part)continue;const eq=part.indexOf('=');const k=eq<0?part:part.slice(0,eq);const v=eq<0?'':part.slice(eq+1);this._list.push([__safeDecode(k),__safeDecode(v)]);}}
  }
 }
 _notify(){if(this._onChange)this._onChange();}
 get size(){return this._list.length;}
 append(k,v){this._list.push([String(k),String(v)]);this._notify();}
 delete(k){k=String(k);this._list=this._list.filter(p=>p[0]!==k);this._notify();}
 get(k){k=String(k);const p=this._list.find(x=>x[0]===k);return p?p[1]:null;}
 getAll(k){k=String(k);return this._list.filter(x=>x[0]===k).map(x=>x[1]);}
 has(k){k=String(k);return this._list.some(x=>x[0]===k);}
 set(k,v){k=String(k);v=String(v);let found=false;const next=[];for(const p of this._list){if(p[0]===k){if(!found){next.push([k,v]);found=true;}}else next.push(p);}if(!found)next.push([k,v]);this._list=next;this._notify();}
 sort(){this._list.sort((a,b)=>a[0]<b[0]?-1:(a[0]>b[0]?1:0));this._notify();}
 forEach(cb,thisArg){for(const [k,v] of this._list)cb.call(thisArg,v,k,this);}
 keys(){return this._list.map(p=>p[0])[Symbol.iterator]();}
 values(){return this._list.map(p=>p[1])[Symbol.iterator]();}
 entries(){return this._list.map(p=>[p[0],p[1]])[Symbol.iterator]();}
 [Symbol.iterator](){return this.entries();}
 toString(){return this._list.map(([k,v])=>__encodeParam(k)+'='+__encodeParam(v)).join('&');}
}
const __defaultPorts={'http:':'80','https:':'443','ws:':'80','wss:':'443'};
function __normalizePath(path){
 if(!path)return '/';
 const out=[];
 const segs=path.split('/');
 const last=segs.length-1;
 for(let i=0;i<segs.length;i++){
  const s=segs[i];
  if(s==='.'){if(i===last)out.push('');}
  else if(s==='..'){if(out.length>1)out.pop();if(i===last)out.push('');}
  else out.push(s);
 }
 const joined=out.join('/');
 return joined.startsWith('/')?joined:'/'+joined;
}
class URL {
 static canParse(url,base){try{new URL(url,base);return true;}catch(_){return false;}}
 constructor(url,base){
  let raw=String(url);
  const schemeRe=/^([a-zA-Z][a-zA-Z0-9+.-]*):/;
  if(!schemeRe.test(raw)&&base!==undefined){
   const b=base instanceof URL?base:new URL(base);
   if(raw==='')raw=b.href;
   else if(raw.startsWith('//'))raw=b.protocol+raw;
   else if(raw.startsWith('/'))raw=b.origin+raw;
   else if(raw.startsWith('?'))raw=b.origin+b.pathname+raw;
   else if(raw.startsWith('#'))raw=b.origin+b.pathname+b.search+raw;
   else{const dir=b.pathname.replace(/[^/]*$/,'');raw=b.origin+dir+raw;}
  }
  const m=raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/);
  if(!m)throw new TypeError('Invalid URL: '+raw);
  this._protocol=m[1].toLowerCase()+':';
  let auth=m[2];
  this._username='';this._password='';
  const at=auth.lastIndexOf('@');
  if(at>=0){const cred=auth.slice(0,at);auth=auth.slice(at+1);const ci=cred.indexOf(':');if(ci>=0){this._username=cred.slice(0,ci);this._password=cred.slice(ci+1);}else{this._username=cred;}}
  if(auth.startsWith('[')){
   const rb=auth.indexOf(']');
   if(rb<0)throw new TypeError('Invalid URL: '+raw);
   this._hostname=auth.slice(0,rb+1).toLowerCase();
   const rest=auth.slice(rb+1);
   if(rest!==''&&!rest.startsWith(':'))throw new TypeError('Invalid URL: '+raw);
   this._port=rest.startsWith(':')?rest.slice(1):'';
  }else{
   const ci=auth.lastIndexOf(':');
   if(ci>=0){
    if(auth.indexOf(':')!==ci)throw new TypeError('Invalid URL: '+raw);
    this._hostname=auth.slice(0,ci).toLowerCase();
    this._port=auth.slice(ci+1);
   }else{this._hostname=auth.toLowerCase();this._port='';}
  }
  if(!this._hostname&&__defaultPorts[this._protocol])throw new TypeError('Invalid URL: '+raw);
  if(this._port!==''){
   if(!/^\d+$/.test(this._port)||Number(this._port)>65535)throw new TypeError('Invalid URL: '+raw);
   this._port=String(Number(this._port));
  }
  if(__defaultPorts[this._protocol]===this._port)this._port='';
  this._pathname=__normalizePath(m[3]||'/');
  this._search=m[4]||'';
  this._hash=m[5]||'';
  this._params=new URLSearchParams(this._search,()=>{const s=this._params.toString();this._search=s?'?'+s:'';});
 }
 get protocol(){return this._protocol;}
 set protocol(v){v=String(v).toLowerCase();this._protocol=v.endsWith(':')?v:v+':';if(__defaultPorts[this._protocol]===this._port)this._port='';}
 get username(){return this._username;}
 set username(v){this._username=String(v);}
 get password(){return this._password;}
 set password(v){this._password=String(v);}
 get hostname(){return this._hostname;}
 set hostname(v){this._hostname=String(v).toLowerCase();}
 get port(){return this._port;}
 set port(v){v=String(v);this._port=(__defaultPorts[this._protocol]===v)?'':v;}
 get host(){return this._port?this._hostname+':'+this._port:this._hostname;}
 set host(v){
  v=String(v);
  if(v.startsWith('[')){
   const rb=v.indexOf(']');
   if(rb>=0){this.hostname=v.slice(0,rb+1);const rest=v.slice(rb+1);this.port=rest.startsWith(':')?rest.slice(1):'';return;}
  }
  const ci=v.lastIndexOf(':');
  if(ci>=0&&v.indexOf(':')===ci){this.hostname=v.slice(0,ci);this.port=v.slice(ci+1);}
  else{this.hostname=v;this._port='';}
 }
 get origin(){return this._protocol+'//'+this.host;}
 get pathname(){return this._pathname;}
 set pathname(v){v=String(v);this._pathname=v.startsWith('/')?v:'/'+v;}
 get search(){return this._search;}
 set search(v){v=String(v);this._search=v?(v.startsWith('?')?v:'?'+v):'';this._params._list=new URLSearchParams(this._search)._list;}
 get searchParams(){return this._params;}
 get hash(){return this._hash;}
 set hash(v){v=String(v);this._hash=v?(v.startsWith('#')?v:'#'+v):'';}
 get href(){const cred=this._username?(this._username+(this._password?':'+this._password:'')+'@'):'';return this._protocol+'//'+cred+this.host+this._pathname+this._search+this._hash;}
 set href(v){const u=new URL(v);this._protocol=u._protocol;this._username=u._username;this._password=u._password;this._hostname=u._hostname;this._port=u._port;this._pathname=u._pathname;this._search=u._search;this._hash=u._hash;this._params._list=u._params._list;}
 toString(){return this.href;}
 toJSON(){return this.href;}
}

function headerObject(obj){
 if(Array.isArray(obj)||!obj)return obj;
 return new Proxy(obj,{
  get:(o,k)=>typeof k==='string'?o[Object.keys(o).find(x=>x.toLowerCase()===k.toLowerCase())||k]:o[k],
  has:(o,k)=>typeof k==='string'?Object.keys(o).some(x=>x.toLowerCase()===k.toLowerCase()):(k in o),
  set:(o,k,v)=>{if(typeof k!=='string'){o[k]=v;return true;}const old=Object.keys(o).find(x=>x.toLowerCase()===k.toLowerCase());o[old||k]=v;return true;},
  deleteProperty:(o,k)=>{if(typeof k!=='string'){delete o[k];return true;}const old=Object.keys(o).find(x=>x.toLowerCase()===k.toLowerCase());delete o[old||k];return true;}
 });
}
for(const m of [$request,$response])if(m)m.headers=headerObject(m.headers);

function normalizeBody(b){
 if(b===undefined||b===null)return undefined;
 if(typeof b==='string'||b instanceof Uint8Array)return b;
 if(b instanceof ArrayBuffer)return new Uint8Array(b);
 if(ArrayBuffer.isView(b))return new Uint8Array(b.buffer,b.byteOffset,b.byteLength);
 return b;
}
function pickBody(obj){
 if(!obj||typeof obj!=='object')return undefined;
 if(Object.prototype.hasOwnProperty.call(obj,'body')){
  const b=normalizeBody(obj.body);
  if(b!==undefined)return b;
 }
 if(Object.prototype.hasOwnProperty.call(obj,'bodyBytes')){
  return normalizeBody(obj.bodyBytes);
 }
 return undefined;
}
function stripBody(obj){
 const out=_objCreate(null);
 for(const k of Object.keys(obj)){
  if(k==='body'||k==='bodyBytes')continue;
  if(k==='headers'){
   out.headers=flattenHeaders(obj.headers);
  }else if(k==='response'&&obj.response&&typeof obj.response==='object'){
   const r=_objCreate(null);
   for(const rk of Object.keys(obj.response)){
    if(rk==='body'||rk==='bodyBytes')continue;
    r[rk]=rk==='headers'?flattenHeaders(obj.response.headers):obj.response[rk];
   }
   out.response=r;
  }else{
   out[k]=obj[k];
  }
 }
 return out;
}
function $done(v = {}) {
 if(finished) return;
 if(input.loon && input.kind==='http-request' && arguments.length===0) v={abort:true};
 if(!v || typeof v !== 'object') v={};
 const bodyVal = pickBody(v);
 const respBodyVal = pickBody(v.response);
 __finish_call(_jsonStringify(stripBody(v)), bodyVal, respBodyVal);
 finished = true; callbacks.clear(); timers.clear(); requests=[];
}
function safeLogArg(x) {
 if (typeof x === 'string') return x;
 if (x instanceof Error) {
  const head = (x.name || 'Error') + (x.message ? ': ' + x.message : '');
  return x.stack ? head + '\n' + x.stack : head;
 }
 if (typeof x === 'bigint') return x.toString() + 'n';
 if (typeof x === 'symbol') return x.toString();
 if (x === undefined) return 'undefined';
 try { return _jsonStringify(x); } catch (_) { return String(x); }
}
const console = {log: (...v) => { if(logs.length < 64) logs.push(v.map(safeLogArg).join(' ').slice(0,4096)); }};
console.info=console.debug=console.warn=console.error=console.log;
const $persistentStore = {
 read: (k=input.name)=>{if(typeof k!=='string')return null;const v=__store_r(k);return v===undefined?null:v;},
 write: (v,k=input.name)=>{
  if(typeof k!=='string') return false;
  if(v===null||v===undefined) return __store_w(k, null);
  if(typeof v!=='string') return false;
  return __store_w(k, v);
 }
};
const $notification = {post:(title,subtitle,body,options)=>{
 if(notifications.length>=4)return;
 let safeOpts;
 if(options!==undefined&&options!==null){
  try{
   const raw=_jsonStringify(options);
   if(raw&&raw.length<=4096)safeOpts=_jsonParse(raw);
  }catch(_){}
 }
 notifications.push(_nullObj({title:String(title).slice(0,256),subtitle:String(subtitle||'').slice(0,256),body:String(body||'').slice(0,4096),options:safeOpts}));
}};
const $httpClient = {};
for(const method of ['get','post','put','delete','head','options','patch']) $httpClient[method]=(options,cb)=>{
 if(requests.length>=16||totalRequests>=16)throw Error('script HTTP request limit');
 totalRequests++;
 const id=nextID++;callbacks.set(id,cb);
 const opts=Object.assign({},typeof options==='string'?{url:options}:options,{method:method.toUpperCase()});
 if(opts.headers instanceof Headers) opts.headers=opts.headers.toObject();
 const rawBody=opts.body!==undefined&&opts.body!==null?opts.body:opts.bodyBytes;
 const norm=normalizeBody(rawBody);
 delete opts.bodyBytes;
 if(norm instanceof Uint8Array){
  delete opts.body;
  opts.body_base64=__b64b(norm);
 }else if(norm!==undefined){
  opts.body=norm;
 }else{
  delete opts.body;
 }
 requests.push(_nullObj({id,options:opts}));
};

// Egern 原生 ctx API：与 Surge/Loon 传统全局对象共享同一隔离存储、通知与 HTTP 宿主通道。
function makeBodyHelpers(rawBody) {
 const asBytes = () => {
  if (rawBody === undefined || rawBody === null) return new Uint8Array(0);
  if (rawBody instanceof Uint8Array) return rawBody;
  if (typeof rawBody === 'string') return __enc(rawBody);
  return toUint8(rawBody);
 };
 const asText = () => {
  if (rawBody === undefined || rawBody === null) return '';
  if (typeof rawBody === 'string') return rawBody;
  return __dec(asBytes(), false, false);
 };
 return {
  body: rawBody === undefined ? null : rawBody,
  async text() { return asText(); },
  async json() { return JSON.parse(asText()); },
  async bytes() { return asBytes(); },
  async arrayBuffer() {
   const u8 = asBytes();
   return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  }
 };
}
function egernHttpRequest(method, urlOrOpts, maybeOpts) {
 return new Promise((resolve, reject) => {
  let opts;
  if (typeof urlOrOpts === 'string') {
   opts = Object.assign({}, maybeOpts || {}, { url: urlOrOpts });
  } else {
   opts = Object.assign({}, urlOrOpts || {});
  }
  const m = String(method || opts.method || 'GET').toLowerCase();
  const fn = $httpClient[m] || $httpClient.get;
  const fwd = Object.assign({}, opts, { 'binary-mode': true });
  if (fwd.headers instanceof Headers) fwd.headers = fwd.headers.toObject();
  if (fwd.timeout !== undefined) {
   const n = Number(fwd.timeout);
   if (Number.isFinite(n) && n > 0) fwd.timeout = n / 1000;
   else delete fwd.timeout;
  }
  if (fwd.redirect === 'manual') fwd['auto-redirect'] = false;
  fn(fwd, (err, resp, data) => {
   if (err) { reject(new Error(String(err))); return; }
   const status = resp && (resp.status ?? resp.statusCode) || 0;
   const hdrs = new Headers(resp && resp.headers ? resp.headers : {});
   resolve(Object.assign({
    status,
    statusCode: status,
    ok: status >= 200 && status < 300,
    headers: hdrs
   }, makeBodyHelpers(data)));
  });
 });
}
const ctxHttp = { request: (opts) => egernHttpRequest(opts && opts.method || 'GET', opts) };
for (const m of ['get','post','put','delete','head','options','patch']) {
 ctxHttp[m] = (urlOrOpts, opts) => egernHttpRequest(m, urlOrOpts, opts);
}
const ctx = {
 env: Object.assign({}, input.env || {}),
 script: { name: input.name, type: input.kind, startTime: __start_ms },
 device: { wifi: { ssid: null, bssid: null } },
 storage: {
  get: k => $persistentStore.read(String(k)),
  set: (k, v) => (v === null || v === undefined) ? $persistentStore.write(null, String(k)) : $persistentStore.write(String(v), String(k)),
  getJSON: k => { const raw = $persistentStore.read(String(k)); if (raw === null) return null; try { return JSON.parse(raw); } catch (_) { return null; } },
  setJSON: (k, v) => (v === null || v === undefined) ? $persistentStore.write(null, String(k)) : $persistentStore.write(JSON.stringify(v), String(k)),
  delete: k => $persistentStore.write(null, String(k)),
  remove: k => $persistentStore.write(null, String(k))
 },
 notify: (a, b, c) => {
  if (a && typeof a === 'object') $notification.post(a.title || '', a.subtitle || '', a.body || '', a);
  else $notification.post(a || '', b || '', c || '');
 },
 compress: {
  gzip: data => $utils.gzip(data),
  gunzip: data => $utils.ungzip(data)
 },
 http: ctxHttp,
 respond: resp => ({ __egern_respond: true, response: resp || {} }),
 abort: () => ({ __egern_abort: true })
};
if ($cronexp !== undefined) ctx.cron = $cronexp;
if ($request) {
 ctx.request = Object.assign({
  url: $request.url,
  method: $request.method || 'GET',
  headers: new Headers($request.headers || {})
 }, makeBodyHelpers(__rb));
}
if ($response) {
 ctx.response = Object.assign({
  status: $response.status ?? 200,
  headers: new Headers($response.headers || {})
 }, makeBodyHelpers(__sb));
}

function normalizeEgernPatch(obj) {
 if (!obj || typeof obj !== 'object') return {};
 const out = Object.assign({}, obj);
 if (out.headers instanceof Headers) out.headers = out.headers.toObject();
 if (out.body !== undefined && out.body !== null && typeof out.body !== 'string' && !(out.body instanceof Uint8Array) && !(out.body instanceof ArrayBuffer) && !ArrayBuffer.isView(out.body) && !Array.isArray(out.body)) {
  out.body = JSON.stringify(out.body);
 }
 return out;
}
function __finish_esm(ret) {
 if (finished) return;
 if (ret === undefined || ret === null || typeof ret !== 'object') {
  $done({});
  return;
 }
 if (ret.__egern_abort === true) {
  $done({ abort: true });
  return;
 }
 if (ret.__egern_respond === true) {
  $done({ response: normalizeEgernPatch(ret.response) });
  return;
 }
 $done(normalizeEgernPatch(ret));
}
function __run_esm(evalPromise, ns) {
 _promiseResolve(evalPromise).then(() => {
  if (finished) return;
  const fn = ns && typeof ns.default === 'function' ? ns.default : null;
  if (!fn) return;
  return _promiseResolve(fn(ctx)).then(ret => {
   if (!finished) __finish_esm(ret);
  });
 }).catch(err => {
  esmError = safeLogArg(err);
 });
}

function __deliver(id,metaJson,bodyVal){
 const r=_jsonParse(metaJson);
 const cb=callbacks.get(id);callbacks.delete(id);
 if(!finished&&cb){
  const response=r.response||{};
  if(response.status!==undefined&&response.statusCode===undefined)response.statusCode=response.status;
  response.headers=headerObject(response.headers);
  const data=bodyVal!==undefined?bodyVal:(r.binary?new Uint8Array(0):'');
  if(r.binary&&data instanceof Uint8Array)response.bodyBytes=data;
  cb(r.error||null,response,data);
 }
}
function setTimeout(fn,delay=0,...args){if(timers.size>=64)throw Error('timer limit');const id=nextID++;timers.set(id,{fn,args,due:_dateNow()+Math.max(0,Number(delay)||0),repeat:0});return id;}
function clearTimeout(id){timers.delete(id);}
function setInterval(fn,delay=0,...args){if(timers.size>=64)throw Error('timer limit');const ms=Math.max(10,Number(delay)||10);const id=nextID++;timers.set(id,{fn,args,due:_dateNow()+ms,repeat:ms});return id;}
function clearInterval(id){timers.delete(id);}
function __timers(){for(const [id,t] of Array.from(timers)){if(!timers.has(id))continue;const now=_dateNow();if(t.due<=now){if(t.repeat>0){t.due=now+t.repeat;}else{timers.delete(id);}t.fn(...t.args);if(finished)break;}}}
// next：距最近一个定时器到期的毫秒数，没有定时器时为 null；pending：仍有等待回复的 HTTP 请求（微任务已由宿主耗尽）。
function __poll(){let next=null;const now=_dateNow();for(const t of timers.values()){const d=Math.max(0,t.due-now);if(next===null||d<next)next=d;}return _jsonStringify(_nullObj({done:finished,error:esmError,request:requests.shift()||null,next,pending:callbacks.size>0}));}
function __take_logs(){const out=_nullObj({logs:_noToJSON(logs),notifications:_noToJSON(notifications)});logs=[];notifications=[];return _jsonStringify(out);}

Object.assign(globalThis, {self:globalThis,Headers,$utils,crypto,performance,queueMicrotask,TextEncoder,TextDecoder,URL,URLSearchParams,atob,btoa,$surge,$config,$httpAPI,ctx,$script,$environment,$network,$done,console,$persistentStore,$notification,$httpClient,setTimeout,clearTimeout,setInterval,clearInterval});
// 只在确实存在时挂载上下文变量，避免 `"$loon" in globalThis` / `"$response" in globalThis` 误判。
if($loon!==undefined)globalThis.$loon=$loon;
if($request!==undefined)globalThis.$request=$request;
if($response!==undefined)globalThis.$response=$response;
if($argument!==undefined)globalThis.$argument=$argument;
if($event!==undefined)globalThis.$event=$event;
if($cronexp!==undefined)globalThis.$cronexp=$cronexp;
// 宿主协议函数不可写、不可删除、不可枚举，脚本无法伪造状态或改写定时器调度。
for (const [k,v] of Object.entries({__poll,__take_logs,__deliver,__timers,__run_esm})) Object.defineProperty(globalThis,k,{value:v,writable:false,configurable:false,enumerable:false});
})();
