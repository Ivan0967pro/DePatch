import os
import re
import json
import zlib
import base64
import shutil
import filecmp

from patcher.constants import COLOR_CYAN
from patcher.utils.console import (
    color,
    info,
    hint,
    ok,
    warn,
    err,
    step,
    print_panel,
)
from patcher.utils.file import (
    file_hash,
    file_size,
    format_bytes,
    fix_posix_permissions,
)
from patcher.utils.update import handle_patch_failure

BAK_EXT = ".vscodebak"

LEGACY_V2_MARKER = "/*DEPATCH_VSCODE_V2*/"
V2_MARKER = LEGACY_V2_MARKER  # обратная совместимость импортов
V3_MARKER = "/*DEPATCH_VSCODE_V3*/"
V3_SPAWN_MARKER = "/*DEPATCH_VSCODE_V3_SPAWN*/"
V3_LOG_MARKER = "/*DEPATCH_VSCODE_V3_LOG*/"
V3_CTX_MARKER = "/*DEPATCH_VSCODE_V3_CTX*/"
EXT_REV_MARKER = "/*DEPATCH_EXT_REV8*/"
REMOTE_V3_MARKER = "# DEPATCH_REMOTE_V3"
SSH_RELAY_MARKER = "/*DEPATCH_SSH_RELAY_V1*/"
SSH_RELAY_REV = "/*DEPATCH_SSH_RELAY_REV2*/"
SSH_STDIN_MARKER = "/*DEPATCH_SSH_STDIN_V1*/"

# v1.12+ (включая встроенное расширение Antigravity IDE v2.8+/v2.9+ и новое расширение VS Code):
# Closure-минифицированный bundle, где `outputChannel` и `isChannelChanged` переименованы,
# а перед `Checking Antigravity releases...` выполняется проверка SHA-512 (`sameVersionRebuild`).
# Перехватываем:
#  1) сразу после `[INSTALL] Initializing update check.` — пропускаем SHA-512 перезапись,
#     гарантируя, что существующий бинарь ~/.gemini/bin/agy пропатчен;
#  2) в начале `async spawnAndWaitForPort(<arg>){` — патчим свежескачанный бинарь agy
#     за ~15 мс прямо перед первым spawn(`--hub`), без предварительного скачивания 240 МБ из DePatch;
#  3) после `console.log(\`[HUB STDERR] ${c}\`)` — пробрасываем реальные ошибки agy --hub через
#     console.error, чтобы VS Code / Remote-SSH писал их в локальный renderer.log для Умных логов DePatch.
INIT_ANCHOR_RE = re.compile(
    r"""(([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*appendLine\s*\(\s*(?:`\[INSTALL\]\s*Initializing update check\.[^`]*`|(['"])\[INSTALL\]\s*Initializing update check\.[^'"]*\3)\s*\)\s*;?)"""
)

SPAWN_ANCHOR_RE = re.compile(
    r"""(async\s+spawnAndWaitForPort\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{)"""
)

HUB_STDERR_ANCHOR_RE = re.compile(
    r"""(console\.log\s*\(\s*`\[HUB STDERR\] \$\{([A-Za-z_$][A-Za-z0-9_$]*)\}`\s*\))"""
)

STATUS_CTX_ANCHOR_RE = re.compile(
    r"""(updateAgentStatusContext\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{)"""
)

_LEGACY_V2_BLOCK_RE = re.compile(
    r"/\*DEPATCH_VSCODE_V2\*/\{[\s\S]*?return __p;\}\}catch\{\}\}\}"
)

_V3_BLOCK_RE = re.compile(
    r"/\*DEPATCH_VSCODE_V3\*/[\s\S]*?/\*END_DEPATCH_VSCODE_V3\*/"
)

_V3_SPAWN_BLOCK_RE = re.compile(
    r"/\*DEPATCH_VSCODE_V3_SPAWN\*/[\s\S]*?/\*END_DEPATCH_VSCODE_V3_SPAWN\*/"
)

_V3_LOG_BLOCK_RE = re.compile(
    r"/\*DEPATCH_VSCODE_V3_LOG\*/[\s\S]*?/\*END_DEPATCH_VSCODE_V3_LOG\*/"
)

_V3_CTX_BLOCK_RE = re.compile(
    r"/\*DEPATCH_VSCODE_V3_CTX\*/[\s\S]*?/\*END_DEPATCH_VSCODE_V3_CTX\*/"
)

_REMOTE_ANCHOR_ESCAPED = (
    '\\nelse\\n\\techo "Server script already installed in $SERVER_SCRIPT"\\nfi\\n\\n'
    "# Try to find if server is already running"
)
_REMOTE_ANCHOR_RAW = (
    '\nelse\n\techo "Server script already installed in $SERVER_SCRIPT"\nfi\n\n'
    "# Try to find if server is already running"
)
_REMOTE_V3_BLOCK_ESCAPED_RE = re.compile(
    r"\\n# DEPATCH_REMOTE_V3\\n[\s\S]*?\\n# END_DEPATCH_REMOTE_V3\\n"
)
_REMOTE_V3_BLOCK_RAW_RE = re.compile(
    r"\n# DEPATCH_REMOTE_V3\n[\s\S]*?\n# END_DEPATCH_REMOTE_V3\n"
)
_SSH_ARGS_ANCHOR_RE = re.compile(
    r'((?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[\s*["\']-v["\']\s*,\s*["\']-T["\']\s*\]\s*;)'
)
_SSH_STDIN_ANCHOR_RE = re.compile(
    r'(\.opensshProcess\.stdin\.write\s*\(\s*)([A-Za-z_$][A-Za-z0-9_$]*)(\s*\))'
)
_SSH_RELAY_BLOCK_RE = re.compile(
    r"/\*DEPATCH_SSH_RELAY_V\d+\*/[\s\S]*?/\*END_DEPATCH_SSH_RELAY_V\d+\*/"
)
_SSH_STDIN_BLOCK_RE = re.compile(
    r"/\*DEPATCH_SSH_STDIN_V\d+\*/[\s\S]*?/\*END_DEPATCH_SSH_STDIN_V\d+\*/"
)


def _build_node_agy_patcher_js():
    """Возвращает компактный автономный Node.js-код `globalThis.__depatchEnsureAgy(binPath, outCh)`.

    Полностью повторяет логику Python-модулей `agy/patcher.py` и `manager/patcher.py`:
    - быстрая (<0.5 мс) проверка кэша смещений `~/.depatch/agy_js_cache.json`;
    - парсер исполняемых секций PE (.text), ELF64 (PT_LOAD PF_X), Mach-O 64 и Universal Fat;
    - точные байт-сигнатуры CLI_GATE (x64/arm64 w1/w2/w4), MANAGER_GATE (x64/disp32/arm64/wide) и ONBOARD_GATE_X64;
    - безопасное создание `.agybak` и атомарная запись (Windows in-place/NTFS swap, POSIX stream + rename + codesign).
    """
    return (
        'if(typeof globalThis.__depatchEnsureAgy!=="function"){'
        'globalThis.__depatchEnsureAgy=function(__binPath,__out){'
        'try{'
        'if(!__binPath)return{ok:false,changed:false};'
        'const fs=require("fs"),path=require("path"),os=require("os"),cp=require("child_process");'
        'if(!fs.existsSync(__binPath))return{ok:false,changed:false};'
        'const st=fs.statSync(__binPath);'
        'if(!st.isFile()||st.size<1048576)return{ok:false,changed:false};'
        'const log=m=>{try{if(__out&&typeof __out.appendLine==="function")__out.appendLine(m);}catch{}try{console.log(m);}catch{}};'
        'const cacheDir=path.join(os.homedir(),".depatch");'
        'const cacheFile=path.join(cacheDir,"agy_js_cache.json");'
        'const normKey=process.platform==="win32"?path.resolve(__binPath).toLowerCase():path.resolve(__binPath);'
        'const loadCache=()=>{try{const j=JSON.parse(fs.readFileSync(cacheFile,"utf8"));return j&&j.schema===2&&j.entries?j.entries:{};}catch{return{};}};'
        'const saveCache=entries=>{try{fs.mkdirSync(cacheDir,{recursive:true});const ks=Object.keys(entries);if(ks.length>24){const slim={};for(const k of ks.slice(-24))slim[k]=entries[k];entries=slim;}const tmp=cacheFile+".tmp."+process.pid;fs.writeFileSync(tmp,JSON.stringify({schema:2,entries}));fs.renameSync(tmp,cacheFile);}catch{}};'
        'const entries=loadCache();'
        'const ce=entries[normKey];'
        'if(ce&&ce.size===st.size&&Math.abs((ce.mtimeMs||0)-st.mtimeMs)<2&&Array.isArray(ce.patches)&&ce.patches.length>0){'
        'let fd=-1,allOk=true;'
        'try{fd=fs.openSync(__binPath,"r");for(const it of ce.patches){const fx=Buffer.from(it.hex,"hex");const b=Buffer.alloc(fx.length);const n=fs.readSync(fd,b,0,fx.length,it.off);if(n!==fx.length||!b.equals(fx)){allOk=false;break;}}}catch{allOk=false;}finally{if(fd>=0)try{fs.closeSync(fd);}catch{}}'
        'if(allOk)return{ok:true,changed:false,cached:true};'
        '}'
        'const readRange=(fd,off,len)=>{const b=Buffer.alloc(len);let got=0;while(got<len){const n=fs.readSync(fd,b,got,len-got,off+got);if(n<=0)break;got+=n;}return got===len?b:b.subarray(0,got);};'
        'const parseLayout=(fd,fsize)=>{'
        'const ranges=[],arches=new Set();'
        'const hdr=readRange(fd,0,Math.min(fsize,65536));'
        'if(hdr.length>=64&&hdr[0]===0x4d&&hdr[1]===0x5a){'
        'const peOff=hdr.readUInt32LE(0x3c);'
        'if(peOff>0&&peOff+24<=fsize){'
        'const ph=peOff+24<=hdr.length?hdr.subarray(peOff):readRange(fd,peOff,Math.min(fsize-peOff,65536));'
        'if(ph.length>=24&&ph.readUInt32LE(0)===0x00004550){'
        'const mach=ph.readUInt16LE(4),nSec=ph.readUInt16LE(6),optSz=ph.readUInt16LE(20);'
        'if(mach===0x8664)arches.add("x64");else if(mach===0xaa64)arches.add("arm64");'
        'const secStart=24+optSz;'
        'const need=secStart+nSec*40;'
        'const sb=need<=ph.length?ph:readRange(fd,peOff,Math.min(fsize-peOff,need));'
        'for(let i=0;i<nSec;i++){const o=secStart+i*40;if(o+40>sb.length)break;const rawSz=sb.readUInt32LE(o+16),rawPtr=sb.readUInt32LE(o+20),ch=sb.readUInt32LE(o+36);if((ch&0x20000000)!==0&&rawSz>0&&rawPtr<fsize)ranges.push([rawPtr,Math.min(fsize,rawPtr+rawSz)]);}'
        '}}}'
        'else if(hdr.length>=64&&hdr[0]===0x7f&&hdr[1]===0x45&&hdr[2]===0x4c&&hdr[3]===0x46&&hdr[4]===2&&hdr[5]===1){'
        'const mach=hdr.readUInt16LE(18);if(mach===62)arches.add("x64");else if(mach===183)arches.add("arm64");'
        'const phoff=Number(hdr.readBigUInt64LE(32)),phent=hdr.readUInt16LE(54),phnum=hdr.readUInt16LE(56);'
        'if(phent>=56&&phnum>0&&phnum<=256){'
        'const pbuf=readRange(fd,phoff,Math.min(fsize-phoff,phnum*phent));'
        'for(let i=0;i<phnum;i++){const o=i*phent;if(o+56>pbuf.length)break;const pt=pbuf.readUInt32LE(o),pf=pbuf.readUInt32LE(o+4),po=Number(pbuf.readBigUInt64LE(o+8)),ps=Number(pbuf.readBigUInt64LE(o+32));if(pt===1&&(pf&1)!==0&&ps>0&&po<fsize)ranges.push([po,Math.min(fsize,po+ps)]);}'
        '}}'
        'else if(hdr.length>=32){'
        'const parseMacho=(sOff,sSize)=>{'
        'const mh=readRange(fd,sOff,Math.min(sSize,65536));'
        'if(mh.length<32||mh.readUInt32LE(0)!==0xfeedfacf)return;'
        'const ct=mh.readUInt32LE(4),nc=mh.readUInt32LE(16),sc=mh.readUInt32LE(20);'
        'if(ct===0x01000007)arches.add("x64");else if(ct===0x0100000c)arches.add("arm64");'
        'const full=32+sc<=mh.length?mh:readRange(fd,sOff,Math.min(sSize,32+sc));'
        'let c=32;for(let i=0;i<nc&&c+8<=full.length;i++){const cmd=full.readUInt32LE(c),csz=full.readUInt32LE(c+4);if(csz<8||c+csz>full.length)break;if(cmd===0x19&&csz>=72){const ns=full.readUInt32LE(c+64);for(let j=0;j<ns;j++){const so=c+72+j*80;if(so+80>c+csz)break;const nm=full.subarray(so,so+16).toString("ascii").replace(/\\0.*/,"");const ssz=Number(full.readBigUInt64LE(so+40)),fo=full.readUInt32LE(so+48),fl=full.readUInt32LE(so+64);if((nm==="__text"||(fl&0x80000000)!==0)&&ssz>0&&sOff+fo<fsize)ranges.push([sOff+fo,Math.min(fsize,sOff+fo+ssz)]);}}c+=csz;}'
        '};'
        'const mLE=hdr.readUInt32LE(0),mBE=hdr.readUInt32BE(0);'
        'if(mLE===0xfeedfacf)parseMacho(0,fsize);'
        'else if(mBE===0xcafebabe){const nf=hdr.readUInt32BE(4);if(nf>=1&&nf<=16){for(let i=0;i<nf;i++){const eo=8+i*20;if(eo+20>hdr.length)break;const so=hdr.readUInt32BE(eo+8),ss=hdr.readUInt32BE(eo+12);if(so+ss<=fsize)parseMacho(so,ss);}}}'
        'else if(mBE===0xcafebabf){const nf=hdr.readUInt32BE(4);if(nf>=1&&nf<=16){for(let i=0;i<nf;i++){const eo=8+i*32;if(eo+32>hdr.length)break;const so=Number(hdr.readBigUInt64BE(eo+8)),ss=Number(hdr.readBigUInt64BE(eo+16));if(so+ss<=fsize)parseMacho(so,ss);}}}'
        '}'
        'if(!ranges.length)ranges.push([0,fsize]);'
        'ranges.sort((a,b)=>a[0]-b[0]);'
        'const merged=[];for(const r of ranges){if(merged.length&&r[0]<=merged[merged.length-1][1])merged[merged.length-1][1]=Math.max(merged[merged.length-1][1],r[1]);else merged.push([r[0],r[1]]);}'
        'return{ranges:merged,arches};'
        '};'
        'let fd=fs.openSync(__binPath,"r");'
        'let toWrite=[],patchedOffs=[],hadPatched=false,hadUnpatched=false;'
        'try{'
        'const lay=parseLayout(fd,st.size);'
        'const hasX64=lay.arches.size===0||lay.arches.has("x64");'
        'const hasA64=lay.arches.size===0||lay.arches.has("arm64");'
        'const aCliX64=Buffer.from([0x48,0x85,0xc0,0x0f,0x84]);'
        'const aMgrX64U=Buffer.from([0x80,0x78,0x08,0x00,0x74]);'
        'const aMgrX64P=Buffer.from([0xc6,0x40,0x08,0x01,0x90,0x90,0x48,0x8b]);'
        'const aOnbX64=Buffer.from([0xbe,0x09,0x00,0x00,0x00,0x45,0x31,0xc0,0x45,0x31,0xc9,0xe8]);'
        'const aCliA1U=Buffer.from([0x01,0x20,0x40,0x39]),aCliA1P=Buffer.from([0x21,0x00,0x80,0x52]);'
        'const aCliA2U=Buffer.from([0x02,0x20,0x40,0x39]),aCliA2P=Buffer.from([0x22,0x00,0x80,0x52]);'
        'const aCliA4U=Buffer.from([0x04,0x20,0x40,0x39]),aCliA4P=Buffer.from([0x24,0x00,0x80,0x52]);'
        'const aMgrA64U=Buffer.from([0x03,0x20,0x40,0x39]),aMgrA64P=Buffer.from([0x23,0x00,0x80,0x52,0x03,0x20,0x00,0x39]);'
        'const aOnbA64=Buffer.from([0x24,0x01,0x80,0xd2,0xe5,0x03,0x1f,0xaa,0xe6,0x03,0x1f,0xaa]);'
        'const fCliX64=Buffer.from([0x48,0x85,0xc0,0x90]);'
        'const fMgrX64=Buffer.from([0xc6,0x40,0x08,0x01,0x90,0x90]);'
        'const fOnbX64=Buffer.from([0x90,0x90]);'
        'const fMgrA64=Buffer.from([0x23,0x00,0x80,0x52,0x03,0x20,0x00,0x39]);'
        'const fOnbA64=Buffer.from([0x1f,0x20,0x03,0xd5]);'
        'const tA1a=Buffer.from([0xe0,0x4b,0x00,0xf9,0xe1,0x33,0x00,0xf9,0xe2,0x43,0x00,0xf9]);'
        'const tA1b=Buffer.from([0xe0,0x4f,0x00,0xf9,0xe1,0x33,0x00,0xf9,0xe2,0x47,0x00,0xf9,0xe3,0x2f,0x00,0xf9]);'
        'const mMgrX64U8=[],mMgrX64P8=[],mMgrX64U32=[],mMgrX64P32=[],mOnbU=[],mOnbP=[];'
        'const mMgrA64U=[],mMgrA64P=[],mMgrA64UW=[],mMgrA64PW=[],mOnbA64U=[],mOnbA64P=[];'
        'const addMatch=(kind,off,fix)=>{if(kind==="patched"){hadPatched=true;patchedOffs.push({off,fix});}else{hadUnpatched=true;toWrite.push({off,fix});patchedOffs.push({off,fix});}};'
        'for(const[rs,re]of lay.ranges){'
        'const buf=readRange(fd,rs,re-rs);const bl=buf.length;'
        'if(hasX64){'
        'let i=0;while((i=buf.indexOf(aCliX64,i))!==-1){if(i+19<=bl&&buf[i+13]===0x0f&&buf[i+14]===0x85){if(buf[i+9]===0x48&&buf[i+10]===0x85&&buf[i+11]===0xc0&&buf[i+12]===0x90)addMatch("patched",rs+i+9,fCliX64);else if(buf[i+9]===0x80&&buf[i+10]===0x78&&buf[i+11]===0x08&&buf[i+12]===0x00)addMatch("unpatched",rs+i+9,fCliX64);}i++;}'
        'i=0;while((i=buf.indexOf(aMgrX64P,i))!==-1){if(i+15<=bl&&buf[i+9]===0x24&&buf[i+11]===0x48&&buf[i+12]===0x89&&buf[i+14]===0x60)mMgrX64P8.push(rs+i);else if(i+18<=bl&&buf[i+9]===0x24&&buf[i+14]===0x48&&buf[i+15]===0x89&&buf[i+17]===0x60)mMgrX64P32.push(rs+i);i++;}'
        'i=0;while((i=buf.indexOf(aMgrX64U,i))!==-1){if(i+15<=bl&&buf[i+6]===0x48&&buf[i+7]===0x8b&&buf[i+9]===0x24&&buf[i+11]===0x48&&buf[i+12]===0x89&&buf[i+14]===0x60)mMgrX64U8.push(rs+i);else if(i+18<=bl&&buf[i+6]===0x48&&buf[i+7]===0x8b&&buf[i+9]===0x24&&buf[i+14]===0x48&&buf[i+15]===0x89&&buf[i+17]===0x60)mMgrX64U32.push(rs+i);i++;}'
        'i=0;while((i=buf.indexOf(aOnbX64,i))!==-1){if(i+25<=bl&&buf[i+16]===0x48&&buf[i+17]===0x85&&buf[i+18]===0xdb&&buf[i+21]===0x48&&buf[i+22]===0x8b&&(buf[i+23]===0x44||buf[i+23]===0x84)&&buf[i+24]===0x24){if(buf[i+19]===0x90&&buf[i+20]===0x90)mOnbP.push(rs+i+19);else if(buf[i+19]===0x75)mOnbU.push(rs+i+19);}i++;}'
        '}'
        'if(hasA64){'
        'const scanA1=(anc,kind)=>{let i=0;while((i=buf.indexOf(anc,i))!==-1){if(i>=8&&i+24<=bl&&buf[i-5]===0xb5&&buf[i-1]===0xb4&&(buf[i+4]&0x1f)===1&&buf[i+6]<=7&&buf[i+7]===0x37&&buf[i+11]>=0x94&&buf[i+11]<=0x97){const m1=buf.subarray(i+12,i+24).equals(tA1a);const m2=i+28<=bl&&buf.subarray(i+12,i+28).equals(tA1b);if(m1||m2)addMatch(kind,rs+i,aCliA1P);}i++;}};'
        'scanA1(aCliA1P,"patched");scanA1(aCliA1U,"unpatched");'
        'const scanA2=(anc,kind)=>{let i=0;while((i=buf.indexOf(anc,i))!==-1){if(i>=8&&i+12<=bl&&(buf[i-8]&0x1f)===1&&buf[i-5]===0xb5&&(buf[i-4]&0x1f)===0&&buf[i-1]===0xb4&&(buf[i+4]&0x1f)===2&&buf[i+6]<=7&&buf[i+7]===0x37&&buf[i+11]>=0x94&&buf[i+11]<=0x97)addMatch(kind,rs+i,aCliA2P);i++;}};'
        'scanA2(aCliA2P,"patched");scanA2(aCliA2U,"unpatched");'
        'const scanA4=(anc,kind)=>{let i=0;while((i=buf.indexOf(anc,i))!==-1){if(i>=4&&i+12<=bl&&(buf[i-4]&0x1f)===0&&buf[i-1]===0xb4&&(buf[i+4]&0x1f)===4&&buf[i+6]<=7&&buf[i+7]===0x37&&buf[i+8]===0x04&&buf[i+9]===0x94&&buf[i+10]===0x44&&buf[i+11]===0xa9)addMatch(kind,rs+i,aCliA4P);i++;}};'
        'scanA4(aCliA4P,"patched");scanA4(aCliA4U,"unpatched");'
        'const chkStp=(pos,n)=>pos+8+n*4+4<=bl&&buf[pos+8+n*4]===0x03&&buf[pos+8+n*4+1]===0x10&&buf[pos+8+n*4+2]===0x06&&buf[pos+8+n*4+3]===0xa9;'
        'let i=0;while((i=buf.indexOf(aMgrA64P,i))!==-1){if(chkStp(i,1)||chkStp(i,2))mMgrA64P.push(rs+i);else if(chkStp(i,3))mMgrA64PW.push(rs+i);i++;}'
        'i=0;while((i=buf.indexOf(aMgrA64U,i))!==-1){if(i+16<=bl&&(buf[i+4]&0x1f)===3&&buf[i+7]===0x36){if(chkStp(i,1)||chkStp(i,2))mMgrA64U.push(rs+i);else if(chkStp(i,3))mMgrA64UW.push(rs+i);}i++;}'
        'i=0;while((i=buf.indexOf(aOnbA64,i))!==-1){if(i+24<=bl&&buf[i+15]>=0x94&&buf[i+15]<=0x97&&buf[i+20]===0xe0&&buf[i+22]>=0x40&&buf[i+22]<=0x7f&&buf[i+23]===0xf9){if(buf[i+16]===0x1f&&buf[i+17]===0x20&&buf[i+18]===0x03&&buf[i+19]===0xd5)mOnbA64P.push(rs+i+16);else if((buf[i+16]&0x1f)===1&&(buf[i+18]<=7||buf[i+18]>=0xf8)&&buf[i+19]===0xb5)mOnbA64U.push(rs+i+16);}i++;}'
        '}'
        '}'
        'if(mMgrX64P8.length)addMatch("patched",mMgrX64P8[0],fMgrX64);'
        'else if(mMgrX64U8.length===1)addMatch("unpatched",mMgrX64U8[0],fMgrX64);'
        'else if(mMgrX64P32.length)addMatch("patched",mMgrX64P32[0],fMgrX64);'
        'else if(mMgrX64U32.length===1)addMatch("unpatched",mMgrX64U32[0],fMgrX64);'
        'if(mMgrA64P.length)addMatch("patched",mMgrA64P[0],fMgrA64);'
        'else if(mMgrA64U.length===1)addMatch("unpatched",mMgrA64U[0],fMgrA64);'
        'else if(mMgrA64PW.length)addMatch("patched",mMgrA64PW[0],fMgrA64);'
        'else if(mMgrA64UW.length===1)addMatch("unpatched",mMgrA64UW[0],fMgrA64);'
        'if(mOnbP.length)addMatch("patched",mOnbP[0],fOnbX64);'
        'else if(mOnbU.length===1)addMatch("unpatched",mOnbU[0],fOnbX64);'
        'if(mOnbA64P.length)addMatch("patched",mOnbA64P[0],fOnbA64);'
        'else if(mOnbA64U.length===1)addMatch("unpatched",mOnbA64U[0],fOnbA64);'
        '}finally{try{fs.closeSync(fd);}catch{}}'
        'if(!patchedOffs.length)return{ok:false,changed:false};'
        'if(!toWrite.length){'
        'const st2=fs.statSync(__binPath);'
        'entries[normKey]={size:st2.size,mtimeMs:st2.mtimeMs,patches:patchedOffs.map(x=>({off:x.off,hex:x.fix.toString("hex")}))};'
        'saveCache(entries);'
        'return{ok:true,changed:false,gates:patchedOffs.length};'
        '}'
        'const bak=__binPath+".agybak";'
        'if(!hadPatched&&!fs.existsSync(bak)){try{fs.copyFileSync(__binPath,bak);}catch{}}'
        'if(process.platform==="win32"){'
        'let wfd=-1;'
        'try{wfd=fs.openSync(__binPath,"r+");for(const p of toWrite)fs.writeSync(wfd,p.fix,0,p.fix.length,p.off);fs.fsyncSync(wfd);}catch(e){'
        'if(wfd>=0){try{fs.closeSync(wfd);}catch{}wfd=-1;}'
        'const stamp=process.pid+"_"+(Date.now()%100000);'
        'const np=__binPath+".depatch_new."+stamp,op=__binPath+".depatch_old."+stamp;'
        'fs.copyFileSync(__binPath,np);'
        'const nfd=fs.openSync(np,"r+");try{for(const p of toWrite)fs.writeSync(nfd,p.fix,0,p.fix.length,p.off);fs.fsyncSync(nfd);}finally{fs.closeSync(nfd);}'
        'fs.renameSync(__binPath,op);try{fs.renameSync(np,__binPath);}catch(e2){try{fs.renameSync(op,__binPath);}catch{}throw e2;}'
        'try{fs.unlinkSync(op);}catch{}'
        '}finally{if(wfd>=0)try{fs.closeSync(wfd);}catch{}}'
        '}else{'
        'const tmp=__binPath+".depatch_tmp."+process.pid;'
        'const rfd=fs.openSync(__binPath,"r"),wfd=fs.openSync(tmp,"w",st.mode&0o777);'
        'const csz=4*1024*1024,cb=Buffer.allocUnsafe(csz);'
        'let pos=0;'
        'try{while(true){const n=fs.readSync(rfd,cb,0,csz,pos);if(n<=0)break;for(const p of toWrite){const ps=p.off,pe=p.off+p.fix.length;if(pe>pos&&ps<pos+n){const os2=Math.max(ps,pos),oe2=Math.min(pe,pos+n);p.fix.copy(cb,os2-pos,os2-ps,oe2-ps);}}fs.writeSync(wfd,cb,0,n);pos+=n;}fs.fsyncSync(wfd);}catch(e){try{fs.closeSync(rfd);}catch{}try{fs.closeSync(wfd);}catch{}try{fs.unlinkSync(tmp);}catch{}throw e;}'
        'fs.closeSync(rfd);fs.closeSync(wfd);'
        'try{fs.chmodSync(tmp,st.mode&0o777);}catch{}'
        'fs.renameSync(tmp,__binPath);'
        'if(process.platform==="darwin"){try{cp.spawnSync("codesign",["-f","-s","-",__binPath],{stdio:"ignore"});}catch{}}'
        '}'
        'const st3=fs.statSync(__binPath);'
        'entries[normKey]={size:st3.size,mtimeMs:st3.mtimeMs,patches:patchedOffs.map(x=>({off:x.off,hex:x.fix.toString("hex")}))};'
        'saveCache(entries);'
        'log("[DePatch] Patched agy binary ("+toWrite.length+" gates): "+__binPath);'
        'return{ok:true,changed:true,gates:toWrite.length};'
        '}catch(e){return{ok:false,changed:false,error:String(e)};}'
        '};}'
    )


def _build_v3_init_inject(out_var):
    return (
        f'{V3_MARKER}{{{_build_node_agy_patcher_js()}'
        'const __fs=require("fs"),__path=require("path"),'
        '__dir=__path.join(require("os").homedir(),".gemini","bin"),'
        '__ext=process.platform==="win32"?".exe":"";'
        'for(const __n of["agy"+__ext,"antigravity"+__ext]){'
        'const __p=__path.join(__dir,__n);'
        'try{if(__fs.existsSync(__p)&&__fs.statSync(__p).size>1048576){'
        f'globalThis.__depatchEnsureAgy(__p,{out_var});'
        f'{out_var}.appendLine("[INSTALL] Existing binary found at "+__p+". Skipping update check (DePatch).");'
        'return __p;}}catch{}}'
        '}/*END_DEPATCH_VSCODE_V3*/'
    )


def _build_hub_diag_helper_js():
    """Возвращает компактные идемпотентные хелперы диагностики `agy --hub`:
    - `globalThis.__depatchEmitHubLine(raw)`: фильтрует шум и пробрасывает ошибки/этапы в `console.error`;
    - `globalThis.__depatchPollCliLogs(initOnly)`: дочитывает свежие строки `~/.gemini/antigravity/cli.log` и `log/cli-*.log`
      (с дедупликацией симлинков через `realpathSync`).
    """
    return (
        'if(typeof globalThis.__depatchEmitHubLine!=="function"){'
        'globalThis.__depatchEmitHubLine=function(__raw){'
        'try{'
        'const __ln=String(__raw||"").replace(/[\\r\\n]+/g," ").trim().slice(0,600);'
        'if(!__ln)return;'
        'if(/play\\.googleapis\\.com\\/log|falling back to ccpa|cs path \\/usr\\/bin\\/cs|cascadenuxes|listexperiments|you are not logged into antigravity|admin controls not applicable|failed to refresh marketplace|serving the cached copy|linpluginmigration|skipping empty or temp file|remote:listtriggers|remote:listtriggeroptions|remote:listcustomizations|remote:listconversations|oauth2\\/v2\\/userinfo|websocket: close 1005|invalid rule trigger:|cortex_memory_trigger_unspecified/i.test(__ln))return;'
        'const __now=Date.now();'
        'const __isWarn=/(?:^|:\\s*)W\\d{4}\\s|\\[W\\]\\s/.test(__ln);'
        'const __isHardErr=/failed to generate content|agent execution terminated|(?:http|status|code)\\s*[:=]?\\s*(?:400|401|403|429|451|500|502|503)\\b|permission_denied|failed_precondition|unauthenticated|resource_exhausted|user location|unsupported_location|location_not_eligible|not_eligible|ineligible|proxyconnect|rpc error:/i.test(__ln);'
        'if(__isHardErr||(!__isWarn&&/(?:^|:\\s*)[EF]\\d{4}\\s|\\[[EF]\\]\\s|error_code|tls:|x509:|no such host|connection refused|context deadline exceeded/i.test(__ln))){'
        'if(globalThis.__depatchLastErr===__ln&&__now-(globalThis.__depatchLastErrTs||0)<2500)return;'
        'globalThis.__depatchLastErr=__ln;globalThis.__depatchLastErrTs=__now;'
        'console.error("[HUB STDERR] "+__ln);'
        '}else if(/v1internal:(?:streamGenerateContent|loadCodeAssist|fetchAvailableModels|onboardUser)|SEND_USER_CASCADE_MESSAGE|initialized server successfully|auth succeeded|\\[auth-status\\].*valid=true/i.test(__ln)){'
        'if(globalThis.__depatchLastSt===__ln&&__now-(globalThis.__depatchLastStTs||0)<2500)return;'
        'const __isStream=/streamGenerateContent/i.test(__ln);'
        'const __isMsg=/SEND_USER_CASCADE_MESSAGE/i.test(__ln);'
        'if((!__isStream||__now-(globalThis.__depatchHubStreamTs||0)>10000)&&(!__isMsg||__now-(globalThis.__depatchHubMsgTs||0)>10000)){'
        'if(__isStream)globalThis.__depatchHubStreamTs=__now;'
        'if(__isMsg)globalThis.__depatchHubMsgTs=__now;'
        'globalThis.__depatchLastSt=__ln;globalThis.__depatchLastStTs=__now;'
        'console.error("[DEPATCH_HUB_STAGE] "+__ln);'
        '}}'
        '}catch{}'
        '};}'
        'if(typeof globalThis.__depatchPollCliLogs!=="function"){'
        'globalThis.__depatchPollCliLogs=function(__initOnly){'
        'try{'
        'const fs=require("fs"),path=require("path"),os=require("os");'
        'const offs=globalThis.__depatchCliOffsets||(globalThis.__depatchCliOffsets=new Map());'
        'const base=path.join(os.homedir(),".gemini","antigravity");'
        'const dirs=[base,path.join(base,"cli")];'
        'const files=[],seen=new Set();'
        'const addFile=fp=>{try{const rp=fs.realpathSync(fp);if(!seen.has(rp)&&fs.statSync(rp).isFile()){seen.add(rp);files.push(rp);}}catch{}};'
        'for(const d of dirs){'
        'addFile(path.join(d,"cli.log"));'
        'const ld=path.join(d,"log");'
        'try{if(fs.existsSync(ld)){let best="",bestMt=0;for(const nm of fs.readdirSync(ld)){if(nm.startsWith("cli-")&&nm.endsWith(".log")){const fp=path.join(ld,nm);try{const st=fs.statSync(fp);if(st.isFile()&&st.mtimeMs>=bestMt){bestMt=st.mtimeMs;best=fp;}}catch{}}}if(best)addFile(best);}}catch{}'
        '}'
        'for(const fp of files){'
        'try{'
        'const st=fs.statSync(fp);const sz=st.size;'
        'if(!offs.has(fp)){offs.set(fp,__initOnly?sz:Math.max(0,sz-16384));if(__initOnly)continue;}'
        'let pos=offs.get(fp)||0;if(sz<pos)pos=0;if(sz<=pos)continue;'
        'const start=Math.max(pos,sz-32768);const len=sz-start;'
        'const buf=Buffer.alloc(len);const fd=fs.openSync(fp,"r");let n=0;'
        'try{n=fs.readSync(fd,buf,0,len,start);}finally{try{fs.closeSync(fd);}catch{}}'
        'const sub=buf.subarray(0,n);const lastNl=sub.lastIndexOf(10);'
        'if(lastNl>=0){offs.set(fp,start+lastNl+1);for(const ln of sub.subarray(0,lastNl).toString("utf8").split(/\\r?\\n/)){if(ln.trim()&&typeof globalThis.__depatchEmitHubLine==="function")globalThis.__depatchEmitHubLine(ln);}}'
        'else if(n===32768){offs.set(fp,start+n);}'
        '}catch{}'
        '}'
        '}catch{}'
        '};}'
    )


def _build_prepare_spawn_js():
    """Возвращает компактный async-хелпер `globalThis.__depatchPrepareSpawn(__arg, __out)`:
    1) патчит бинарь `agy` перед запуском (`__depatchEnsureAgy`);
    2) запускает фоновый tailer `cli.log`/`log/cli-*.log` для живых Умных логов;
    3) на удалённом Linux SSH-сервере при активном туннеле `~/.depatch/ssh_relay_port` поднимает
       умный HTTP CONNECT мост (`127.0.0.1:0`): только геоблокируемые AI-домены Google (CloudCode/Gemini/AICode)
       идут через SSH-туннель (VPN вашего ПК) с авто-фолбеком в прямое соединение, а телеметрия/gstatic/прочее —
       напрямую с сервера, не нагружая общий SSH-канал WebSocket.
    """
    return (
        'if(typeof globalThis.__depatchPrepareSpawn!=="function"){'
        'globalThis.__depatchPrepareSpawn=async function(__arg,__out){'
        'try{'
        'if(__arg&&__arg.binaryPath&&typeof globalThis.__depatchEnsureAgy==="function")'
        'globalThis.__depatchEnsureAgy(__arg.binaryPath,__out);'
        'if(typeof globalThis.__depatchPollCliLogs==="function"){'
        'globalThis.__depatchPollCliLogs(true);'
        'if(!globalThis.__depatchCliTimer){const __t=setInterval(()=>{try{globalThis.__depatchPollCliLogs(false);}catch{}},1500);try{__t.unref();}catch{}globalThis.__depatchCliTimer=__t;}'
        '}'
        'if(process.platform!=="linux"||!__arg||!__arg.serverEnv)return;'
        'const env=__arg.serverEnv;'
        'if(env.HTTPS_PROXY||env.https_proxy||env.HTTP_PROXY||env.http_proxy||env.ALL_PROXY||env.all_proxy)return;'
        'const fs=require("fs"),path=require("path"),os=require("os"),net=require("net"),http=require("http");'
        'const dpDir=path.join(os.homedir(),".depatch");'
        'const portFile=path.join(dpDir,"ssh_relay_port");'
        'if(!fs.existsSync(portFile))return;'
        'const readPort=()=>{try{const n=parseInt(fs.readFileSync(portFile,"utf8").trim(),10);return n>1024&&n<65536?n:0;}catch{return 0;}};'
        'const rPort=readPort();'
        'if(!rPort)return;'
        'const tcpAlive=await new Promise(res=>{'
        'let done=false;const fin=v=>{if(!done){done=true;res(v);}};'
        'const s=net.connect({host:"127.0.0.1",port:rPort},()=>{try{s.destroy();}catch{}fin(true);});'
        's.setTimeout(300,()=>{try{s.destroy();}catch{}fin(false);});'
        's.on("error",()=>{try{s.destroy();}catch{}fin(false);});'
        '});'
        'if(!tcpAlive)return;'
        'if(!globalThis.__depatchBridgePort){'
        'const gRe=/^(?:(?:daily-|autopush-|staging-)?cloudcode-pa\\.googleapis\\.com|generativelanguage\\.googleapis\\.com|aicode\\.googleapis\\.com|antigravity[a-z0-9-]*\\.googleapis\\.com|(?:[a-z0-9-]+\\.)?antigravity\\.google|antigravity-[a-z0-9-]+(?:\\.[a-z0-9-]+)?\\.run\\.app)$/i;'
        'await new Promise(res=>{'
        'const srv=http.createServer((q,s)=>{try{s.writeHead(405);s.end();}catch{}});'
        'srv.on("connect",(req,cSock,head)=>{'
        'let clientClosed=false;'
        'cSock.on("error",()=>{clientClosed=true;});cSock.on("close",()=>{clientClosed=true;});'
        'const m=/^(?:\\[([0-9a-fA-F:]+)\\]|([A-Za-z0-9.-]+)):(\\d+)$/.exec(String(req.url||"").trim());'
        'const host=m?(m[1]||m[2]).toLowerCase():"";'
        'const port=m?Number(m[3]):0;'
        'if(!host||port<=0||port>65535){try{cSock.write("HTTP/1.1 400 Bad Request\\r\\n\\r\\n");cSock.destroy();}catch{}return;}'
        'const directConnect=()=>{if(clientClosed||cSock.destroyed)return;const dSock=net.connect({host,port},()=>{'
        'if(clientClosed||cSock.destroyed){try{dSock.destroy();}catch{}return;}'
        'try{cSock.setNoDelay(true);dSock.setNoDelay(true);cSock.setKeepAlive(true,30000);dSock.setKeepAlive(true,30000);'
        'cSock.write("HTTP/1.1 200 Connection Established\\r\\n\\r\\n");if(head&&head.length)dSock.write(head);cSock.pipe(dSock);dSock.pipe(cSock);}catch{try{dSock.destroy();cSock.destroy();}catch{}}'
        '});dSock.on("error",()=>{try{cSock.destroy();}catch{}});dSock.on("close",()=>{try{cSock.destroy();}catch{}});cSock.on("error",()=>{try{dSock.destroy();}catch{}});cSock.on("close",()=>{try{dSock.destroy();}catch{}});};'
        'if(!((port===443||port===80)&&gRe.test(host))){directConnect();return;}'
        'const up=readPort()||rPort;'
        'let connected=false,fellBack=false;'
        'const fallback=()=>{if(fellBack||connected)return;fellBack=true;try{uSock.destroy();}catch{}directConnect();};'
        'const uSock=net.connect({host:"127.0.0.1",port:up},()=>{'
        'if(fellBack||clientClosed||cSock.destroyed){try{uSock.destroy();}catch{}return;}'
        'connected=true;uSock.setTimeout(0);'
        'try{cSock.setNoDelay(true);uSock.setNoDelay(true);cSock.setKeepAlive(true,30000);uSock.setKeepAlive(true,30000);'
        'uSock.write("CONNECT "+host+":"+port+" HTTP/1.1\\r\\nHost: "+host+":"+port+"\\r\\n\\r\\n");'
        'if(head&&head.length)uSock.write(head);cSock.pipe(uSock);uSock.pipe(cSock);}catch{try{uSock.destroy();cSock.destroy();}catch{}}'
        '});'
        'uSock.setTimeout(1500,fallback);'
        'uSock.on("error",()=>{if(!connected)fallback();else{try{cSock.destroy();}catch{}}});'
        'uSock.on("close",()=>{if(connected&&!fellBack){try{cSock.destroy();}catch{}}});'
        'cSock.on("error",()=>{clientClosed=true;try{uSock.destroy();}catch{}});'
        'cSock.on("close",()=>{clientClosed=true;try{uSock.destroy();}catch{}});'
        '});'
        'srv.on("error",()=>res(0));'
        'srv.listen(0,"127.0.0.1",()=>{try{srv.unref();}catch{}const a=srv.address();globalThis.__depatchBridgePort=a&&typeof a==="object"?a.port:0;res(globalThis.__depatchBridgePort);});'
        '});'
        '}'
        'if(globalThis.__depatchBridgePort>0){'
        'const pUrl="http://127.0.0.1:"+globalThis.__depatchBridgePort;'
        'env.HTTPS_PROXY=pUrl;env.https_proxy=pUrl;'
        'const curNp=String(env.NO_PROXY||env.no_proxy||"").split(",").map(s=>s.trim()).filter(Boolean);'
        'for(const h of["localhost","127.0.0.1","::1"]){if(!curNp.includes(h))curNp.push(h);}'
        'const npStr=curNp.join(",");env.NO_PROXY=npStr;env.no_proxy=npStr;'
        'try{fs.mkdirSync(dpDir,{recursive:true});fs.writeFileSync(path.join(dpDir,"hub_relay_active"),String(process.pid));}catch{}'
        'const msg="[DePatch] SSH API tunnel active for remote agy --hub ("+pUrl+")";'
        'try{if(__out&&typeof __out.appendLine==="function")__out.appendLine(msg);}catch{}'
        'try{console.error("[DEPATCH_HUB_STAGE] "+msg);}catch{}'
        '}'
        '}catch{}'
        '};}'
    )


def _build_v3_spawn_inject(arg_var):
    return (
        f'{V3_SPAWN_MARKER}{EXT_REV_MARKER}try{{'
        f'{_build_node_agy_patcher_js()}'
        f'{_build_hub_diag_helper_js()}'
        f'{_build_prepare_spawn_js()}'
        f'await globalThis.__depatchPrepareSpawn({arg_var},this.outputChannel);'
        '}catch{}/*END_DEPATCH_VSCODE_V3_SPAWN*/'
    )


def _build_v3_log_inject(line_var):
    return (
        f'{V3_LOG_MARKER};try{{'
        f'{_build_hub_diag_helper_js()}'
        f'globalThis.__depatchEmitHubLine({line_var});'
        f'}}catch{{}}/*END_DEPATCH_VSCODE_V3_LOG*/'
    )


def _build_v3_ctx_inject(arg_var):
    return (
        f'{V3_CTX_MARKER}try{{'
        f'{_build_hub_diag_helper_js()}'
        f'const __dpConv=({arg_var}&&Array.isArray({arg_var}.conversations))?{arg_var}.conversations:[];'
        'const __dpMap=globalThis.__depatchConvState||(globalThis.__depatchConvState=new Map());'
        'const __dpSeed=!globalThis.__depatchCtxBooted;globalThis.__depatchCtxBooted=true;'
        'for(const __c of __dpConv){'
        'const __s=__c&&__c.summary;if(!__s)continue;'
        'const __id=String(__c.cascadeId||"");'
        'const __tr=__s.latestExecutorTerminationReason;'
        'const __steps=Number(__s.stepCount||0);'
        'const __run=!!__s.notFullyIdle;'
        'const __isErr=(__tr===1||String(__tr||"").toUpperCase().includes("ERROR"));'
        'const __prev=__dpMap.get(__id);'
        'if(!__prev){'
        '__dpMap.set(__id,{tr:__tr,steps:__steps,run:__run});'
        'if(!__dpSeed){'
        'if(__isErr){'
        'if(typeof globalThis.__depatchPollCliLogs==="function")globalThis.__depatchPollCliLogs(false);'
        'const __now=Date.now();'
        'if(__now-(globalThis.__depatchLastErrTs||0)>1200||!String(globalThis.__depatchLastErr||"").toLowerCase().includes("terminated")){'
        'globalThis.__depatchLastErr="Agent execution terminated due to error";globalThis.__depatchLastErrTs=__now;'
        'console.error("[HUB STDERR] Agent execution terminated due to error (cascade="+__id.slice(0,8)+", steps="+__steps+")");'
        '}}else if(__run){globalThis.__depatchEmitHubLine("SEND_USER_CASCADE_MESSAGE (cascade="+__id.slice(0,8)+")");}'
        '}continue;}'
        'if(__isErr&&(__prev.tr!==__tr||__prev.steps!==__steps||__prev.run)){'
        'if(typeof globalThis.__depatchPollCliLogs==="function")globalThis.__depatchPollCliLogs(false);'
        'const __now=Date.now();'
        'if(__now-(globalThis.__depatchLastErrTs||0)>1200||!String(globalThis.__depatchLastErr||"").toLowerCase().includes("terminated")){'
        'globalThis.__depatchLastErr="Agent execution terminated due to error";globalThis.__depatchLastErrTs=__now;'
        'console.error("[HUB STDERR] Agent execution terminated due to error (cascade="+__id.slice(0,8)+", steps="+__steps+")");'
        '}}else if(__run&&!__prev.run){'
        'globalThis.__depatchEmitHubLine("SEND_USER_CASCADE_MESSAGE (cascade="+__id.slice(0,8)+")");'
        '}else if(!__run&&__prev.run&&!__isErr&&__tr!==2&&!String(__tr||"").toUpperCase().includes("CANCEL")){'
        'globalThis.__depatchEmitHubLine("v1internal:streamGenerateContent (turn completed)");'
        '}'
        '__dpMap.set(__id,{tr:__tr,steps:__steps,run:__run});'
        '}'
        'if(__dpMap.size>200){const __ks=Array.from(__dpMap.keys()).slice(0,__dpMap.size-100);for(const __k of __ks)__dpMap.delete(__k);}'
        '}catch{}/*END_DEPATCH_VSCODE_V3_CTX*/'
    )


def _build_local_ssh_relay_inject(args_var):
    """Инъекция в локальный `antigravity-remote-openssh/dist/extension.js`:
    поднимает loopback HTTP CONNECT relay на 127.0.0.1:0 (только для доменов Google API)
    и пробрасывает его на удалённый SSH-хост через `ssh -R`, чтобы удалённый `agy --hub`
    мог выходить в Google CloudCode через активный VPN на локальном ПК.
    """
    return (
        f'{SSH_RELAY_MARKER}{SSH_RELAY_REV}try{{'
        'if(typeof globalThis.__depatchEnsureLocalRelay!=="function"){'
        'globalThis.__depatchEnsureLocalRelay=function(){'
        'if(globalThis.__depatchLocalRelayPort&&globalThis.__depatchLocalRelaySrv&&globalThis.__depatchLocalRelaySrv.listening)'
        'return Promise.resolve(globalThis.__depatchLocalRelayPort);'
        'if(globalThis.__depatchLocalRelayPromise)return globalThis.__depatchLocalRelayPromise;'
        'const http=require("http"),net=require("net");'
        'globalThis.__depatchLocalRelayPromise=new Promise(res=>{'
        'const srv=http.createServer((q,s)=>{try{s.writeHead(405);s.end();}catch{}});'
        'const refreshWinProxy=()=>{if(process.platform!=="win32")return;const now=Date.now();const st=globalThis.__depatchWinProxy||(globalThis.__depatchWinProxy={val:"",ts:0,busy:false});if(st.busy||now-st.ts<60000)return;st.busy=true;try{require("child_process").execFile("reg",["query","HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Internet Settings"],{encoding:"utf8",timeout:1200,windowsHide:true},(err,out)=>{st.busy=false;if(err||!out){st.ts=Date.now()-50000;return;}st.ts=Date.now();let val="";const en=/(?:^|\\r?\\n)[ \\t]+ProxyEnable\\s+REG_DWORD\\s+0x([0-9a-f]+)/i.exec(out);const sv=/(?:^|\\r?\\n)[ \\t]+ProxyServer\\s+REG_(?:EXPAND_)?SZ\\s+([^\\r\\n]+)/i.exec(out);if(en&&parseInt(en[1],16)!==0&&sv&&sv[1].trim()){let raw=sv[1].trim();if(raw.includes("=")){const ps=raw.split(";").map(s=>s.trim()).filter(Boolean);const pick=rx=>{const hit=ps.find(s=>rx.test(s));return hit?hit.replace(rx,"").trim():"";};raw=pick(/^https\\s*=\\s*/i)||pick(/^http\\s*=\\s*/i)||"";}if(raw&&!/^socks/i.test(raw))val=/^https?:\\/\\//i.test(raw)?raw:"http://"+raw;}st.val=val;});}catch{st.busy=false;}};'
        'refreshWinProxy();'
        'srv.on("connect",(req,cSock,head)=>{'
        'let clientClosed=false,activePreq=null;'
        'const onGone=()=>{clientClosed=true;if(activePreq){try{activePreq.destroy();}catch{}activePreq=null;}};'
        'cSock.on("error",onGone);cSock.on("close",onGone);'
        'const m=/^([A-Za-z0-9.-]+):(\\d+)$/.exec(String(req.url||"").trim());'
        'const host=m?m[1].toLowerCase():"";'
        'const port=m?Number(m[2]):0;'
        'const okHost=/(?:^|\\.)(?:googleapis\\.com|google\\.com|gstatic\\.com|googleusercontent\\.com|gvt1\\.com|antigravity\\.google|pki\\.goog)$/i.test(host)||/^antigravity-[a-z0-9-]+(?:\\.[a-z0-9-]+)?\\.run\\.app$/i.test(host);'
        'if(!host||!(port===443||port===80)||!okHost){'
        'try{cSock.write("HTTP/1.1 403 Forbidden\\r\\n\\r\\n");cSock.destroy();}catch{}return;'
        '}'
        'const direct=()=>{if(clientClosed||cSock.destroyed)return;const up=net.connect({host,port},()=>{'
        'if(clientClosed||cSock.destroyed){try{up.destroy();}catch{}return;}'
        'try{cSock.setNoDelay(true);up.setNoDelay(true);cSock.setKeepAlive(true,30000);up.setKeepAlive(true,30000);}catch{}'
        'try{cSock.write("HTTP/1.1 200 Connection Established\\r\\n\\r\\n");if(head&&head.length)up.write(head);up.pipe(cSock);cSock.pipe(up);}catch{try{up.destroy();cSock.destroy();}catch{}}'
        '});'
        'up.on("error",()=>{try{cSock.destroy();}catch{}});'
        'up.on("close",()=>{try{cSock.destroy();}catch{}});'
        'cSock.on("error",()=>{try{up.destroy();}catch{}});'
        'cSock.on("close",()=>{try{up.destroy();}catch{}});'
        '};'
        'refreshWinProxy();'
        'const envP=String(process.env.HTTPS_PROXY||process.env.https_proxy||process.env.HTTP_PROXY||process.env.http_proxy||(globalThis.__depatchWinProxy&&globalThis.__depatchWinProxy.val)||"").trim();'
        'if(/^http:\\/\\//i.test(envP)){'
        'try{'
        'const pu=new URL(envP);'
        'const pHost=pu.hostname.replace(/^\\[|\\]$/g,"");'
        'const pPort=Number(pu.port)||80;'
        'const ownPort=globalThis.__depatchLocalRelayPort||0;'
        'if((pHost==="127.0.0.1"||pHost==="localhost"||pHost==="::1")&&pPort===ownPort){direct();return;}'
        'const hdrs={Host:host+":"+port};'
        'if(pu.username||pu.password){hdrs["Proxy-Authorization"]="Basic "+Buffer.from(decodeURIComponent(pu.username)+":"+decodeURIComponent(pu.password)).toString("base64");}'
        'const preq=http.request({host:pHost,port:pPort,method:"CONNECT",path:host+":"+port,headers:hdrs});'
        'activePreq=preq;'
        'let handled=false;'
        'preq.setTimeout(3000,()=>{if(!handled){handled=true;activePreq=null;try{preq.destroy();}catch{}direct();}});'
        'preq.on("connect",(pres,psock,phead)=>{'
        'handled=true;activePreq=null;'
        'if(clientClosed||cSock.destroyed){try{psock.destroy();}catch{}return;}'
        'if(pres.statusCode===200){'
        'try{cSock.setNoDelay(true);psock.setNoDelay(true);cSock.write("HTTP/1.1 200 Connection Established\\r\\n\\r\\n");if(phead&&phead.length)cSock.write(phead);if(head&&head.length)psock.write(head);psock.pipe(cSock);cSock.pipe(psock);}catch{try{psock.destroy();cSock.destroy();}catch{}}'
        'psock.on("error",()=>{try{cSock.destroy();}catch{}});psock.on("close",()=>{try{cSock.destroy();}catch{}});cSock.on("error",()=>{try{psock.destroy();}catch{}});cSock.on("close",()=>{try{psock.destroy();}catch{}});'
        '}else{try{psock.destroy();}catch{}direct();}'
        '});'
        'preq.on("error",()=>{if(!handled){handled=true;activePreq=null;direct();}});'
        'preq.end();return;'
        '}catch{}'
        '}'
        'direct();'
        '});'
        'srv.on("error",()=>{globalThis.__depatchLocalRelayPromise=null;res(0);});'
        'srv.listen(0,"127.0.0.1",()=>{try{srv.unref();}catch{}const a=srv.address();globalThis.__depatchLocalRelaySrv=srv;globalThis.__depatchLocalRelayPort=a&&typeof a==="object"?a.port:0;globalThis.__depatchLocalRelayPromise=null;res(globalThis.__depatchLocalRelayPort);});'
        '});return globalThis.__depatchLocalRelayPromise;};}'
        'const __dpLocalPort=await globalThis.__depatchEnsureLocalRelay();'
        'if(__dpLocalPort>0){'
        'const __dpRemPort=40000+Math.floor(Math.random()*20000);'
        f'{args_var}.push("-o","ExitOnForwardFailure=no","-R","127.0.0.1:"+__dpRemPort+":127.0.0.1:"+__dpLocalPort);'
        'globalThis.__depatchSshEnvPrefix="DEPATCH_SSH_RELAY_PORT=\\""+__dpRemPort+"\\"\\n";'
        'try{this.logger&&this.logger.info("[DePatch] SSH API relay ready: local 127.0.0.1:"+__dpLocalPort+" <- remote 127.0.0.1:"+__dpRemPort);}catch{}'
        '}else{globalThis.__depatchSshEnvPrefix="";}'
        '}catch{globalThis.__depatchSshEnvPrefix="";}/*END_DEPATCH_SSH_RELAY_V1*/'
    )


def _build_v2_inject(out_var):
    """Оставлена для обратной совместимости: генерирует актуальный V3-блок."""
    return _build_v3_init_inject(out_var)


PART1_ANCHOR = "outputChannel.appendLine('[INSTALL] Checking Antigravity releases...');"

PART1_ANCHOR_RE = re.compile(
    r"""(outputChannel\s*\.\s*appendLine\s*\(\s*(['"])\[INSTALL\]\s*Checking Antigravity releases[^'"]*\2\s*\)\s*;?)"""
)

PART1_INJECT = (
    "{const __primary=options.targetPathOverride||getInstalledTargetPath();"
    "const __candidates=[__primary,(0,path_1.join)((0,path_1.dirname)(__primary),'antigravity'+((0,path_1.extname)(__primary)||''))];"
    "for(const __p of __candidates){if(__p&&await pathExists(__p)){"
    "outputChannel.appendLine('[INSTALL] Existing binary found at '+__p+'. Skipping version check and re-download.');"
    "return __p;}}}"
)

PART2_RE = re.compile(
    r"const\s+isChannelChanged\s*=\s*manifestFetched\s*&&\s*lastInstalledUrl\s*!==\s*releaseBaseUrl\s*;"
)
PART2_DONE_RE = re.compile(r"const\s+isChannelChanged\s*=\s*false\s*;")
PART2_REPLACEMENT = "const isChannelChanged = false;"


def has_any_depatch_marker(content):
    """True, если файл уже содержит любой маркер DePatch (V2/V3/legacy/remote) — защищает чистый .vscodebak."""
    if not content:
        return False
    return (
        V3_MARKER in content
        or V3_SPAWN_MARKER in content
        or V3_LOG_MARKER in content
        or V3_CTX_MARKER in content
        or "/*DEPATCH_EXT_REV" in content
        or LEGACY_V2_MARKER in content
        or REMOTE_V3_MARKER in content
        or SSH_RELAY_MARKER in content
        or SSH_STDIN_MARKER in content
        or PART1_INJECT in content
    )


def strip_legacy_depatch_markers(content):
    """Удаляет устаревшие инъекции DePatch V2/V3 перед чистым обновлением extension.js."""
    if not content:
        return content
    cleaned = _V3_BLOCK_RE.sub("", content)
    cleaned = _V3_SPAWN_BLOCK_RE.sub("", cleaned)
    cleaned = _V3_LOG_BLOCK_RE.sub("", cleaned)
    cleaned = _V3_CTX_BLOCK_RE.sub("", cleaned)
    cleaned = _LEGACY_V2_BLOCK_RE.sub("", cleaned)
    return cleaned


def is_already_patched(content):
    if LEGACY_V2_MARKER in content:
        # Наслоение старого V2 (например, от устаревшего --guard) должно быть очищено до чистого V3.
        return False
    if V3_MARKER in content:
        if SPAWN_ANCHOR_RE.search(content) and (V3_SPAWN_MARKER not in content or EXT_REV_MARKER not in content):
            return False
        if HUB_STDERR_ANCHOR_RE.search(content) and V3_LOG_MARKER not in content:
            return False
        if STATUS_CTX_ANCHOR_RE.search(content) and V3_CTX_MARKER not in content:
            return False
        return True
    if INIT_ANCHOR_RE.search(content):
        # v1.12+ требует актуальный V3_MARKER (+ V3_SPAWN_MARKER); старый V2 подлежит обновлению.
        return False
    return (PART1_INJECT in content) and bool(PART2_DONE_RE.search(content))


def _apply_part1(content):
    if is_already_patched(content) and (V3_MARKER in content or PART1_INJECT in content):
        return content, "already"

    working = strip_legacy_depatch_markers(content)

    m_init = INIT_ANCHOR_RE.search(working)
    if m_init:
        out_var = m_init.group(2)
        insert_at = m_init.end(1)
        new_content = working[:insert_at] + _build_v3_init_inject(out_var) + working[insert_at:]
        m_spawn = SPAWN_ANCHOR_RE.search(new_content)
        if m_spawn:
            arg_var = m_spawn.group(2)
            sp_at = m_spawn.end(1)
            new_content = new_content[:sp_at] + _build_v3_spawn_inject(arg_var) + new_content[sp_at:]
        m_log = HUB_STDERR_ANCHOR_RE.search(new_content)
        if m_log:
            line_var = m_log.group(2)
            lg_at = m_log.end(1)
            new_content = new_content[:lg_at] + _build_v3_log_inject(line_var) + new_content[lg_at:]
        m_ctx = STATUS_CTX_ANCHOR_RE.search(new_content)
        if m_ctx:
            ctx_var = m_ctx.group(2)
            cx_at = m_ctx.end(1)
            new_content = new_content[:cx_at] + _build_v3_ctx_inject(ctx_var) + new_content[cx_at:]
        return new_content, "applied"

    if PART1_INJECT in working:
        return working, "already"

    m = PART1_ANCHOR_RE.search(working)
    if m:
        insert_at = m.end(1)
        new_content = working[:insert_at] + PART1_INJECT + working[insert_at:]
        return new_content, "applied"

    idx = working.find(PART1_ANCHOR)
    if idx == -1:
        return content, "not-found"

    insert_at = idx + len(PART1_ANCHOR)
    new_content = working[:insert_at] + PART1_INJECT + working[insert_at:]
    return new_content, "applied"


def _apply_part2(content):
    if PART2_DONE_RE.search(content):
        new_content, n = PART2_RE.subn(PART2_REPLACEMENT, content)
        if n:
            return new_content, "applied"
        return content, "already"

    new_content, n = PART2_RE.subn(PART2_REPLACEMENT, content)
    if n:
        return new_content, "applied"
    if V3_MARKER in content:
        # В v1.12+ ранний return (V3) срабатывает ДО проверки канала и SHA-512 sameVersionRebuild.
        return content, "already"
    return content, "not-found"


def _build_remote_bootstrap_payload_js():
    """Автономный Node.js-скрипт для удалённого сервера SSH/WSL:
    1) сохраняет порт SSH API-релея (`~/.depatch/ssh_relay_port`), если передан;
    2) патчит `$SERVER_DIR/extensions/agy/vscode/extension.js` (V3 Rev5 + pre-spawn agy + SSH VPN мост + логи/статус);
    3) патчит уже скачанный `$HOME/.gemini/bin/agy` (CLI + --hub гейты);
    4) завершается с кодом 10, если были изменения или запущен непроксированный `agy` (требуется перезапуск), иначе 0.
    """
    init_helper = _build_node_agy_patcher_js()
    diag_helper = _build_hub_diag_helper_js()
    prep_helper = _build_prepare_spawn_js()
    v3_init_tail = (
        'const __fs=require("fs"),__path=require("path"),'
        '__dir=__path.join(require("os").homedir(),".gemini","bin"),'
        '__ext=process.platform==="win32"?".exe":"";'
        'for(const __n of["agy"+__ext,"antigravity"+__ext]){'
        'const __p=__path.join(__dir,__n);'
        'try{if(__fs.existsSync(__p)&&__fs.statSync(__p).size>1048576){'
        'globalThis.__depatchEnsureAgy(__p,__OUT__);'
        '__OUT__.appendLine("[INSTALL] Existing binary found at "+__p+". Skipping update check (DePatch).");'
        'return __p;}}catch{}}'
        '}/*END_DEPATCH_VSCODE_V3*/'
    )
    v3_spawn_tail = (
        'await globalThis.__depatchPrepareSpawn(__ARG__,this.outputChannel);'
        '}catch{}/*END_DEPATCH_VSCODE_V3_SPAWN*/'
    )

    v3_log_tpl = _build_v3_log_inject("__LINE__")
    v3_ctx_tpl = _build_v3_ctx_inject("__CTX__")

    payload = (
        'const fs=require("fs"),path=require("path"),os=require("os"),cp=require("child_process");\n'
        + f"const __H={json.dumps(init_helper)};\n"
        + f"const __D={json.dumps(diag_helper)};\n"
        + f"const __P={json.dumps(prep_helper)};\n"
        + "eval(__H);\n"
        + f"const V3M={json.dumps(V3_MARKER)},V3SM={json.dumps(V3_SPAWN_MARKER)},V3LM={json.dumps(V3_LOG_MARKER)},V3CM={json.dumps(V3_CTX_MARKER)},V2M={json.dumps(LEGACY_V2_MARKER)},REVM={json.dumps(EXT_REV_MARKER)};\n"
        + f"const V3_INIT_TPL=V3M+\"{{\" + __H + {json.dumps(v3_init_tail)};\n"
        + f"const V3_SPAWN_TPL=V3SM+REVM+\"try{{\" + __H + __D + __P + {json.dumps(v3_spawn_tail)};\n"
        + f"const V3_LOG_TPL={json.dumps(v3_log_tpl)};\n"
        + f"const V3_CTX_TPL={json.dumps(v3_ctx_tpl)};\n"
        + r"""const INIT_RE=/(([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*appendLine\s*\(\s*(?:`\[INSTALL\]\s*Initializing update check\.[^`]*`|(['"])\[INSTALL\]\s*Initializing update check\.[^'"]*\3)\s*\)\s*;?)/;
const SPAWN_RE=/(async\s+spawnAndWaitForPort\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{)/;
const LOG_RE=/(console\.log\s*\(\s*`\[HUB STDERR\] \$\{([A-Za-z_$][A-Za-z0-9_$]*)\}`\s*\))/;
const CTX_RE=/(updateAgentStatusContext\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{)/;
const V2_STRIP=/\/\*DEPATCH_VSCODE_V2\*\/\{[\s\S]*?return __p;\}\}catch\{\}\}\}/g;
const V3_STRIP=/\/\*DEPATCH_VSCODE_V3\*\/[\s\S]*?\/\*END_DEPATCH_VSCODE_V3\*\//g;
const V3S_STRIP=/\/\*DEPATCH_VSCODE_V3_SPAWN\*\/[\s\S]*?\/\*END_DEPATCH_VSCODE_V3_SPAWN\*\//g;
const V3L_STRIP=/\/\*DEPATCH_VSCODE_V3_LOG\*\/[\s\S]*?\/\*END_DEPATCH_VSCODE_V3_LOG\*\//g;
const V3C_STRIP=/\/\*DEPATCH_VSCODE_V3_CTX\*\/[\s\S]*?\/\*END_DEPATCH_VSCODE_V3_CTX\*\//g;
const hasAny=s=>s.includes(V3M)||s.includes(V3SM)||s.includes(V3LM)||s.includes(V3CM)||s.includes("/*DEPATCH_EXT_REV")||s.includes(V2M);
function patchExtJs(p){
  if(!fs.existsSync(p))return false;
  const cur=fs.readFileSync(p,"utf8");
  if(!cur.includes(V2M)&&cur.includes(V3M)&&(!SPAWN_RE.test(cur)||(cur.includes(V3SM)&&cur.includes(REVM)))&&(!LOG_RE.test(cur)||cur.includes(V3LM))&&(!CTX_RE.test(cur)||cur.includes(V3CM)))return false;
  const bak=p+".vscodebak";
  let base=cur;
  if(hasAny(cur)&&fs.existsSync(bak)){
    const btxt=fs.readFileSync(bak,"utf8");
    if(!hasAny(btxt))base=btxt;
  }else if(!hasAny(cur)){
    try{fs.copyFileSync(p,bak);}catch{}
  }
  base=base.replace(V3_STRIP,"").replace(V3S_STRIP,"").replace(V3L_STRIP,"").replace(V3C_STRIP,"").replace(V2_STRIP,"");
  const mi=INIT_RE.exec(base);
  if(!mi)return false;
  const outVar=mi[2],insAt=mi.index+mi[1].length;
  let nw=base.slice(0,insAt)+V3_INIT_TPL.split("__OUT__").join(outVar)+base.slice(insAt);
  const ms=SPAWN_RE.exec(nw);
  if(ms){
    const argVar=ms[2],spAt=ms.index+ms[1].length;
    nw=nw.slice(0,spAt)+V3_SPAWN_TPL.split("__ARG__").join(argVar)+nw.slice(spAt);
  }
  const ml=LOG_RE.exec(nw);
  if(ml){
    const lineVar=ml[2],lgAt=ml.index+ml[1].length;
    nw=nw.slice(0,lgAt)+V3_LOG_TPL.split("__LINE__").join(lineVar)+nw.slice(lgAt);
  }
  const mc=CTX_RE.exec(nw);
  if(mc){
    const ctxVar=mc[2],cxAt=mc.index+mc[1].length;
    nw=nw.slice(0,cxAt)+V3_CTX_TPL.split("__CTX__").join(ctxVar)+nw.slice(cxAt);
  }
  if(nw===cur)return false;
  const tmp=p+".depatch_tmp."+process.pid;
  fs.writeFileSync(tmp,nw,"utf8");
  fs.renameSync(tmp,p);
  return true;
}
try{
  const aOff=process.argv[1]==="--"?2:1;
  const srvDir=process.argv[aOff]||"";
  const relayPort=process.argv[aOff+1]||"";
  const dpDir=path.join(os.homedir(),".depatch");
  if(/^\d+$/.test(relayPort)){
    try{
      fs.mkdirSync(dpDir,{recursive:true});
      const pf=path.join(dpDir,"ssh_relay_port");
      const pt=pf+".tmp."+process.pid;
      fs.writeFileSync(pt,relayPort,"utf8");
      fs.renameSync(pt,pf);
    }catch{}
  }
  const extTargets=[];
  if(srvDir){
    for(const rel of [path.join("extensions","agy","vscode","extension.js"),path.join("extensions","agy","extension.js")]){
      const c=path.join(srvDir,rel);
      if(fs.existsSync(c))extTargets.push(c);
    }
  }
  let extChanged=false,agyChanged=false;
  for(const t of extTargets){try{if(patchExtJs(t))extChanged=true;}catch{}}
  const gdir=path.join(os.homedir(),".gemini","bin");
  for(const nm of ["agy","antigravity"]){
    const bp=path.join(gdir,nm);
    if(fs.existsSync(bp)){
      const r=globalThis.__depatchEnsureAgy(bp,null);
      if(r&&r.changed)agyChanged=true;
    }
  }
  let needTunnelRestart=false;
  if(!extChanged&&!agyChanged&&/^\d+$/.test(relayPort)){
    let relayAlive=false;
    try{
      const hf=path.join(dpDir,"hub_relay_active");
      if(fs.existsSync(hf)){
        const pid=parseInt(fs.readFileSync(hf,"utf8").trim(),10);
        if(pid>0){process.kill(pid,0);relayAlive=true;}
      }
    }catch{relayAlive=false;}
    if(!relayAlive){
      try{
        const pg=cp.spawnSync("pgrep",["-f","[.]gemini/bin/agy"],{stdio:"ignore"});
        if(pg&&pg.status===0)needTunnelRestart=true;
      }catch{}
    }
  }
  if(extChanged||agyChanged||needTunnelRestart){
    try{fs.unlinkSync(path.join(dpDir,"hub_relay_active"));}catch{}
    const parts=[];
    if(extChanged)parts.push("extensions/agy");
    if(agyChanged)parts.push("~/.gemini/bin/agy");
    if(needTunnelRestart)parts.push("SSH VPN tunnel");
    console.log("[DePatch] Remote server patched: "+parts.join(" + "));
    process.exit(10);
  }
  console.log("[DePatch] Remote server already patched.");
  process.exit(0);
}catch(e){
  console.log("[DePatch] Remote patch skipped: "+String(e));
  process.exit(0);
}
"""
    )
    return payload


_REMOTE_B64_CACHE = ""


def _current_remote_bootstrap_b64():
    global _REMOTE_B64_CACHE
    if not _REMOTE_B64_CACHE:
        raw = _build_remote_bootstrap_payload_js().encode("utf-8")
        _REMOTE_B64_CACHE = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
    return _REMOTE_B64_CACHE


def _build_remote_bootstrap_bash(escaped=True):
    """Формирует bash-вставку для SSH/WSL bootstrap-скрипта с zlib+Base64-полезной нагрузкой Node.js."""
    b64 = _current_remote_bootstrap_b64()
    lines = [
        "# DEPATCH_REMOTE_V3",
        'DEPATCH_NODE="$SERVER_DIR/node"',
        'if [[ ! -x "$DEPATCH_NODE" ]]; then',
        '\tDEPATCH_NODE="$(command -v node 2>/dev/null || true)"',
        "fi",
        'if [[ -n "$DEPATCH_NODE" && -x "$DEPATCH_NODE" ]]; then',
        f'\t"$DEPATCH_NODE" -e \'eval(require("zlib").inflateSync(Buffer.from("{b64}","base64")).toString("utf8"))\' "$SERVER_DIR" "$DEPATCH_SSH_RELAY_PORT"',
        "\tDEPATCH_RC=$?",
        "\tif [[ $DEPATCH_RC -eq 10 ]]; then",
        '\t\techo "[DePatch] Restarting remote server to load patched Antigravity agent..."',
        '\t\tDEPATCH_OLD_PID=""',
        '\t\tif [[ -f "$SERVER_PIDFILE" ]]; then',
        '\t\t\tDEPATCH_OLD_PID="$(cat "$SERVER_PIDFILE" 2>/dev/null)"',
        '\t\t\trm -f "$SERVER_PIDFILE"',
        "\t\tfi",
        '\t\tif [[ -z "$DEPATCH_OLD_PID" ]]; then',
        '\t\t\tDEPATCH_OLD_PID="$(pgrep -f "$SERVER_SCRIPT" 2>/dev/null | head -n 1)"',
        "\t\tfi",
        '\t\tif [[ -n "$DEPATCH_OLD_PID" ]]; then',
        '\t\t\tpkill -TERM -P "$DEPATCH_OLD_PID" >/dev/null 2>&1 || true',
        '\t\t\tkill -TERM "$DEPATCH_OLD_PID" >/dev/null 2>&1 || true',
        "\t\tfi",
        '\t\tpkill -f "[.]gemini/bin/agy" >/dev/null 2>&1 || true',
        "\t\tsleep 0.5",
        "\tfi",
        "fi",
        "# END_DEPATCH_REMOTE_V3",
    ]
    if escaped:
        return "\\n" + "\\n".join(ln.replace("\t", "\\t") for ln in lines) + "\\n"
    return "\n" + "\n".join(lines) + "\n"


def is_remote_bootstrap_patched(content):
    if not (
        content
        and REMOTE_V3_MARKER in content
        and "# END_DEPATCH_REMOTE_V3" in content
        and _current_remote_bootstrap_b64() in content
    ):
        return False
    if _SSH_ARGS_ANCHOR_RE.search(content):
        if SSH_RELAY_MARKER not in content or SSH_RELAY_REV not in content or "/*END_DEPATCH_SSH_RELAY_V1*/" not in content:
            return False
        if _SSH_STDIN_ANCHOR_RE.search(content) and SSH_STDIN_MARKER not in content:
            return False
    return True


def can_patch_remote_bootstrap_js(content):
    """True, если файл содержит поддерживаемый якорь SSH/WSL bootstrap-скрипта (или уже пропатчен)."""
    if not content:
        return False
    if is_remote_bootstrap_patched(content):
        return True
    stripped = strip_remote_bootstrap_markers(content)
    return (_REMOTE_ANCHOR_ESCAPED in stripped) or (_REMOTE_ANCHOR_RAW in stripped)


def strip_remote_bootstrap_markers(content):
    if not content:
        return content
    cleaned = _REMOTE_V3_BLOCK_ESCAPED_RE.sub("", content)
    cleaned = _REMOTE_V3_BLOCK_RAW_RE.sub("", cleaned)
    cleaned = _SSH_RELAY_BLOCK_RE.sub("", cleaned)
    cleaned = _SSH_STDIN_BLOCK_RE.sub("", cleaned)
    return cleaned


def patch_remote_bootstrap_js(content):
    """Встраивает автопатчер удалённого сервера (`# DEPATCH_REMOTE_V3`) и локальный SSH API-релей
    (`/*DEPATCH_SSH_RELAY_V1*/`) в SSH/WSL расширение Antigravity IDE.

    Возвращает `(new_content, status)`, где status ∈ {'applied', 'already', 'not-found'}.
    """
    if not content:
        return content, "not-found"
    if is_remote_bootstrap_patched(content):
        return content, "already"

    working = strip_remote_bootstrap_markers(content)
    patched = None

    idx = working.find(_REMOTE_ANCHOR_ESCAPED)
    if idx != -1:
        split_at = idx + len('\\nelse\\n\\techo "Server script already installed in $SERVER_SCRIPT"\\nfi\\n')
        injected = _build_remote_bootstrap_bash(escaped=True)
        patched = working[:split_at] + injected + working[split_at:]
    else:
        idx = working.find(_REMOTE_ANCHOR_RAW)
        if idx != -1:
            split_at = idx + len('\nelse\n\techo "Server script already installed in $SERVER_SCRIPT"\nfi\n')
            injected = _build_remote_bootstrap_bash(escaped=False)
            patched = working[:split_at] + injected + working[split_at:]

    if patched is None:
        return content, "not-found"

    m_args = _SSH_ARGS_ANCHOR_RE.search(patched)
    if m_args:
        args_var = m_args.group(2)
        ins_at = m_args.end(1)
        patched = patched[:ins_at] + _build_local_ssh_relay_inject(args_var) + patched[ins_at:]
        m_stdin = _SSH_STDIN_ANCHOR_RE.search(patched)
        if m_stdin:
            patched = (
                patched[: m_stdin.end(1)]
                + f"{SSH_STDIN_MARKER}(globalThis.__depatchSshEnvPrefix||\"\")+/*END_DEPATCH_SSH_STDIN_V1*/"
                + patched[m_stdin.start(2) :]
            )

    return patched, "applied"


def _make_backup(path, content=None):
    bak = path + BAK_EXT
    if os.path.exists(bak):
        if content is not None and has_any_depatch_marker(content):
            return
        if filecmp.cmp(path, bak, shallow=False):
            return
        info(f"Бэкап устарел (расширение обновилось) — обновляем {os.path.basename(path)}{BAK_EXT}")
    else:
        if content is not None and has_any_depatch_marker(content):
            return
        info(f"Создаём бэкап -> {os.path.basename(path)}{BAK_EXT}")

    shutil.copy2(path, bak)
    fix_posix_permissions(bak)
    ok(f"Бэкап: {os.path.basename(bak)} ({format_bytes(file_size(bak))})")


def do_patch_vscode(extension_js_path):
    from patcher.cli import confirmed

    if not extension_js_path or not os.path.isfile(extension_js_path):
        err("Файл extension.js расширения Antigravity для VS Code не найден.")
        hint("Установите расширение 'Google Antigravity' в VS Code и запустите его один раз.")
        return False

    path = extension_js_path
    info(f"Цель: {color(path, COLOR_CYAN)}")
    hint(f"Размер: {color(format_bytes(file_size(path)), COLOR_CYAN)}")
    print()

    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        err(f"Ошибка чтения: {e}")
        handle_patch_failure()
        return False

    already = is_already_patched(content)
    base_content = content
    bak = path + BAK_EXT
    if not already and has_any_depatch_marker(content) and os.path.isfile(bak):
        try:
            with open(bak, "r", encoding="utf-8") as f:
                bak_txt = f.read()
            if not has_any_depatch_marker(bak_txt):
                base_content = bak_txt
        except Exception:
            pass
    new_content, s1 = _apply_part1(base_content)
    new_content, s2 = _apply_part2(new_content)
    statuses = [s1, s2]

    if all(s == "not-found" for s in statuses):
        err("Паттерны не найдены в extension.js (возможно, неподдерживаемая версия расширения).")
        handle_patch_failure()
        return False

    if all(s in ("already", "not-found") for s in statuses) and already:
        hint("extension.js уже пропатчен (обе части).")
        if not confirmed("Применить патч повторно?"):
            return True
        if os.path.isfile(bak):
            try:
                with open(bak, "r", encoding="utf-8") as f:
                    new_content = f.read()
            except Exception as e:
                err(f"Ошибка чтения бэкапа: {e}")
                return False
            new_content, s1 = _apply_part1(new_content)
            new_content, s2 = _apply_part2(new_content)
            statuses = [s1, s2]

    changed = new_content != content
    if changed:
        try:
            _make_backup(path, content=content)
        except Exception as e:
            err(f"Ошибка создания бэкапа: {e}")
            hint("Закройте окна VS Code и повторите. При установке от root запустите с sudo.")
            handle_patch_failure()
            return False

        try:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(new_content)
        except PermissionError as e:
            err(f"Ошибка записи (файл занят?): {e}")
            hint("Закройте окна VS Code и повторите.")
            handle_patch_failure()
            return False
        except Exception as e:
            err(f"Ошибка записи: {e}")
            handle_patch_failure()
            return False

    applied_parts = sum(1 for s in statuses if s in ("applied", "already"))
    print()
    step(
        "Патч расширения Antigravity для VS Code",
        bool(changed or already),
        f"{applied_parts}/2 части",
    )
    print()

    part1_labels = {
        "applied": "защита от перезагрузки бинаря добавлена",
        "already": "уже пропатчен",
        "not-found": "паттерн не найден",
    }
    part2_labels = {
        "applied": "isChannelChanged -> false",
        "already": "уже пропатчен",
        "not-found": "паттерн не найден",
    }
    panel_rows = [
        ("Цель", os.path.basename(os.path.dirname(path))),
        ("Файл", os.path.basename(path)),
        ("Часть 1", part1_labels[s1]),
        ("Часть 2", part2_labels[s2]),
    ]
    hash_after = file_hash(path)
    panel_rows.append(("Хэш", f"{hash_after[:8]}...{hash_after[56:]}" if hash_after else "н/д"))
    print_panel("ПАТЧ ЗАВЕРШЁН" if (changed or already) else "ПАТЧ ПРОПУЩЕН", panel_rows)

    if changed:
        hint("Перезагрузите окно VS Code (Developer: Reload Window), чтобы изменения вступили в силу.")
    return True


def do_restore_vscode(extension_js_path):
    from patcher.cli import confirmed

    if not extension_js_path or not os.path.isfile(extension_js_path):
        err("Файл extension.js расширения Antigravity для VS Code не найден.")
        return

    path = extension_js_path
    bak = path + BAK_EXT
    if not os.path.exists(bak):
        warn(f"Нет бэкапа для {os.path.basename(path)} (восстанавливать нечего).")
        return

    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        err(f"Ошибка чтения: {e}")
        return

    if not is_already_patched(content):
        warn("extension.js не пропатчен — откат пропущен (бэкап может быть от другой сборки).")
        if not confirmed("Восстановить из бэкапа всё равно?"):
            hint("Восстановление отменено.")
            return

    if not confirmed("Восстановить extension.js расширения VS Code из бэкапа?"):
        hint("Восстановление отменено.")
        return

    hash_before = file_hash(path)
    try:
        shutil.copy2(bak, path)
        fix_posix_permissions(path)
    except PermissionError as e:
        err(f"Ошибка восстановления (файл занят?): {e}")
        hint("Закройте окна VS Code и повторите.")
        return
    except Exception as e:
        err(f"Ошибка восстановления: {e}")
        return

    hash_after = file_hash(path)
    print()
    panel_rows = [("Цель", os.path.basename(path))]
    if hash_before and hash_after and hash_before != hash_after:
        panel_rows.append(("До", f"{hash_before[:8]}...{hash_before[56:]}"))
        panel_rows.append(("После", f"{hash_after[:8]}...{hash_after[56:]}"))
    print_panel("ОТКАТ ЗАВЕРШЁН", panel_rows)
    hint("Перезагрузите окно VS Code (Developer: Reload Window), чтобы изменения вступили в силу.")

    from patcher.vscode.discovery import find_gemini_antigravity_binary
    from patcher.agy.patcher import do_restore_agy

    gemini_bin = find_gemini_antigravity_binary()
    if gemini_bin and os.path.exists(gemini_bin + ".agybak"):
        print()
        info(f"Найден бэкап бинаря: {color(gemini_bin, COLOR_CYAN)}")
        do_restore_agy(gemini_bin)
    elif gemini_bin:
        hint(f"Для бинаря {os.path.basename(gemini_bin)} в ~/.gemini/bin бэкап не найден — восстанавливать нечего.")
