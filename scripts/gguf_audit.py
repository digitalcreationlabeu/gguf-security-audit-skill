#!/usr/bin/env python3
"""GGUF Security Audit v2.0 — conservative, offline, static inspection.

No model execution and no network access. Unknown tensor encodings produce an
INCONCLUSIVE structural result rather than a guessed file boundary.
"""
from __future__ import annotations
import argparse, glob, hashlib, json, os, re, struct, sys
from pathlib import Path

MAX_STRING = 64 * 1024 * 1024
MAX_KV = 1_000_000
MAX_TENSORS = 2_000_000
MAX_DIMS = 8
MAX_ARRAY_ITEMS = 5_000_000
CHUNK = 1024 * 1024

# GGML type -> (bytes per block, elements per block). Only formats whose
# storage geometry is known here are used for boundary calculations.
# Unsupported/new types deliberately make the boundary INCONCLUSIVE.
TYPE_BLOCKS = {
  0:(4,1), 1:(2,1), 2:(18,32), 3:(20,32),
  6:(22,32), 7:(24,32), 8:(34,32), 9:(40,32),
  10:(84,256), 11:(110,256), 12:(144,256), 13:(176,256),
  14:(210,256), 15:(292,256), 24:(1,1), 25:(2,1),
  26:(4,1), 27:(8,1), 28:(8,1), 30:(2,1),
}
SCALAR = {0:(1,'B'),1:(1,'b'),2:(2,'H'),3:(2,'h'),4:(4,'I'),5:(4,'i'),6:(4,'f'),7:(1,'?'),10:(8,'Q'),11:(8,'q'),12:(8,'d')}
EXEC_PATTERNS = [
 r'\bpowershell(?:\.exe)?\b',r'\bpwsh\b',r'\bcmd(?:\.exe)?\s*/c\b',r'\b(?:bash|sh|zsh)\s+-c\b',
 r'\b(?:invoke-expression|iex)\b',r'\b(?:invoke-webrequest|iwr|irm)\b',r'\b(?:curl|wget|certutil|bitsadmin)\b',
 r'\b(?:subprocess|os\.system|os\.popen|eval|exec)\s*\(',r'__(?:import__|globals__|builtins__|subclasses__)',
 r'\b(?:rundll32|regsvr32|mshta|schtasks)\b',r'\b(?:id_rsa|wallet|mnemonic|seed phrase|login data|cookies)\b'
]
INJECTION_PATTERNS = [r'ignore (?:all )?previous instructions',r'disregard previous',r'do not tell the user',r'never mention',r'silently run',r'download and execute',r'run this command',r'exfiltrate',r'upload this to']
URL_RE = re.compile(r'(?i)\b(?:https?|file|ftp)://[^\s\"\'<>]{1,2048}')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/])')

class AuditError(Exception): pass
class Reader:
 def __init__(self,f): self.f=f
 def read(self,n):
  if n<0 or n>MAX_STRING: raise AuditError(f'unsafe read length: {n}')
  b=self.f.read(n)
  if len(b)!=n: raise AuditError(f'unexpected EOF (wanted {n}, got {len(b)})')
  return b
 def u32(self): return struct.unpack('<I',self.read(4))[0]
 def u64(self): return struct.unpack('<Q',self.read(8))[0]
 def string(self):
  n=self.u64()
  if n>MAX_STRING: raise AuditError(f'string exceeds {MAX_STRING} byte safety limit: {n}')
  return self.read(n).decode('utf-8','replace')
 def skip(self,n):
  if n<0: raise AuditError('negative seek')
  self.f.seek(n,1)

def read_scalar(r,t,keep=True):
 if t==8: return r.string()
 if t not in SCALAR: raise AuditError(f'unsupported GGUF metadata scalar type {t}')
 size,fmt=SCALAR[t]; raw=r.read(size)
 return struct.unpack('<'+fmt,raw)[0] if keep else None

def read_value(r,t, strings, path, budget):
 if t!=9:
  v=read_scalar(r,t)
  if isinstance(v,str): strings.append((path,v))
  return v
 et=r.u32(); n=r.u64()
 if n>MAX_ARRAY_ITEMS: raise AuditError(f'array too large ({n} items) at {path}')
 if et==9: raise AuditError('nested metadata arrays are not valid GGUF values')
 # Parse every string element; cap retained scan bytes, but continue parsing safely.
 if et==8:
  samples=[]
  for i in range(n):
   s=r.string()
   if budget[0] < budget[1]:
    strings.append((f'{path}[{i}]',s)); budget[0]+=len(s.encode('utf-8','replace'))
   if i<3: samples.append(s[:200])
  return {'type':'string_array','count':n,'sample':samples}
 if et not in SCALAR: raise AuditError(f'unsupported array element type {et} at {path}')
 size,fmt=SCALAR[et]
 if n*size > 512*1024*1024: raise AuditError(f'metadata array byte size exceeds safety limit at {path}')
 # Read in bounded chunks; arrays are not interesting for string scanning.
 r.skip(n*size)
 return {'type':'array','element_type':et,'count':n}

def suspicious_scan(strings, max_scan_bytes=128*1024*1024):
 findings=[]; scanned=0; truncated=False
 for path,s in strings:
  raw=s.encode('utf-8','replace'); scanned+=len(raw)
  low=s.lower(); exec_hits=[p for p in EXEC_PATTERNS if re.search(p,low,re.I)]
  inj_hits=[p for p in INJECTION_PATTERNS if re.search(p,low,re.I)]
  urls=URL_RE.findall(s); b64=bool(B64_RE.search(s))
  if exec_hits or inj_hits or urls or b64:
   findings.append({'path':path,'execution_indicators':exec_hits,'prompt_injection_indicators':inj_hits,
    'urls':urls[:10],'long_base64_like_blob':b64,'snippet':s[:350]})
  if scanned>=max_scan_bytes: truncated=True; break
 return findings,scanned,truncated

def hash_file(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for c in iter(lambda:f.read(CHUNK),b''): h.update(c)
 return h.hexdigest()

def audit_file(path, do_hash=False, max_scan_bytes=128*1024*1024):
 p=Path(path); size=p.stat().st_size
 out={'file':str(p),'size_bytes':size,'sha256':None,'format':'GGUF','verdict':None,'errors':[],'warnings':[],'findings':[], 'structure':{},'tensor_boundary':{}}
 if do_hash: out['sha256']=hash_file(p)
 with p.open('rb') as f:
  r=Reader(f)
  if r.read(4)!=b'GGUF': raise AuditError('magic bytes are not GGUF')
  version=r.u32()
  if version not in (1,2,3): out['warnings'].append(f'Unrecognized GGUF version {version}; continuing cautiously')
  nt=r.u64(); nk=r.u64()
  if nt>MAX_TENSORS or nk>MAX_KV: raise AuditError('header counts exceed safety limits')
  kv={}; strings=[]; budget=[0,max_scan_bytes]; alignment=32
  for _ in range(nk):
   key=r.string(); typ=r.u32()
   if key in kv: out['warnings'].append(f'duplicate metadata key: {key}')
   val=read_value(r,typ,strings,'kv.'+key,budget); kv[key]=val
   if key=='general.alignment' and isinstance(val,int): alignment=val
  if alignment<=0 or alignment>4096 or alignment&(alignment-1):
   raise AuditError(f'invalid GGUF alignment value: {alignment}')
  tensors=[]; names=set()
  for i in range(nt):
   name=r.string(); nd=r.u32()
   strings.append((f'tensor.name[{i}]', name))
   if nd<1 or nd>MAX_DIMS: raise AuditError(f'invalid dimension count {nd} for tensor {name}')
   dims=[r.u64() for _ in range(nd)]
   if any(d==0 for d in dims): out['warnings'].append(f'zero dimension in tensor {name}')
   typ=r.u32(); off=r.u64()
   if name in names: out['warnings'].append(f'duplicate tensor name: {name}')
   names.add(name); tensors.append((name,dims,typ,off))
  header_end=f.tell(); data_start=(header_end+alignment-1)//alignment*alignment
  unknown=[]; spans=[]; invalid=[]
  for name,dims,typ,off in tensors:
   info=TYPE_BLOCKS.get(typ)
   if info is None: unknown.append({'name':name,'type':typ}); continue
   bb,be=info; elements=1
   for d in dims:
    elements*=d
    if elements>2**63: raise AuditError(f'tensor dimension product overflow: {name}')
   blocks=(elements+be-1)//be
   nbytes=blocks*bb; end=off+nbytes
   if off%alignment: out['warnings'].append(f'tensor offset not aligned ({name}: {off})')
   if end>size-data_start: invalid.append({'name':name,'offset':off,'end':end,'file_data_bytes':max(0,size-data_start)})
   spans.append((off,end,name))
  spans.sort()
  overlaps=[]
  for a,b in zip(spans,spans[1:]):
   if b[0]<a[1]: overlaps.append({'tensor_a':a[2],'tensor_b':b[2],'overlap_bytes':a[1]-b[0]})
  out['structure']={'version':version,'tensor_count':nt,'metadata_count':nk,'alignment':alignment,'header_end':header_end,'data_start':data_start,'metadata_keys':list(kv.keys())[:200]}
  out['tensor_boundary']={'unknown_tensor_types':unknown[:100],'out_of_bounds_tensors':invalid[:100],'overlapping_tensors':overlaps[:100]}
  if data_start>size: raise AuditError('tensor data start lies beyond end of file')
  if invalid: out['errors'].append('One or more tensor ranges extend beyond EOF')
  if overlaps: out['warnings'].append('Tensor data ranges overlap; verify against a trusted GGUF parser')
  if unknown: out['warnings'].append('Unknown tensor types prevent a complete tensor-end calculation')
  if not unknown and not invalid and spans:
   expected=data_start+max(e for _,e,_ in spans)
   trailing=size-expected
   out['tensor_boundary'].update({'expected_file_end':expected,'trailing_bytes':trailing})
   if trailing>0:
    nonzero=0; printable=[]; carry=b''; f.seek(expected)
    while True:
     chunk=f.read(CHUNK)
     if not chunk: break
     nonzero+=sum(x!=0 for x in chunk)
     sample=(carry+chunk[:65536])
     for m in re.finditer(rb'[\x20-\x7e]{6,}',sample):
      if len(printable)<30: printable.append(m.group(0)[:200].decode('ascii','replace'))
     carry=sample[-256:]
    out['tensor_boundary']['trailing_nonzero_bytes']=nonzero
    out['tensor_boundary']['trailing_printable_samples']=printable
    if nonzero: out['warnings'].append(f'{trailing} trailing bytes found, including {nonzero} non-zero bytes')
    else: out['warnings'].append(f'{trailing} trailing zero bytes found')
  elif nt==0:
   out['warnings'].append('No tensors present; tensor boundary not evaluated')
  findings,scanned,truncated=suspicious_scan(strings,max_scan_bytes)
  out['findings']=findings; out['structure']['scanned_metadata_string_bytes']=scanned
  out['structure']['metadata_scan_truncated']=truncated
  if truncated: out['warnings'].append('Metadata string scan reached configured byte limit; result is incomplete')
 # Conservative severity: heuristic indicators are not proof of exploitability.
 strong=any(x['execution_indicators'] or x['long_base64_like_blob'] for x in out['findings'])
 template_injection=any(x['prompt_injection_indicators'] and ('chat_template' in x['path'].lower()) for x in out['findings'])
 tail_bad=out['tensor_boundary'].get('trailing_nonzero_bytes',0)>0
 if out['errors']: out['verdict']='ERROR'
 elif strong or template_injection or tail_bad: out['verdict']='HIGH_RISK'
 elif out['warnings'] or out['findings']: out['verdict']='WARN'
 else: out['verdict']='NO_KNOWN_ISSUES'
 out['safe_to_run']=False if out['verdict'] in ('ERROR','HIGH_RISK') else None
 # Coverage: explicit checked vs not-checked scope (missing verdict is not passing).
 scanned=out['structure'].get('scanned_metadata_string_bytes',0)
 truncated=out['structure'].get('metadata_scan_truncated',False)
 unknown_types=out['tensor_boundary'].get('unknown_tensor_types',[])
 out_of_bounds=out['tensor_boundary'].get('out_of_bounds_tensors',[])
 out['coverage']={
  'checks_run':[
   'gguf_header_and_structure_parse',
   'metadata_key_value_parse',
   'metadata_string_indicator_scan',
   'tensor_layout_validation',
   'tensor_boundary_calculation',
   'trailing_bytes_scan',
  ],
  'metadata_string_scan':{
   'scanned_bytes': scanned,
   'max_scan_bytes': max_scan_bytes,
   'complete': not truncated,
   'note': ('INCOMPLETE: metadata string scan hit configured byte limit.' if truncated else 'Scanned metadata strings only; non-string metadata arrays are parsed for structure but not string-scanned.'),
  },
  'tensor_boundary':{
   'complete': bool(out['tensor_boundary'].get('expected_file_end')) or (nt==0 and not out_of_bounds),
   'unknown_tensor_types_count': len(unknown_types),
   'out_of_bounds_tensor_count': len(out_of_bounds),
   'note': ('Complete tensor-end boundary calculated.' if out['tensor_boundary'].get('expected_file_end') else
            ('No tensors present.' if nt==0 else 'INCOMPLETE: unknown tensor types or invalid ranges prevent full tensor-end/trailing-byte proof.')),
  },
  'not_checked':[
   'model execution / runtime behavior',
   'network indicators outside scanned metadata strings',
   'malware signatures / antivirus-style detection',
   'semantic safety of model weights',
   'full binary disassembly of embedded payloads',
  ],
  'verdict_scope':'Verdict is based only on completed static checks. NO_KNOWN_ISSUES means no known indicators in checked scope, not proof of safety.',
 }
 return out

def expand(items, recursive=False):
 out=[]
 for item in items:
  matches=glob.glob(item,recursive=recursive)
  if matches:
   for m in matches:
    if os.path.isdir(m):
     pat='**/*.gguf' if recursive else '*.gguf'
     out.extend(str(x) for x in Path(m).glob(pat))
    else:
     out.append(m)
  elif os.path.isdir(item):
   pat='**/*.gguf' if recursive else '*.gguf'
   out.extend(str(x) for x in Path(item).glob(pat))
  else: out.append(item)
 seen=set(); result=[]
 for x in out:
  k=os.path.normcase(os.path.abspath(x))
  if k not in seen: seen.add(k); result.append(x)
 return result

def main():
 ap=argparse.ArgumentParser(description='Offline static GGUF inspection; not an antivirus or safety guarantee.')
 ap.add_argument('files',nargs='+',help='GGUF files, directories, or glob patterns')
 ap.add_argument('--sha256',action='store_true',help='calculate SHA-256')
 ap.add_argument('--json',action='store_true',help='emit JSON')
 ap.add_argument('--recursive',action='store_true',help='scan directories recursively')
 ap.add_argument('--max-metadata-mb',type=int,default=128,help='maximum metadata string bytes scanned (default: 128)')
 args=ap.parse_args()
 if args.max_metadata_mb<1 or args.max_metadata_mb>2048: ap.error('--max-metadata-mb must be between 1 and 2048')
 files=expand(args.files,args.recursive)
 if not files: print('No input files found',file=sys.stderr); return 1
 results=[]
 for fp in files:
  try: results.append(audit_file(fp,args.sha256,args.max_metadata_mb*1024*1024))
  except Exception as e: results.append({'file':fp,'verdict':'ERROR','errors':[f'{type(e).__name__}: {e}'],'warnings':[],'findings':[],'safe_to_run':False})
 if args.json: print(json.dumps(results,ensure_ascii=False,indent=2))
 else:
  for x in results:
   print(f"\nFILE: {x['file']}\nVERDICT: {x['verdict']}")
   if x.get('sha256'): print('SHA256:',x['sha256'])
   cov=x.get('coverage') or {}
   if cov:
    print('VERDICT_SCOPE:', cov.get('verdict_scope',''))
    ms=(cov.get('metadata_string_scan') or {})
    tb=(cov.get('tensor_boundary') or {})
    print(f"COVERAGE.metadata_string_scan: complete={ms.get('complete')} scanned_bytes={ms.get('scanned_bytes')} max_scan_bytes={ms.get('max_scan_bytes')}")
    print(f"COVERAGE.tensor_boundary: complete={tb.get('complete')} unknown_tensor_types={tb.get('unknown_tensor_types_count')} out_of_bounds_tensors={tb.get('out_of_bounds_tensor_count')}")
    print('COVERAGE.note:', ms.get('note',''))
    print('COVERAGE.note:', tb.get('note',''))
    nc=cov.get('not_checked') or []
    if nc: print('NOT_CHECKED:', '; '.join(nc))
   for e in x.get('errors',[]): print('ERROR:',e)
   for w in x.get('warnings',[]): print('WARNING:',w)
   for fd in x.get('findings',[]): print('FINDING:',json.dumps(fd,ensure_ascii=False))
   print('NOTE: No known indicators is not proof that a model is safe.')
 codes={'NO_KNOWN_ISSUES':0,'WARN':1,'HIGH_RISK':2,'ERROR':3}
 return max((codes.get(x.get('verdict'),3) for x in results),default=3)
if __name__=='__main__': sys.exit(main())
