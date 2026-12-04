import json,sys,re,os
red=re.compile(r'(pass|key|secret|psk|user|token|hash|serial|cert|imei|sha|pin|community|wep)',re.I)
def flat(o,p,out):
  if isinstance(o,dict):
    for k,v in o.items(): flat(v,p+'.'+k,out)
  elif isinstance(o,list):
    for i,v in enumerate(o): flat(v,f'{p}[{i}]',out)
  else:
    leaf=p.rsplit('.',1)[-1]
    s=json.dumps(o)
    if red.search(leaf) and s not in ('""','null','true','false','0'): s='<redacted len=%d>'%len(s)
    out[p]=s
def load(fn):
  t=open(fn,encoding='utf-8',errors='replace').read()
  try: return json.loads(t)
  except Exception as e:
    # some files have multiple JSON objects or comments
    t2=re.sub(r'//[^\n]*','',t)
    return json.loads(t2)
vs=['b7D0528','b9D0806','b11D0326','b17D0430']
base=os.path.expanduser('~/r8_diff')
for f in sys.argv[1:]:
  prev=None
  for v in vs:
    try:
      o={};flat(load(f'{base}/{v}/{f}'),'',o)
    except Exception as e:
      print(f,v,'ERR',e);continue
    if prev:
      pv,po=prev
      print(f'##### {f}: {pv} -> {v}  (+{len(o.keys()-po.keys())} -{len(po.keys()-o.keys())})')
      for k in sorted(po.keys()|o.keys()):
        a=po.get(k);b=o.get(k)
        if a!=b: print(f'  {k}: {a} -> {b}'[:300])
    prev=(v,o)
