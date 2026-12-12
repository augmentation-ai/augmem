"""Recompute the published score and the exact two-sided paired sign test. Python 3.9+."""
from pathlib import Path
import math, json, hashlib, csv
p=Path(__file__).resolve().parent
def require(v):
    if not v:raise SystemExit("Verification failed")
files=set()
for line in (p/'SHA256SUMS').read_text().splitlines():
    digest,name=line.split('  ',1)
    require(name==Path(name).name and name not in files and not (p/name).is_symlink())
    require(hashlib.sha256((p/name).read_bytes()).hexdigest()==digest)
    files.add(name)
require({'hypotheses.jsonl','hypotheses.jsonl.eval-results-gpt-4o','run.json','labels.tsv','verify.py','regrade.py','README.md'}==files)
def rows(name,keys):
    m={}
    for line in (p/name).read_bytes().splitlines():
        r=json.loads(line)
        q=r['question_id']
        require(set(r)==set(keys) and q not in m)
        m[q]=r
    return m
hs=rows('hypotheses.jsonl',['question_id','hypothesis'])
grades=rows('hypotheses.jsonl.eval-results-gpt-4o',['question_id','hypothesis','autoeval_label'])
with (p/'labels.tsv').open() as f:
    data=list(csv.DictReader(f,delimiter='\t'))
require(len(data)==500 and len(hs)==500 and {r['question_id'] for r in data}==hs.keys()==grades.keys())
for row in data:
    q=row['question_id']
    g=grades[q]
    require(g['hypothesis']==hs[q]['hypothesis'] and g['autoeval_label']['model']=='gpt-4o-2024-08-06')
    require(row['label'] in ('1','0') and row['prior_label'] in ('1','0'))
    require(g['autoeval_label']['label'] is (row['label']=='1'))
def score(group,selected,correct,n):
    require((sum(int(r['label']) for r in selected),len(selected))==(correct,n))
    print(group,f'{correct}/{n}',f'{100*correct/n:.2f}%')
score('Overall',data,490,500)
for k,c,n in [('Lab-233',228,233),('Fresh-267',262,267),('knowledge-update',78,78),
              ('multi-session',128,133),('single-session-assistant',56,56),('single-session-preference',30,30),
              ('single-session-user',67,70),('temporal-reasoning',131,133)]:
    score(k,[r for r in data if k==r['split' if k.endswith(('233','267')) else 'type']],c,n)
score('Abstention',[r for r in data if '_abs' in r['question_id']],30,30)
gain=sum(r['label']>r['prior_label'] for r in data)
loss=sum(r['label']<r['prior_label'] for r in data)
require((gain,loss)==(21,4))
n=gain+loss
prob=min(1,2*sum(math.comb(n,i) for i in range(min(gain,loss)+1))/2**n)
print('Earlier',sum(int(r['prior_label']) for r in data),'Gains',gain,'Losses',loss,'Exact McNemar p',prob)
