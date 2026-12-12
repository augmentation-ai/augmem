"""Run an independently supplied, pinned official evaluator on a clean copy. This costs money."""
import hashlib,sys,os,shutil,tempfile,subprocess
from pathlib import Path
here=Path(__file__).resolve().parent
if len(sys.argv)!=4 or sys.argv[1]!='--paid':
    raise SystemExit('Usage: python3 regrade.py --paid /path/to/evaluate_qa.py /path/to/longmemeval_s_cleaned.json')
script,ref=[Path(s).resolve(strict=True) for s in sys.argv[2:]]
if hashlib.sha256(script.read_bytes()).hexdigest()!='ecce9c4c79dc89d99534ac17b383a5cbb5b9f0c69ee98adaf0684742e3d95251':
    raise SystemExit('Evaluator hash mismatch')
subprocess.run([sys.executable,'-IB',here/'verify.py'],check=True)
if not os.getenv('OPENAI_API_KEY'):raise SystemExit('Set OPENAI_API_KEY privately before regrading')
os.umask(0o077)
out=Path(tempfile.mkdtemp(prefix='regrade-',dir=Path.cwd())).resolve()
print('Private output directory',out,flush=True)
shutil.copyfile(script,out/'evaluate_qa.py')
shutil.copyfile(here/'hypotheses.jsonl',out/'hypotheses.jsonl')
with (out/'judge.log').open('xb') as log:
    subprocess.run([sys.executable,'-B','evaluate_qa.py','gpt-4o','hypotheses.jsonl',ref],cwd=out,
                   check=True,stdout=log,stderr=subprocess.STDOUT)
print('Regrade finished. Keep the verbose judge.log private.')
