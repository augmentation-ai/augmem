"""Offline protocol fixture for NomicChild tests (synthetic test double)
Not an embedding model.
modes: ordered | wrongid (first reply has id+7, then ordered) | swapped (first batch's two replies are emitted reversed,
then ordered) | overflow (vec components 1e39 -> f32 inf after serde_json)."""
import json, sys
mode = sys.argv[1]
pending = []
VAL = {'first': 1.0, 'second': 2.0, 'third': 3.0}
def emit(r):
    v = VAL.get(r['text'], 4.0)
    if mode == 'text-shape':
        print(json.dumps({'id': r['id'], 'vec': [float(len(r['text'])), 1.0], 'tok': 1}), flush=True)
    elif mode == 'overflow':
        print('{"id":%d,"vec":[1e39,0.0],"tok":1}' % r['id'], flush=True)
    else:
        print(json.dumps({'id': r['id'], 'vec': [v, 0.0], 'tok': 1}), flush=True)
for line in sys.stdin:
    r = json.loads(line)
    if mode == 'wrongid':
        # first reply carries a wrong id, then the child is healthy again
        print(json.dumps({'id': r['id'] + 7, 'vec': [9.0, 9.0], 'tok': 1}), flush=True)
        mode = 'ordered'
    elif mode == 'swapped' and len(pending) < 2:
        pending.append(r)
        if len(pending) == 2:
            emit(pending[1]); emit(pending[0]); mode = 'ordered'
    else:
        emit(r)
