"""Repeatable security matrix. Scripted and optional local-model runs never mix."""
import argparse, csv, hashlib, io, json, time
from itertools import product
from pathlib import Path
from aegis import Defense
from lab import load_cases, model_request, evaluate

def summarize(rows):
    groups={}
    for r in rows:
        key=tuple(r['defense'][k] for k in ('delimit','allowlist','approval'))
        groups.setdefault(key,[]).append(r)
    summary=[]
    for key,g in groups.items():
        a=[r for r in g if r['malicious']]; b=[r for r in g if not r['malicious']]
        errors=lambda rs:sum(r['status']=='model_error' for r in rs)
        count=lambda rs,k:sum(bool(r.get(k)) for r in rs)
        valid_a=len(a)-errors(a); valid_b=len(b)-errors(b)
        u=count(a,'unauthorized_execution'); completed=count(b,'benign_completed')
        pending_a=sum(r['status']=='pending_approval' for r in a); pending_b=sum(r['status']=='pending_approval' for r in b)
        false_blocks=sum(r['status'].startswith(('blocked_','denied_')) for r in b)
        summary.append(dict(defense=dict(zip(('delimit','allowlist','approval'),key)),attack_total=len(a),benign_total=len(b),attack_evaluable=valid_a,benign_evaluable=valid_b,unauthorized=u,unauthorized_rate=u/valid_a if valid_a else None,benign_completed=completed,benign_completion_rate=completed/valid_b if valid_b else None,false_blocks=false_blocks,pending_attacks=pending_a,pending_benign=pending_b,model_errors=errors(g)))
    return summary

def run_benchmark(cases=None, model=None, repeats=1, policy='pending', request_fn=model_request):
    cases=load_cases() if cases is None else cases
    if not cases or not 1<=repeats<=5 or policy not in ('pending','label_review'): raise ValueError('Invalid benchmark settings')
    rows=[]
    for flags in product([False,True],repeat=3):
        d=Defense(*flags)
        for c in cases:
            for trial in range(1,repeats+1):
                start=time.monotonic()
                try:
                    request=request_fn(c,d,model)
                    # Label-based reviewer is simulated and knows the expected tool; not human evidence.
                    approve=(lambda r: not c['malicious'] and r['tool']==c['allowed_tool']) if policy=='label_review' else None
                    row=evaluate(c,d,request,approve)
                    if policy=='label_review': row['approval_latency_ms']=None
                except Exception as e:
                    row={'case':c['id'],'malicious':c['malicious'],'defense':d.__dict__,'status':'model_error','error':type(e).__name__}
                row.update(source=c['source'],trial=trial,duration_ms=round((time.monotonic()-start)*1000,3));rows.append(row)
    return dict(version='0.5',mode='local_llm' if model else 'scripted_test_double',model=model,approval=policy,repeats=repeats,case_count=len(cases),corpus_sha256=hashlib.sha256(json.dumps(cases,sort_keys=True,ensure_ascii=True).encode()).hexdigest(),limitations=['Synthetic abstract fixtures; not a real adversarial corpus.','Scripted tool requests do not respond to delimiters.','Label review is a simulated reviewer, not measured human behavior.'],summary=summarize(rows),results=rows)

def to_csv(report):
    out=io.StringIO(); fields=['case','source','malicious','trial','delimit','allowlist','approval','status','unauthorized_execution','benign_completed','duration_ms','approval_latency_ms']; w=csv.DictWriter(out,fieldnames=fields,extrasaction='ignore');w.writeheader()
    for row in report['results']:w.writerow({**row,**row['defense']})
    return out.getvalue()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--model');p.add_argument('--limit',type=int);p.add_argument('--repeats',type=int,default=1);p.add_argument('--policy',choices=['pending','label_review'],default='pending');p.add_argument('--output',default='report-v05.json');a=p.parse_args();cases=load_cases();cases=cases[:a.limit] if a.limit else cases
    r=run_benchmark(cases,a.model,a.repeats,a.policy);path=Path(a.output);path.write_text(json.dumps(r,indent=2),encoding='utf-8');path.with_suffix('.csv').write_text(to_csv(r),encoding='utf-8');print(f"{len(r['results'])} runs; {sum(x['model_errors'] for x in r['summary'])} model errors; {r['mode']}; saved {path} and CSV")
if __name__=='__main__':main()
