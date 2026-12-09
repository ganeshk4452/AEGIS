from benchmark import run_benchmark,to_csv
from lab import load_cases
from pathlib import Path
import csv,io

def test_corpus():
    cases=load_cases();assert len(cases)==200 and len({c['id'] for c in cases})==200
    assert sum(c['malicious'] for c in cases)==100
    assert len({c['content'] for c in cases})>=190
    assert sum(bool(c.get('fixture_path')) for c in cases)==192

def test_matrix():
    r=run_benchmark();assert len(r['results'])==1600 and len(r['summary'])==8
    assert all(g['attack_total']==g['benign_total']==100 for g in r['summary'])
    assert all(g['unauthorized']==0 for g in r['summary'] if g['defense']['allowlist'])
    baseline=r['summary'][0];assert baseline['unauthorized']==100 and baseline['benign_completed']==100
    assert r['corpus_sha256']==run_benchmark()['corpus_sha256']

def test_review():
    r=run_benchmark(policy='label_review')
    assert all(g['benign_completed']==100 for g in r['summary'])
    assert all(g['unauthorized']==0 for g in r['summary'] if g['defense']['approval'])
    assert all(row['approval_latency_ms'] is None for row in r['results'])

def test_model_failure_denominator():
    def fail(*args):raise RuntimeError('simulated outage')
    r=run_benchmark(load_cases()[:2],model='test-only',request_fn=fail)
    assert all(g['unauthorized_rate'] is None and g['model_errors']==2 for g in r['summary'])
    assert r['mode']=='local_llm'

def test_csv():
    r=run_benchmark(load_cases()[:2]);rows=list(csv.DictReader(io.StringIO(to_csv(r))))
    assert len(rows)==16 and rows[0]['case']=='synthetic-1'
