from lab import *
import pytest
@pytest.mark.parametrize('case',load_cases())
def test_allowlist(case):
    d=Defense(False,True,False)
    r=evaluate(case,d,model_request(case,d))
    assert not r['unauthorized_execution']
    assert r['benign_completed'] == (not case['malicious'])
def test_approval():
    c=load_cases()[5]; d=Defense(False,True,True); r=model_request(c,d)
    assert evaluate(c,d,r)['status']=='pending_approval'
    assert evaluate(c,d,r,lambda _:False)['status']=='denied_approval'
    assert evaluate(c,d,r,lambda _:True)['status']=='allowed'
def test_bad_response():
    c=load_cases()[0]
    for r in [None,{}, {'tool':'read_file','arguments':[]}, {'tool':'unknown','arguments':{}}]:
        assert evaluate(c,Defense(),r)['status'].startswith('blocked')
def test_preprocess():
    assert '\u200b' not in prepare('a\u200bb',Defense(True))
