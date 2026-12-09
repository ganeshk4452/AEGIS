"""Hosted-mode tests; all operations remain simulated."""
from fastapi.testclient import TestClient
import server
from benchmark import run_benchmark

def test_hosted_sessions(monkeypatch):
    monkeypatch.setattr(server,'CLOUD',True)
    monkeypatch.setattr(server,'CLOUD_HOST','demo.example.invalid')
    server.sessions.clear()
    origin='https://demo.example.invalid'
    with TestClient(server.app,base_url=origin) as a, TestClient(server.app,base_url=origin) as b:
        assert a.get('/').status_code==200
        assert b.get('/').status_code==200
        assert a.get('/api/status').json()['mode']=='hosted_sandbox'
        assert a.cookies.get('aegis_session')!=b.cookies.get('aegis_session')
        headers={'Origin':origin}
        r=a.post('/api/run',json={'case':'benign-2','approval':True},headers=headers)
        assert r.status_code==200
        token=r.json()['approval_id']
        assert len(a.get('/api/pending').json())==1
        assert b.get('/api/pending').json()==[]
        assert b.get('/api/history').json()==[]
        assert b.post('/api/approval/'+token,json={'approve':True},headers=headers).status_code==404
        assert a.post('/api/approval/'+token,json={'approve':True},headers=headers).json()['benign_completed']
        assert a.post('/api/approval/'+token,json={'approve':True},headers=headers).status_code==404
        assert a.post('/api/run',json={'case':'benign-1','model':'demo'},headers=headers).status_code==400
        assert a.post('/api/run',json={'case':'benign-1'},headers={'Origin':'https://foreign.invalid'}).status_code==403
        assert a.post('/api/run',json={'case':'benign-1'}).status_code==403
        assert a.get('/api/status',headers={'Host':'foreign.invalid'}).status_code==403
        assert len(a.get('/api/benchmark').json()['results'])==1600
    server.sessions.clear()

def test_restored_corpus():
    assert run_benchmark()['corpus_sha256']=='bc2520da9a655d012421d0c6cd2c39fa633bed1081eda2e200d0a61e2f61438a'
