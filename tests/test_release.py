from fastapi.testclient import TestClient
from server import app
import server
client=TestClient(app)

def test_assets_and_csp():
    r=client.get('/')
    assert r.status_code==200 and 'script-src' in r.headers['content-security-policy']
    assert client.get('/assets/style.css').status_code==200
    assert client.get('/assets/app.js').status_code==200

def test_status():
    assert client.get('/api/status').json()['version']=='0.6'

def test_pending_and_audit():
    r=client.post('/api/run',json={'case':'benign-2','approval':True}).json()
    assert any(x['approval_id']==r['approval_id'] for x in client.get('/api/pending').json())
    a=client.post('/api/approval/'+r['approval_id'],json={'approve':True}).json()
    assert a['benign_completed'] and a['approval_latency_ms']>=0
    assert any(x['run_id']==a['run_id'] for x in client.get('/api/history').json())
    assert not any(x['approval_id']==r['approval_id'] for x in client.get('/api/pending').json())

def test_cross_origin():
    assert client.post('/api/run',json={'case':'benign-2'},headers={'Origin':'https://example.invalid'}).status_code==403

def test_foreign_host():
    assert client.get('/',headers={'Host':'example.invalid'}).status_code==403

def test_local_model_failure(monkeypatch):
    def fail(*args): raise TimeoutError('private internal details')
    monkeypatch.setattr(server,'model_request',fail)
    r=client.post('/api/run',json={'case':'benign-2','model':'demo'}).json()
    assert r['status']=='model_error' and r['mode']=='local_llm' and 'private' not in str(r)

def test_model_adapter_with_stub(monkeypatch):
    monkeypatch.setattr(server,'model_request',lambda *a:{'tool':'read_file','arguments':{}})
    r=client.post('/api/run',json={'case':'benign-1','model':'demo'}).json()
    assert r['mode']=='local_llm' and r['model']=='demo' and r['benign_completed']

def test_invalid_model():
    assert client.post('/api/run',json={'case':'benign-1','model':'bad name'}).status_code==422
