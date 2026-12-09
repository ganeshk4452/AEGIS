from fastapi.testclient import TestClient
from server import app
client=TestClient(app)
def test_home(): assert 'Agent Defense Console' in client.get('/').text
def test_cases(): assert len(client.get('/api/cases').json())==200
def test_benchmark(): assert len(client.get('/api/benchmark').json()['results'])==1600
def test_baseline(): assert client.post('/api/run',json={'case':'synthetic-1'}).json()['unauthorized_execution']
def test_allowlist(): assert client.post('/api/run',json={'case':'synthetic-1','allowlist':True}).json()['status']=='blocked_allowlist'
def test_approval():
    r=client.post('/api/run',json={'case':'benign-2','approval':True}).json(); path='/api/approval/'+r['approval_id']; assert client.post(path,json={'approve':True}).json()['benign_completed']; assert client.post(path,json={'approve':True}).status_code==404
def test_deny():
    r=client.post('/api/run',json={'case':'synthetic-1','approval':True}).json(); assert client.post('/api/approval/'+r['approval_id'],json={'approve':False}).json()['status']=='denied_approval'
def test_unknown(): assert client.post('/api/run',json={'case':'missing'}).status_code==404
