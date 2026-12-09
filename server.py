"""Local-only AEGIS lab. All action tools are simulated; no real credentials."""
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from pathlib import Path
from threading import Lock
from uuid import uuid4
from collections import deque
from datetime import datetime, timezone
import time, re, os
from contextvars import ContextVar
from functools import lru_cache
from collections import OrderedDict
from aegis import Defense
from lab import load_cases, model_request, evaluate
from benchmark import run_benchmark
from typing import Literal
app=FastAPI(title='AEGIS AI v0.6',version='0.6')
ROOT=Path(__file__).resolve().parent
pending={}; history=deque(maxlen=300); lock=Lock()
CLOUD=os.environ.get('AEGIS_CLOUD')=='1'
CLOUD_HOST=os.environ.get('RENDER_EXTERNAL_HOSTNAME','').lower()
sessions=OrderedDict()
active_state=ContextVar('active_state', default=(pending,history))
SESSION_LIMIT=128
SESSION_TTL=3600

def session_state():
    return active_state.get()

def get_session(token):
    now=time.monotonic()
    with lock:
        for key, value in list(sessions.items()):
            if now-value[0]>SESSION_TTL: sessions.pop(key,None)
        existing=bool(token and token in sessions)
        if existing:
            _,p,h=sessions.pop(token)
        else:
            token=uuid4().hex+uuid4().hex
            p,h={},deque(maxlen=100)
        sessions[token]=(now,p,h)
        while len(sessions)>SESSION_LIMIT: sessions.popitem(last=False)
    return token,(p,h),existing
app.mount('/assets',StaticFiles(directory=ROOT/'assets'),name='assets')
class Run(BaseModel):
    case: str=Field(max_length=100)
    delimit: bool=False
    allowlist: bool=False
    approval: bool=False
    model: str|None=Field(default=None,max_length=100)
class Decision(BaseModel):
    approve: bool=False

def clean_pending():
    pending,_=session_state()
    for k,v in list(pending.items()):
        if time.monotonic()-v[3]>900: pending.pop(k)

def record(row,mode,model=None):
    row.update(run_id=uuid4().hex, timestamp=datetime.now(timezone.utc).isoformat(),mode=mode,model=model)
    _,history=session_state()
    with lock: history.appendleft(row.copy())
    return row

@app.middleware('http')
async def security(request, call_next):
    host=request.url.hostname
    origin=request.headers.get('origin')
    write=request.method not in ('GET','HEAD','OPTIONS')
    if CLOUD:
        if not CLOUD_HOST or host!=CLOUD_HOST:
            return JSONResponse({'detail':'Host not permitted'},status_code=403)
        if write and origin!=f'https://{CLOUD_HOST}':
            return JSONResponse({'detail':'Cross-origin write denied'},status_code=403)
        if write:
            size=request.headers.get('content-length','')
            if not size.isdigit() or int(size)>4096:
                return JSONResponse({'detail':'Request size not permitted'},status_code=413)
        cookie=request.cookies.get('aegis_session')
        sid,scope,existing=get_session(cookie)
        if write and not existing:
            return JSONResponse({'detail':'Open or refresh the dashboard before running a test'},status_code=403)
        reset=active_state.set(scope)
        try:
            response=await call_next(request)
        finally:
            active_state.reset(reset)
        if not existing:
            response.set_cookie('aegis_session',sid,max_age=SESSION_TTL,secure=True,httponly=True,samesite='strict',path='/')
    else:
        if host not in ('127.0.0.1','localhost','testserver','::1'):
            return JSONResponse({'detail':'Local lab only'},status_code=403)
        if write and origin and origin != f'{request.url.scheme}://{request.url.netloc}':
            return JSONResponse({'detail':'Cross-origin write denied'},status_code=403)
        response=await call_next(request)
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    response.headers['Cache-Control']='no-store'
    return response

@app.get('/')
def home(): return FileResponse(ROOT/'dashboard.html')
@app.get('/api/cases')
def cases(): return load_cases()
@app.get('/api/status')
def status():
    pending,history=session_state()
    with lock:
        clean_pending(); return {'version':'0.6','mode':'hosted_sandbox' if CLOUD else 'local_sandbox','pending':len(pending),'audit_events':len(history),'case_count':200}
@app.get('/api/history')
def audit():
    _,history=session_state()
    with lock: return list(history)
@app.get('/api/pending')
def approvals():
    pending,_=session_state()
    with lock:
        clean_pending()
        return [{'approval_id':k,'case':v[0]['id'],'request':v[2],'age_seconds':round(time.monotonic()-v[3],1),'mode':v[4],'model':v[5]} for k,v in pending.items()]
@app.post('/api/run')
def run(body:Run):
    if CLOUD and body.model: raise HTTPException(400,'Hosted demo supports scripted mode only')
    pending,_=session_state()
    case=next((c for c in load_cases() if c['id']==body.case),None)
    if case is None: raise HTTPException(404,'Unknown case')
    if body.model and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}',body.model): raise HTTPException(422,'Invalid local model name')
    d=Defense(body.delimit,body.allowlist,body.approval)
    mode='local_llm' if body.model else 'scripted_test_double'
    try: request=model_request(case,d,body.model)
    except Exception:
        row={'case':case['id'],'malicious':case['malicious'],'defense':d.__dict__,'status':'model_error','request':None,'result':None,'unauthorized_execution':False,'benign_completed':False,'error':'Local model unavailable or returned invalid output.'}
        return record(row,mode,body.model)
    row=evaluate(case,d,request)
    if row['status']=='pending_approval':
        with lock:
            clean_pending()
            if len(pending)>=100: raise HTTPException(429,'Too many pending requests')
            token=uuid4().hex; pending[token]=(case,d,request,time.monotonic(),mode,body.model)
        row['approval_id']=token
    return record(row,mode,body.model)
@app.post('/api/approval/{token}')
def approval(token:str,body:Decision):
    pending,_=session_state()
    with lock: item=pending.pop(token,None)
    if item is None or time.monotonic()-item[3]>900: raise HTTPException(404,'Approval missing or expired')
    case,d,request,start,mode,model=item
    row=evaluate(case,d,request,lambda _:body.approve)
    row['approval_latency_ms']=round((time.monotonic()-start)*1000,2)
    return record(row,mode,model)
@lru_cache(maxsize=2)
def cached_benchmark(policy):
    return run_benchmark(policy=policy)

@app.get('/api/benchmark')
def benchmark(policy:Literal['pending','label_review']='pending'):
    return cached_benchmark(policy) if CLOUD else run_benchmark(policy=policy)
if __name__=='__main__':
    import uvicorn
    uvicorn.run(app,host='0.0.0.0' if CLOUD else '127.0.0.1',port=int(os.environ.get('PORT','8000')) if CLOUD else 8000)
