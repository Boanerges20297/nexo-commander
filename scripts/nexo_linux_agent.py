#!/usr/bin/env python3
"""NEXO Linux VPS agent: authenticated polling with bounded filesystem/process tasks."""
import hashlib,json,os,pathlib,subprocess,time,urllib.parse,urllib.request
def agent_config_path():
    credentials_dir=os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials_dir:
        return pathlib.Path(credentials_dir) / "agent.json"
    if os.environ.get("NEXO_REQUIRE_CREDENTIALS")=="1":
        raise RuntimeError("Protected systemd credentials missing")
    return pathlib.Path("/etc/nexo/linux-agent.json")


CFG=agent_config_path()
API='http://172.16.4.21:8001'
ROOT=pathlib.Path('/opt/nexo-commander').resolve()
DENIED={'.env','.git','__pycache__','secrets','private','credentials'}
def request(route,state,data=None):
    payload=None if data is None else json.dumps(data).encode()
    url=API+route
    req=urllib.request.Request(url,data=payload,headers={'Authorization':'Bearer '+state['secret'],'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=8) as response:return json.load(response)
def scoped(raw):
    raw=raw or ''
    if not isinstance(raw,str) or len(raw)>240:raise ValueError('Invalid path')
    p=pathlib.PurePosixPath(raw.replace('\\','/'))
    if p.is_absolute() or any(x in ('..',) or x.startswith('.') or x.lower() in DENIED for x in p.parts):raise ValueError('Path not allowed')
    # Explicit workspace prefix keeps production code read-only.
    if p.parts and p.parts[0]=='workspace':
        from nexo_linux_workspace import ROOT as WORKSPACE, target
        if len(p.parts)==1:return WORKSPACE.resolve(strict=True)
        return target('/'.join(p.parts[1:]))
    path=(ROOT/pathlib.Path(*p.parts)).resolve()
    if not path.is_relative_to(ROOT):raise ValueError('Outside NEXO root')
    return path
def handle(job):
    op=job.get('operation')
    # Rootless agent may FORWARD owner signature previews, never execute
    # privileged operations or read the broker's root-only public-key pin.
    if op in ('broker_prepare','broker_prove','readonly_prepare','readonly_complete'):
        if op.startswith('readonly_') and os.environ.get(
                'NEXO_READONLY_EXEC_ENABLED')!='yes':
            return {'error':'Read-only bridge is disabled'}
        from nexo_maintenance_client import bridge
        return bridge(job)
    path=scoped(job.get('path',''))
    if op=='list_dir':
        if not path.is_dir():raise ValueError('Not a directory')
        return {'entries':[{'name':p.name,'type':'directory' if p.is_dir() else 'file'} for p in sorted(path.iterdir()) if not p.name.startswith('.') and p.name.lower() not in DENIED and not p.is_symlink()][:120]}
    if op=='read_text':
        if not path.is_file() or path.stat().st_size>1_000_000:raise ValueError('File unavailable or too large')
        lines=path.read_text(encoding='utf-8').splitlines()
        start=max(1,int(job.get('start_line',1)))
        chunk='\n'.join(lines[start-1:start+100])[:14000]
        return {'content':chunk,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'start_line':start,'total_lines':len(lines)}
    if op=='search_files':
        query=str(job.get('query','')).lower();limit=min(50,max(1,int(job.get('limit',30))))
        matches=[]
        for base,dirs,files in os.walk(path,followlinks=False):
            dirs[:]=[d for d in dirs if not d.startswith('.') and d.lower() not in DENIED and not (pathlib.Path(base)/d).is_symlink()]
            for name in files:
                if query in name.lower() and not name.startswith('.') and not (pathlib.Path(base)/name).is_symlink():
                    rel=str((pathlib.Path(base)/name).relative_to(path))
                    matches.append(('workspace/' if str(job.get('path','')).startswith('workspace') else '')+rel)
                if len(matches)>=limit:return {'matches':matches}
        return {'matches':matches}
    if op=='run_process':
        from nexo_linux_diagnostics import run_diagnostic
        argv=job.get('argv',[])
        # Force the exact local diagnostic vocabulary even if a queued task
        # were malformed. The server's owner approval is NOT a root shell.
        cwd=scoped(job.get('workdir',''))
        timeout=job.get('timeout_seconds',10)
        return run_diagnostic(argv,cwd,timeout)
    if op in ('write_text','patch_text'):
        raw=job.get('path','')
        if not isinstance(raw,str) or not raw.startswith('workspace/'):
            raise ValueError('Linux writes require workspace/ path')
        relative=raw[len('workspace/'):]
        from nexo_linux_workspace import target,write_text
        if op=='write_text':
            return write_text(relative,job.get('content'),job.get('expected_sha256'))
        file=target(relative)
        if not file.is_file():raise ValueError('File unavailable')
        data=file.read_bytes()
        if len(data)>1_000_000:raise ValueError('File too large')
        actual=hashlib.sha256(data).hexdigest()
        if job.get('expected_sha256')!=actual:raise ValueError('SHA-256 conflict')
        original=data.decode('utf-8')
        find=job.get('find');replace=job.get('replace')
        if not isinstance(find,str) or not find or not isinstance(replace,str) or original.count(find)!=1:raise ValueError('Patch must match exactly once')
        return write_text(relative,original.replace(find,replace,1),actual)
    return {'error':'Operation unavailable on Linux agent'}
def main():
    state=json.loads(CFG.read_text())
    while True:
        try:
            request('/v1/heartbeat',state,{'device_id':state['device_id'],'version':'linux-0.4.1'})
            response=request('/v1/files/next?device_id='+urllib.parse.quote(state['device_id']),state)
            job=response.get('job')
            if job:
                try:result=handle(job)
                except Exception as exc:result={'error':str(exc)[:300]}
                request('/v1/files/result',state,{'device_id':state['device_id'],'job_id':job['job_id'],'result':result})
        except Exception as exc:print('NEXO agent:',type(exc).__name__,flush=True)
        time.sleep(1)
if __name__=='__main__':main()