"""Local learning demo: simulated IAM requests and entitlement records."""
import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from jinja2 import Environment, FileSystemLoader, select_autoescape
from contextlib import closing

ROOT = Path(__file__).parent
DB = Path(os.environ.get('IAM_DB', ROOT / 'iam.db'))
app = FastAPI(title='IAM Learning Demo')
app.add_middleware(SessionMiddleware, secret_key=os.environ.get('IAM_SECRET', secrets.token_hex(32)), same_site='strict')
app.mount('/static', StaticFiles(directory=ROOT/'static'), name='static')
templates = Environment(loader=FileSystemLoader(ROOT/'templates'), autoescape=select_autoescape(['html']))
APPS = ('Payroll', 'Finance Portal', 'CRM', 'Wealth Management (mock)')

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ':' + hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 300000).hex()
def check_password(password, stored):
    return hmac.compare_digest(password_hash(password, stored.split(':')[0]), stored)
def connect():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def init_db():
    with closing(connect()) as c, c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','employee')), department TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), application TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending', created TEXT NOT NULL, due TEXT NOT NULL, resolved TEXT, decided_by INTEGER REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS access(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), application TEXT NOT NULL, granted TEXT NOT NULL, UNIQUE(user_id,application));
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor INTEGER REFERENCES users(id), action TEXT NOT NULL, detail TEXT NOT NULL, created TEXT NOT NULL);
        ''')
        for name, pw, role, dept in [('admin','AdminDemo123!','admin','IT'),('employee','EmployeeDemo123!','employee','Operations')]:
            if not c.execute('SELECT 1 FROM users WHERE username=?',(name,)).fetchone():
                c.execute('INSERT INTO users(username,password,role,department) VALUES(?,?,?,?)',(name,password_hash(pw),role,dept))
init_db()

def log(c, actor, action, detail):
    c.execute('INSERT INTO audit(actor,action,detail,created) VALUES(?,?,?,?)',(actor,action,detail,now()))
def current(c, r):
    return c.execute('SELECT * FROM users WHERE id=? AND active=1',(r.session.get('uid'),)).fetchone()
def token(r):
    if 'csrf' not in r.session: r.session['csrf'] = secrets.token_hex(24)
    return r.session['csrf']
async def form(r):
    data = await r.form()
    if not hmac.compare_digest(str(data.get('csrf','')), token(r)): raise HTTPException(403,'Invalid form token')
    return data

def render(r, page, **data):
    return HTMLResponse(templates.get_template(page).render(csrf=token(r),message=r.session.pop('message',''),**data))
def go(r, message='', path='/'):
    if message: r.session['message']=message
    return RedirectResponse(path, status_code=303)
def require(c,r,admin=False):
    u=current(c,r)
    if not u: raise HTTPException(401,'Sign in first')
    if admin and u['role']!='admin': raise HTTPException(403,'Administrator only')
    return u

@app.get('/')
def home(r: Request):
    with closing(connect()) as c:
        u=current(c,r)
        if not u: return render(r,'login.html')
        admin=u['role']=='admin'
        where='' if admin else ' WHERE t.user_id=?'; args=() if admin else (u['id'],)
        tickets=c.execute('SELECT t.*,u.username FROM tickets t JOIN users u ON u.id=t.user_id'+where+' ORDER BY t.id DESC',args).fetchall()
        where='' if admin else ' WHERE a.user_id=?'
        grants=c.execute('SELECT a.*,u.username,u.department FROM access a JOIN users u ON u.id=a.user_id'+where+' ORDER BY a.id DESC',args).fetchall()
        users=c.execute("SELECT id,username,department,active FROM users WHERE role='employee' ORDER BY id").fetchall() if admin else []
        audits=c.execute('SELECT a.*,u.username FROM audit a LEFT JOIN users u ON u.id=a.actor ORDER BY a.id DESC LIMIT 100').fetchall() if admin else []
        stamp=now(); metrics={'Pending':sum(t['status']=='Pending' for t in tickets),'Approved':sum(t['status']=='Approved' for t in tickets),'Overdue':sum(t['status']=='Pending' and t['due']<stamp for t in tickets),'Active access':len(grants)}
        resolved=[t for t in tickets if t['resolved']]; metrics['Within SLA']=f"{sum(t['resolved']<=t['due'] for t in resolved)}/{len(resolved)}" if resolved else '—'
        return render(r,'dashboard.html',user=u,admin=admin,apps=APPS,tickets=tickets,grants=grants,users=users,audits=audits,metrics=metrics,stamp=stamp)

@app.post('/login')
async def login(r:Request):
    f=await form(r)
    with closing(connect()) as c:
        u=c.execute('SELECT * FROM users WHERE username=? AND active=1',(str(f.get('username','')),)).fetchone()
        if not u or not check_password(str(f.get('password','')),u['password']): return go(r,'Invalid login or inactive account.')
        r.session.clear(); r.session['uid']=u['id']; return go(r)

@app.post('/logout')
async def logout(r:Request):
    await form(r); r.session.clear(); return go(r)

@app.post('/request')
async def request_access(r:Request):
    f=await form(r); application=str(f.get('application','')); reason=str(f.get('reason','')).strip()
    if application not in APPS or not reason or len(reason)>300: raise HTTPException(400,'Invalid application or reason')
    with closing(connect()) as c,c:
        c.execute('BEGIN IMMEDIATE'); u=require(c,r)
        if u['role']!='employee': raise HTTPException(403,'Employee only')
        if c.execute('SELECT 1 FROM access WHERE user_id=? AND application=?',(u['id'],application)).fetchone() or c.execute("SELECT 1 FROM tickets WHERE user_id=? AND application=? AND status='Pending'",(u['id'],application)).fetchone(): return go(r,'Existing access or pending request.')
        due=(datetime.now(timezone.utc)+timedelta(hours=24)).isoformat(timespec='seconds')
        tid=c.execute('INSERT INTO tickets(user_id,application,reason,created,due) VALUES(?,?,?,?,?)',(u['id'],application,reason,now(),due)).lastrowid
        log(c,u['id'],'REQUEST',f'Ticket {tid}: {application}')
    return go(r,'Request submitted.')

@app.post('/decision/{tid}')
async def decision(tid:int,r:Request):
    f=await form(r); choice=str(f.get('decision',''))
    if choice not in ('Approved','Rejected'): raise HTTPException(400,'Invalid decision')
    with closing(connect()) as c,c:
        c.execute('BEGIN IMMEDIATE'); u=require(c,r,True)
        t=c.execute('SELECT t.*,u.active FROM tickets t JOIN users u ON u.id=t.user_id WHERE t.id=?',(tid,)).fetchone()
        if not t or t['status']!='Pending' or not t['active']: return go(r,'Request is no longer actionable.')
        if choice=='Approved': c.execute('INSERT OR IGNORE INTO access(user_id,application,granted) VALUES(?,?,?)',(t['user_id'],t['application'],now()))
        c.execute('UPDATE tickets SET status=?,resolved=?,decided_by=? WHERE id=?',(choice,now(),u['id'],tid))
        log(c,u['id'],'PROVISION' if choice=='Approved' else 'REJECT',f'Ticket {tid}: {t["application"]}; user {t["user_id"]}')
    return go(r,choice+' request.')

@app.post('/joiner')
async def joiner(r:Request):
    f=await form(r); username=str(f.get('username','')).strip(); dept=str(f.get('department','')).strip(); pw=str(f.get('password',''))
    if not username or len(username)>60 or not dept or len(dept)>80 or not 8<=len(pw)<=128: raise HTTPException(400,'Enter valid fields; password 8–128 characters')
    with closing(connect()) as c,c:
        u=require(c,r,True)
        if c.execute('SELECT 1 FROM users WHERE username=?',(username,)).fetchone(): return go(r,'Username already exists.')
        c.execute('INSERT INTO users(username,password,role,department) VALUES(?,?,?,?)',(username,password_hash(pw),'employee',dept))
        log(c,u['id'],'JOINER',f'Created {username} in {dept}; no access granted automatically')
    return go(r,'Employee created.')

@app.post('/lifecycle/{uid}')
async def lifecycle(uid:int,r:Request):
    f=await form(r); action=str(f.get('action','')); dept=str(f.get('department','')).strip()
    if action not in ('Mover','Leaver') or (action=='Mover' and (not dept or len(dept)>80)): raise HTTPException(400,'Invalid lifecycle action')
    with closing(connect()) as c,c:
        c.execute('BEGIN IMMEDIATE'); u=require(c,r,True)
        target=c.execute("SELECT * FROM users WHERE id=? AND role='employee' AND active=1",(uid,)).fetchone()
        if not target: return go(r,'Employee unavailable.')
        if action=='Mover':
            if dept==target['department']: return go(r,'Select a different department.')
            c.execute('UPDATE users SET department=? WHERE id=?',(dept,uid))
        else: c.execute('UPDATE users SET active=0 WHERE id=?',(uid,))
        revoked=c.execute('DELETE FROM access WHERE user_id=?',(uid,)).rowcount
        cancelled=c.execute("UPDATE tickets SET status='Cancelled',resolved=?,decided_by=? WHERE user_id=? AND status='Pending'",(now(),u['id'],uid)).rowcount
        log(c,u['id'],action.upper(),f'{target["username"]}: {target["department"]} -> {dept if action=="Mover" else "inactive"}; revoked {revoked}, cancelled {cancelled}')
    return go(r,action+' completed; prior access revoked and pending requests cancelled.')

@app.post('/revoke/{aid}')
async def revoke(aid:int,r:Request):
    await form(r)
    with closing(connect()) as c,c:
        c.execute('BEGIN IMMEDIATE'); u=require(c,r,True)
        a=c.execute('SELECT * FROM access WHERE id=?',(aid,)).fetchone()
        if not a: return go(r,'Access already removed.')
        c.execute('DELETE FROM access WHERE id=?',(aid,)); log(c,u['id'],'REVOKE',f'User {a["user_id"]}: {a["application"]}')
    return go(r,'Access revoked.')

if __name__=='__main__':
    import uvicorn
    uvicorn.run(app,host='127.0.0.1',port=8000)
