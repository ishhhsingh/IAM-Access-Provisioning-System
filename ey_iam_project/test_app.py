"""Run with python -m unittest -v. Uses an isolated temporary database."""
import os, tempfile, unittest, re
from pathlib import Path
from datetime import datetime, timedelta, timezone
from contextlib import closing
TEMP = tempfile.TemporaryDirectory()
os.environ['IAM_DB'] = str(Path(TEMP.name)/'test.db')
from app import app, connect, init_db
from fastapi.testclient import TestClient

def submit(client, path, **data):
    response=client.get('/')
    csrf=re.search(r'name="csrf" value="([a-f0-9]+)"', response.text).group(1)
    return client.post(path,data={'csrf':csrf,**data},follow_redirects=False)
def sign_in(client, username, password):
    return submit(client,'/login',username=username,password=password)

class IAMTests(unittest.TestCase):
    def setUp(self):
        with closing(connect()) as c,c:
            for table in ('audit','access','tickets','users'): c.execute('DELETE FROM '+table)
        init_db()
        self.employee=TestClient(app); self.admin=TestClient(app)
        sign_in(self.employee,'employee','EmployeeDemo123!'); sign_in(self.admin,'admin','AdminDemo123!')
    def rows(self,sql):
        with closing(connect()) as c: return c.execute(sql).fetchall()
    def request(self,application='Payroll'):
        self.assertEqual(submit(self.employee,'/request',application=application,reason='Demo task').status_code,303)
        return self.rows('SELECT id FROM tickets ORDER BY id DESC')[0][0]
    def approve(self,tid):
        self.assertEqual(submit(self.admin,f'/decision/{tid}',decision='Approved').status_code,303)
    def uid(self): return self.rows("SELECT id FROM users WHERE username='employee'")[0][0]
    def test_approval_requires_admin_and_prevents_duplicate(self):
        tid=self.request(); self.request()
        self.assertEqual(len(self.rows('SELECT * FROM tickets')),1)
        self.assertEqual(submit(self.employee,f'/decision/{tid}',decision='Approved').status_code,403)
        self.assertEqual(len(self.rows('SELECT * FROM access')),0)
        self.approve(tid); self.approve(tid)
        self.assertEqual(len(self.rows('SELECT * FROM access')),1)
        self.assertEqual(self.rows('SELECT status FROM tickets')[0][0],'Approved')
        self.assertIn('Within SLA',self.admin.get('/').text)
        self.assertIn('Payroll',self.employee.get('/').text)
    def test_reject_and_revoke(self):
        tid=self.request(); submit(self.admin,f'/decision/{tid}',decision='Rejected')
        self.assertEqual(len(self.rows('SELECT * FROM access')),0)
        tid=self.request(); self.approve(tid)
        aid=self.rows('SELECT id FROM access')[0][0]
        submit(self.admin,f'/revoke/{aid}')
        self.assertEqual(len(self.rows('SELECT * FROM access')),0)
        self.assertIn('REVOKE',self.admin.get('/').text)
    def test_mover_and_leaver(self):
        self.approve(self.request()); self.request('CRM')
        submit(self.admin,f'/lifecycle/{self.uid()}',action='Mover',department='Finance')
        self.assertEqual(len(self.rows('SELECT * FROM access')),0)
        self.assertEqual(self.rows("SELECT department FROM users WHERE username='employee'")[0][0],'Finance')
        self.assertEqual(self.rows("SELECT status FROM tickets WHERE application='CRM'")[0][0],'Cancelled')
        self.approve(self.request('Finance Portal'))
        submit(self.admin,f'/lifecycle/{self.uid()}',action='Leaver')
        self.assertEqual(len(self.rows('SELECT * FROM access')),0)
        self.assertIn('Sign in',self.employee.get('/').text)
        sign_in(self.employee,'employee','EmployeeDemo123!')
        self.assertIn('Invalid login',self.employee.get('/').text)
    def test_joiner_and_csrf(self):
        self.assertEqual(self.admin.post('/joiner',data={}).status_code,403)
        submit(self.admin,'/joiner',username='newhire',department='Finance',password='NewHire123!')
        row=self.rows("SELECT * FROM users WHERE username='newhire'")[0]
        self.assertNotEqual(row['password'],'NewHire123!')
        client=TestClient(app); sign_in(client,'newhire','NewHire123!')
        self.assertIn('My access requests',client.get('/').text)
        self.assertNotIn('Operations dashboard',client.get('/').text)
        self.assertNotIn('Audit trail',client.get('/').text)
    def test_overdue_and_late_resolution(self):
        tid=self.request()
        with closing(connect()) as c,c:
            c.execute('UPDATE tickets SET due=? WHERE id=?',((datetime.now(timezone.utc)-timedelta(hours=1)).isoformat(timespec='seconds'),tid))
        self.assertIn('Overdue',self.admin.get('/').text)
        self.approve(tid)
        self.assertIn('Late',self.admin.get('/').text)
    def test_user_isolation(self):
        self.request(); submit(self.admin,'/joiner',username='other',department='HR',password='OtherDemo123!')
        other=TestClient(app); sign_in(other,'other','OtherDemo123!')
        self.assertNotIn('Demo task',other.get('/').text)

if __name__=='__main__': unittest.main()
