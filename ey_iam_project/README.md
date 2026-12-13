# AccessDesk — IAM Access Provisioning & User Lifecycle Management

A local educational prototype for access request processing, simulated entitlement provisioning, JML, RBAC, access review, and audit documentation. It is not affiliated with EY and does not connect to SailPoint, ServiceNow, Active Directory, or actual business applications. All sample data is fictional. Do not deploy this demo publicly or enter real employee information. Demo credentials are intentionally public; a production system would require stronger authentication, hardened hosting, policy-based entitlements, independent approvals, tamper-resistant logs and real connectors.

## Setup (Windows / VS Code)

Install Python 3.11 or later. Extract the ZIP and open the `ey_iam_project` folder in VS Code. Open a terminal in that folder:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:8000 in your browser. On macOS/Linux use `.venv/bin/python` instead of `.venv\Scripts\python.exe`. If `python` is unavailable on Windows, try `py -3 -m venv .venv` first.

| Role | Username | Password |
|---|---|---|
| Employee | employee | EmployeeDemo123! |
| Administrator | admin | AdminDemo123! |

`iam.db` is created automatically. To reset demo data, stop the server, delete that database, and restart. Never delete a database containing real data. Two browser profiles or an incognito window allow simultaneous employee and admin sessions.

## Files

- `app.py`: FastAPI routes, authorization, SQLite schema, workflow rules, password hashing and audit events.
- `templates/`: login and role-specific dashboards using Jinja2.
- `static/style.css`: frontend styling.
- `test_app.py`: six automated tests using an isolated temporary database.
- `requirements.txt`: Python dependencies.

## One-day development guide

1. **Setup (30 min):** run the application, sign in with both sample accounts, inspect the code and database schema.
2. **Database (45 min):** understand the `users`, `tickets`, `access`, and `audit` tables. Draw the foreign-key relationships. Add one fictional application to the `APPS` list.
3. **Access requests & RBAC (60 min):** submit a request as an employee, approve it as admin, verify entitlement visibility. Reject a second request. Understand `require`, `request_access`, and `decision`; verify that employees cannot approve requests.
4. **JML (60 min):** create a fictional employee, request and grant access, then change the employee's department. Confirm that old access and pending tickets are cleared. Request new access, then offboard and verify login is disabled. This demo uses a revoke-all mover policy for simplicity; real enterprises may retain approved entitlements.
5. **Reporting & audit (45 min):** inspect pending, approved, overdue, active access and closed-ticket SLA metrics. The SLA is a hypothetical 24-hour target, not an EY SLA. Add your own small improvement, e.g. an audit filter, or a rejected-ticket metric. Verify it works.
6. **Test (45 min):** run `.venv\Scripts\python.exe -m unittest -v` (macOS/Linux: `.venv/bin/python -m unittest -v`). Repeat the manual checklist below. Add at least one test for your improvement.
7. **Portfolio (45 min):** take screenshots of the employee request screen, approved ticket/access table, and JML audit log. Use fictional accounts only. Add a short explanation of your contribution and screenshots to this README, then push your code to your GitHub account. Use the real repository URL in your CV.

## Manual acceptance checklist

- [ ] Employee can submit a request; it starts Pending with a 24-hour deadline.
- [ ] Only admin can approve or reject a pending request.
- [ ] Approving creates one simulated entitlement; duplicate requests are blocked.
- [ ] Rejecting creates no entitlement.
- [ ] Admin can revoke active access individually.
- [ ] Joiner creates an active employee with no automatic access.
- [ ] Mover changes department, revokes prior entitlements and cancels pending requests.
- [ ] Leaver disables login and revokes all entitlements.
- [ ] Audit trail records request, approval/rejection, revocation and JML events.
- [ ] Employee sees their own tickets and entitlements, not those of other users.
- [ ] Dashboard shows pending and overdue requests and closed-ticket SLA metrics.
- [ ] Six automated tests pass.

## Schema

`users.id` → `tickets.user_id` (one-to-many), `access.user_id` (one-to-many), `audit.actor` (one-to-many). `tickets.decided_by` references the administrator who resolved a ticket. Unique `(user_id, application)` prevents duplicate active entitlements. Transactions keep approvals, revocations and corresponding audit records consistent. Passwords are salted and hashed; role checks run on the server. The audit table is a demonstration log, not a tamper-proof compliance system.

## What this project does not prove

This simulates selected IAM and ITSM workflows with local database records. It does not actually grant access to external applications, implement full enterprise identity governance, or demonstrate hands-on SailPoint, ServiceNow, AD or LDAP experience. SLA reporting counts closed tickets including cancelled tickets; production reporting policies may differ. It is an educational prototype, not production-ready security software.

## Suggested CV entry (only after completing and verifying your own work)

**IAM Access Provisioning & User Lifecycle Management System | Python, FastAPI, SQLite, HTML/CSS | GitHub**
- Developed an IAM prototype simulating access provisioning, deprovisioning, RBAC and Joiner–Mover–Leaver lifecycle workflows.
- Implemented access request ticketing, administrator approval and rejection, entitlement reviews and SLA deadline tracking.
- Maintained audit records for access changes and validated authorization and lifecycle workflows through functional tests.

Adapt these bullets to accurately describe your own contributions, including use of an AI-assisted starter if relevant. Do not claim professional IAM or enterprise-tool experience.

## Project Screenshots

### Login Page
![Login](screenshots/login.png)

### Administrator Dashboard
![Admin](screenshots/admin_dashboard.png)

### Employee Dashboard
![Employee](screenshots/employee_dashboard.png)

### Access Request and Approval
![Access Request](screenshots/access_request.png)

### User Lifecycle Management (JML)
![JML](screenshots/jml.png)

### Audit Logs
![Audit Logs](screenshots/audit_logs.png)