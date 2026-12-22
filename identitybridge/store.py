"""SQLite-backed application directory and audit trail. No credentials are persisted."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4

USERS = 'urn:ietf:params:scim:schemas:core:2.0:User'
GROUPS = 'urn:ietf:params:scim:schemas:core:2.0:Group'
LIST = 'urn:ietf:params:scim:api:messages:2.0:ListResponse'
PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp'
ERROR = 'urn:ietf:params:scim:api:messages:2.0:Error'


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS users (
                  id TEXT PRIMARY KEY, external_id TEXT NOT NULL UNIQUE,
                  username TEXT NOT NULL COLLATE NOCASE UNIQUE, active INTEGER NOT NULL CHECK(active IN (0,1)));
                CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE);
                CREATE TABLE IF NOT EXISTS memberships (
                  group_id TEXT REFERENCES groups(id), user_id TEXT REFERENCES users(id),
                  PRIMARY KEY(group_id,user_id));
                CREATE TABLE IF NOT EXISTS audit (
                  id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, subject TEXT NOT NULL,
                  action TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL);
                INSERT OR IGNORE INTO groups VALUES ('employees','employees'),('clients','clients'),('auditors','auditors');
            ''')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=3)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def audit(db, subject, action, decision, reason):
        db.execute('INSERT INTO audit VALUES (?,?,?,?,?,?)', (str(uuid4()),
            datetime.now(timezone.utc).isoformat(), subject, action, decision, reason))

    def record(self, subject, action, decision, reason):
        with self.connect() as db:
            self.audit(db, subject, action, decision, reason)

    @staticmethod
    def user(row):
        return {'schemas':[USERS], 'id':row['id'], 'externalId':row['external_id'],
                'userName':row['username'], 'active':bool(row['active']),
                'meta':{'resourceType':'User','location':f"/scim/v2/Users/{row['id']}"}}

    def get_user(self, user_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM users WHERE id=?',(user_id,)).fetchone()
            return self.user(row) if row else None

    def users(self):
        with self.connect() as db:
            return [self.user(r) for r in db.execute('SELECT * FROM users ORDER BY id LIMIT 1000')]

    def create_user(self, external_id, username, active, actor):
        user_id = str(uuid4())
        with self.connect() as db:
            db.execute('INSERT INTO users VALUES (?,?,?,?)',(user_id,external_id,username,int(active)))
            self.audit(db,actor,'scim.user.create','allow','created')
            row = db.execute('SELECT * FROM users WHERE id=?',(user_id,)).fetchone()
            return self.user(row)

    def set_active(self, user_id, active, actor):
        with self.connect() as db:
            found = db.execute('UPDATE users SET active=? WHERE id=?',(int(active),user_id)).rowcount
            if not found:
                return None
            self.audit(db,actor,'scim.user.update','allow','active_changed')
            return self.user(db.execute('SELECT * FROM users WHERE id=?',(user_id,)).fetchone())

    def group(self, db, group_id):
        row = db.execute('SELECT * FROM groups WHERE id=?',(group_id,)).fetchone()
        if not row:
            return None
        members = [{'value':r['user_id']} for r in db.execute(
            'SELECT user_id FROM memberships WHERE group_id=? ORDER BY user_id',(group_id,))]
        return {'schemas':[GROUPS],'id':row['id'],'displayName':row['name'],'members':members,
                'meta':{'resourceType':'Group','location':f'/scim/v2/Groups/{group_id}'}}

    def groups(self):
        with self.connect() as db:
            return [self.group(db,r['id']) for r in db.execute('SELECT id FROM groups ORDER BY id')]

    def change_group(self, group_id, action, user_ids, actor):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not self.group(db, group_id):
                return None
            for user_id in user_ids:
                if not db.execute('SELECT 1 FROM users WHERE id=?',(user_id,)).fetchone():
                    raise KeyError(user_id)
            for user_id in user_ids:
                if action == 'add':
                    db.execute('INSERT OR IGNORE INTO memberships VALUES (?,?)',(group_id,user_id))
                else:
                    db.execute('DELETE FROM memberships WHERE group_id=? AND user_id=?',(group_id,user_id))
            self.audit(db,actor,'scim.group.update','allow','membership_changed')
            return self.group(db,group_id)

    def decide_human(self, subject, required_group, action):
        # Evaluate and record the decision in one transaction; always re-check active status.
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            user = db.execute('SELECT id,active FROM users WHERE external_id=?',(subject,)).fetchone()
            if not user or not user['active']:
                allowed, reason = False, 'inactive_or_unprovisioned'
            else:
                allowed = bool(db.execute('SELECT 1 FROM memberships WHERE user_id=? AND group_id=?',
                    (user['id'],required_group)).fetchone())
                reason = 'group_grant' if allowed else 'missing_group'
            self.audit(db,subject,action,'allow' if allowed else 'deny',reason)
            return allowed

    def recent_audit(self):
        with self.connect() as db:
            return [dict(r) for r in db.execute('SELECT * FROM audit ORDER BY rowid DESC LIMIT 100')]
