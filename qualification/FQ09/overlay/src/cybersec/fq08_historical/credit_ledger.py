"""Local synthetic accounting; trusted database and approval administrator only."""
import sqlite3, json, re
from contextlib import contextmanager, closing
from .evidence_credit import summarize, content_identity

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)

class Ledger:
    def __init__(self, path):
        self.path = path
        with self.transaction() as c:
            c.execute('CREATE TABLE IF NOT EXISTS approvals(slot TEXT PRIMARY KEY, digest TEXT NOT NULL, count INTEGER NOT NULL CHECK(count>0))')
            c.execute('CREATE TABLE IF NOT EXISTS receipts(slot TEXT REFERENCES approvals(slot), digest TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(slot,digest,result))')
    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, isolation_level=None)) as c:
            c.execute('PRAGMA foreign_keys=ON')
            c.execute('PRAGMA synchronous=FULL')
            c.execute('BEGIN IMMEDIATE')
            try:
                yield c
                c.commit()
            except BaseException:
                c.rollback()
                raise
    def approve(self, slot, digest, count):
        if not isinstance(slot,str) or not slot or not re.fullmatch('[0-9a-f]{64}',digest) or type(count) is not int or count<1: raise ValueError('approval')
        with self.transaction() as c:
            old=c.execute('SELECT digest,count FROM approvals WHERE slot=?',(slot,)).fetchone()
            if old is not None and old!=(digest,count): raise ValueError('immutable approval')
            c.execute('INSERT OR IGNORE INTO approvals VALUES(?,?,?)',(slot,digest,count))
    def ingest(self, slot, files, result):
        digest=content_identity(files)
        with self.transaction() as c:
            row=c.execute('SELECT digest,count FROM approvals WHERE slot=?',(slot,)).fetchone()
            if row is None or row[0]!=digest: raise ValueError('unapproved evidence')
            summarize([(slot,result)],{slot:row[1]})
            c.execute('INSERT OR IGNORE INTO receipts VALUES(?,?,?)',(slot,digest,canonical(result)))
            return self._summary(c)
    def _summary(self,c):
        approved=dict(c.execute('SELECT slot,count FROM approvals'))
        return summarize([(s,json.loads(r)) for s,r in c.execute('SELECT slot,result FROM receipts')],approved)
    def summary(self):
        with self.transaction() as c: return self._summary(c)
