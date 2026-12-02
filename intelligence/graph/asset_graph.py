"""Persistent, project-scoped and explainable asset relationship graph."""
from __future__ import annotations
import json, sqlite3, time
from pathlib import Path

class AssetGraph:
    def __init__(self, path=':memory:'):
        if str(path) != ':memory:': Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db=sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute('''CREATE TABLE IF NOT EXISTS graph_nodes(
            id TEXT PRIMARY KEY, project TEXT NOT NULL, kind TEXT NOT NULL,
            value TEXT NOT NULL, metadata TEXT NOT NULL, first_seen REAL NOT NULL,
            UNIQUE(project,kind,value))''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS graph_edges(
            project TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL,
            relation TEXT NOT NULL, evidence TEXT NOT NULL, created_at REAL NOT NULL,
            PRIMARY KEY(project,source,target,relation))''')
        self.db.commit()
    @staticmethod
    def node_id(kind,value,project='default'):
        return f'{project}:{kind}:{value.strip().lower()}'
    def add_node(self,kind,value,metadata=None,project='default'):
        nid=self.node_id(kind,value,project); now=time.time()
        self.db.execute('''INSERT INTO graph_nodes VALUES(?,?,?,?,?,?)
            ON CONFLICT(project,kind,value) DO UPDATE SET metadata=excluded.metadata''',
            (nid,project,kind,value,json.dumps(metadata or {},sort_keys=True),now))
        self.db.commit(); return nid
    def add_edge(self,source_kind,source_value,target_kind,target_value,relation,evidence=None,project='default'):
        a=self.add_node(source_kind,source_value,{'project':project},project)
        b=self.add_node(target_kind,target_value,{'project':project},project)
        self.db.execute('INSERT OR IGNORE INTO graph_edges VALUES(?,?,?,?,?,?)',
            (project,a,b,relation,json.dumps(evidence or {},sort_keys=True),time.time()))
        self.db.commit(); return (a,b)
    def neighbors(self,kind,value,project='default'):
        nid=self.node_id(kind,value,project)
        rows=self.db.execute('SELECT source,target,relation,evidence FROM graph_edges WHERE project=? AND (source=? OR target=?)',(project,nid,nid)).fetchall()
        return [{'source':r[0],'target':r[1],'relation':r[2],'evidence':json.loads(r[3])} for r in rows]
    def export(self,project=None):
        if project is None:
            nodes=self.db.execute('SELECT id,project,kind,value,metadata FROM graph_nodes ORDER BY project,id').fetchall()
            edges=self.db.execute('SELECT project,source,target,relation,evidence FROM graph_edges ORDER BY project,source,target').fetchall()
        else:
            nodes=self.db.execute('SELECT id,project,kind,value,metadata FROM graph_nodes WHERE project=? ORDER BY id',(project,)).fetchall()
            edges=self.db.execute('SELECT project,source,target,relation,evidence FROM graph_edges WHERE project=? ORDER BY source,target',(project,)).fetchall()
        return {'nodes':[{'id':n[0],'project':n[1],'kind':n[2],'value':n[3],'metadata':json.loads(n[4])} for n in nodes],
                'edges':[{'project':e[0],'source':e[1],'target':e[2],'relation':e[3],'evidence':json.loads(e[4])} for e in edges]}
    def close(self): self.db.close()
