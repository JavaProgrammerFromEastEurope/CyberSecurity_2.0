import unittest,tempfile,pathlib,json,hashlib
from integrity import *
class Tests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.r=pathlib.Path(self.tmp.name); (self.r/'blobs/sha256').mkdir(parents=True)
    self.put('oci-layout',{'imageLayoutVersion':'1.0.0'})
    self.layer=self.blob(b'fixture','application/vnd.oci.image.layer.v1.tar')
    self.config=self.blob({'architecture':'arm64','os':'linux','rootfs':{'type':'layers','diff_ids':['sha256:'+hashlib.sha256(b'fixture').hexdigest()]}},CONFIG)
    self.m=self.blob({'schemaVersion':2,'mediaType':MANIFEST,'config':self.config,'layers':[self.layer]},MANIFEST)
    self.index={'schemaVersion':2,'mediaType':INDEX,'manifests':[self.m]}; self.put('index.json',self.index)
    self.s={'schema':'local-sbom-binding-v1','subjects':[self.m['digest']],'components':[{'id':'a','name':'fixture','version':'1'}]}
 def put(self,p,o): (self.r/p).write_text(json.dumps(o))
 def blob(self,o,t):
    b=o if isinstance(o,bytes) else json.dumps(o).encode(); h=hashlib.sha256(b).hexdigest(); (self.r/'blobs/sha256'/h).write_bytes(b); return {'digest':'sha256:'+h,'size':len(b),'mediaType':t}
 def runq(self): return qualify(self.r,json.dumps(self.s).encode())
 def test_valid(self): self.assertEqual(self.runq()['blobs'],3)
 def test_gate(self): self.assertEqual(self.runq()['production'],'BLOCKED/NO-GO')
 def test_tamper(self):
    (self.r/'blobs/sha256'/self.layer['digest'][7:]).write_bytes(b'changed'); self.assertRaises(ValueError,self.runq)
 def test_missing(self):
    (self.r/'blobs/sha256'/self.config['digest'][7:]).unlink(); self.assertRaises(ValueError,self.runq)
 def test_size(self):
    self.m['size']+=1; self.put('index.json',self.index); self.assertRaises(ValueError,self.runq)
 def test_subject(self): self.s['subjects']=[]; self.assertRaises(ValueError,self.runq)
 def test_duplicate_component(self): self.s['components']*=2; self.assertRaises(ValueError,self.runq)
 def test_empty_inventory(self): self.s['components']=[]; self.assertRaises(ValueError,self.runq)
 def test_duplicate_json(self): self.assertRaises(ValueError,parse,b'{"a":1,"a":2}')
 def test_media(self): self.m['mediaType']='unknown'; self.put('index.json',self.index); self.assertRaises(ValueError,self.runq)
