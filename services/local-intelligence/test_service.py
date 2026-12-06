import tempfile
import unittest
from pathlib import Path
from service import LocalIntelligence, ServiceError

class FakeBackend:
    model = "test-local-model"
    def health(self): return True
    def infer(self, prompt):
        assert "execute actions" in prompt
        return "local response"

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.app=LocalIntelligence(str(Path(self.tmp.name)/"test.db"),FakeBackend(),"b"*32)
        self.agent=self.app.store.create_agent("test-agent",["inference:run","knowledge:read","knowledge:write","events:write","manuals"],"recommend")
        self.identity=self.app.store.authenticate(self.agent["token"])
    def tearDown(self): self.tmp.cleanup()
    def test_unknown_and_revoked_agents_denied(self):
        with self.assertRaises(ServiceError): self.app.store.authenticate("not-a-real-token")
        self.app.store.revoke(self.agent["agent_id"])
        with self.assertRaises(ServiceError): self.app.store.authenticate(self.agent["token"])
    def test_execute_authority_rejected(self):
        with self.assertRaises(ServiceError): self.app.store.create_agent("bad",["*"],"execute")
    def test_knowledge_scope_filtering(self):
        self.app.store.add_knowledge(self.identity,{"document_id":"manual-1","access_scope":"manuals","content":"Venice Bridge offline mesh diagnostics"})
        other=self.app.store.create_agent("limited",["knowledge:read"],"observe")
        self.assertEqual([],self.app.store.search_knowledge(self.app.store.authenticate(other["token"]),"offline mesh"))
        self.assertEqual("manual-1",self.app.store.search_knowledge(self.identity,"offline mesh")[0]["document_id"])
    def test_duplicate_events_idempotent(self):
        e={"event_id":"evt-1","event_type":"bridge.node.status","payload":{"up":True}}
        self.assertTrue(self.app.store.add_event(self.identity,e)); self.assertFalse(self.app.store.add_event(self.identity,e))
    def test_local_inference_persists_result(self):
        result=self.app.submit_task(self.identity,{"prompt":"summarize local status"})
        self.assertEqual("completed",result["status"]); self.assertEqual("local response",result["response"])
    def test_inference_scope_denied(self):
        other=self.app.store.create_agent("observe-only",["knowledge:read"],"observe")
        with self.assertRaises(ServiceError): self.app.submit_task(self.app.store.authenticate(other["token"]),{"prompt":"hello"})

if __name__=="__main__": unittest.main()
