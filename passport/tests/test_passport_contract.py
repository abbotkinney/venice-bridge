import json
import pathlib
import re
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
HTML=(ROOT/"index.html").read_text(encoding="utf-8")
JS=(ROOT/"passport.js").read_text(encoding="utf-8")
DATA=(ROOT/"passport-data.js").read_text(encoding="utf-8")
CSS=(ROOT/"passport.css").read_text(encoding="utf-8")
SCHEMA=json.loads((ROOT/"schemas/capability-registry.schema.json").read_text(encoding="utf-8"))
STATUSES={"Verified","Designed","Experimental","Planned","Unavailable"}

class PassportContractTests(unittest.TestCase):
 def test_assets_are_local_and_no_network_api_is_used(self):
  for asset in ['./passport.css','./passport-data.js','./passport.js']: self.assertIn(asset,HTML)
  self.assertNotRegex(HTML,r'<script[^>]+src=["\']https?://')
  self.assertNotRegex(JS,r'\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource')
 def test_status_vocabulary_is_exact(self):
  match=re.search(r'statusVocabulary:\s*\[(.*?)\]',DATA,re.S);self.assertIsNotNone(match)
  self.assertEqual(set(re.findall(r'"([^"]+)"',match.group(1))),STATUSES)
  self.assertEqual(set(SCHEMA["$defs"]["status"]["enum"]),STATUSES)
 def test_each_capability_and_transport_has_status_and_limit(self):
  caps=re.search(r'capabilities:\s*\[(.*?)\n \],\n transports:',DATA,re.S)
  trans=re.search(r'transports:\s*\[(.*?)\n \],\n specifications:',DATA,re.S)
  self.assertIsNotNone(caps);self.assertIsNotNone(trans)
  self.assertEqual(caps.group(1).count('status:'),caps.group(1).count('limitation:'))
  self.assertEqual(trans.group(1).count('status:'),trans.group(1).count('limits:'))
 def test_canoe_separates_reach_from_speed(self):
  for term in ("Reachability","Bandwidth","Latency","Autonomy","Energy cost"):self.assertIn(term,HTML)
  self.assertIn("Reach is not speed.",HTML);self.assertIn("ocean metaphor",HTML)
 def test_prototype_never_claims_live_identity_or_measurements(self):
  self.assertIn("NOT CONNECTED",HTML);self.assertIn("no live transport measurements",HTML)
  self.assertIn("Not measured",DATA);self.assertIn('"illustrative"',DATA)
 def test_safe_dom_rendering(self):
  self.assertIn("textContent",JS);self.assertNotIn("innerHTML",JS)
 def test_accessibility_and_responsive_hooks(self):
  self.assertIn('aria-live="polite"',HTML);self.assertIn('class="skip-link"',HTML)
  self.assertIn("@media(max-width:620px)",CSS);self.assertIn("prefers-reduced-motion",CSS)

if __name__=="__main__":unittest.main()
