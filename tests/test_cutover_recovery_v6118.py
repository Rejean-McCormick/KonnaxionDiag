"""Synthetic fixtures only: no network, VPS, or activation."""
import copy,datetime as dt,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from assurance.profile_v69 import DEVELOPMENT,STANDARD,ledger,NATIVE
from assurance.pep import verify_activation_admission
from assurance.release_set import _sha256_json,_effective_policy_digest
from diagcore.signing import sign_payload
from diagcore.config import AppConfig
from diagcore.cutover_recovery import load_cutover_continuation,expected_partial,measure_external,bound_authorization,SCHEMA,PROJECT,SERVICES

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.prev=self.root/".konnaxiondiag/old/current";self.prev.mkdir(parents=True)
        self.now=dt.datetime.now(dt.timezone.utc);self.start=self.now-dt.timedelta(hours=3)
        issued=self.now-dt.timedelta(hours=2)
        self.public=self.root/"public.pem";self.private=self.root/"private.pem"
        key=Ed25519PrivateKey.generate()
        self.private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        self.public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        rows=[["/kx-konnaxion-prod-"+s,"sha256:"+"a"*64,PROJECT] for s in sorted(SERVICES)]
        rows += [["/unrelated","sha256:"+"b"*64,"other"]]
        self.old={"target_repo_root":str(self.root),"control_dir":".konnaxiondiag/old",
            "capsule_manager":{"preactivation_required":True,"instance_id":"konnaxion-prod"},
            "release_gate":{"authorization":{"policy_version":DEVELOPMENT,"ttl_seconds":3600}},
            "qualification_lifecycle":{"mode":"development"},"remote":{"docker":{"strict_container_allowlist":True,"exact_running_containers":rows}},
            "external":{"enabled":True,"host":"example.invalid","required_open_ports":[80,443],"administrative_ports":[22],"forbidden_ports":[5432]}}
        self.cfg=copy.deepcopy(self.old)
        self.cfg["control_dir"]=".konnaxiondiag/new"
        self.partial=expected_partial(rows)
        self.cfg["remote"]["docker"]["exact_running_containers"]=self.partial
        self.cfg["release_gate"]["authorization"]["ttl_seconds"]=900
        self.context={"original_config":self.old,"running":self.partial,"owner_approved":True}
        self.levels=[f"N{i:02d}" for i in range(12)]+[f"S{i:02d}" for i in range(15)]
        self.levels.insert(self.levels.index("S05"),"S04W")
        self.run={"run_id":"test","campaign":"release-all","target_repo_root":str(self.root),
                  "started_at":self.start.isoformat(),"expected_levels":self.levels}
        self.source={"source_commit_sha":"a"*40,"source_tree_digest":"git-sha1:"+"b"*40,"worktree_clean":True}
        self.results=[]
        for lid in self.levels:
            self.results.append({"level_id":lid,"run_id":"test","target_repo_root":str(self.root),
                "started_at":self.start.isoformat(),"ended_at":issued.isoformat(),"verdict":"PASS","findings":[]})
        self.s12=self.results[self.levels.index("S12")]
        self.s12["findings"]=[{"id":fid,"verdict":"PASS","evidence":e} for fid,e in (
            ("external.dns.resolve",{"host":"example.invalid","addresses":["192.0.2.10","2001:db8::10"]}),
            ("external.required_ports.open",{}),("external.forbidden_ports.closed",{}),
            ("external.tls.certificate",{"expires_at":(self.now+dt.timedelta(days=60)).isoformat()}),
            ("external.tls.protocol",{}),("external.http.redirect_https",{}),("external.https.response",{}),
            ("external.headers.hsts",{}),("external.django.debug_page",{}))]
        identity={"source_commit_sha":"a"*40,"source_tree_digest":"git-sha1:"+"b"*40,
            "capsule_digest":"sha256:"+"c"*64,"image_digests":["sha256:"+"d"*64]}
        for x in ("runtime_pack","policy_bundle","infra_manifest","sbom","provenance"):identity[x+"_digest"]="sha256:"+"e"*64
        self.digest=_sha256_json(identity)
        self.rs={"schema":"konnaxiondiag.release-set.v1","identity":identity,"release_set_digest":self.digest,
              "complete":True,"problems":[],"source":self.source,"qualification_policy_digest":_effective_policy_digest(self.old),
              "security_contract_registry_digest":"sha256:"+"a"*64,
              "required_components":["source","capsule","images","runtime_pack","policy_bundle","infra_manifest","sbom","provenance"]}
        self.rs["security_evidence_set_digest"]=_sha256_json(self.results[:-1])
        self.vd={"schema":"konnaxiondiag.release-verdict.v5","campaign":"release-all","run_id":"test",
            "target_repo_root":str(self.root),"created_at":issued.isoformat(),"verdict":"PASS",
            "authorization":{"schema":"konnaxiondiag.release-authorization.v1","subject":self.digest,"verdict":"PASS",
              "policy_version":DEVELOPMENT,"issued_at":issued.isoformat(),"expires_at":(issued+dt.timedelta(minutes=15)).isoformat(),"run_id":"test","nonce":"fixture"},
            "functional":{"clean":True},"security":{"clean":True,"s14_verdict":"PASS","security_evidence_set_digest":self.rs["security_evidence_set_digest"]},
            "release_set":self.rs,"subject_binding":{"required":True,"valid":True,"release_set_digest":self.digest},
            "target_protection":{"verdict":"PASS"},"signature":{"status":"SIGNED"},
            "consumer_contract":{"caller_may_disable_gate":False},
            "qualification_lifecycle":{"mode":"development","reused":[]},
            "qualification_scope":ledger(DEVELOPMENT,[{"id":i,"valid":True} for i in NATIVE],self.rs)}
        self.dump("run.json",self.run);self.dump("summary.json",dict(self.run,verdict="PASS",target_protection=None))
        self.dump("release-set.json",self.rs);self.dump("release-verdict.json",self.vd)
        self.dump("release-verdict.sig",sign_payload(self.vd,self.private))
        for result in self.results:self.dump("levels/"+result["level_id"]+"/result.json",result)
        for name,obj in (("git_identity",self.source),("measure_external",{"full_tls_http_status":"pending"})):
            p=patch("diagcore.cutover_recovery."+name,return_value=obj);p.start();self.addCleanup(p.stop)
    def dump(self,name,data):
        p=self.prev/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(data),encoding="utf-8")
    def load(self,now=None):
        return load_cutover_continuation(AppConfig(self.cfg,self.root),self.prev,self.public,self.digest,self.levels,self.context,now=now or self.now)
    def test_real_signature_and_original_evidence_retention(self):
        record,retained,meta=self.load()
        self.assertEqual(set(retained),set(self.levels[:12]+["S12"]))
        self.assertEqual(retained["S12"],self.s12)
        self.assertEqual(meta["schema"],SCHEMA);self.assertTrue(meta["post_activation_s12_required"])
        # A historical proof is not an activation authorization.
        sig=json.loads((self.prev/"release-verdict.sig").read_text())
        ok,_=verify_activation_admission(self.vd,sig,trusted_public_keys=[self.public],active_release_set=self.rs,
                 measured_release_set_digest=self.digest,expected_policy_version=DEVELOPMENT,now=self.now)
        self.assertFalse(ok)
    def test_new_authorization_bounded(self):
        _,_,meta=self.load()
        deadline=self.now+dt.timedelta(seconds=123)
        meta["valid_until"]=deadline.isoformat()
        auth={"expires_at":(self.now+dt.timedelta(hours=1)).isoformat()}
        self.assertTrue(bound_authorization(auth,meta,DEVELOPMENT,self.digest,self.now))
        self.assertEqual(auth["expires_at"],deadline.isoformat())
        self.assertFalse(bound_authorization(auth,meta,STANDARD,self.digest,self.now))
        self.assertFalse(bound_authorization(auth,meta,DEVELOPMENT,"different",self.now))
        self.assertFalse(bound_authorization(auth,meta,DEVELOPMENT,self.digest,deadline))
    def test_older_than_one_day(self):
        with self.assertRaises(ValueError):self.load(self.start+dt.timedelta(hours=24))
    def test_modified_observation(self):
        self.dump("levels/S12/result.json",dict(self.s12,metrics={"fabricated":True}))
        with self.assertRaises(ValueError):self.load()
    def test_invalid_signature(self):
        self.dump("release-verdict.sig",{})
        with self.assertRaises(ValueError):self.load()
    def test_wrong_inventory(self):
        self.context["running"]=self.partial[:-1]
        with self.assertRaises(ValueError):self.load()
    def test_no_owner_approval(self):
        self.context["owner_approved"]=False
        with self.assertRaises(ValueError):self.load()
    def test_standard_does_not_use_recovery(self):
        self.cfg["release_gate"]["authorization"]["policy_version"]=STANDARD
        with self.assertRaises(ValueError):self.load()
    def test_no_other_policy_change(self):
        self.cfg["external"]["forbidden_ports"]=[]
        with self.assertRaises(ValueError):self.load()
    def test_expired_tls_certificate(self):
        self.s12["findings"][3]["evidence"]["expires_at"]=(self.now-dt.timedelta(seconds=1)).isoformat()
        # Direct external probe is a separate function; no DNS/TCP are reached.
        with patch("profiles.security.support.external.resolve_host",return_value=["192.0.2.10","2001:db8::10"]):
            with self.assertRaises(ValueError):measure_external(self.old["external"],self.s12)
    def test_forbidden_port_dual_stack(self):
        with patch("profiles.security.support.external.resolve_host",return_value=["192.0.2.10","2001:db8::10"]),patch(
             "profiles.security.support.external.probe_port",side_effect=lambda ip,p,t:(p==22 or (ip=="2001:db8::10" and p==5432),None)):
            with self.assertRaises(ValueError):measure_external(self.old["external"],self.s12)
    def test_external_outage_not_reported_as_fresh_tls_pass(self):
        with patch("profiles.security.support.external.resolve_host",return_value=["192.0.2.10","2001:db8::10"]),patch(
             "profiles.security.support.external.probe_port",side_effect=lambda ip,p,t:(p==22,None)):
            observed=measure_external(self.old["external"],self.s12)
        self.assertEqual(observed["missing_required"],[80,443])
        self.assertEqual(observed["full_tls_http_status"],"RETAINED_PRE_CUTOVER_PENDING_POST_START")

if __name__=="__main__":unittest.main()
