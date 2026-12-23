import hashlib
import json
from unittest.mock import patch
from profiles.security.levels import s03_supply_chain as s03, s08_docker as s08
from assurance.profile_v69 import DEVELOPMENT
import pytest

def test_exact_image_and_project_inventory():
    a="sha256:"+"a"*64
    b="sha256:"+"b"*64
    t=f"__EXACT_IMAGES__\nfoo:v1|{a}\n<none>:<none>|{b}\n__EXACT_CONTAINERS__\n/foo|{a}|project\n__EXACT_END__"
    images=[["foo:v1",a],["<none>:<none>",b]]
    containers=[["/foo",a,"project"]]
    ps=["id|foo|foo:v1|"]
    inspect=["id|/foo|privileged=false"]
    assert s08.exact_inventory(t,images,containers,ps,inspect)==([],[])
    assert s08.exact_inventory(t.replace("foo:v1|"+a,"foo:v2|"+a),images,containers,ps,inspect)[0]
    assert s08.exact_inventory(t.replace("/foo|"+a,"/foo|"+b),images,containers,ps,inspect)[1]
    with pytest.raises(ValueError):s08.exact_inventory(t,images,containers,ps,[])
    with pytest.raises(ValueError):s08.exact_inventory(t.replace("__EXACT_END__",""),images,containers,ps,inspect)

def test_offline_gate_requires_verified_exact_subject(tmp_path):
    identity={"only_test_fixture":True}
    expected="sha256:"+hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
    cfg={"_target_root":str(tmp_path),"release_gate":{"authorization":{"policy_version":DEVELOPMENT}},
        "capsule_manager":{"preactivation_required":True},"supply_chain":{"offline_release_set_digest":expected}}
    signed={"subject":{"release_identity":identity}}
    text="__KX_SECURITY_GATE__\n"+json.dumps(signed)+"\n__KX_SECURITY_GATE_SIGNATURE__\n{}"
    # Fixtures only; real acceptance requires actual cryptographic verification.
    with patch("profiles.security.support.capsule_manager.remote_probe_script",return_value="test"), \
         patch("profiles.security.support.remote.run_script",return_value={"exit_code":0,"stdout_tail":text}), \
         patch("assurance.preactivation.verify_preactivation",return_value=(False,"bad signature")):
        assert not s03._offline_gate(cfg)[0]
    with patch("profiles.security.support.capsule_manager.remote_probe_script",return_value="test"), \
         patch("profiles.security.support.remote.run_script",return_value={"exit_code":0,"stdout_tail":text}), \
         patch("assurance.preactivation.verify_preactivation",return_value=(True,"test")):
        assert s03._offline_gate(cfg)==(True,expected)
        cfg["supply_chain"]["offline_release_set_digest"]="sha256:"+"0"*64
        assert not s03._offline_gate(cfg)[0]
        cfg["release_gate"]["authorization"]["policy_version"]="other"
        assert not s03._offline_gate(cfg)[0]
