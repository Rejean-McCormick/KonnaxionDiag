import unittest
from unittest.mock import patch, Mock
from assurance.host_guard_v681 import CHAIN, BACKEND, rules, verify_pair
from profiles.security.levels import s07_firewall_ports as s07

def table(v6=False):
    return "\n".join(["-P INPUT ACCEPT","-P FORWARD DROP","-P OUTPUT ACCEPT",
        "-N DOCKER","-N "+CHAIN,"-A INPUT -j "+CHAIN,
        *["-A "+CHAIN+" "+" ".join(r) for r in rules(v6)]])+"\n"

def output(v6=None,listener="LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"):
    return ("__SS__\n"+listener+"\n__UFW__\n__V4_VERSION__\niptables v1.8.11 (nf_tables)\n__V4__\n"
            +table()+"__V6_VERSION__\nip6tables v1.8.11 (nf_tables)\n__V6__\n"
            +(table(True) if v6 is None else v6)+"__END__\n")

class HostGuardDiagTests(unittest.TestCase):
    def test_complete(self):
        self.assertTrue(s07.guard_result(output())[0])
    def test_missing_ipv6_or_marker_or_wrong_backend(self):
        for bad in (output(v6="-P INPUT ACCEPT\n"),output().replace("__END__",""),output().replace("nf_tables","legacy")):
            self.assertFalse(s07.guard_result(bad)[0])
    def test_bad_rules(self):
        self.assertFalse(verify_pair(table().replace("--dport 22","--dport 2222"),table(True))[0])
    @patch.object(s07,"run_script")
    def test_independent_measurement_and_specific_address(self,run):
        run.return_value={"exit_code":0,"stdout_tail":output(listener="LISTEN 0 128 203.0.113.1:5432 0.0.0.0:*")}
        report=Mock();report.metrics={}
        s07.run({"remote":{"firewall_backend":BACKEND,"forbidden_public_ports":[5432]}},report)
        self.assertEqual([(x.args[0],x.args[1]) for x in report.add.call_args_list],
            [("network.forbidden_public_bindings","FAIL"),("network.host_guard","PASS")])
        self.assertTrue(run.call_args.kwargs["privileged"])
    @patch.object(s07,"run_script")
    def test_remote_collection_error_no_pass(self,run):
        run.return_value={"exit_code":1,"stdout_tail":output()}
        report=Mock();s07.run({"remote":{"firewall_backend":BACKEND}},report)
        self.assertEqual(report.add.call_args.args[1],"INFRA_ERROR")
    def test_unknown_backend(self):
        report=Mock();s07.run({"remote":{"firewall_backend":"unknown"}},report)
        self.assertEqual(report.add.call_args.args[1],"CONFIG_ERROR")
