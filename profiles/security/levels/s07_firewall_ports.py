from __future__ import annotations
import re
from profiles.security.support.remote import run_script, RemoteBlocked
from assurance.host_guard_v681 import BACKEND, verify_pair
import ipaddress

SCRIPT = r'''
set +e
echo "__SS__"
ss -H -lnt 2>/dev/null || netstat -lnt 2>/dev/null
echo "__UFW__"
UFW=""
for x in /usr/sbin/ufw /sbin/ufw "$(command -v ufw 2>/dev/null)"; do
  if [ -n "$x" ] && [ -x "$x" ]; then UFW="$x"; break; fi
done
if [ -n "$UFW" ]; then
  "$UFW" status verbose 2>&1
else
  echo "UFW_NOT_INSTALLED"
fi
'''

def public_binding(addr):
    a=addr.strip()
    if a.startswith("127.") or a.startswith("[::1]") or a.startswith("::1:") or a.startswith("localhost:"):
        return False
    return a.startswith("0.0.0.0:") or a.startswith("*:") or a.startswith("[::]:") or a.startswith(":::")

def extract_ports(text):
    rows=[]
    section=False
    for line in text.splitlines():
        if line.strip()=="__SS__":
            section=True
            continue
        if line.strip()=="__UFW__":
            break
        if not section or not line.strip():
            continue
        parts=line.split()
        local=None
        if len(parts)>=4 and parts[0].upper()=="LISTEN":
            local=parts[3]
        elif len(parts)>=4:
            local=parts[3]
        if not local:
            continue
        m=re.search(r':(\d+)$',local)
        if m:
            rows.append({"local":local,"port":int(m.group(1)),"public_bind":public_binding(local)})
    return rows

GUARD_SCRIPT = r'''
set -eu
export LC_ALL=C
echo "__SS__"
ss -H -lnt
echo "__UFW__"
echo "__V4_VERSION__"
/usr/sbin/iptables --version
echo "__V4__"
/usr/sbin/iptables -w 5 -t filter -S
echo "__V6_VERSION__"
/usr/sbin/ip6tables --version
echo "__V6__"
/usr/sbin/ip6tables -w 5 -t filter -S
echo "__END__"
'''

def strict_public_binding(local):
    try:
        addr = local.rsplit(":", 1)[0].strip("[]").split("%",1)[0]
        if addr == "*":
            return True
        return not ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return True

def guard_result(text):
    try:
        parts = text.split("__V4_VERSION__\n",1)[1]
        v4ver, parts = parts.split("__V4__\n",1)
        v4, parts = parts.split("__V6_VERSION__\n",1)
        v6ver, parts = parts.split("__V6__\n",1)
        v6, end = parts.split("__END__",1)
        if "(nf_tables)" not in v4ver or "(nf_tables)" not in v6ver or end.strip():
            return False, {"reason":"iptables-nft backend not confirmed"}
        return verify_pair(v4,v6)
    except (IndexError,ValueError):
        return False, {"reason":"incomplete live firewall evidence"}

def run_guard(cfg,report):
    try:
        r=run_script(cfg,GUARD_SCRIPT,privileged=True,timeout_seconds=75)
    except RemoteBlocked as e:
        report.add("network.host_guard","BLOCKED","firewall",str(e))
        return
    if r["exit_code"] != 0:
        report.add("network.host_guard","INFRA_ERROR","firewall","Live IPv4/IPv6 collection failed.")
        return
    out=r["stdout_tail"]
    rows=extract_ports(out)
    forbidden=set(int(x) for x in cfg.get("remote",{}).get("forbidden_public_ports",[]))
    bad=[x for x in rows if strict_public_binding(x["local"]) and x["port"] in forbidden]
    report.add("network.forbidden_public_bindings","FAIL" if bad else "PASS","network",
               "Forbidden internal public listeners found." if bad else "No configured forbidden internal listener found.",
               evidence=bad or {"listener_count":len(rows)})
    ok,detail=guard_result(out)
    report.add("network.host_guard","PASS" if ok else "FAIL","firewall",
               "Exact IPv4 and IPv6 dedicated INPUT guard measured; final DROP." if ok else "Host INPUT guard missing, altered or not proven.",
               evidence=detail, recommendation=None if ok else "Restore the independently reviewed host guard; never infer protection from Docker FORWARD.")
    report.metrics["listeners"]=rows

def run(cfg,report):
    backend=cfg.get("remote",{}).get("firewall_backend","ufw")
    if backend==BACKEND:
        return run_guard(cfg,report)
    if backend!="ufw":
        report.add("network.firewall.backend","CONFIG_ERROR","firewall","Unknown explicit firewall backend.")
        return
    try:
        r=run_script(cfg,SCRIPT,privileged=True,timeout_seconds=75)
    except RemoteBlocked as e:
        report.add("network.remote.listeners","BLOCKED","network",str(e))
        return
    if r["exit_code"]!=0:
        report.add("network.remote.listeners","INFRA_ERROR","network","Remote listener/firewall collection failed.",evidence=r)
        return
    rows=extract_ports(r["stdout_tail"])
    forbidden=set(int(x) for x in cfg.get("remote",{}).get("forbidden_public_ports",[]))
    bad=[x for x in rows if x["public_bind"] and x["port"] in forbidden]
    report.add("network.forbidden_public_bindings","FAIL" if bad else "PASS","network",
               "Forbidden internal ports are bound publicly." if bad else "No configured forbidden internal port is bound publicly.",
               evidence=bad or {"listeners":rows[:100]},
               recommendation="Bind internal services to localhost/private Docker networks and expose only the reverse proxy." if bad else None)
    ufw_text=r["stdout_tail"].split("__UFW__",1)[-1]
    if "UFW_NOT_INSTALLED" in ufw_text:
        report.add("network.ufw.active","FAIL" if cfg.get("remote",{}).get("require_ufw",True) else "WARN","firewall","UFW is not installed.")
    elif re.search(r"Status:\s*active",ufw_text,re.I):
        report.add("network.ufw.active","PASS","firewall","UFW reports active status.")
        deny_in=bool(re.search(r"Default:\s*deny\s*\(incoming\)",ufw_text,re.I))
        report.add("network.ufw.default_deny_incoming","PASS" if deny_in else "FAIL","firewall",
                   "UFW default incoming policy is deny." if deny_in else "UFW default incoming policy is not confirmed as deny.",
                   recommendation=None if deny_in else "Set the default incoming policy to deny before public exposure.")
        allowed_forbidden=[]
        for port in forbidden:
            if re.search(rf"(?m)^\s*{port}(?:/tcp)?\s+ALLOW\s+IN\b",ufw_text,re.I):
                allowed_forbidden.append(port)
        report.add("network.ufw.forbidden_allows","FAIL" if allowed_forbidden else "PASS","firewall",
                   "UFW explicitly allows forbidden internal ports." if allowed_forbidden else "UFW has no obvious explicit ALLOW rule for configured forbidden internal ports.",
                   evidence={"ports":sorted(allowed_forbidden)} if allowed_forbidden else None)
    elif "permission denied" in ufw_text.lower() or "password" in ufw_text.lower():
        report.add("network.ufw.active","BLOCKED","firewall","UFW status requires privileged evidence.",
                   recommendation="Allow a reviewed read-only privileged audit path or run SecurityDiag locally on the VPS as an administrative user.")
    else:
        report.add("network.ufw.active","FAIL" if cfg.get("remote",{}).get("require_ufw",True) else "WARN","firewall",
                   "UFW active status was not confirmed.",evidence=ufw_text[-2000:])
    report.metrics["listeners"]=rows
