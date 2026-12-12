"""Phase 1: Copy upstream Sigma YAML, convert with pySigma LuceneBackend + Data-Stream pipelines, and dry-run validate on ES 9.5.7."""
import json
import os
import shutil
import sys
import yaml

sys.path.insert(0, r"C:\Users\Ahmed\.gemini\antigravity\scratch\sigma_venv\Lib\site-packages")
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch import LuceneBackend
from sigma.processing.pipeline import ProcessingPipeline

from es_client import SiemClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGMA_REPO = r"C:\Users\Ahmed\.gemini\antigravity\scratch\sigma"

# Phase 1 candidate set: 12 required shortlist + 6 additional zero-FP validated candidates = 18 Sigma rules
PHASE1_RULES = [
    # Network / DNS (4 shortlist + 2 high-confidence DNS rules) -> run on BOTH Data Streams
    {"catalog_id": "SIG-N-01", "domain": "network", "shortlist": True, "rel": "rules/network/dns/net_dns_external_service_interaction_domains.yml", "targets": [("logs-debian-default", "zeek_debian.yml"), ("logs-webserver-default", "zeek_webserver.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-N-02", "domain": "network", "shortlist": True, "rel": "rules/network/zeek/zeek_dns_mining_pools.yml", "targets": [("logs-debian-default", "zeek_debian.yml"), ("logs-webserver-default", "zeek_webserver.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-N-03", "domain": "network", "shortlist": True, "rel": "rules/network/zeek/zeek_dns_torproxy.yml", "targets": [("logs-debian-default", "zeek_debian.yml"), ("logs-webserver-default", "zeek_webserver.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-N-04", "domain": "network", "shortlist": True, "rel": "rules/network/dns/net_dns_wildcard_dns_service.yml", "targets": [("logs-debian-default", "zeek_debian.yml"), ("logs-webserver-default", "zeek_webserver.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-N-05", "domain": "network", "shortlist": False, "rel": "rules/network/dns/net_dns_susp_telegram_api.yml", "targets": [("logs-debian-default", "zeek_debian.yml"), ("logs-webserver-default", "zeek_webserver.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-N-06", "domain": "network", "shortlist": False, "rel": "rules/network/zeek/zeek_dns_nkn.yml", "targets": [("logs-debian-default", "zeek_debian.yml"), ("logs-webserver-default", "zeek_webserver.yml")], "source_ip_ready": True},

    # Web Application (5 shortlist + 1 SSTI bonus) -> logs-webserver-default
    {"catalog_id": "SIG-W-01", "domain": "web", "shortlist": True, "rel": "rules/web/webserver_generic/web_sql_injection_in_access_logs.yml", "targets": [("logs-webserver-default", "webserver_ecs.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-W-02", "domain": "web", "shortlist": True, "rel": "rules/web/webserver_generic/web_xss_in_access_logs.yml", "targets": [("logs-webserver-default", "webserver_ecs.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-W-03", "domain": "web", "shortlist": True, "rel": "rules/web/webserver_generic/web_path_traversal_exploitation_attempt.yml", "targets": [("logs-webserver-default", "webserver_ecs.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-W-04", "domain": "web", "shortlist": True, "rel": "rules/web/webserver_generic/web_susp_useragents.yml", "targets": [("logs-webserver-default", "webserver_ecs.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-W-05", "domain": "web", "shortlist": True, "rel": "rules/web/webserver_generic/web_source_code_enumeration.yml", "targets": [("logs-webserver-default", "webserver_ecs.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-W-06", "domain": "web", "shortlist": False, "rel": "rules/web/webserver_generic/web_ssti_in_access_logs.yml", "targets": [("logs-webserver-default", "webserver_ecs.yml")], "source_ip_ready": True},

    # Authentication / SSH (1 shortlist + 1 CVE) -> Both Data Streams
    {"catalog_id": "SIG-A-01", "domain": "auth", "shortlist": True, "rel": "rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml", "targets": [("logs-debian-default", "linux_sshd.yml"), ("logs-webserver-default", "linux_sshd.yml")], "source_ip_ready": True},
    {"catalog_id": "SIG-A-02", "domain": "auth", "shortlist": False, "rel": "rules-emerging-threats/2018/Exploits/CVE-2018-15473/lnx_sshd_exploit_cve_2018_15473.yml", "targets": [("logs-debian-default", "linux_sshd.yml"), ("logs-webserver-default", "linux_sshd.yml")], "source_ip_ready": True},

    # Host / Auditd & Builtin (2 shortlist + 3 bonus persistence/shell) -> logs-debian-default (auditd) or Both (builtin)
    {"catalog_id": "SIG-H-01", "domain": "host", "shortlist": True, "rel": "rules/linux/auditd/syscall/lnx_auditd_create_account.yml", "targets": [("logs-debian-default", "debian_auditd.yml")], "source_ip_ready": False},
    {"catalog_id": "SIG-H-02", "domain": "host", "shortlist": True, "rel": "rules/linux/auditd/path/lnx_auditd_auditing_config_change.yml", "targets": [("logs-debian-default", "debian_auditd.yml")], "source_ip_ready": False},
    {"catalog_id": "SIG-H-03", "domain": "host", "shortlist": False, "rel": "rules/linux/auditd/path/lnx_auditd_systemd_service_creation.yml", "targets": [("logs-debian-default", "debian_auditd.yml")], "source_ip_ready": False},
    {"catalog_id": "SIG-H-04", "domain": "host", "shortlist": False, "rel": "rules/linux/auditd/path/lnx_auditd_ld_so_preload_mod.yml", "targets": [("logs-debian-default", "debian_auditd.yml")], "source_ip_ready": False},
    {"catalog_id": "SIG-H-05", "domain": "host", "shortlist": False, "rel": "rules/linux/builtin/lnx_privileged_user_creation.yml", "targets": [("logs-debian-default", "linux_sshd.yml"), ("logs-webserver-default", "linux_sshd.yml")], "source_ip_ready": False},
]

upstream_dir = os.path.join(ROOT, "rules", "sigma", "upstream")
compiled_dir = os.path.join(ROOT, "rules", "sigma", "compiled")
os.makedirs(upstream_dir, exist_ok=True)
os.makedirs(compiled_dir, exist_ok=True)

client = SiemClient()
report = []

for entry in PHASE1_RULES:
    src_path = os.path.join(SIGMA_REPO, entry["rel"].replace("/", os.sep))
    if not os.path.exists(src_path):
        print("MISSING UPSTREAM:", src_path)
        continue
    fname = os.path.basename(src_path)
    dst_upstream = os.path.join(upstream_dir, fname)
    shutil.copy2(src_path, dst_upstream)
    raw_yaml = open(dst_upstream, "r", encoding="utf-8").read()
    meta = yaml.safe_load(raw_yaml)
    sigma_uuid = str(meta["id"])

    for ds, pipe_name in entry["targets"]:
        pipe_path = os.path.join(ROOT, "pipelines", "pysigma", pipe_name)
        pipe = ProcessingPipeline.from_yaml(open(pipe_path, "r", encoding="utf-8").read())
        backend = LuceneBackend(processing_pipeline=pipe)
        dsl = backend.convert(SigmaCollection.from_yaml(raw_yaml), output_format="dsl_lucene")[0]
        siem = backend.convert(SigmaCollection.from_yaml(raw_yaml), output_format="siem_rule")[0]

        # Tailor Kibana Detection Engine rule payload for our exact Data Stream & schedule
        host_tag = "fs-srv-01" if ds == "logs-debian-default" else "web-server"
        siem["rule_id"] = f"{entry['catalog_id'].lower()}-{host_tag}-{sigma_uuid[:8]}"
        siem["name"] = f"[{entry['catalog_id']}] {meta['title']} ({host_tag})"
        siem["enabled"] = True
        siem["schedule"] = {"interval": "1m"}
        siem["params"]["from"] = "now-2m"
        siem["params"]["to"] = "now"
        siem["params"]["index"] = [ds]
        siem["params"]["ruleId"] = sigma_uuid
        siem["params"]["setup"] = f"Sigma UUID: {sigma_uuid} | Catalog: {entry['catalog_id']} | DataStream: {ds}"
        siem["tags"] = sorted(set((siem.get("tags") or []) + ["sigma", f"catalog:{entry['catalog_id']}", f"sigma_uuid:{sigma_uuid}", f"ds:{ds}"]))

        out_name = f"{entry['catalog_id']}_{host_tag}_{sigma_uuid[:8]}.json"
        out_path = os.path.join(compiled_dir, out_name)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"kibana_rule": siem, "es_dsl": dsl, "sigma_uuid": sigma_uuid, "catalog_id": entry["catalog_id"], "data_stream": ds}, f, indent=2)

        # Validate DSL against live ES 9.5.7 and count historical hits
        vs, vr = client.es("POST", f"/{ds}/_validate/query", {"query": dsl["query"]})
        cs, cr = client.es("POST", f"/{ds}/_search", {"size": 2, "query": dsl["query"], "sort": [{"@timestamp": "desc"}]})
        total = cr.get("hits", {}).get("total", {}).get("value", -1)
        samples = [
            {
                "id": h["_id"],
                "ts": h["_source"].get("@timestamp"),
                "src_ip": h["_source"].get("source", {}).get("ip"),
                "url": h["_source"].get("url", {}).get("original"),
                "acct": h["_source"].get("auditd", {}).get("log", {}).get("acct"),
            }
            for h in cr.get("hits", {}).get("hits", [])
        ]
        row = {
            "catalog_id": entry["catalog_id"],
            "shortlist": entry["shortlist"],
            "domain": entry["domain"],
            "sigma_uuid": sigma_uuid,
            "title": meta["title"],
            "level": meta.get("level"),
            "data_stream": ds,
            "pipeline": pipe_name,
            "valid_es": vr.get("valid", False),
            "historical_hits": total,
            "source_ip_ready": entry["source_ip_ready"],
            "compiled_file": out_name,
            "samples": samples,
        }
        report.append(row)
        print(f"{entry['catalog_id']:8s} | {ds:22s} | valid={str(row['valid_es']):5s} | hits={total:4d} | {meta['title']}")

with open(os.path.join(ROOT, "catalog", "phase1_sigma_validation.json"), "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
print("TOTAL COMPILED PHASE 1 RULE TARGETS:", len(report))
