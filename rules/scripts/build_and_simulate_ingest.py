"""Phase 4.2: Define non-destructive ES ingest pipeline and validate via _ingest/pipeline/_simulate on real ES docs."""
import json
import os
from es_client import SiemClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SYSMON_SCRIPT = r"""
String msg = ctx.message;
if (msg == null || !msg.contains("<Event>")) { return; }
Matcher mEid = /<EventID>(\d+)<\/EventID>/.matcher(msg);
if (mEid.find()) {
  String eid = mEid.group(1);
  if (ctx.event == null) { ctx.event = new HashMap(); }
  ctx.event.code = eid;
  if (ctx.sysmon == null) { ctx.sysmon = new HashMap(); }
  ctx.sysmon.event_id = eid;
  if (eid == "1" || eid == "5") {
    ctx.event.category = ["process"];
    ctx.event.type = eid == "1" ? ["start"] : ["end"];
  } else if (eid == "3") {
    ctx.event.category = ["network"];
    ctx.event.type = ["connection"];
  } else if (eid == "11" || eid == "23") {
    ctx.event.category = ["file"];
    ctx.event.type = eid == "11" ? ["creation"] : ["deletion"];
  }
}
Map kv = new HashMap();
Matcher mData = /<Data Name="([^"]+)">([^<]*)<\/Data>/.matcher(msg);
while (mData.find()) {
  String k = mData.group(1);
  String v = mData.group(2);
  if (v != null && v != "" && v != "-") {
    v = v.replace("&quot;", "\"").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">");
    kv.put(k, v);
  }
}
if (kv.containsKey("Image")) {
  ctx.sysmon.image = kv.get("Image");
  if (ctx.process == null) { ctx.process = new HashMap(); }
  ctx.process.executable = kv.get("Image");
  int idx = kv.get("Image").lastIndexOf('/');
  ctx.process.name = idx >= 0 ? kv.get("Image").substring(idx + 1) : kv.get("Image");
}
if (kv.containsKey("CommandLine")) {
  ctx.sysmon.command_line = kv.get("CommandLine");
  if (ctx.process == null) { ctx.process = new HashMap(); }
  ctx.process.command_line = kv.get("CommandLine");
}
if (kv.containsKey("ParentImage")) {
  ctx.sysmon.parent_image = kv.get("ParentImage");
  if (ctx.process == null) { ctx.process = new HashMap(); }
  if (ctx.process.parent == null) { ctx.process.parent = new HashMap(); }
  ctx.process.parent.executable = kv.get("ParentImage");
  int pidx = kv.get("ParentImage").lastIndexOf('/');
  ctx.process.parent.name = pidx >= 0 ? kv.get("ParentImage").substring(pidx + 1) : kv.get("ParentImage");
}
if (kv.containsKey("ParentCommandLine")) {
  ctx.sysmon.parent_command_line = kv.get("ParentCommandLine");
  if (ctx.process == null) { ctx.process = new HashMap(); }
  if (ctx.process.parent == null) { ctx.process.parent = new HashMap(); }
  ctx.process.parent.command_line = kv.get("ParentCommandLine");
}
if (kv.containsKey("User")) {
  ctx.sysmon.user = kv.get("User");
  if (ctx.user == null) { ctx.user = new HashMap(); }
  ctx.user.name = kv.get("User");
}
if (kv.containsKey("TargetFilename")) {
  ctx.sysmon.target_filename = kv.get("TargetFilename");
  if (ctx.file == null) { ctx.file = new HashMap(); }
  ctx.file.path = kv.get("TargetFilename");
}
if (kv.containsKey("SourceIp")) {
  ctx.sysmon.source_ip = kv.get("SourceIp");
  if (ctx.source == null) { ctx.source = new HashMap(); }
  ctx.source.ip = kv.get("SourceIp");
}
if (kv.containsKey("DestinationIp")) {
  ctx.sysmon.destination_ip = kv.get("DestinationIp");
  if (ctx.destination == null) { ctx.destination = new HashMap(); }
  ctx.destination.ip = kv.get("DestinationIp");
}
if (kv.containsKey("DestinationPort")) {
  try {
    long dp = Long.parseLong(kv.get("DestinationPort"));
    ctx.sysmon.destination_port = dp;
    if (ctx.destination == null) { ctx.destination = new HashMap(); }
    ctx.destination.port = dp;
  } catch (Exception ignore) {}
}
if (kv.containsKey("Protocol")) {
  ctx.sysmon.protocol = kv.get("Protocol");
  if (ctx.network == null) { ctx.network = new HashMap(); }
  ctx.network.transport = kv.get("Protocol");
}
"""

AUDITD_SCRIPT = r"""
String msg = ctx.message;
if (msg == null) { return; }
if (ctx.auditd == null) { ctx.auditd = new HashMap(); }
if (ctx.auditd.log == null) { ctx.auditd.log = new HashMap(); }
Map al = ctx.auditd.log;
Matcher mt = /type=([A-Z0-9_]+)\s+msg=audit\([0-9.]+:([0-9]+)\)/.matcher(msg);
if (mt.find()) {
  al.record_type = mt.group(1);
  al.sequence = mt.group(2);
}
Matcher mk = /\b(exe|comm|name|nametype|unit|key|acct|uid|euid|auid|ses|pid|ppid|addr|terminal|res|op|syscall)=(?:"([^"]*)"|([^\s'"]+))/.matcher(msg);
while (mk.find()) {
  String key = mk.group(1);
  String val = mk.group(2) != null ? mk.group(2) : mk.group(3);
  if (val != null && val != "?" && val != "(none)") {
    if (key == "res") { al.result = val; }
    else if ((key == "auid" || key == "ses") && val == "4294967295") { al.put(key, "unset"); }
    else if (key == "addr") {
      if (/^[0-9a-fA-F:.]+$/.matcher(val).matches()) { al.addr = val; }
    } else if (key == "syscall") {
      if (val == "59") { al.syscall = "execve"; }
      else if (val == "322") { al.syscall = "execveat"; }
      else if (val == "257") { al.syscall = "openat"; }
      else if (val == "90") { al.syscall = "chmod"; }
      else if (val == "92") { al.syscall = "chown"; }
      else if (val == "175") { al.syscall = "init_module"; }
      else if (val == "313") { al.syscall = "finit_module"; }
      else { al.syscall = val; }
    } else if (!al.containsKey(key)) {
      al.put(key, val);
    }
  }
}
"""

SSHD_SCRIPT = r"""
String msg = ctx.message;
if (msg == null) { return; }
if (ctx.event == null) { ctx.event = new HashMap(); }
Matcher mFail = /(?:Failed password for (?:invalid user )?|Invalid user )([^\s]+) from ([0-9a-fA-F:.]+) port (\d+)/.matcher(msg);
if (mFail.find()) {
  ctx.event.category = ["authentication"];
  ctx.event.type = ["start"];
  ctx.event.action = "ssh_login";
  ctx.event.outcome = "failure";
  if (ctx.user == null) { ctx.user = new HashMap(); }
  ctx.user.name = mFail.group(1);
  if (ctx.source == null) { ctx.source = new HashMap(); }
  ctx.source.ip = mFail.group(2);
  try { ctx.source.port = Long.parseLong(mFail.group(3)); } catch (Exception ignore) {}
  return;
}
Matcher mAcc = /Accepted (password|publickey|keyboard-interactive[^\s]*) for ([^\s]+) from ([0-9a-fA-F:.]+) port (\d+)/.matcher(msg);
if (mAcc.find()) {
  ctx.event.category = ["authentication"];
  ctx.event.type = ["start"];
  ctx.event.action = "ssh_login";
  ctx.event.outcome = "success";
  if (ctx.user == null) { ctx.user = new HashMap(); }
  ctx.user.name = mAcc.group(2);
  if (ctx.source == null) { ctx.source = new HashMap(); }
  ctx.source.ip = mAcc.group(3);
  try { ctx.source.port = Long.parseLong(mAcc.group(4)); } catch (Exception ignore) {}
  return;
}
Matcher mPamFail = /authentication failure;.*rhost=([0-9a-fA-F:.]+)(?:.*user=([^\s]+))?/.matcher(msg);
if (mPamFail.find()) {
  ctx.event.category = ["authentication"];
  ctx.event.action = "ssh_login";
  ctx.event.outcome = "failure";
  if (ctx.source == null) { ctx.source = new HashMap(); }
  ctx.source.ip = mPamFail.group(1);
  if (mPamFail.group(2) != null) {
    if (ctx.user == null) { ctx.user = new HashMap(); }
    ctx.user.name = mPamFail.group(2);
  }
}
"""

pipeline_def = {
    "description": "Non-destructive SIEM Host Normalization (Sysmon XML, Auditd KV fallback, SSHD Auth)",
    "processors": [
        {
            "script": {
                "if": "ctx.log?.syslog?.appname == 'sysmon'",
                "lang": "painless",
                "source": SYSMON_SCRIPT.strip(),
                "ignore_failure": True,
            }
        },
        {
            "script": {
                "if": "ctx.log?.file?.path == '/var/log/audit/audit.log' && ctx.auditd == null",
                "lang": "painless",
                "source": AUDITD_SCRIPT.strip(),
                "ignore_failure": True,
            }
        },
        {
            "script": {
                "if": "ctx.log?.syslog?.appname == 'sshd' || ctx.log?.syslog?.appname == 'sshd-session'",
                "lang": "painless",
                "source": SSHD_SCRIPT.strip(),
                "ignore_failure": True,
            }
        },
    ],
}

out_path = os.path.join(ROOT, "pipelines", "ingest", "siem_host_normalization.json")
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(pipeline_def, f, indent=2)

# Run _simulate on REAL documents from both Data Streams (no live mutation!)
client = SiemClient()
samples = []

_, s_sys_e1 = client.es("POST", "/logs-debian-default/_search", {"size": 1, "query": {"bool": {"must": [{"term": {"log.syslog.appname": "sysmon"}}, {"match_phrase": {"message": "<EventID>1</EventID>"}}]}}, "sort": [{"@timestamp": "desc"}]})
_, s_sys_e3 = client.es("POST", "/logs-debian-default/_search", {"size": 1, "query": {"bool": {"must": [{"term": {"log.syslog.appname": "sysmon"}}, {"match_phrase": {"message": "<EventID>3</EventID>"}}]}}, "sort": [{"@timestamp": "desc"}]})
_, s_aud_web = client.es("POST", "/logs-webserver-default/_search", {"size": 1, "query": {"term": {"log_source.keyword": "auditd"}}, "sort": [{"@timestamp": "desc"}]})
_, s_ssh_acc = client.es("POST", "/logs-webserver-default/_search", {"size": 1, "query": {"bool": {"must": [{"terms": {"log.syslog.appname.keyword": ["sshd", "sshd-session"]}}, {"match_phrase": {"message": "Accepted password"}}]}}, "sort": [{"@timestamp": "desc"}]})

for lbl, r in [("sysmon_eid1_deb", s_sys_e1), ("sysmon_eid3_deb", s_sys_e3), ("auditd_web", s_aud_web), ("ssh_accepted_web", s_ssh_acc)]:
    hits = r.get("hits", {}).get("hits", [])
    if hits:
        samples.append({"label": lbl, "doc": {"_index": hits[0]["_index"], "_id": hits[0]["_id"], "_source": hits[0]["_source"]}})

st, sim = client.es("POST", "/_ingest/pipeline/_simulate", {"pipeline": pipeline_def, "docs": [x["doc"] for x in samples]})
print("SIMULATE STATUS:", st)
for x, res in zip(samples, sim.get("docs", [])):
    if "error" in res:
        print(f"ERROR {x['label']}: {res['error']}")
    else:
        src = res["doc"]["_source"]
        print(f"OK    {x['label']}: event={src.get('event')}, sysmon={src.get('sysmon')}, auditd={src.get('auditd')}, source={src.get('source')}, user={src.get('user')}")
