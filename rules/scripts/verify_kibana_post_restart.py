"""Verify Kibana 9.5.7 status, Detection Engine API, Data Views, and Dashboards after keystore + restart."""
import json
from es_client import SiemClient

c = SiemClient()
for label, path in [
    ("status", "/api/status"),
    ("detection_rules_find", "/api/detection_engine/rules/_find?per_page=20"),
    ("actions_connectors", "/api/actions/connectors"),
    ("data_views", "/api/data_views"),
    ("dashboards", "/api/saved_objects/_find?type=dashboard&per_page=20"),
]:
    st, body = c.kb("GET", path)
    print(f"=== {label} -> HTTP {st} ===")
    if label == "status":
        print(" ", body.get("version", {}), body.get("status", {}).get("overall", {}))
    elif label == "detection_rules_find":
        print("  total=", body.get("total"), "data_len=", len(body.get("data", [])), "raw=", str(body)[:220])
    elif label == "actions_connectors":
        print(" ", str(body)[:220])
    elif label == "data_views":
        print(" ", [(d.get("id"), d.get("name"), d.get("title")) for d in body.get("data_view", [])])
    elif label == "dashboards":
        print(" ", [(d.get("id"), d.get("attributes", {}).get("title")) for d in body.get("saved_objects", [])])
