"""Safely apply (or rollback) siem-host-normalization-v1 as final_pipeline on both Data Streams."""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from scripts.es_client import SiemClient

BACKUP_DIR = os.path.join(ROOT, "backups", "pre_ingest_pipeline")
PIPELINE_ID = "siem-host-normalization-v1"
PIPELINE_FILE = os.path.join(ROOT, "pipelines", "ingest", "siem_host_normalization.json")
TEMPLATES = ["logs-debian-template", "logs-webserver-template"]
BACKING_INDICES = [
    ".ds-logs-debian-default-2026.12.07-000001",
    ".ds-logs-webserver-default-2026.12.10-000001",
]


def backup_existing(c: SiemClient) -> None:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    for tmpl in TEMPLATES:
        st, body = c.es("GET", f"/_index_template/{tmpl}")
        if st != 200:
            raise RuntimeError(f"Failed GET template {tmpl}: {st} {body}")
        with open(os.path.join(BACKUP_DIR, f"{tmpl}.json"), "w", encoding="utf-8") as f:
            json.dump(body, f, indent=2)

    st_p, body_p = c.es("GET", "/_ingest/pipeline/logs-webserver-apache-access")
    if st_p != 200:
        raise RuntimeError(f"Failed GET logs-webserver-apache-access: {st_p} {body_p}")
    with open(os.path.join(BACKUP_DIR, "logs-webserver-apache-access.json"), "w", encoding="utf-8") as f:
        json.dump(body_p, f, indent=2)

    for idx in BACKING_INDICES:
        st_i, body_i = c.es("GET", f"/{idx}/_settings")
        if st_i != 200:
            raise RuntimeError(f"Failed GET settings {idx}: {st_i} {body_i}")
        with open(os.path.join(BACKUP_DIR, f"{idx}.settings.json"), "w", encoding="utf-8") as f:
            json.dump(body_i, f, indent=2)
    print(f"BACKUPS SAVED -> {BACKUP_DIR}")


def apply_pipeline(c: SiemClient) -> None:
    backup_existing(c)
    with open(PIPELINE_FILE, "r", encoding="utf-8") as f:
        pipe_def = json.load(f)

    st, res = c.es("PUT", f"/_ingest/pipeline/{PIPELINE_ID}", pipe_def)
    if st not in (200, 201):
        raise RuntimeError(f"Failed PUT pipeline {PIPELINE_ID}: {st} {res}")
    print(f"PUT /_ingest/pipeline/{PIPELINE_ID} -> HTTP {st} {res}")

    for tmpl in TEMPLATES:
        raw = json.load(open(os.path.join(BACKUP_DIR, f"{tmpl}.json"), "r", encoding="utf-8"))
        it = raw["index_templates"][0]["index_template"]
        it.pop("created_date", None)
        it.pop("modified_date", None)
        it.pop("created_date_millis", None)
        it.pop("modified_date_millis", None)
        it.setdefault("template", {}).setdefault("settings", {}).setdefault("index", {})["final_pipeline"] = PIPELINE_ID
        st_t, res_t = c.es("PUT", f"/_index_template/{tmpl}", it)
        if st_t not in (200, 201):
            raise RuntimeError(f"Failed PUT template {tmpl}: {st_t} {res_t}")
        print(f"PUT /_index_template/{tmpl} (final_pipeline={PIPELINE_ID}) -> HTTP {st_t} {res_t}")

    for idx in BACKING_INDICES:
        st_s, res_s = c.es("PUT", f"/{idx}/_settings", {"index": {"final_pipeline": PIPELINE_ID}})
        if st_s not in (200, 201):
            raise RuntimeError(f"Failed PUT settings {idx}: {st_s} {res_s}")
        print(f"PUT /{idx}/_settings (final_pipeline={PIPELINE_ID}) -> HTTP {st_s} {res_s}")

    # Verify logs-webserver-apache-access remained untouched
    st_chk, cur_p = c.es("GET", "/_ingest/pipeline/logs-webserver-apache-access")
    orig_p = json.load(open(os.path.join(BACKUP_DIR, "logs-webserver-apache-access.json"), "r", encoding="utf-8"))
    if cur_p != orig_p:
        raise RuntimeError("logs-webserver-apache-access changed unexpectedly!")
    print("VERIFIED: logs-webserver-apache-access untouched.")


def rollback_pipeline(c: SiemClient) -> None:
    for idx in BACKING_INDICES:
        st_s, res_s = c.es("PUT", f"/{idx}/_settings", {"index": {"final_pipeline": None}})
        print(f"ROLLBACK /{idx}/_settings -> HTTP {st_s} {res_s}")
    for tmpl in TEMPLATES:
        raw = json.load(open(os.path.join(BACKUP_DIR, f"{tmpl}.json"), "r", encoding="utf-8"))
        it = raw["index_templates"][0]["index_template"]
        it.pop("created_date", None)
        it.pop("modified_date", None)
        it.pop("created_date_millis", None)
        it.pop("modified_date_millis", None)
        st_t, res_t = c.es("PUT", f"/_index_template/{tmpl}", it)
        print(f"ROLLBACK /_index_template/{tmpl} -> HTTP {st_t} {res_t}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--rollback", action="store_true")
    args = p.parse_args()
    client = SiemClient()
    if args.rollback:
        rollback_pipeline(client)
    else:
        apply_pipeline(client)
