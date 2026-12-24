"""Check the submitted historical evidence locally. No network or cloud credentials."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
E = ROOT / "evidence"


def check(condition, message):
    if not condition:
        raise SystemExit("FAIL " + message)


def load(name):
    return json.loads((E / name).read_text(encoding="utf-8-sig"))


runs = {int(r["id"]): r for r in load("runs.json")}
for rid, info in runs.items():
    check(info["conclusion"] == "success" and info["jobs"] and
          all(j["conclusion"] == "success" for j in info["jobs"]), f"Run {rid}")
    check(info["html_url"].endswith("/" + str(rid)), f"Run URL {rid}")

from datetime import datetime
import math

targets = {service: "up" for service in ("reports", "gateway", "classifier")}
expected_rules = {"NT548GatewayUnavailable", "NT548HighErrorRate", "NT548GatewaySlow"}
for file in ("checks.json", "delivery-checks.json", "live-checks.json"):
    rows = load(file)
    by_step = {}
    for row in rows:
        by_step.setdefault(row["step"], []).append(row)
    def value(step, n=0):
        return by_step[step][n]["result"]
    def at(step, n=0):
        return datetime.fromisoformat(by_step[step][n]["time"])
    mode = "live" if file.startswith("live-") else "test"
    check(value("mode") == mode and value("checks") == "passed", "mode or result")
    check({r["result"] for r in by_step["TLS"]} == {
        "prometheus.nt548.test:8443/-/ready OK",
        "alertmanager.nt548.test:8443/-/ready OK",
        "grafana.nt548.test:8443/api/health OK"}, "TLS")
    for name in ["ServiceMonitor", "ServiceMonitor after recovery"]:
        check(value(name) == targets, name)
    check(set(value("PrometheusRule")) == expected_rules, "rules")
    for uid in ("nt548-cluster", "nt548-eightd"):
        board = json.loads((ROOT / "dashboards" / (uid + ".json")).read_text("utf8"))
        check(set(value(uid)) == {p["title"] for p in board["panels"]} and len(value(uid)) == 4, uid)
        check(all(samples and all(math.isfinite(float(x)) for x in samples)
                  for samples in value(uid).values()), "empty panel")
    check(value("initial") == value("recovery") and value("initial").startswith("200 "), "round trip")
    check(json.loads(value("initial")[4:]) == {"id": 8, "defect": "seal leak", "category": "sealing"}, "report")
    check(value("fault").startswith("503 "), "fault")
    alarm = "NT548HighErrorRate"
    check(value(alarm).startswith("firing") and value(alarm, 1) == "inactive", "alert states")
    check(at("initial") < at("fault") < at(alarm) < at("recovery") < at(alarm, 1), "event order")
    if mode == "test":
        for state in ("firing", "resolved"):
            receipts = value("received " + state)
            check({m["channel"] for m in receipts if m["status"] == state and m["alert"] == alarm}
                  == {"slack-test", "smtp"}, "internal receipts")
    if file != "checks.json":
        for state, count in [("firing", 1), ("resolve", 2)]:
            check(value("Alertmanager successful requests at " + state) ==
                  {"slack": count, "email": count}, "successful requests")
    delta = (at(alarm) - at("fault")).total_seconds()
    clear = (at(alarm, 1) - at("recovery")).total_seconds()
    print(f"PASS {file} TLS 3/3, UP 3/3, panels 8/8, 503 to firing {delta:.3f}s, 200 to inactive {clear:.3f}s")
check(int(load("live-receipts.json")["run"]) == 49233870129, "receipt provenance")
for file in ("live-slack.jpg", "live-gmail.jpg", "live-nt548-eightd.png", "live-nt548-cluster.png"):
    check((E / file).stat().st_size > 1000, "missing " + file)
print("Review the two inbox screenshots separately. API counters alone do not prove delivery.")
