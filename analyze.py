"""Run from the repository root. Only reads fictional, single-day UTC fixtures."""
import csv
import hashlib
import re
from datetime import datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit


def rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def seconds(t):
    return (datetime.strptime(t, "%H:%M:%S") - datetime(1900, 1, 1)).seconds


def alerts(events):
    history = {}
    for t, host, user, src, result in sorted(events, key=lambda e: e[0]):
        key = host, user, src
        now = seconds(t)
        recent = history[key] = [x for x in history.get(key, []) if now-x <= 300]
        if result == "failure":
            recent.append(now)
        elif result == "success" and len(recent) >= 3:
            yield t, host, user, src, len(recent)


def endpoint(events):
    for c in events:
        if c["source"] != "connect":
            continue
        for p in events:
            if p["source"] != "process" or any(p[k] != c[k] for k in ("host","guid","image")):
                continue
            if not 0 <= seconds(c["time"])-seconds(p["time"]) <= 60:
                continue
            for i in events:
                if i["source"] == "ids" and all(i[k] == c[k] for k in ("host","destination","port")) and abs(seconds(i["time"])-seconds(c["time"])) <= 10:
                    yield c["host"], p["detail"], c["image"], c["destination"], c["port"]


def mail(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sender = msg["From"].addresses[0].domain
    reply = msg["Reply-To"].addresses[0].domain if msg["Reply-To"] else sender
    links = [urlsplit(x).hostname for x in re.findall(r'https?://\S+', msg.get_content())]
    return [("Reply domain differs", str(sender != reply)), ("Link hosts", ", ".join(links)),
            ("Header claims", str(msg["Authentication-Results"])), ("Route", str(msg["Received"])),
            ("Message SHA256", hashlib.sha256(raw).hexdigest())]


def report(folder, heading, records):
    lines = ["# "+heading, "", "Synthetic exercise · UTC", "", " | ".join(records[0]),
             " | ".join(["---"]*len(records[0]))]
    lines.extend(" | ".join(map(str,r)) for r in records[1:])
    Path(folder, "results.md").write_text("\n".join(lines)+"\n", encoding="utf8")


def run():
    win = rows("01-Windows/events.csv")
    report("01-Windows","Audit timeline",[list(win[0])] + [list(r.values()) for r in win])
    auth = [(r["time"],r["host"],r["user"],r["src"],"success" if r["id"]=="4624" else "failure")
            for r in win if r["id"] in ("4624","4625")]
    for line in Path("02-SIEM/auth.log").read_text().splitlines():
        t,h,status,user,ip = re.fullmatch(r'(\S+) (\S+) sshd\[\d+\]: (Failed|Accepted) password for (\S+) from (\S+) port \d+ ssh2', line).groups()
        auth.append((t,h,user,ip,"success" if status=="Accepted" else "failure"))
    with open("02-SIEM/soc_auth.csv","w",newline="") as f:
        csv.writer(f).writerows([("time","host","user","src","result"),*auth])
    report("02-SIEM","Success after repeated failures",[("Time","Host","Account","Source","Failures"),*alerts(auth)])
    report("03-Phishing","Email evidence",[("Check","Observation"),*mail(Path("03-Phishing/message.eml").read_bytes())])
    report("04-Endpoint","Correlated alerts",[("Host","Parent","Child","Remote","Port"),*endpoint(rows("04-Endpoint/telemetry.csv"))])


if __name__ == "__main__":
    run()
