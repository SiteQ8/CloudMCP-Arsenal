#!/usr/bin/env python3
"""
CloudMCP Arsenal, the defence server.
Five tools that answer with rules, steps and checklists. They change nothing in an account: the
steps come back as text. It answers the two MCP methods tools/list and tools/call as plain JSON over HTTP.

  defense_rate_limit   the kind of traffic behind a number of requests per minute, and a limit for it
  defense_anomaly      a score from 0 to 100 for a list of events
  defense_containment  the steps for an exposed bucket, a stolen key or a metadata leak
  defense_deception    five decoys and the alert each one raises
  defense_cis_cloud    a short list of checks after the CIS benchmark of AWS, Azure or Google Cloud

Author: Ali AlEnezi (@SiteQ8)
"""

import json
import re
import shlex
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from datetime import datetime, timezone

VERSION = "1.0"

def defense_rate_limit(api_endpoint, requests_per_minute):
    """The kind of traffic behind a number of requests per minute, and a limit for it"""
    thresholds = {
        "normal_user": 60,
        "ai_agent_recon": 300,
        "ai_agent_brute": 1000,
        "ddos": 10000
    }
    classification = "normal"
    for level, threshold in thresholds.items():
        if requests_per_minute >= threshold:
            classification = level

    return {
        "endpoint": api_endpoint,
        "rpm_observed": requests_per_minute,
        "classification": classification,
        "recommendation": {
            "normal_user": "Nothing to do",
            "ai_agent_recon": "Faster than a person. Slow this source down step by step.",
            "ai_agent_brute": "A program that guesses. Ask for a CAPTCHA, and make each new attempt wait longer than the last.",
            "ddos": "A flood. Turn on the rules of the firewall, and block the regions you do not serve."
        }.get(classification, "Nothing to do"),
        "defense_actions": [
            # never under the 60 a minute that a person may use
            f"Limit this address to {max(60, min(requests_per_minute // 2, 100))} requests a minute",
            "Tell clients apart by their TLS fingerprint (JA3) and User-Agent",
            "Allow 60 a minute for normal use, 10 for a suspicious source and none for a blocked one",
            "Keep a log of every request"
        ],
        "mitre_defense": "M1031 Network Intrusion Prevention",
        "timestamp": datetime.now().isoformat()
    }

def defense_anomaly(events):
    """A score from 0 to 100 for a list of events, against a usual session"""
    baseline = {
        "avg_requests_per_hour": 50,
        "unique_endpoints_per_session": 5,
        "avg_session_duration_minutes": 30,
        "geographic_consistency": True
    }

    anomalies = []
    risk_score = 0

    for event in events:
        if event.get("requests_per_hour", 0) > baseline["avg_requests_per_hour"] * 5:
            anomalies.append({"type": "Volume Spike", "severity": "HIGH", "detail": f"{event['requests_per_hour']} requests an hour, where {baseline['avg_requests_per_hour']} is usual", "indicator": "A program that lists quickly"})
            risk_score += 30

        if event.get("unique_endpoints", 0) > baseline["unique_endpoints_per_session"] * 10:
            anomalies.append({"type": "Endpoint Sweep", "severity": "CRITICAL", "detail": f"{event['unique_endpoints']} addresses in one session, where {baseline['unique_endpoints_per_session']} is usual", "indicator": "A program looking for what exists"})
            risk_score += 40

        if event.get("sequential_scanning", False):
            anomalies.append({"type": "Sequential Scan", "severity": "HIGH", "detail": "The addresses were tried one after the other", "indicator": "A scanning tool"})
            risk_score += 25

        if event.get("multi_region", False):
            anomalies.append({"type": "Geographic Anomaly", "severity": "MEDIUM", "detail": "Requests from several regions at the same time", "indicator": "Several machines, or a chain of proxies"})
            risk_score += 15

    return {
        "anomalies": anomalies,
        "risk_score": min(risk_score, 100),
        "risk_level": "CRITICAL" if risk_score >= 70 else "HIGH" if risk_score >= 40 else "MEDIUM" if risk_score >= 20 else "LOW",
        "recommended_actions": [
            "Isolate the service accounts involved" if risk_score >= 70 else "Watch these accounts more closely",
            "Turn on full logging for the cloud APIs",
            "Cut each account down to the permissions it needs",
            "Put decoys near what matters most"
        ],
        "timestamp": datetime.now().isoformat()
    }

# What only the reader knows stays in a command under one of these names, and is listed beside it
BLANKS = r"\b(?:BUCKET|LOG_BUCKET|ACCOUNT_ID|TOPIC_ARN|KEY_ID|USER_NAME|ROLE_NAME|INSTANCE_ID)\b"

def step(number, action, auto, *command):
    """One step of a playbook. The command is quoted, so that a name passed to the tool stays one word in a shell"""
    entry = {"step": number, "action": action, "auto": auto}
    if command:
        entry["command"] = shlex.join(command)
        blanks = list(dict.fromkeys(re.findall(BLANKS, entry["command"])))
        if blanks: entry["fill_in"] = blanks
    return entry

def compact(value):
    return json.dumps(value, separators=(",", ":"))

def defense_containment(threat_type, target_resource):
    """The steps for one kind of threat, with the AWS command beside each one that has a command"""
    bucket, key, instance = (str(target_resource) or blank for blank in ("BUCKET", "KEY_ID", "INSTANCE_ID"))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    playbooks = {
        "exposed_bucket": {
            "actions": [
                step(1, "Block public access to the bucket", True, "aws", "s3api", "put-public-access-block", "--bucket", bucket,
                     "--public-access-block-configuration", "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"),
                step(2, "Turn on access logging", True, "aws", "s3api", "put-bucket-logging", "--bucket", bucket,
                     "--bucket-logging-status", compact({"LoggingEnabled": {"TargetBucket": "LOG_BUCKET", "TargetPrefix": f"{bucket}/"}})),
                step(3, "Scan the contents for sensitive data", True, "aws", "macie2", "create-classification-job", "--job-type", "ONE_TIME", "--name", f"exposed-{bucket}",
                     "--s3-job-definition", compact({"bucketDefinitions": [{"accountId": "ACCOUNT_ID", "buckets": [bucket]}]})),
                step(4, "Tell the security team", True, "aws", "sns", "publish", "--topic-arn", "TOPIC_ARN",
                     "--message", f"The bucket {bucket} was public and is now blocked"),
                step(5, "Review the files by hand", False)
            ],
            "sla": "15 minutes"
        },
        "compromised_credentials": {
            "actions": [
                step(1, "Disable the access key", True, "aws", "iam", "update-access-key", "--user-name", "USER_NAME", "--access-key-id", key, "--status", "Inactive"),
                # the policy refuses every session that began before now
                step(2, "Revoke the sessions of each role the key could use", True, "aws", "iam", "put-role-policy", "--role-name", "ROLE_NAME",
                     "--policy-name", "AWSRevokeOlderSessions", "--policy-document",
                     compact({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": ["*"], "Resource": ["*"],
                                                                      "Condition": {"DateLessThan": {"aws:TokenIssueTime": now}}}]})),
                step(3, "Read CloudTrail for what the key was used for", True),
                step(4, "Rotate the other credentials of the account", False),
                step(5, "Examine the resources that were touched", False)
            ],
            "sla": "5 minutes"
        },
        "ssrf_metadata": {
            "actions": [
                step(1, "Require IMDSv2, which asks for a token first", True, "aws", "ec2", "modify-instance-metadata-options", "--instance-id", instance, "--http-tokens", "required"),
                step(2, "Restrict outbound traffic in the security group", True),
                step(3, "Fix the SSRF fault in the application", False),
                step(4, "Rotate the credentials of the instance role", True),
                step(5, "Check every other instance for IMDSv1", True)
            ],
            "sla": "10 minutes"
        }
    }

    pb = playbooks.get(threat_type, {"actions": [step(1, "Hand it to the security team", False)], "sla": "30 minutes"})

    return {
        "threat_type": threat_type,
        "target_resource": target_resource,
        "containment_playbook": pb,
        "auto_actions": sum(1 for a in pb["actions"] if a.get("auto")),
        "manual_actions": sum(1 for a in pb["actions"] if not a.get("auto")),
        "estimated_containment_time": pb["sla"],
        "timestamp": datetime.now().isoformat()
    }

def defense_deception(cloud_provider):
    """Five decoys, where to put each one and what tells you it was touched"""
    return {
        "cloud_provider": cloud_provider,
        "honeytokens": [
            {"type": "AWS Access Key", "deployment": "A false AWS key in an .env file, a Git repository or a bucket", "detection": "A CloudTrail alert when the key is used", "mitre": "T1552 Unsecured Credentials"},
            {"type": "Honey S3 Bucket", "deployment": "A bucket with a tempting name, such as backup-prod or db-dump", "detection": "The access log of S3, with a CloudWatch alarm", "mitre": "T1530 Data from Cloud Storage"},
            {"type": "Honey Database", "deployment": "A decoy RDS database filled with invented records", "detection": "VPC flow logs, and an alert on any connection", "mitre": "T1213 Data from Information Repositories"},
            {"type": "Canary Tokens", "deployment": "A DNS or HTTP canary inside documents and settings files", "detection": "A call to Canarytokens.org when it is opened", "mitre": "T1005 Data from Local System"},
            {"type": "Honey Lambda", "deployment": "A function with a tempting name, such as process-payments", "detection": "A CloudWatch alert when it is invoked", "mitre": "T1648 Serverless Execution"}
        ],
        "deployment_priority": "Put one wherever an intruder would look for keys or data",
        "timestamp": datetime.now().isoformat()
    }

def defense_cis_cloud(cloud_provider):
    """A short list of checks after the CIS benchmark. The numbers are our own, because those of CIS change from one edition to the next"""
    checks = {
        "AWS": [
            {"id": "AWS-1", "check": "Root account MFA", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "AWS-2", "check": "No root access keys", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "AWS-3", "check": "CloudTrail enabled in all regions", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "AWS-4", "check": "S3 bucket access logging", "status": "CHECK", "severity": "HIGH"},
            {"id": "AWS-5", "check": "CloudWatch log metric filters", "status": "CHECK", "severity": "MEDIUM"},
            {"id": "AWS-6", "check": "No unrestricted SSH (0.0.0.0/0)", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "AWS-7", "check": "Default VPC not in use", "status": "CHECK", "severity": "HIGH"},
            {"id": "AWS-8", "check": "Network ACLs configured", "status": "CHECK", "severity": "MEDIUM"}
        ],
        "Azure": [
            {"id": "AZURE-1", "check": "MFA for privileged users", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "AZURE-2", "check": "No guest users with the owner role", "status": "CHECK", "severity": "HIGH"},
            {"id": "AZURE-3", "check": "Microsoft Defender for Cloud enabled", "status": "CHECK", "severity": "HIGH"},
            {"id": "AZURE-4", "check": "Public access to storage accounts disabled", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "AZURE-5", "check": "Network flow logs enabled", "status": "CHECK", "severity": "MEDIUM"},
            {"id": "AZURE-6", "check": "Activity log alert for policy changes", "status": "CHECK", "severity": "HIGH"}
        ],
        "GCP": [
            {"id": "GCP-1", "check": "Corporate login used (no Gmail)", "status": "CHECK", "severity": "HIGH"},
            {"id": "GCP-2", "check": "Service account keys rotated", "status": "CHECK", "severity": "HIGH"},
            {"id": "GCP-3", "check": "Cloud audit logging enabled", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "GCP-4", "check": "Default network not used", "status": "CHECK", "severity": "HIGH"},
            {"id": "GCP-5", "check": "Cloud Storage buckets not public", "status": "CHECK", "severity": "CRITICAL"},
            {"id": "GCP-6", "check": "Cloud Monitoring alerts configured", "status": "CHECK", "severity": "MEDIUM"}
        ]
    }

    return {
        "cloud_provider": cloud_provider,
        "benchmark": f"CIS {cloud_provider} Foundations Benchmark",
        "checks": checks.get(cloud_provider, []),
        "total_checks": len(checks.get(cloud_provider, [])),
        "timestamp": datetime.now().isoformat()
    }

TOOLS = {
    "defense_rate_limit": {"description": "The kind of traffic behind a number of requests per minute, and a limit for it", "parameters": {"api_endpoint": {"type": "string"}, "requests_per_minute": {"type": "integer"}}},
    "defense_anomaly": {"description": "A score from 0 to 100 for a list of events", "parameters": {"events": {"type": "array"}}},
    "defense_containment": {"description": "The containment steps for exposed_bucket, compromised_credentials or ssrf_metadata", "parameters": {"threat_type": {"type": "string"}, "target_resource": {"type": "string"}}},
    "defense_deception": {"description": "Five decoys and the alert each one raises", "parameters": {"cloud_provider": {"type": "string"}}},
    "defense_cis_cloud": {"description": "A short list of checks after the CIS benchmark of AWS, Azure or GCP", "parameters": {"cloud_provider": {"type": "string"}}}
}

class DefenseHandler(BaseHTTPRequestHandler):
    def other_site(self):
        """A page of another website must not reach these tools through the visitor's browser."""
        origin = self.headers.get("Origin")
        return origin is not None and urlparse(origin).hostname not in ("localhost", "127.0.0.1", "::1")

    def allow_origin(self):
        origin = self.headers.get("Origin")
        if origin and not self.other_site():
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")

    def do_POST(self):
        if self.other_site():
            self.send_json({"error": "Requests from other websites are refused"}, 403); return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try: req = json.loads(body)
        except: self.send_json({"error": "Invalid JSON"}, 400); return
        method, params = req.get("method", ""), req.get("params", {})
        if method == "tools/list":
            self.send_json({"tools": [{"name": k, **v} for k, v in TOOLS.items()]})
        elif method == "tools/call":
            name, args = params.get("name", ""), params.get("arguments", {})
            fns = {
                "defense_rate_limit": lambda: defense_rate_limit(args.get("api_endpoint",""), args.get("requests_per_minute",0)),
                "defense_anomaly": lambda: defense_anomaly(args.get("events",[])),
                "defense_containment": lambda: defense_containment(args.get("threat_type",""), args.get("target_resource","")),
                "defense_deception": lambda: defense_deception(args.get("cloud_provider","AWS")),
                "defense_cis_cloud": lambda: defense_cis_cloud(args.get("cloud_provider","AWS"))
            }
            self.send_json({"result": fns.get(name, lambda: {"error": f"Unknown: {name}"})()})
        else:
            self.send_json({"error": f"Unknown: {method}"}, 404)

    def send_json(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.allow_origin()
        self.end_headers()
        self.wfile.write(json.dumps(data,indent=2,default=str).encode())

    def do_OPTIONS(self):
        self.send_response(403 if self.other_site() else 200)
        self.allow_origin()
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def log_message(self, f, *a): print(f"[defence] {datetime.now().strftime('%H:%M:%S')} {f%a}")

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=9091)
    p.add_argument("--host", default="127.0.0.1", help="Address to listen on, this machine only if left out")
    a = p.parse_args()
    print(f"CloudMCP Arsenal, defence server {VERSION}\n{len(TOOLS)} tools, listening on {a.host}:{a.port}\n")
    HTTPServer((a.host, a.port), DefenseHandler).serve_forever()
