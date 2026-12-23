#!/usr/bin/env python3
"""
CloudMCP Arsenal, the recon server.
Seven tools that show what an outsider sees of a cloud account. It answers the two MCP methods
tools/list and tools/call as plain JSON over HTTP.

  cloud_s3_enum            an S3 bucket: does it exist, does it list its files, are sensitive names readable
  cloud_metadata           the metadata addresses of four providers, asked from this machine
  cloud_cert_transparency  names under a domain in the public certificate logs
  cloud_waf_detect         firewall or content network in front of a page, from its headers
  cloud_dns_provider       the provider behind a domain, from its DNS records
  cloud_iam_misconfig      a checklist of identity settings
  cloud_attack_playbook    the phases of a cloud attack, with their ATT&CK numbers

Use it only on accounts and domains you own or have written permission to test.

Author: Ali AlEnezi (@SiteQ8)
"""

import json, socket, ssl, subprocess, urllib.request, urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from datetime import datetime
import re, sys

VERSION = "1.0"

def cloud_s3_enum(bucket_name):
    """An S3 bucket: whether it exists, lists its files or holds sensitive names"""
    results = {"bucket": bucket_name, "findings": [], "risk": "UNKNOWN"}
    urls = [
        f"https://{bucket_name}.s3.amazonaws.com",
        f"https://s3.amazonaws.com/{bucket_name}",
    ]
    for url in urls:
        try:
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "CloudMCP-Arsenal/1.0")
            resp = urllib.request.urlopen(req, timeout=8)
            body = resp.read(2048).decode(errors="ignore")
            if "<ListBucketResult" in body:
                results["findings"].append({"severity": "CRITICAL", "finding": f"Anyone can list the files of the bucket {bucket_name}", "evidence": body[:200]})
                results["risk"] = "CRITICAL"
            elif resp.status == 200:
                results["findings"].append({"severity": "HIGH", "finding": f"Anyone can open the bucket {bucket_name}"})
                results["risk"] = "HIGH"
            break
        except urllib.error.HTTPError as e:
            if e.code == 403:
                results["findings"].append({"severity": "INFO", "finding": "The bucket exists and refuses strangers (403)"})
                results["risk"] = "LOW"
            elif e.code == 404:
                results["findings"].append({"severity": "INFO", "finding": "There is no bucket of this name"})
            if e.code in (403, 404):
                break  # the second address would only say the same again
        except Exception as e:
            results["findings"].append({"severity": "INFO", "finding": str(e)})

    # the six names that are asked for
    for path in [".env", "config.json", "credentials", "backup.sql", "database.sql", ".git/HEAD"]:
        try:
            url = f"https://{bucket_name}.s3.amazonaws.com/{path}"
            req = urllib.request.Request(url, method="HEAD")
            resp = urllib.request.urlopen(req, timeout=5)
            if resp.status == 200:
                results["findings"].append({"severity": "CRITICAL", "finding": f"Anyone can read the file {path}", "url": url})
                results["risk"] = "CRITICAL"
        except Exception:
            pass

    results["timestamp"] = datetime.now().isoformat()
    return results

def cloud_metadata(target_url):
    """The metadata addresses of four providers, asked from this machine"""
    results = {"target": target_url, "findings": [], "cloud_provider": "unknown"}

    metadata_endpoints = {
        "AWS": ["http://169.254.169.254/latest/meta-data/", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
        "GCP": ["http://metadata.google.internal/computeMetadata/v1/"],
        "Azure": ["http://169.254.169.254/metadata/instance?api-version=2021-02-01"],
        "DigitalOcean": ["http://169.254.169.254/metadata/v1/"]
    }

    for provider, endpoints in metadata_endpoints.items():
        for ep in endpoints:
            try:
                req = urllib.request.Request(ep, method="GET")
                if provider == "GCP":
                    req.add_header("Metadata-Flavor", "Google")
                if provider == "Azure":
                    req.add_header("Metadata", "true")
                resp = urllib.request.urlopen(req, timeout=3)
                body = resp.read(1024).decode(errors="ignore")
                results["cloud_provider"] = provider
                results["findings"].append({
                    "severity": "CRITICAL",
                    "finding": f"The metadata service of {provider} answers",
                    "endpoint": ep,
                    "data_sample": body[:200]
                })
            except Exception:
                pass

    if not results["findings"]:
        results["findings"].append({"severity": "INFO", "finding": "No metadata service answered: this machine is not in a cloud, or the service is restricted"})

    results["mitre"] = "T1552.005 Cloud Instance Metadata API"
    results["timestamp"] = datetime.now().isoformat()
    return results

def cloud_cert_transparency(domain):
    """Names under a domain in the public certificate logs"""
    results = {"domain": domain, "certificates": [], "subdomains": []}

    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "CloudMCP-Arsenal/1.0")
        resp = urllib.request.urlopen(req, timeout=15)
        data = json.loads(resp.read().decode())

        seen = set()
        for cert in data[:100]:
            name = cert.get("name_value", "")
            for n in name.split("\n"):
                n = n.strip().lower()
                if n and n not in seen and domain in n:
                    seen.add(n)

        results["subdomains"] = sorted(seen)
        results["total_certs"] = len(data)
        results["unique_subdomains"] = len(results["subdomains"])

        # the names that point to a cloud service
        cloud_indicators = {
            "s3": "AWS S3", "cloudfront": "AWS CloudFront", "elasticbeanstalk": "AWS EB",
            "azurewebsites": "Azure", "blob.core": "Azure Blob", "cloudapp": "Azure VM",
            "googleapis": "GCP", "appspot": "GCP App Engine", "firebaseapp": "Firebase",
            "herokuapp": "Heroku", "netlify": "Netlify", "vercel": "Vercel"
        }
        results["cloud_services"] = []
        for sub in results["subdomains"]:
            for indicator, service in cloud_indicators.items():
                if indicator in sub:
                    results["cloud_services"].append({"subdomain": sub, "service": service})

    except Exception as e:
        results["error"] = str(e)

    results["timestamp"] = datetime.now().isoformat()
    return results

def cloud_waf_detect(url):
    """The firewall or content network in front of a page, from its headers"""
    results = {"url": url, "waf_detected": False, "findings": []}

    try:
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "CloudMCP-Arsenal/1.0")
        resp = urllib.request.urlopen(req, timeout=10)
        headers = resp.headers  # reads a name in capitals or not

        waf_signatures = {
            "cloudflare": {"headers": ["cf-ray", "cf-cache-status"], "name": "Cloudflare"},
            "aws_waf": {"headers": ["x-amzn-requestid", "x-amz-cf-id"], "name": "AWS WAF/CloudFront"},
            "akamai": {"headers": ["x-akamai-transformed"], "name": "Akamai"},
            "azure_fd": {"headers": ["x-azure-ref", "x-fd-healthprobe"], "name": "Azure Front Door"},
            "fastly": {"headers": ["x-served-by", "x-fastly-request-id"], "name": "Fastly"},  # X-Cache is sent by CloudFront too
            "imperva": {"headers": ["x-iinfo"], "name": "Imperva/Incapsula"},
            "sucuri": {"headers": ["x-sucuri-id"], "name": "Sucuri WAF"}
        }

        for waf_id, sig in waf_signatures.items():
            for h in sig["headers"]:
                if h in headers:
                    results["waf_detected"] = True
                    results["findings"].append({
                        "waf": sig["name"],
                        "evidence": f"Header {h} present",
                        "value": headers[h]
                    })

        # some name themselves in the Server header
        server = headers.get("Server", "")
        if server:
            results["server"] = server
            if "cloudflare" in server.lower():
                results["waf_detected"] = True
            elif "AkamaiGHost" in server:
                results["waf_detected"] = True

    except urllib.error.HTTPError as e:
        results["http_error"] = e.code
        if e.code == 403:
            results["findings"].append({"waf": "Unknown", "evidence": "403 Forbidden, probably a firewall"})
            results["waf_detected"] = True
    except Exception as e:
        results["error"] = str(e)

    results["timestamp"] = datetime.now().isoformat()
    return results

def cloud_dns_provider(domain):
    """The provider behind a domain, from its DNS records"""
    results = {"domain": domain, "providers": [], "records": {}}

    cloud_patterns = {
        "amazonaws.com": "AWS", "awsdns": "AWS Route53",
        "azure": "Microsoft Azure", "microsoft.com": "Microsoft",
        "googledomains": "Google", "google.com": "GCP",
        "cloudflare": "Cloudflare", "ns.cloudflare": "Cloudflare DNS",
        "digitalocean": "DigitalOcean",
        "linode": "Linode/Akamai"
    }

    for rtype in ["A", "NS", "CNAME", "MX"]:
        try:
            out = subprocess.check_output(["dig", "+short", rtype, domain], timeout=8, stderr=subprocess.DEVNULL).decode().strip()
            if out:
                results["records"][rtype] = out.split("\n")
                for line in out.split("\n"):
                    for pattern, provider in cloud_patterns.items():
                        if pattern in line.lower():
                            if provider not in results["providers"]:
                                results["providers"].append(provider)
        except Exception:
            pass

    results["timestamp"] = datetime.now().isoformat()
    return results

def cloud_iam_misconfig():
    """A checklist of 12 identity settings"""
    return {
        "title": "Checklist of identity settings in the cloud",
        "checks": [
            {"id": "IAM-001", "check": "Root account MFA enabled", "severity": "CRITICAL", "cloud": "AWS"},
            {"id": "IAM-002", "check": "No access keys for root account", "severity": "CRITICAL", "cloud": "AWS"},
            {"id": "IAM-003", "check": "Unused credentials disabled (90 days)", "severity": "HIGH", "cloud": "ALL"},
            {"id": "IAM-004", "check": "Password policy enforces complexity", "severity": "MEDIUM", "cloud": "ALL"},
            {"id": "IAM-005", "check": "No wildcard (*) in IAM policies", "severity": "CRITICAL", "cloud": "AWS"},
            {"id": "IAM-006", "check": "Service accounts use least privilege", "severity": "HIGH", "cloud": "ALL"},
            {"id": "IAM-007", "check": "Cross-account access reviewed", "severity": "HIGH", "cloud": "AWS/GCP"},
            {"id": "IAM-008", "check": "Conditional access policies enabled", "severity": "HIGH", "cloud": "Azure"},
            {"id": "IAM-009", "check": "API keys rotated regularly", "severity": "MEDIUM", "cloud": "ALL"},
            {"id": "IAM-010", "check": "CloudTrail/Activity Log enabled", "severity": "CRITICAL", "cloud": "ALL"},
            {"id": "IAM-011", "check": "No public S3/Blob/GCS buckets", "severity": "CRITICAL", "cloud": "ALL"},
            {"id": "IAM-012", "check": "MFA for privileged operations", "severity": "HIGH", "cloud": "ALL"}
        ],
        "mitre_techniques": ["T1078 Valid Accounts", "T1098 Account Manipulation", "T1552 Unsecured Credentials"],
        "timestamp": datetime.now().isoformat()
    }

def cloud_attack_playbook(target, findings):
    """The six phases of a cloud attack with their ATT&CK numbers, and a risk level from the findings"""
    playbook = {"target": target, "phases": [], "risk": "UNKNOWN"}

    playbook["phases"] = [
        {
            "phase": "1. Identify the provider",
            "objective": "To know whose cloud it is",
            "tools": ["cloud_dns_provider", "cloud_waf_detect", "cloud_cert_transparency"],
            "mitre": "T1590 Gather Victim Network Information"
        },
        {
            "phase": "2. Map the surface",
            "objective": "Buckets, functions and APIs that answer",
            "tools": ["cloud_s3_enum", "cloud_cert_transparency"],
            "mitre": "T1595 Active Scanning"
        },
        {
            "phase": "3. Collect credentials",
            "objective": "Keys in files, and roles from the metadata service",
            "tools": ["cloud_metadata", "cloud_s3_enum"],
            "mitre": "T1552.005 Cloud Instance Metadata API"
        },
        {
            "phase": "4. Get in",
            "objective": "A weak service, or a key that works",
            "tools": ["Exposed APIs", "Default credentials", "SSRF to metadata"],
            "mitre": "T1190 Exploit Public-Facing Application"
        },
        {
            "phase": "5. Move and rise",
            "objective": "Other accounts, by way of roles and policies",
            "tools": ["IAM policy abuse", "Cross-account roles", "Service account impersonation"],
            "mitre": "T1078.004 Cloud Accounts"
        },
        {
            "phase": "6. Take the data",
            "objective": "Copies of storage, snapshots and logs",
            "tools": ["S3 sync", "Database snapshots", "Log downloads"],
            "mitre": "T1537 Transfer Data to Cloud Account"
        }
    ]

    critical_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    if critical_count > 0:
        playbook["risk"] = "CRITICAL"
    elif any(f.get("severity") == "HIGH" for f in findings):
        playbook["risk"] = "HIGH"
    else:
        playbook["risk"] = "MEDIUM"

    playbook["timestamp"] = datetime.now().isoformat()
    return playbook


TOOLS = {
    "cloud_s3_enum": {"description": "An S3 bucket: whether it exists, lists its files or holds sensitive names", "parameters": {"bucket_name": {"type": "string"}}},
    "cloud_metadata": {"description": "The metadata addresses of AWS, Google Cloud, Azure and DigitalOcean, asked from the machine of this server", "parameters": {"target_url": {"type": "string"}}},
    "cloud_cert_transparency": {"description": "Names under a domain in the certificate logs, with the cloud services among them", "parameters": {"domain": {"type": "string"}}},
    "cloud_waf_detect": {"description": "The firewall or content network in front of a page, from its headers", "parameters": {"url": {"type": "string"}}},
    "cloud_dns_provider": {"description": "The provider behind a domain, from its DNS records", "parameters": {"domain": {"type": "string"}}},
    "cloud_iam_misconfig": {"description": "Checklist of 12 identity settings for AWS, Azure and Google Cloud", "parameters": {}},
    "cloud_attack_playbook": {"description": "The six phases of a cloud attack with their ATT&CK numbers, and a risk level from the findings", "parameters": {"target": {"type": "string"}, "findings": {"type": "array"}}},
}

class MCPHandler(BaseHTTPRequestHandler):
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
        try:
            req = json.loads(body)
        except:
            self.send_json({"error": "Invalid JSON"}, 400); return

        method = req.get("method", "")
        params = req.get("params", {})

        if method == "tools/list":
            self.send_json({"tools": [{"name": k, **v} for k, v in TOOLS.items()]})
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments", {})
            result = self.call_tool(name, args)
            self.send_json({"result": result})
        else:
            self.send_json({"error": f"Unknown: {method}"}, 404)

    def call_tool(self, name, args):
        try:
            fns = {
                "cloud_s3_enum": lambda: cloud_s3_enum(args.get("bucket_name", "")),
                "cloud_metadata": lambda: cloud_metadata(args.get("target_url", "")),
                "cloud_cert_transparency": lambda: cloud_cert_transparency(args.get("domain", "")),
                "cloud_waf_detect": lambda: cloud_waf_detect(args.get("url", "")),
                "cloud_dns_provider": lambda: cloud_dns_provider(args.get("domain", "")),
                "cloud_iam_misconfig": lambda: cloud_iam_misconfig(),
                "cloud_attack_playbook": lambda: cloud_attack_playbook(args.get("target", ""), args.get("findings", []))
            }
            return fns.get(name, lambda: {"error": f"Unknown tool: {name}"})()
        except Exception as e:
            return {"error": str(e)}

    def send_json(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.allow_origin()
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2, default=str).encode())

    def do_OPTIONS(self):
        self.send_response(403 if self.other_site() else 200)
        self.allow_origin()
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def log_message(self, f, *a): print(f"[recon] {datetime.now().strftime('%H:%M:%S')} {f%a}")

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=9090)
    p.add_argument("--host", default="127.0.0.1", help="Address to listen on, this machine only if left out")
    a = p.parse_args()
    print(f"CloudMCP Arsenal, recon server {VERSION}\n{len(TOOLS)} tools, listening on {a.host}:{a.port}\nUse it only on accounts and domains you own or have written permission to test.\n")
    HTTPServer((a.host, a.port), MCPHandler).serve_forever()
