"""Tests of the recon server. They ask nobody: each answer from outside is a made-up one. python3 -m unittest discover tests"""

import importlib.util
import json
import os
import unittest
import urllib.error
from email.message import Message
from unittest.mock import patch

SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "mcp-servers", "cloud_recon_server.py")
spec = importlib.util.spec_from_file_location("cloud_recon_server", SERVER)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class Reply:
    def __init__(self, body=b"", **headers):
        self.status, self.body, self.headers = 200, body, Message()
        for name, value in headers.items():
            self.headers[name.replace("_", "-")] = value

    def read(self, size=-1):
        return self.body


def outside(answer):
    """Every request of the server gets this answer: a reply, or an error to raise"""
    def urlopen(req, timeout=None):
        got = answer(req.full_url) if callable(answer) else answer
        if isinstance(got, Exception):
            raise got
        return got
    return patch.object(server.urllib.request, "urlopen", side_effect=urlopen)


def refused(code):
    return urllib.error.HTTPError("https://bucket.example", code, "", None, None)


class Buckets(unittest.TestCase):
    def test_a_closed_or_missing_bucket_is_said_once(self):
        for code, words in ((403, "refuses strangers"), (404, "no bucket of this name")):
            with outside(refused(code)):
                findings = server.cloud_s3_enum("my-bucket")["findings"]
            self.assertEqual(len(findings), 1)
            self.assertIn(words, findings[0]["finding"])

    def test_the_second_address_is_asked_when_the_first_cannot_be_reached(self):
        with outside(lambda url: OSError("no route") if "my-bucket.s3" in url else refused(403)):
            findings = server.cloud_s3_enum("my-bucket")["findings"]
        self.assertEqual([f["finding"] for f in findings], ["no route", "The bucket exists and refuses strangers (403)"])

    def test_an_open_bucket_and_a_readable_file(self):
        def answer(url):
            return Reply(b"<ListBucketResult>") if url.endswith(".com") else Reply() if url.endswith("/.env") else refused(404)
        with outside(answer):
            result = server.cloud_s3_enum("my-bucket")
        self.assertEqual([f["finding"] for f in result["findings"]], ["Anyone can list the files of the bucket my-bucket", "Anyone can read the file .env"])
        self.assertEqual(result["risk"], "CRITICAL")


class Headers(unittest.TestCase):
    def names(self, **headers):
        with outside(Reply(**headers)):
            return [(f["waf"], f["value"]) for f in server.cloud_waf_detect("https://shop.example")["findings"]]

    def test_the_value_is_kept_whatever_the_capitals(self):
        self.assertEqual(self.names(CF_RAY="8f0a-KWI"), [("Cloudflare", "8f0a-KWI")])

    def test_cloudfront_is_not_called_fastly(self):
        self.assertEqual(self.names(X_Cache="Hit from cloudfront", X_Amz_Cf_Id="abc"), [("AWS WAF/CloudFront", "abc")])

    def test_fastly_has_its_own_headers(self):
        self.assertEqual(self.names(X_Served_By="cache-dxb1"), [("Fastly", "cache-dxb1")])


class Certificates(unittest.TestCase):
    def test_names_come_sorted_and_once(self):
        found = [{"name_value": "www.shop.example\n*.shop.example"}, {"name_value": "WWW.shop.example\nfiles.s3.shop.example"}]
        with outside(Reply(json.dumps(found).encode())):
            result = server.cloud_cert_transparency("shop.example")
        self.assertEqual(result["subdomains"], ["*.shop.example", "files.s3.shop.example", "www.shop.example"])
        self.assertEqual(result["cloud_services"], [{"subdomain": "files.s3.shop.example", "service": "AWS S3"}])

    def test_a_failed_search_answers_with_an_empty_list(self):
        with outside(OSError("no route")):
            self.assertEqual(json.loads(json.dumps(server.cloud_cert_transparency("shop.example")))["subdomains"], [])


if __name__ == "__main__":
    unittest.main()
