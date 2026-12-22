"""Tests of the defence server. They read the commands and run none. python3 -m unittest discover tests"""

import importlib.util
import json
import os
import re
import shlex
import unittest
from datetime import datetime, timedelta, timezone

SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "defenses", "cloud_defense_server.py")
spec = importlib.util.spec_from_file_location("cloud_defense_server", SERVER)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

THREATS = ("exposed_bucket", "compromised_credentials", "ssrf_metadata")


def steps(threat, resource):
    return [s for s in server.defense_containment(threat, resource)["containment_playbook"]["actions"] if "command" in s]


class Commands(unittest.TestCase):
    def test_nothing_is_left_out(self):
        for threat in THREATS:
            for s in steps(threat, "my-thing"):
                self.assertNotIn("...", s["command"])
                self.assertNotIn("{resource}", s["command"])

    def test_the_first_step_names_the_resource(self):
        for threat in THREATS:
            self.assertIn("my-thing", shlex.split(steps(threat, "my-thing")[0]["command"]))

    def test_what_is_left_to_the_reader_is_listed(self):
        blanks = {s["step"]: s.get("fill_in") for s in steps("exposed_bucket", "my-thing")}
        self.assertEqual(blanks, {1: None, 2: ["LOG_BUCKET"], 3: ["ACCOUNT_ID"], 4: ["TOPIC_ARN"]})
        self.assertEqual(steps("ssrf_metadata", "")[0]["fill_in"], ["INSTANCE_ID"])

    def test_a_hostile_name_stays_one_word(self):
        name = "x'; rm -rf ~ #"
        for threat in THREATS:
            self.assertIn(name, shlex.split(steps(threat, name)[0]["command"]))

    def test_the_documents_are_json(self):
        logging, scan = (json.loads(shlex.split(s["command"])[-1]) for s in steps("exposed_bucket", "my-thing")[1:3])
        self.assertEqual(logging["LoggingEnabled"], {"TargetBucket": "LOG_BUCKET", "TargetPrefix": "my-thing/"})
        self.assertEqual(scan["bucketDefinitions"], [{"accountId": "ACCOUNT_ID", "buckets": ["my-thing"]}])

    def test_the_policy_ends_the_sessions_that_began_before_now(self):
        policy = json.loads(shlex.split(steps("compromised_credentials", "KEY-1")[1]["command"])[-1])["Statement"][0]
        self.assertEqual(policy["Effect"], "Deny")
        until = policy["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
        self.assertTrue(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", until))
        age = datetime.now(timezone.utc) - datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertLess(age, timedelta(minutes=1))

    def test_an_unknown_threat_goes_to_a_person(self):
        self.assertEqual(server.defense_containment("other", "x")["manual_actions"], 1)


if __name__ == "__main__":
    unittest.main()
