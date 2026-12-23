"""The texts of the page and the answers of the servers agree. python3 -m unittest discover tests"""

import html
import importlib.util
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(*path):
    spec = importlib.util.spec_from_file_location(path[-1][:-3], os.path.join(ROOT, "scripts", *path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


defence, recon = load("defenses", "cloud_defense_server.py"), load("mcp-servers", "cloud_recon_server.py")
with open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8") as f:
    PAGE = html.unescape(re.sub(r"<[^>]+>", "", f.read()))


class Answers(unittest.TestCase):
    def test_the_steps_on_the_page_are_the_answer_of_the_server(self):
        # the policy of a stolen key carries the moment it was asked for, and that is not compared
        same = lambda text: re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "NOW", text)
        page = same(PAGE)
        for threat, resource in (("exposed_bucket", "example-shop-files"), ("compromised_credentials", "AKIAIOSFODNN7EXAMPLE"), ("ssrf_metadata", "i-0123456789abcdef0")):
            answer = defence.defense_containment(threat, resource)["containment_playbook"]
            self.assertIn(answer["sla"], page)
            for step in answer["actions"]:
                self.assertIn(step["action"], page)
                self.assertIn(same(step.get("command", "")), page)

    def test_the_page_names_every_tool(self):
        for name in (*recon.TOOLS, *defence.TOOLS):
            self.assertIn(name, PAGE)

    def test_the_first_phases_use_the_tools_of_the_server(self):
        for phase in recon.cloud_attack_playbook("example.com", [])["phases"][:3]:
            self.assertLessEqual(set(phase["tools"]), set(recon.TOOLS))

    def test_a_limit_leaves_room_for_a_person(self):
        for number in (0, 1, 59, 100, 20000):
            limit = re.search(r"to (\d+) requests", defence.defense_rate_limit("/", number)["defense_actions"][0])
            self.assertGreaterEqual(int(limit.group(1)), 60)


if __name__ == "__main__":
    unittest.main()
