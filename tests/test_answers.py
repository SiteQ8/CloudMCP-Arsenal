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
    def test_the_answer_on_the_page_is_the_answer_of_the_server(self):
        answer = defence.defense_anomaly([{"requests_per_hour": 400, "unique_endpoints": 64, "sequential_scanning": True}])
        for line in answer["anomalies"]:
            for field in ("type", "severity", "detail"):
                self.assertIn(f'"{field}": "{line[field]}"', PAGE)
        self.assertIn(f'"risk_score": {answer["risk_score"]}', PAGE)

    def test_the_phases_on_the_page_are_those_of_the_server(self):
        for number, phase in enumerate(recon.cloud_attack_playbook("example.com", [])["phases"], 1):
            self.assertIn(phase["phase"], PAGE)
            self.assertIn(phase["objective"], PAGE)
            if number < 4:
                self.assertLessEqual(set(phase["tools"]), set(recon.TOOLS))

    def test_a_limit_leaves_room_for_a_person(self):
        for number in (0, 1, 59, 100, 20000):
            limit = re.search(r"to (\d+) requests", defence.defense_rate_limit("/", number)["defense_actions"][0])
            self.assertGreaterEqual(int(limit.group(1)), 60)


if __name__ == "__main__":
    unittest.main()
