import json
import tempfile
import unittest
from pathlib import Path

from core.scenario_loader import ScenarioLoader, ScenarioLoadError


PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVENT_SCHEMA = PROJECT_ROOT / "schemas" / "network_event.schema.json"


def valid_event(event_id="TEST-EVENT-001"):
    return {
        "event_id": event_id,
        "timestamp": "2026-12-07T02:00:00Z",
        "event_type": "connection",
        "protocol": "TCP",
        "direction": "outbound",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.30",
    }


def valid_scenario(
    scenario_id="TEST-SCENARIO-001",
    event_id="TEST-EVENT-001",
):
    return {
        "scenario_id": scenario_id,
        "description": "Temporary scenario for loader testing",
        "expected_classification": "benign",
        "events": [valid_event(event_id)],
    }


class TestScenarioLoader(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        (self.root / "schemas").mkdir()
        (self.root / "data" / "scenarios" / "benign").mkdir(
            parents=True
        )
        (self.root / "data" / "scenarios" / "malicious").mkdir(
            parents=True
        )

        schema = json.loads(
            EVENT_SCHEMA.read_text(encoding="utf-8")
        )

        (self.root / "schemas" / "network_event.schema.json").write_text(
            json.dumps(schema),
            encoding="utf-8",
        )

        self.benign_dir = self.root / "data" / "scenarios" / "benign"
        self.malicious_dir = self.root / "data" / "scenarios" / "malicious"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_scenario(self, folder, filename, scenario):
        path = folder / filename
        path.write_text(json.dumps(scenario), encoding="utf-8")
        return path

    def make_loader(self):
        return ScenarioLoader(project_root=self.root)

    def test_load_valid_scenario(self):
        self.write_scenario(
            self.benign_dir,
            "valid.json",
            valid_scenario(),
        )

        scenarios = self.make_loader().load_all()

        self.assertEqual(len(scenarios), 1)
        self.assertEqual(
            scenarios[0]["scenario_id"],
            "TEST-SCENARIO-001",
        )

    def test_reject_invalid_json(self):
        (self.benign_dir / "invalid.json").write_text(
            '{"scenario_id": ',
            encoding="utf-8",
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_classification_mismatch(self):
        scenario = valid_scenario()
        scenario["expected_classification"] = "malicious"

        self.write_scenario(
            self.benign_dir,
            "wrong_classification.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_invalid_event(self):
        scenario = valid_scenario()
        scenario["events"][0]["destination_port"] = 70000

        self.write_scenario(
            self.benign_dir,
            "invalid_event.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_duplicate_scenario_id(self):
        self.write_scenario(
            self.benign_dir,
            "first.json",
            valid_scenario("DUPLICATE-ID", "EVENT-001"),
        )

        self.write_scenario(
            self.malicious_dir,
            "second.json",
            {
                **valid_scenario("DUPLICATE-ID", "EVENT-002"),
                "expected_classification": "malicious",
            },
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_duplicate_event_id(self):
        self.write_scenario(
            self.benign_dir,
            "first.json",
            valid_scenario("SCENARIO-001", "DUPLICATE-EVENT"),
        )

        self.write_scenario(
            self.malicious_dir,
            "second.json",
            {
                **valid_scenario("SCENARIO-002", "DUPLICATE-EVENT"),
                "expected_classification": "malicious",
            },
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_empty_events(self):
        scenario = valid_scenario()
        scenario["events"] = []

        self.write_scenario(
            self.benign_dir,
            "empty_events.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()


    def test_reject_non_object_scenario(self):
        (self.benign_dir / "non_object.json").write_text(
            json.dumps(["not", "an", "object"]),
            encoding="utf-8",
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_missing_scenario_field(self):
        scenario = valid_scenario()
        del scenario["description"]

        self.write_scenario(
            self.benign_dir,
            "missing_field.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_unexpected_scenario_field(self):
        scenario = valid_scenario()
        scenario["unexpected"] = "not allowed"

        self.write_scenario(
            self.benign_dir,
            "unexpected_field.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()

    def test_reject_non_string_scenario_id(self):
        scenario = valid_scenario()
        scenario["scenario_id"] = ["invalid", "id"]

        self.write_scenario(
            self.benign_dir,
            "invalid_id.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()


    def test_reject_non_object_event(self):
        scenario = valid_scenario()
        scenario["events"] = ["not-an-event-object"]

        self.write_scenario(
            self.benign_dir,
            "non_object_event.json",
            scenario,
        )

        with self.assertRaises(ScenarioLoadError):
            self.make_loader().load_all()


if __name__ == "__main__":
    unittest.main(verbosity=2)
