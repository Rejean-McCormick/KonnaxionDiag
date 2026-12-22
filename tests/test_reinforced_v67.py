"""Additional check cannot create an admission; caller must run strict PEP."""
from datetime import datetime, timedelta, timezone
import unittest

from assurance.reinforced import verify_reinforced_authorization


class TestReinforcedV67(unittest.TestCase):
    def test_fresh_full_signed_verdict_additional_contract(self):
        now = datetime(2026, 12, 21, tzinfo=timezone.utc)
        def verdict(age=0, campaign="release-all", result="PASS"):
            return {"campaign": campaign, "verdict": result,
                    "authorization": {"issued_at": (now - timedelta(seconds=age)).isoformat()}}
        for age in (0, 600, 900):
            self.assertTrue(verify_reinforced_authorization(verdict(age), now=now)[0])
        for data in (verdict(901), verdict(-1), verdict(campaign="security"),
                     verdict(result="WARN"), {}, {"campaign": "release-all", "verdict": "PASS"},
                     {"campaign": "release-all", "verdict": "PASS", "authorization": {"issued_at": "invalid"}}):
            self.assertFalse(verify_reinforced_authorization(data, now=now)[0])


if __name__ == "__main__":
    unittest.main()
