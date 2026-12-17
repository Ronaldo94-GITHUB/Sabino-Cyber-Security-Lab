import unittest

from src.security_risk_engine import (
    classify_risk,
    evaluate_security,
    demo_scenarios,
)


class SecurityRiskTests(unittest.TestCase):

    def evaluate(self, password="Synthetic!Demo2026", **overrides):
        controls = {
            "mfa_enabled": True,
            "lockout_enabled": True,
            "secure_hashing": True,
            "audit_enabled": True,
        }

        controls.update(overrides)

        return evaluate_security(password, **controls)

    def test_low_risk(self):
        self.assertEqual(
            self.evaluate()["risk_level"], "LOW"
        )

    def test_missing_mfa(self):
        result = self.evaluate(mfa_enabled=False)
        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["risk_level"], "MEDIUM")

    def test_short_password(self):
        result = self.evaluate(password="abc")
        self.assertEqual(result["risk_score"], 30)

    def test_weak_password_heuristic(self):
        result = self.evaluate(password="abcdefghijkl")
        self.assertEqual(result["risk_score"], 15)

    def test_missing_lockout(self):
        result = self.evaluate(lockout_enabled=False)
        self.assertEqual(result["risk_score"], 20)

    def test_insecure_storage(self):
        result = self.evaluate(secure_hashing=False)
        self.assertEqual(result["risk_score"], 40)

    def test_missing_audit(self):
        result = self.evaluate(audit_enabled=False)
        self.assertEqual(result["risk_score"], 15)

    def test_high_risk(self):
        result = self.evaluate(
            password="abc",
            mfa_enabled=False,
        )
        self.assertEqual(result["risk_level"], "HIGH")

    def test_critical_risk(self):
        result = demo_scenarios()["critical_scenario"]
        self.assertEqual(result["risk_level"], "CRITICAL")

    def test_score_cap(self):
        result = demo_scenarios()["critical_scenario"]
        self.assertEqual(result["risk_score"], 100)

    def test_password_not_exposed(self):
        password = "Synthetic!Private2026"
        result = self.evaluate(password=password)
        self.assertNotIn(password, repr(result))

    def test_recommendations_present(self):
        result = self.evaluate(mfa_enabled=False)
        self.assertTrue(
            result["findings"][0]["recommendation"]
        )

    def test_risk_boundaries(self):
        cases = {
            0: "LOW",
            24: "LOW",
            25: "MEDIUM",
            49: "MEDIUM",
            50: "HIGH",
            74: "HIGH",
            75: "CRITICAL",
            100: "CRITICAL",
        }

        for score, expected in cases.items():
            with self.subTest(score=score):
                self.assertEqual(
                    classify_risk(score), expected
                )

    def test_unknown_control_not_trusted(self):
        result = self.evaluate(mfa_enabled=None)
        self.assertEqual(result["risk_score"], 25)

    def test_all_demo_scenarios(self):
        scenarios = demo_scenarios()

        self.assertEqual(
            scenarios["protected_scenario"]["risk_level"],
            "LOW",
        )
        self.assertEqual(
            scenarios["missing_mfa"]["risk_level"],
            "MEDIUM",
        )
        self.assertEqual(
            scenarios["weak_authentication"]["risk_level"],
            "HIGH",
        )
        self.assertEqual(
            scenarios["critical_scenario"]["risk_level"],
            "CRITICAL",
        )


if __name__ == "__main__":
    unittest.main()
