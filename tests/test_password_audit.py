import unittest

from src.password_audit import analyze_password


class PasswordAuditTests(unittest.TestCase):

    def test_empty_password(self):
        self.assertEqual(
            analyze_password("")["risk"], "HIGH"
        )

    def test_numeric_password(self):
        self.assertEqual(
            analyze_password("123456")["risk"], "HIGH"
        )

    def test_short_password(self):
        self.assertEqual(
            analyze_password("abc")["risk"], "HIGH"
        )

    def test_complex_sample(self):
        self.assertEqual(
            analyze_password("Demo!Security2026")["score"],
            5,
        )

    def test_minimum_length(self):
        self.assertFalse(
            analyze_password("Abc!123")["checks"]
            ["minimum_length"]
        )

    def test_password_not_exposed(self):
        result = analyze_password("Example2026")
        self.assertNotIn("password", result)


if __name__ == "__main__":
    unittest.main()
