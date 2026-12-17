import unittest

from src.auth_simulator import AuthenticationSimulator

class AuthenticationTests(unittest.TestCase):

    def setUp(self):
        self.now = 1000
        self.auth = AuthenticationSimulator(
            clock=lambda: self.now
        )
        self.password = "Synthetic!Demo2026"
        self.auth.register("lab_user", self.password)

    def test_valid_credentials(self):
        self.assertTrue(
            self.auth.authenticate(
                "lab_user", self.password
            )
        )

    def test_invalid_credentials(self):
        self.assertFalse(
            self.auth.authenticate("lab_user", "wrong")
        )

    def test_unknown_user(self):
        self.assertFalse(
            self.auth.authenticate("unknown", "wrong")
        )

    def test_short_password_rejected(self):
        with self.assertRaises(ValueError):
            self.auth.register("other", "abc")

    def test_duplicate_user_rejected(self):
        with self.assertRaises(ValueError):
            self.auth.register("lab_user", self.password)

    def test_unique_salts(self):
        self.auth.register("other", self.password)

        self.assertNotEqual(
            self.auth.users["lab_user"]["salt"],
            self.auth.users["other"]["salt"],
        )

    def test_password_not_stored(self):
        self.assertNotIn(
            self.password,
            repr(self.auth.users)
        )

    def test_temporary_lockout(self):
        for _ in range(3):
            self.auth.authenticate("lab_user", "wrong")

        self.assertFalse(
            self.auth.authenticate(
                "lab_user", self.password
            )
        )

    def test_lockout_expiration(self):
        for _ in range(3):
            self.auth.authenticate("lab_user", "wrong")

        self.now += 61

        self.assertTrue(
            self.auth.authenticate(
                "lab_user", self.password
            )
        )

    def test_success_resets_failures(self):
        self.auth.authenticate("lab_user", "wrong")
        self.auth.authenticate("lab_user", self.password)

        self.assertEqual(
            self.auth.users["lab_user"]["failures"], 0
        )

    def test_audit_no_password(self):
        self.auth.authenticate("lab_user", self.password)

        self.assertNotIn(
            self.password,
            repr(self.auth.events)
        )

    def test_audit_summary(self):
        self.auth.authenticate("lab_user", self.password)

        self.assertEqual(
            self.auth.audit_summary()["SUCCESS"], 1
        )

if __name__ == "__main__":
    unittest.main()
