import json
import sys
import unittest

suite = unittest.defaultTestLoader.discover("tests")

result = unittest.TextTestRunner(
    stream=sys.stderr,
    verbosity=2,
).run(suite)

skipped = [
    {"test": str(test), "reason": reason}
    for test, reason in result.skipped
]

symlink_skipped = [
    item for item in skipped
    if "test_symlink_" in item["test"]
]

print(json.dumps({
    "tests_run": result.testsRun,
    "passed": (
        result.testsRun
        - len(result.failures)
        - len(result.errors)
        - len(result.skipped)
        - len(result.expectedFailures)
        - len(result.unexpectedSuccesses)
    ),
    "failures": len(result.failures),
    "errors": len(result.errors),
    "skipped": len(result.skipped),
    "expected_failures": len(result.expectedFailures),
    "unexpected_successes": len(result.unexpectedSuccesses),
    "skipped_details": skipped,
    "symlink_skipped": len(symlink_skipped),
    "successful": result.wasSuccessful(),
}))

sys.exit(0 if result.wasSuccessful() else 1)
