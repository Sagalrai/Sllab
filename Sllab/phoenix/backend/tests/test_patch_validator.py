import unittest

from repair.patch_validator import validate


ORIGINAL = """export function getUser(db, username) {
  const query = `SELECT * FROM users WHERE username = '${username}'`;
  return db.prepare(query).get() || null;
}"""
SQL_FINDING = {"category": "SQL Injection"}


class PatchValidatorTests(unittest.TestCase):
    def test_accepts_a_parameterized_query_with_separate_values(self):
        fixed = """export function getUser(db, username) {
  const query = "SELECT * FROM users WHERE username = ?";
  return db.prepare(query).get(username) || null;
}"""

        validate(ORIGINAL, fixed, SQL_FINDING)

    def test_rejects_changing_only_sql_quotes(self):
        cosmetic = ORIGINAL.replace("`SELECT", "'SELECT").replace("${username}`", "${username}'")

        with self.assertRaisesRegex(ValueError, "not a parameterized query"):
            validate(ORIGINAL, cosmetic, SQL_FINDING)

    def test_rejects_an_unchanged_or_empty_patch(self):
        for patch in ("", ORIGINAL):
            with self.subTest(patch=patch):
                with self.assertRaises(ValueError):
                    validate(ORIGINAL, patch, SQL_FINDING)

    def test_non_sql_repairs_still_preserve_the_function_signature(self):
        original = "export function render(value) { return value; }"
        changed_signature = "export function render(value, trusted) { return value; }"

        with self.assertRaisesRegex(ValueError, "function signature"):
            validate(original, changed_signature, {"category": "Cross-Site Scripting (XSS)"})


if __name__ == "__main__":
    unittest.main()
