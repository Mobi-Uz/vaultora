import os
import sys
import unittest

# Ensure repository root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from vaultora.schema import ConfigSchema, VarSpec, VarType
from vaultora.auditor import ConfigAuditor
from vaultora.formatter import Redactor, export_dotenv_template


class TestVaultoraSchema(unittest.TestCase):
    def test_schema_registration(self):
        schema = ConfigSchema()
        spec = VarSpec(name="PORT", var_type=VarType.INT, default=8080)
        schema.add(spec)

        self.assertEqual(len(schema), 1)
        self.assertIn("PORT", schema)
        self.assertEqual(schema.get("PORT"), spec)

    def test_invalid_varspec_name(self):
        with self.assertRaises(ValueError):
            VarSpec(name="")


class TestVaultoraAuditor(unittest.TestCase):
    def setUp(self):
        self.schema = ConfigSchema()
        self.schema.add(VarSpec(name="APP_ENV", var_type=VarType.STRING, allowed_values=["dev", "prod"]))
        self.schema.add(VarSpec(name="PORT", var_type=VarType.INT, default=8000))
        self.schema.add(VarSpec(name="DEBUG", var_type=VarType.BOOL, default=False))
        self.schema.add(VarSpec(name="DB_URL", var_type=VarType.URL, required=True, secret=True))
        self.schema.add(VarSpec(name="META_JSON", var_type=VarType.JSON, required=False))
        self.auditor = ConfigAuditor(self.schema)

    def test_audit_valid_input(self):
        env_data = {
            "APP_ENV": "dev",
            "PORT": "3000",
            "DEBUG": "true",
            "DB_URL": "postgresql://user:pass@localhost:5432/mydb",
            "META_JSON": '{"version": 1}',
        }
        res = self.auditor.audit(env_data)
        self.assertTrue(res.is_valid)
        self.assertEqual(res.cleaned_data["PORT"], 3000)
        self.assertEqual(res.cleaned_data["DEBUG"], True)
        self.assertEqual(res.cleaned_data["META_JSON"], {"version": 1})

    def test_audit_missing_required(self):
        env_data = {
            "APP_ENV": "dev",
        }
        res = self.auditor.audit(env_data)
        self.assertFalse(res.is_valid)
        self.assertTrue(any(v.error_type == "MISSING_REQUIRED" for v in res.violations))

    def test_audit_invalid_types(self):
        env_data = {
            "DB_URL": "invalid-url",
            "PORT": "not-an-int",
            "DEBUG": "maybe",
        }
        res = self.auditor.audit(env_data)
        self.assertFalse(res.is_valid)
        self.assertGreaterEqual(len(res.violations), 2)

    def test_unmarked_secret_warning(self):
        schema = ConfigSchema()
        schema.add(VarSpec(name="API_SECRET_KEY", var_type=VarType.STRING, secret=False))
        auditor = ConfigAuditor(schema)
        res = auditor.audit({"API_SECRET_KEY": "supersecret"})
        self.assertTrue(res.is_valid)
        self.assertEqual(len(res.warnings), 1)
        self.assertEqual(res.warnings[0].error_type, "UNMARKED_SECRET")


class TestVaultoraFormatter(unittest.TestCase):
    def test_redactor(self):
        schema = ConfigSchema()
        schema.add(VarSpec(name="DB_PASS", var_type=VarType.STRING, secret=True))
        schema.add(VarSpec(name="APP_NAME", var_type=VarType.STRING, secret=False))

        data = {
            "DB_PASS": "my_password",
            "APP_NAME": "my_app",
            "API_TOKEN": "secret_token_123",
        }

        redactor = Redactor(mask="[HIDDEN]")
        redacted = redactor.redact(data, schema, auto_detect=True)

        self.assertEqual(redacted["DB_PASS"], "[HIDDEN]")
        self.assertEqual(redacted["APP_NAME"], "my_app")
        self.assertEqual(redacted["API_TOKEN"], "[HIDDEN]")

    def test_export_dotenv_template(self):
        schema = ConfigSchema()
        schema.add(VarSpec(name="HOST", var_type=VarType.STRING, default="0.0.0.0", description="Bind host"))
        schema.add(VarSpec(name="PORT", var_type=VarType.INT, default=8080))

        dotenv = export_dotenv_template(schema)
        self.assertIn("# Description: Bind host", dotenv)
        self.assertIn("HOST=0.0.0.0", dotenv)
        self.assertIn("PORT=8080", dotenv)


if __name__ == "__main__":
    unittest.main()
