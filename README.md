# Vaultora

> Deterministic environment contract validation, secret masking, and policy audit engine.

Vaultora is a zero-dependency Python 3.12 library for defining strict environment variable contracts, auditing runtime configurations against standard policies, sanitizing secret leaks in logs, and generating documentation-ready `.env` templates.

## Features

- **Declarative Contracts**: Define required/optional variables with strict type casting (`INT`, `FLOAT`, `BOOL`, `JSON`, `URL`, `PATH`).
- **Policy Auditing**: Catch missing variables, invalid formatting, unexpected choices, and undeclared sensitive secrets.
- **Secret Redaction**: Safely scrub sensitive variables and heuristic secrets before dumping logs or reporting diagnostics.
- **Template Generation**: Generate sanitized `.env.example` files automatically from Python code schemas.
- **Zero Dependencies**: Pure Python 3.12 standard library implementation.

## Quick Start

```python
from vaultora import ConfigSchema, VarSpec, VarType, ConfigAuditor

schema = ConfigSchema()
schema.add(VarSpec(name="PORT", var_type=VarType.INT, default=8080))
schema.add(VarSpec(name="DATABASE_URL", var_type=VarType.URL, required=True, secret=True))

auditor = ConfigAuditor(schema)
result = auditor.audit({"DATABASE_URL": "postgres://user:pass@localhost:5432/db"})

if result.is_valid:
    print("Configuration is valid!")
    print(result.cleaned_data)
```

## License

MIT
