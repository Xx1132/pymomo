## Summary

Describe the change, the root cause or motivation, and any user-facing behavior updates.

Closes #

## Type of change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature or enhancement (non-breaking change that adds functionality)
- [ ] Security hardening
- [ ] Documentation update
- [ ] Refactor or internal maintenance

## Affected providers or components

List the rails or modules touched (for example MTN MoMo, Airtel Money, Wave, M-Pesa, Paystack, Flutterwave, Orange Money, PaymentRouter, Webhooks, CLI, Mock server, Docs).

## Verification

Describe the tests added or updated and summarize local check results.

## Checklist

- [ ] Code follows project formatting and lint rules (`ruff check .`, `black --check .`, `isort --check .`)
- [ ] Strict type checking passes (`mypy py_momo_sdk/ tests/`)
- [ ] Sync and async public class and method signature parity is preserved (`tests/unit/test_architecture_invariants.py`)
- [ ] Security checks pass with zero findings (`bandit -r py_momo_sdk/ -ll`, `pip-audit --skip-editable --desc`) and no secrets leak in `repr`, logs, or exceptions
- [ ] Unit and integration tests use `pytest-httpx` (no live network requests) and `pytest --cov=py_momo_sdk` meets the 90% minimum threshold
- [ ] Documentation is updated where public APIs or exports changed and `mkdocs build --strict` passes
- [ ] No version bump was made unless this pull request is an explicit release preparation PR
