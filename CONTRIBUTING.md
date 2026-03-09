# Contributing to API Data Leak Scanner

Thank you for your interest in this project!

## Current Project Status

This is a **personally maintained project** by [Chance Dean](https://github.com/PerryLink). At this stage, development is driven solely by the project owner. External contributions are welcome in the form of bug reports and suggestions, though pull requests may take time to review.

---

## Reporting Issues

If you encounter a bug or have a feature suggestion, please [open an issue](https://github.com/PerryLink/api-data-leak-scan/issues) and include:

- **For bugs:**
  - Python version and OS
  - Full command you ran
  - Complete error output or unexpected behavior
  - Minimal reproducible example if possible

- **For feature requests:**
  - A clear description of the problem you want to solve
  - Your proposed solution or behavior
  - Any relevant context or use cases

---

## Development Setup

### Prerequisites

- Python 3.9+
- [Poetry](https://python-poetry.org/docs/#installation)

### Steps

```bash
# 1. Fork and clone the repository
git clone https://github.com/PerryLink/api-data-leak-scan.git
cd api-data-leak-scan

# 2. Install dependencies (including dev dependencies)
poetry install

# 3. Verify the setup by running the test suite
poetry run pytest
```

### Running Tests

```bash
# Run all tests
poetry run pytest

# Run with coverage report
poetry run pytest --cov=src/api_data_leak_scan --cov-report=html

# Run a specific test file
poetry run pytest tests/test_core.py -v
```

### Code Formatting

```bash
# Format code with Black
poetry run black src/ tests/

# Lint with Ruff
poetry run ruff check src/ tests/

# Fix auto-fixable lint issues
poetry run ruff check --fix src/ tests/
```

---

## Code Standards

This project follows **[PEP 8](https://peps.python.org/pep-0008/)** with the following tooling:

| Tool | Purpose | Config |
|------|---------|--------|
| [Black](https://black.readthedocs.io/) | Code formatting | `line-length = 100` |
| [Ruff](https://docs.astral.sh/ruff/) | Linting | `select = ["E", "F", "I", "N", "W"]` |

Before submitting any code, ensure:

1. All tests pass: `poetry run pytest`
2. Code is formatted: `poetry run black src/ tests/`
3. No lint errors: `poetry run ruff check src/ tests/`

---

## Submitting a Pull Request

1. **Fork** the repository and create your branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. **Make your changes** following the code standards above.

3. **Write or update tests** for any new behavior. The project targets high test coverage.

4. **Run the full test suite** and confirm everything passes:
   ```bash
   poetry run pytest
   ```

5. **Commit** with a clear, descriptive message:
   ```bash
   git commit -m "feat: add detection for AWS access keys"
   ```
   Suggested commit prefixes: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`

6. **Push** to your fork and open a Pull Request against the `main` branch.

7. In your PR description, explain:
   - What problem does this solve?
   - How did you test it?
   - Any trade-offs or limitations?

---

## Contact

For questions not suitable for a public issue, reach out via email:
**novelnexusai@outlook.com**

---

*Copyright 2026 Chance Dean \<novelnexusai@outlook.com\> — Apache License 2.0*
