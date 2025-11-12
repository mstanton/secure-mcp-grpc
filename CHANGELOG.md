# Changelog

All notable changes to the Secure MCP-gRPC project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

#### Project Structure
- Added comprehensive `__init__.py` files to all Python packages
- Created missing core modules:
  - `secure_mcp_grpc/core/` - Core types and utilities
  - `secure_mcp_grpc/interceptors/` - gRPC interceptors for auth, rate limiting, and auditing
  - `secure_mcp_grpc/cli/` - Command-line interface modules
- Created `secure_mcp_grpc/core/types.py` with all MCP data types
- Created `secure_mcp_grpc/server/auth.py` with authentication providers (mTLS, JWT, OAuth2)
- Created `secure_mcp_grpc/telemetry/collector.py` for Prometheus metrics collection
- Created interceptor modules for authentication, rate limiting, and audit logging

#### Configuration Files
- **LICENSE** - Apache 2.0 license file
- **.gitignore** - Comprehensive gitignore for Python projects
- **.pre-commit-config.yaml** - Pre-commit hooks configuration with:
  - Ruff for linting and formatting
  - Mypy for type checking
  - Bandit for security scanning
  - Gitleaks for secrets detection
  - Codespell for spell checking
  - Standard pre-commit hooks (trailing whitespace, EOF fixer, etc.)

#### CI/CD Workflows
- **`.github/workflows/ci.yml`** - Continuous Integration workflow:
  - Linting with Ruff
  - Type checking with mypy
  - Security scanning with Bandit
  - Testing across Python 3.9-3.13 on Ubuntu, macOS, and Windows
  - Code coverage reporting to Codecov
  - Package building and validation
  - Docker image building
- **`.github/workflows/security.yml`** - Security scanning workflow:
  - Bandit security scans
  - Trivy vulnerability scanning
  - Dependency review for PRs
  - Snyk integration (optional)
  - Weekly scheduled scans
- **`.github/workflows/release.yml`** - Release automation workflow:
  - Automated PyPI publishing on version tags
  - GitHub release creation with artifacts
  - Docker image builds and pushes to GHCR

### Changed

#### Dependencies (Major Upgrades)
- **Python**: Minimum version updated from 3.8 to 3.9 (Python 3.8 reached EOL in October 2024)
- **grpcio**: Updated from 1.44.0 to 1.68.0
- **grpcio-tools**: Updated from 1.44.0 to 1.68.0
- **protobuf**: Updated from 3.19.0 to 5.29.0
- **cryptography**: Updated from 37.0.0 to 44.0.0
- **pyjwt**: Updated from 2.4.0 to 2.10.0
- **pydantic**: Updated from 1.9.0 to 2.10.0 (major version bump with breaking changes)
- **numpy**: Updated from 1.21.0 to 2.1.0
- **pandas**: Updated from 1.3.0 to 2.2.0
- **prometheus-client**: Updated from 0.14.0 to 0.21.0
- **aiohttp**: Updated from 3.8.1 to 3.11.0
- **plotly**: Updated from 5.8.0 to 5.24.0
- **dash**: Updated from 2.5.0 to 2.18.0
- **dash-bootstrap-components**: Updated from 1.1.0 to 1.6.0
- **networkx**: Updated from 2.8.0 to 3.4.0
- **matplotlib**: Updated from 3.5.0 to 3.9.0
- **seaborn**: Updated from 0.11.2 to 0.13.0
- **wordcloud**: Updated from 1.8.1 to 1.9.0
- **scipy**: Updated from 1.8.0 to 1.14.0
- **flask**: Updated from 2.1.0 to 3.1.0
- **gunicorn**: Updated from 20.1.0 to 23.0.0
- **pytest**: Updated from 7.0.0 to 8.3.0
- **pytest-asyncio**: Updated from 0.18.0 to 0.24.0
- **pytest-cov**: Updated from 3.0.0 to 6.0.0
- **mypy**: Updated from 0.950 to 1.13.0
- **pre-commit**: Updated from 2.18.0 to 4.0.0
- **sphinx**: Updated from 4.5.0 to 8.1.0
- **sphinx-rtd-theme**: Updated from 1.0.0 to 3.0.0
- **setuptools**: Updated from 61.0 to 75.0

#### Development Tooling
- **Replaced** black, isort, and flake8 with **Ruff** (faster, all-in-one linter and formatter)
- Added Ruff configuration in `pyproject.toml` with comprehensive rule sets:
  - pycodestyle (E, W)
  - pyflakes (F)
  - isort (I)
  - flake8-bugbear (B)
  - flake8-comprehensions (C4)
  - pyupgrade (UP)
  - flake8-unused-arguments (ARG)
  - flake8-simplify (SIM)
  - flake8-type-checking (TCH)
  - flake8-use-pathlib (PTH)
  - flake8-async (ASYNC)
  - flake8-bandit security (S)
  - pep8-naming (N)
- Enhanced mypy configuration with stricter type checking
- Updated pytest configuration for better async support and coverage reporting

#### File Naming
- Renamed `secure_mcp_grpc/server/secure-server.py` → `secure_mcp_grpc/server/secure_server.py`
- Renamed `secure_mcp_grpc/telemetry/interaction-tracer.py` → `secure_mcp_grpc/telemetry/interaction_tracer.py`
- All Python files now follow PEP 8 naming conventions (underscores instead of hyphens)

#### Package Configuration
- Updated `pyproject.toml` with modern setuptools configuration
- Added support for Python 3.12 and 3.13
- Improved package metadata and classifiers
- Added comprehensive coverage configuration
- Added type stub dependencies for better type checking

### Removed
- **asyncio** dependency (built-in to Python, not needed)
- Deprecated black configuration (replaced by Ruff)
- Deprecated isort configuration (replaced by Ruff)
- Deprecated flake8 (replaced by Ruff)

### Security
- Added Bandit security scanning in CI/CD pipeline
- Added Trivy vulnerability scanning for dependencies
- Added Gitleaks to detect secrets in commits
- Added dependency review for pull requests
- All security tools configured to run automatically on every push and PR
- Weekly automated security scans scheduled

### Performance
- Ruff is 10-100x faster than the tools it replaces (black + isort + flake8)
- Updated to latest dependency versions with performance improvements
- Optimized pytest configuration for faster test runs

### Documentation
- Added comprehensive CHANGELOG.md
- Added proper LICENSE file (Apache 2.0)
- Improved package documentation in __init__.py files
- Added detailed docstrings to new modules

## [0.1.0] - 2024-11-12

### Initial Release
- Secure gRPC transport layer for Model Context Protocol
- Mutual TLS authentication support
- JWT and OAuth2 authentication providers
- Rate limiting and audit logging
- Comprehensive telemetry with Prometheus integration
- Real-time visualization dashboard with Dash/Plotly
- Docker deployment support
- Grafana integration for advanced monitoring

---

[Unreleased]: https://github.com/mstanton/secure-mcp-grpc/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mstanton/secure-mcp-grpc/releases/tag/v0.1.0
