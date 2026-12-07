# Contributing to agy-mcp

Thanks for your interest in contributing to **`agy-mcp`**!

## Getting Started

1. Fork the repository and clone your fork:
   ```bash
   git clone https://github.com/<your-username>/agy-mcp.git
   cd agy-mcp
   ```
2. Install dependencies and verify the test suite passes:
   ```bash
   npm install
   npm test
   ```
3. Create a feature or fix branch:
   ```bash
   git checkout -b feat/your-change
   ```

## Guidelines

- **Keep changes focused**: One feature or bug fix per pull request.
- **Run tests & typecheck**: Make sure `npm test` and `npx tsc --noEmit` pass cleanly before opening a PR.
- **Never commit secrets or local state**: Keep `.env`, tokens, tunnel hostnames, and `data/` out of commits.
- **Windows-first compatibility**: Ensure scripts and path handling work cleanly on Windows 11 with Node.js 22+ and PowerShell.
- **Multi-account / WSL extensions**: Keep single-account Windows (`AGY_PROFILE_COUNT=1`) working out of the box as the default.

## Submitting a Pull Request

Push your branch to your fork and open a Pull Request against `main` with a clear summary of what changed and how you tested it.
