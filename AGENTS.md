# AGENTS.md

Guidelines for automated agents and contributors working in `agy-mcp`.

## Local CI Parity Commands

Run these commands locally before opening or updating a pull request to match `.github/workflows/ci.yml`:

```bash
npm ci
npm run build
npx tsc --noEmit --noUnusedLocals --noUnusedParameters
npm run lint:ps
npm test
```

### PowerShell Lint Prerequisite

`npm run lint:ps` runs `pwsh -NoProfile -File scripts/lint-powershell.ps1`, which performs PowerShell AST syntax parsing and `PSScriptAnalyzer` validation using `PSScriptAnalyzerSettings.psd1`.

If `PSScriptAnalyzer` is not installed locally, install the pinned version used by CI:

```powershell
pwsh -NoProfile -Command "Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force"
```

## Repository Conventions

- **Line endings**: Follow `.gitattributes` (`*.ps1`, `*.cmd`, and `*.bat` use `CRLF`; all other text files use `LF`).
- **PowerShell scripts**: Keep all `.ps1` scripts free of parser errors and `PSScriptAnalyzer` `Error`/`Warning` findings (`PSAvoidUsingWriteHost` is excluded in `PSScriptAnalyzerSettings.psd1`).
- **Windows-first compatibility**: Preserve existing Windows operator CLI flags and single-account (`AGY_PROFILE_COUNT=1`) defaults.
- **No secrets or local state**: Never commit `.env`, tokens, `data/`, or `logs/`.
