# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 3.x     | Yes       |
| < 3.0   | No        |

## Built-in Safety Controls

`agy-mcp` bridges remote MCP clients (such as Gemini Web) to your local Windows machine and Antigravity CLI. It includes multiple defense-in-depth safeguards:

- **OAuth 2.1 + PKCE & Client Access Control**: Authenticated remote sessions with per-client folder restrictions and role enforcement.
- **Filesystem Containment**: Blocks access to `C:\Windows`, `Program Files`, and browser/credential directories.
- **Local Kill Switch**: Run `kill-switch.ps1` (or invoke `win_safety_control`) to immediately halt remote actions; resuming requires local physical access.
- **Audit Logging**: Records tool invocations and command exchanges locally for inspection.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through [GitHub Security Advisories](https://github.com/abhishek-godara/agy-mcp/security/advisories/new) with:

1. A clear description of the issue and potential impact.
2. Minimal reproduction steps or proof-of-concept.
3. Any suggested mitigation or fix.

We will acknowledge reports as promptly as possible and coordinate a fix before public disclosure.
